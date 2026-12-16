#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include "harness.hpp"

namespace cmp {

namespace {

constexpr std::size_t kMaxFrame = 1 << 20;

struct Random {
    Random() {
        mbedtls_entropy_init(&entropy);
        mbedtls_ctr_drbg_init(&drbg);
        const char personal[] = "zephyr-compare";
        if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, reinterpret_cast<const unsigned char*>(personal),
                                  sizeof(personal)) != 0) {
            throw std::runtime_error("ctr_drbg_seed");
        }
    }
    ~Random() {
        mbedtls_ctr_drbg_free(&drbg);
        mbedtls_entropy_free(&entropy);
    }
    Random(const Random&) = delete;
    Random& operator=(const Random&) = delete;

    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
};

TestCertificate make_certificate() {
    psa_crypto_init();
    Random random;
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    mbedtls_x509write_cert writer;
    mbedtls_x509write_crt_init(&writer);

    TestCertificate out;
    if (mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0 &&
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key), mbedtls_ctr_drbg_random, &random.drbg) == 0) {
        mbedtls_x509write_crt_set_version(&writer, MBEDTLS_X509_CRT_VERSION_3);
        mbedtls_x509write_crt_set_md_alg(&writer, MBEDTLS_MD_SHA256);
        mbedtls_x509write_crt_set_subject_key(&writer, &key);
        mbedtls_x509write_crt_set_issuer_key(&writer, &key);
        mbedtls_x509write_crt_set_subject_name(&writer, "CN=localhost");
        mbedtls_x509write_crt_set_issuer_name(&writer, "CN=localhost");
        const unsigned char serial[] = {0x01};
        mbedtls_x509write_crt_set_serial_raw(&writer, const_cast<unsigned char*>(serial), sizeof(serial));
        mbedtls_x509write_crt_set_validity(&writer, "20250101000000", "20350101000000");
        mbedtls_x509write_crt_set_basic_constraints(&writer, 0, -1);

        std::vector<unsigned char> buffer(8192, 0);
        if (mbedtls_x509write_crt_pem(&writer, buffer.data(), buffer.size(), mbedtls_ctr_drbg_random, &random.drbg) == 0) {
            out.cert_pem = reinterpret_cast<const char*>(buffer.data());
        }
        std::fill(buffer.begin(), buffer.end(), 0);
        if (mbedtls_pk_write_key_pem(&key, buffer.data(), buffer.size()) == 0) out.key_pem = reinterpret_cast<const char*>(buffer.data());
    }
    mbedtls_x509write_crt_free(&writer);
    mbedtls_pk_free(&key);

    const auto directory = std::filesystem::temp_directory_path() / ("zephyr-compare-" + std::to_string(::GetCurrentProcessId()));
    std::filesystem::create_directories(directory);
    out.key_path = (directory / "key.pem").string();
    out.cert_path = (directory / "cert.pem").string();
    std::ofstream(out.key_path, std::ios::binary) << out.key_pem;
    std::ofstream(out.cert_path, std::ios::binary) << out.cert_pem;
    return out;
}

int bio_send(void* context, const unsigned char* data, size_t size) {
    const SOCKET s = *static_cast<SOCKET*>(context);
    const int n = ::send(s, reinterpret_cast<const char*>(data), static_cast<int>(size), 0);
    if (n >= 0) return n;
    return ::WSAGetLastError() == WSAEWOULDBLOCK ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_SEND_FAILED;
}

int bio_recv(void* context, unsigned char* data, size_t size) {
    const SOCKET s = *static_cast<SOCKET*>(context);
    const int n = ::recv(s, reinterpret_cast<char*>(data), static_cast<int>(size), 0);
    if (n >= 0) return n;
    return ::WSAGetLastError() == WSAEWOULDBLOCK ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
}

void wait_socket(SOCKET s, short events, int timeout_ms) {
    WSAPOLLFD fd{s, events, 0};
    ::WSAPoll(&fd, 1, timeout_ms);
}

class TlsLink : public Link {
public:
    TlsLink() {
        for (Endpoint* e : {&client_, &server_}) {
            mbedtls_ssl_init(&e->ssl);
            mbedtls_ssl_config_init(&e->config);
        }
        mbedtls_x509_crt_init(&certificate_);
        mbedtls_pk_init(&key_);
    }

    ~TlsLink() override {
        running_ = false;
        for (Endpoint* e : {&client_, &server_}) {
            if (e->reader.joinable()) e->reader.join();
        }
        for (Endpoint* e : {&client_, &server_}) {
            mbedtls_ssl_free(&e->ssl);
            mbedtls_ssl_config_free(&e->config);
            if (e->socket != INVALID_SOCKET) ::closesocket(e->socket);
        }
        mbedtls_x509_crt_free(&certificate_);
        mbedtls_pk_free(&key_);
        if (listener_ != INVALID_SOCKET) ::closesocket(listener_);
    }

    bool open(const LinkOptions&, std::string& error) {
        WSADATA data;
        ::WSAStartup(MAKEWORD(2, 2), &data);
        psa_crypto_init();
        const TestCertificate& pem = test_certificate();
        if (mbedtls_x509_crt_parse(&certificate_, reinterpret_cast<const unsigned char*>(pem.cert_pem.c_str()), pem.cert_pem.size() + 1) != 0 ||
            mbedtls_pk_parse_key(&key_, reinterpret_cast<const unsigned char*>(pem.key_pem.c_str()), pem.key_pem.size() + 1, nullptr, 0,
                                 mbedtls_ctr_drbg_random, &server_random_.drbg) != 0) {
            error = "certificate";
            return false;
        }

        listener_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        ::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
        int length = sizeof(address);
        if (::bind(listener_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 || ::listen(listener_, 1) != 0 ||
            ::getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
            error = "listen";
            return false;
        }
        client_.socket = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (::connect(client_.socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            error = "connect";
            return false;
        }
        server_.socket = ::accept(listener_, nullptr, nullptr);
        if (server_.socket == INVALID_SOCKET) {
            error = "accept";
            return false;
        }
        const BOOL nodelay = TRUE;
        for (Endpoint* e : {&client_, &server_}) {
            ::setsockopt(e->socket, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
        }

        if (!configure(server_, MBEDTLS_SSL_IS_SERVER, server_random_) || !configure(client_, MBEDTLS_SSL_IS_CLIENT, client_random_)) {
            error = "ssl setup";
            return false;
        }
        int server_result = 0;
        std::thread server_handshake([&] { server_result = mbedtls_ssl_handshake(&server_.ssl); });
        const int client_result = mbedtls_ssl_handshake(&client_.ssl);
        server_handshake.join();
        if (client_result != 0 || server_result != 0) {
            error = "handshake " + std::to_string(client_result) + " / " + std::to_string(server_result);
            return false;
        }

        u_long nonblocking = 1;
        for (Endpoint* e : {&client_, &server_}) ::ioctlsocket(e->socket, FIONBIO, &nonblocking);
        client_.reader = std::thread([this] { read_loop(client_); });
        server_.reader = std::thread([this] { read_loop(server_); });
        return true;
    }

    bool send(Side from, Bytes data, Mode) override {
        Endpoint& e = from == Side::Client ? client_ : server_;
        std::lock_guard writer(e.write_mutex);
        std::vector<unsigned char>& frame = e.frame;
        std::unique_lock lock(e.mutex);
        frame.resize(4 + data.size());
        const auto size = static_cast<std::uint32_t>(data.size());
        std::memcpy(frame.data(), &size, 4);
        if (!data.empty()) std::memcpy(frame.data() + 4, data.data(), data.size());
        std::size_t offset = 0;
        while (offset < frame.size()) {
            const int n = mbedtls_ssl_write(&e.ssl, frame.data() + offset, frame.size() - offset);
            if (n > 0) {
                offset += static_cast<std::size_t>(n);
            } else if (n == MBEDTLS_ERR_SSL_WANT_WRITE || n == MBEDTLS_ERR_SSL_WANT_READ) {
                lock.unlock();
                wait_socket(e.socket, POLLWRNORM, 10);
                lock.lock();
            } else {
                return false;
            }
        }
        return true;
    }

private:
    struct Endpoint {
        SOCKET socket = INVALID_SOCKET;
        mbedtls_ssl_context ssl;
        mbedtls_ssl_config config;
        std::mutex mutex;
        std::mutex write_mutex;
        std::thread reader;
        std::vector<unsigned char> frame;
        Side side = Side::Client;
    };

    bool configure(Endpoint& e, int role, Random& random) {
        e.side = role == MBEDTLS_SSL_IS_SERVER ? Side::Server : Side::Client;
        if (mbedtls_ssl_config_defaults(&e.config, role, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) != 0) return false;
        mbedtls_ssl_conf_rng(&e.config, mbedtls_ctr_drbg_random, &random.drbg);
        mbedtls_ssl_conf_min_tls_version(&e.config, MBEDTLS_SSL_VERSION_TLS1_3);
        mbedtls_ssl_conf_max_tls_version(&e.config, MBEDTLS_SSL_VERSION_TLS1_3);
        if (role == MBEDTLS_SSL_IS_SERVER) {
            if (mbedtls_ssl_conf_own_cert(&e.config, &certificate_, &key_) != 0) return false;
        } else {
            mbedtls_ssl_conf_authmode(&e.config, MBEDTLS_SSL_VERIFY_NONE);
        }
        if (mbedtls_ssl_setup(&e.ssl, &e.config) != 0) return false;
        mbedtls_ssl_set_bio(&e.ssl, &e.socket, bio_send, bio_recv, nullptr);
        return true;
    }

    void read_loop(Endpoint& e) {
        std::vector<unsigned char> chunk(64 * 1024);
        std::vector<unsigned char> pending;
        while (running_) {
            wait_socket(e.socket, POLLRDNORM, 20);
            {
                std::lock_guard lock(e.mutex);
                for (;;) {
                    const int n = mbedtls_ssl_read(&e.ssl, chunk.data(), chunk.size());
                    if (n > 0) {
                        pending.insert(pending.end(), chunk.begin(), chunk.begin() + n);
                        continue;
                    }
                    if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) continue;
                    break;
                }
            }
            std::size_t offset = 0;
            while (pending.size() - offset >= 4) {
                std::uint32_t size = 0;
                std::memcpy(&size, pending.data() + offset, 4);
                if (size > kMaxFrame || pending.size() - offset - 4 < size) break;
                deliver(e.side, Bytes(pending.data() + offset + 4, size), Mode::Reliable);
                offset += 4 + size;
            }
            pending.erase(pending.begin(), pending.begin() + static_cast<std::ptrdiff_t>(offset));
        }
    }

    std::atomic<bool> running_{true};
    SOCKET listener_ = INVALID_SOCKET;
    Random server_random_;
    Random client_random_;
    mbedtls_x509_crt certificate_;
    mbedtls_pk_context key_;
    Endpoint client_;
    Endpoint server_;
};

}  // namespace

const TestCertificate& test_certificate() {
    static const TestCertificate certificate = make_certificate();
    return certificate;
}

std::unique_ptr<Link> open_tls(const LinkOptions& options, std::string& error) {
    auto link = std::make_unique<TlsLink>();
    if (!link->open(options, error)) return nullptr;
    return link;
}

}  // namespace cmp
