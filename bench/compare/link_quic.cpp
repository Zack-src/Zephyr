#include <atomic>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

#include <msquic.h>

#include "harness.hpp"
#include "relay.hpp"

namespace cmp {

namespace {

constexpr std::size_t kMaxPendingBytes = 16 * 1024 * 1024;

const QUIC_API_TABLE* g_api = nullptr;
HQUIC g_registration = nullptr;
std::once_flag g_quic_init;

struct SendContext {
    QUIC_BUFFER buffer;
    std::size_t size;
};

SendContext* make_context(Bytes data, bool framed) {
    const std::size_t header = framed ? 4 : 0;
    auto* context = static_cast<SendContext*>(std::malloc(sizeof(SendContext) + header + data.size()));
    auto* payload = reinterpret_cast<std::uint8_t*>(context + 1);
    if (framed) {
        const auto length = static_cast<std::uint32_t>(data.size());
        std::memcpy(payload, &length, 4);
    }
    if (!data.empty()) std::memcpy(payload + header, data.data(), data.size());
    context->buffer.Buffer = payload;
    context->buffer.Length = static_cast<std::uint32_t>(header + data.size());
    context->size = header + data.size();
    return context;
}

class QuicLink;

struct Peer {
    QuicLink* owner = nullptr;
    Side side = Side::Client;
    HQUIC connection = nullptr;
    std::atomic<HQUIC> stream{nullptr};
    std::vector<std::uint8_t> received;
    std::atomic<std::size_t> pending{0};
    std::atomic<std::uint16_t> max_datagram{0};
    std::atomic<bool> connected{false};
    std::atomic<bool> closed{false};
};

class QuicLink : public Link {
public:
    QuicLink() {
        client_.owner = this;
        client_.side = Side::Client;
        server_.owner = this;
        server_.side = Side::Server;
    }

    ~QuicLink() override {
        if (client_.connection) g_api->ConnectionShutdown(client_.connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, 0);
        wait_for([&] { return (!client_.connection || client_.closed) && (!server_.connection || server_.closed); },
                 std::chrono::seconds(2));
        for (Peer* peer : {&client_, &server_}) {
            if (HQUIC stream = peer->stream.load()) g_api->StreamClose(stream);
            if (peer->connection) g_api->ConnectionClose(peer->connection);
        }
        if (listener_) g_api->ListenerClose(listener_);
        if (client_config_) g_api->ConfigurationClose(client_config_);
        if (server_config_) g_api->ConfigurationClose(server_config_);
    }

    bool open(const LinkOptions& options, std::string& error) {
        std::call_once(g_quic_init, [] {
            if (QUIC_FAILED(MsQuicOpen2(&g_api))) return;
            const QUIC_REGISTRATION_CONFIG config = {"zephyr-compare", QUIC_EXECUTION_PROFILE_LOW_LATENCY};
            if (QUIC_FAILED(g_api->RegistrationOpen(&config, &g_registration))) g_registration = nullptr;
        });
        if (!g_api || !g_registration) {
            error = "MsQuicOpen2";
            return false;
        }

        const QUIC_BUFFER alpn = {4, reinterpret_cast<std::uint8_t*>(const_cast<char*>("zcmp"))};
        QUIC_SETTINGS settings{};
        settings.IdleTimeoutMs = 30000;
        settings.IsSet.IdleTimeoutMs = TRUE;
        settings.PeerBidiStreamCount = 4;
        settings.IsSet.PeerBidiStreamCount = TRUE;
        settings.DatagramReceiveEnabled = TRUE;
        settings.IsSet.DatagramReceiveEnabled = TRUE;

        if (QUIC_FAILED(g_api->ConfigurationOpen(g_registration, &alpn, 1, &settings, sizeof(settings), nullptr, &server_config_)) ||
            QUIC_FAILED(g_api->ConfigurationOpen(g_registration, &alpn, 1, &settings, sizeof(settings), nullptr, &client_config_))) {
            error = "ConfigurationOpen";
            return false;
        }

        const TestCertificate& certificate = test_certificate();
        QUIC_CERTIFICATE_FILE file{certificate.key_path.c_str(), certificate.cert_path.c_str()};
        QUIC_CREDENTIAL_CONFIG server_credentials{};
        server_credentials.Type = QUIC_CREDENTIAL_TYPE_CERTIFICATE_FILE;
        server_credentials.CertificateFile = &file;
        if (QUIC_FAILED(g_api->ConfigurationLoadCredential(server_config_, &server_credentials))) {
            error = "server credentials";
            return false;
        }
        QUIC_CREDENTIAL_CONFIG client_credentials{};
        client_credentials.Type = QUIC_CREDENTIAL_TYPE_NONE;
        client_credentials.Flags = QUIC_CREDENTIAL_FLAG_CLIENT | QUIC_CREDENTIAL_FLAG_NO_CERTIFICATE_VALIDATION;
        if (QUIC_FAILED(g_api->ConfigurationLoadCredential(client_config_, &client_credentials))) {
            error = "client credentials";
            return false;
        }

        if (QUIC_FAILED(g_api->ListenerOpen(g_registration, listener_callback, this, &listener_))) {
            error = "ListenerOpen";
            return false;
        }
        QUIC_ADDR address{};
        QuicAddrSetFamily(&address, QUIC_ADDRESS_FAMILY_INET);
        QuicAddrSetPort(&address, 0);
        if (QUIC_FAILED(g_api->ListenerStart(listener_, &alpn, 1, &address))) {
            error = "ListenerStart";
            return false;
        }
        std::uint32_t size = sizeof(address);
        g_api->GetParam(listener_, QUIC_PARAM_LISTENER_LOCAL_ADDRESS, &size, &address);
        const std::uint16_t port = QuicAddrGetPort(&address);

        std::uint16_t target = port;
        if (options.loss > 0) {
            relay_ = std::make_unique<LossyRelay>("127.0.0.1", port, options.loss);
            if (!relay_->ok()) {
                error = "relay";
                return false;
            }
            target = relay_->port();
        }

        if (QUIC_FAILED(g_api->ConnectionOpen(g_registration, connection_callback, &client_, &client_.connection)) ||
            QUIC_FAILED(g_api->ConnectionStart(client_.connection, client_config_, QUIC_ADDRESS_FAMILY_INET, "127.0.0.1", target))) {
            error = "ConnectionStart";
            return false;
        }
        if (!wait_for([&] { return client_.connected.load(); }, std::chrono::seconds(10))) {
            error = "handshake timeout";
            return false;
        }

        HQUIC stream = nullptr;
        if (QUIC_FAILED(g_api->StreamOpen(client_.connection, QUIC_STREAM_OPEN_FLAG_NONE, stream_callback, &client_, &stream)) ||
            QUIC_FAILED(g_api->StreamStart(stream, QUIC_STREAM_START_FLAG_IMMEDIATE))) {
            error = "StreamStart";
            return false;
        }
        client_.stream = stream;
        send_stream(client_, Bytes{});
        if (!wait_for([&] { return server_.stream.load() != nullptr && client_.max_datagram > 0 && server_.max_datagram > 0; },
                      std::chrono::seconds(10))) {
            error = "stream timeout";
            return false;
        }
        return true;
    }

    bool send(Side from, Bytes data, Mode mode) override {
        Peer& peer = from == Side::Client ? client_ : server_;
        if (mode == Mode::Reliable) return send_stream(peer, data);
        if (data.size() > peer.max_datagram) return false;
        SendContext* context = make_context(data, false);
        if (QUIC_FAILED(g_api->DatagramSend(peer.connection, &context->buffer, 1, QUIC_SEND_FLAG_NONE, context))) {
            std::free(context);
            return false;
        }
        return true;
    }

    std::size_t max_unreliable_payload() const override {
        return std::min(client_.max_datagram.load(), server_.max_datagram.load());
    }

private:
    bool send_stream(Peer& peer, Bytes data) {
        HQUIC stream = peer.stream.load();
        if (!stream || peer.pending > kMaxPendingBytes) return false;
        SendContext* context = make_context(data, true);
        peer.pending += context->size;
        if (QUIC_FAILED(g_api->StreamSend(stream, &context->buffer, 1, QUIC_SEND_FLAG_NONE, context))) {
            peer.pending -= context->size;
            std::free(context);
            return false;
        }
        return true;
    }

    void on_stream_data(Peer& peer, const QUIC_BUFFER* buffers, std::uint32_t count) {
        auto& received = peer.received;
        for (std::uint32_t i = 0; i < count; ++i) received.insert(received.end(), buffers[i].Buffer, buffers[i].Buffer + buffers[i].Length);
        std::size_t offset = 0;
        while (received.size() - offset >= 4) {
            std::uint32_t length = 0;
            std::memcpy(&length, received.data() + offset, 4);
            if (received.size() - offset - 4 < length) break;
            if (length > 0) deliver(peer.side, Bytes(received.data() + offset + 4, length), Mode::Reliable);
            offset += 4 + length;
        }
        received.erase(received.begin(), received.begin() + static_cast<std::ptrdiff_t>(offset));
    }

    static QUIC_STATUS QUIC_API listener_callback(HQUIC, void* context, QUIC_LISTENER_EVENT* event) {
        auto* self = static_cast<QuicLink*>(context);
        if (event->Type != QUIC_LISTENER_EVENT_NEW_CONNECTION) return QUIC_STATUS_SUCCESS;
        self->server_.connection = event->NEW_CONNECTION.Connection;
        g_api->SetCallbackHandler(event->NEW_CONNECTION.Connection, reinterpret_cast<void*>(connection_callback), &self->server_);
        return g_api->ConnectionSetConfiguration(event->NEW_CONNECTION.Connection, self->server_config_);
    }

    static QUIC_STATUS QUIC_API connection_callback(HQUIC, void* context, QUIC_CONNECTION_EVENT* event) {
        auto* peer = static_cast<Peer*>(context);
        switch (event->Type) {
            case QUIC_CONNECTION_EVENT_CONNECTED:
                peer->connected = true;
                break;
            case QUIC_CONNECTION_EVENT_DATAGRAM_STATE_CHANGED:
                peer->max_datagram = event->DATAGRAM_STATE_CHANGED.SendEnabled ? event->DATAGRAM_STATE_CHANGED.MaxSendLength : 0;
                break;
            case QUIC_CONNECTION_EVENT_DATAGRAM_RECEIVED:
                peer->owner->deliver(peer->side,
                                     Bytes(event->DATAGRAM_RECEIVED.Buffer->Buffer, event->DATAGRAM_RECEIVED.Buffer->Length),
                                     Mode::Unreliable);
                break;
            case QUIC_CONNECTION_EVENT_DATAGRAM_SEND_STATE_CHANGED:
                if (QUIC_DATAGRAM_SEND_STATE_IS_FINAL(event->DATAGRAM_SEND_STATE_CHANGED.State)) {
                    std::free(event->DATAGRAM_SEND_STATE_CHANGED.ClientContext);
                }
                break;
            case QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED:
                g_api->SetCallbackHandler(event->PEER_STREAM_STARTED.Stream, reinterpret_cast<void*>(stream_callback), peer);
                peer->stream = event->PEER_STREAM_STARTED.Stream;
                break;
            case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE:
                peer->closed = true;
                break;
            default:
                break;
        }
        return QUIC_STATUS_SUCCESS;
    }

    static QUIC_STATUS QUIC_API stream_callback(HQUIC, void* context, QUIC_STREAM_EVENT* event) {
        auto* peer = static_cast<Peer*>(context);
        switch (event->Type) {
            case QUIC_STREAM_EVENT_RECEIVE:
                peer->owner->on_stream_data(*peer, event->RECEIVE.Buffers, event->RECEIVE.BufferCount);
                break;
            case QUIC_STREAM_EVENT_SEND_COMPLETE: {
                auto* sent = static_cast<SendContext*>(event->SEND_COMPLETE.ClientContext);
                peer->pending -= sent->size;
                std::free(sent);
                break;
            }
            default:
                break;
        }
        return QUIC_STATUS_SUCCESS;
    }

    Peer client_;
    Peer server_;
    std::unique_ptr<LossyRelay> relay_;
    HQUIC listener_ = nullptr;
    HQUIC server_config_ = nullptr;
    HQUIC client_config_ = nullptr;
};

}  // namespace

std::unique_ptr<Link> open_quic(const LinkOptions& options, std::string& error) {
    auto link = std::make_unique<QuicLink>();
    if (!link->open(options, error)) return nullptr;
    return link;
}

}  // namespace cmp
