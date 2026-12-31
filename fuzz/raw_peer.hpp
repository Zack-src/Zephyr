#pragma once

// A peer written against the public crypto API (POSIX only): it does the handshake with a node over a plain UDP
// socket and then seals whatever frames it likes with the session keys. Used by tests/test_hardening.cpp and by the
// `session_frames` fuzz target.

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <vector>

#include "zephyr/crypto/cipher.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/pipeline/header.hpp"

namespace zephyr {

class RawPeer {
public:
    // suites: what the handshake offers (one bit for an unencrypted suite, as Handshake takes it).
    explicit RawPeer(std::uint16_t server_port, std::uint8_t suites = supported_suites()) : suites_(suites) {
        open();
        server_.sin_family = AF_INET;
        server_.sin_port = htons(server_port);
        server_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    ~RawPeer() {
        if (fd_ >= 0) ::close(fd_);
    }

    // policy_byte_override >= 0 replaces the key-policy byte on the wire (to exercise a responder's handling of a
    // hostile value); `policy` is the initiator's own key policy, so its signatures and keys still match.
    bool handshake(KeyPolicy policy = {}, int policy_byte_override = -1) {
        return begin(policy, policy_byte_override) && finish(policy);
    }

    // The two halves of handshake(): the init and the answer to it, then the finish and HandshakeDone.
    bool begin(KeyPolicy policy = {}, int policy_byte_override = -1) {
        handshake_.emplace(Handshake::Role::Initiator, identity_, suites_, nullptr, policy);
        send_init({}, policy_byte_override);
        if (!receive(response_)) return false;
        if (const auto cookie = retry_cookie()) {  // the node is busy: it wants to hear from this address twice
            send_init(*cookie, policy_byte_override);
            if (!receive(response_)) return false;
        }
        return response_.size() == kHeaderSize + Handshake::kResponseSize;
    }
    // One init and nothing more; `cookie` as the node's HandshakeRetry gave it.
    void send_init(const Handshake::Cookie& cookie = {}, int policy_byte_override = -1) {
        if (!handshake_) handshake_.emplace(Handshake::Role::Initiator, identity_, suites_);
        auto init = handshake_->init(cookie);
        if (policy_byte_override >= 0) init[33] = static_cast<Byte>(policy_byte_override);
        send_plain(PacketKind::HandshakeInit, init);
    }
    // The cookie of the last answer read by receive_answer() or begin(), when it was a HandshakeRetry.
    std::optional<Handshake::Cookie> retry_cookie() const {
        const auto header = decode_header(response_);
        if (!header || header->kind != PacketKind::HandshakeRetry || header->length != Handshake::kRetrySize) return std::nullopt;
        Handshake::Cookie cookie{};
        std::copy_n(response_.begin() + kHeaderSize, cookie.size(), cookie.begin());
        return cookie;
    }
    bool receive_answer(int timeout_ms = 1000) {
        response_.clear();
        return receive(response_, timeout_ms);
    }
    bool finish(KeyPolicy policy = {}) {
        const auto response = decode_header(response_);
        if (!response || response->kind != PacketKind::HandshakeResponse) return false;
        const auto finish = handshake_->finish_initiator(BufferView(response_.data() + kHeaderSize, Handshake::kResponseSize));
        if (!finish) return false;
        tx_.init(handshake_->keys().send, handshake_->suite(), policy);
        send_plain(PacketKind::HandshakeFinish, finish.value());
        std::vector<Byte> done;
        return receive(done) && done.size() >= kHeaderSize;  // HandshakeDone, sealed; not opened here
    }

    // From now on the packets leave from another address (a new local port).
    void move() {
        ::close(fd_);
        open();
    }
    // The port of the address the node sees.
    std::uint16_t port() const {
        sockaddr_in own{};
        socklen_t length = sizeof(own);
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&own), &length);
        return ntohs(own.sin_port);
    }
    // The next datagram from the node; false when none comes in time.
    bool receive(std::vector<Byte>& out, int timeout_ms = 3000) {
        pollfd p{fd_, POLLIN, 0};
        if (::poll(&p, 1, timeout_ms) <= 0) return false;
        out.resize(2048);
        const ssize_t n = ::recv(fd_, out.data(), out.size(), 0);
        if (n <= 0) return false;
        out.resize(static_cast<std::size_t>(n));
        return true;
    }

    // Seals body as a packet of the given kind and sends it.
    void send_sealed(PacketKind kind, std::uint8_t flags, const std::vector<Byte>& body) {
        std::vector<Byte> packet(kHeaderSize + body.size() + kTagSize);
        PacketHeader header;
        header.kind = kind;
        header.flags = flags;
        header.length = static_cast<std::uint32_t>(body.size() + kTagSize);
        header.sequence = tx_.next_sequence(sequence_units(header.length));
        encode_header(header, packet.data());
        Byte* sealed = packet.data() + kHeaderSize;
        tx_.seal(header.sequence, BufferView(packet.data(), kHeaderSize), body.data(), body.size(), sealed,
                 sealed + body.size());
        ::sendto(fd_, packet.data(), packet.size(), 0, reinterpret_cast<const sockaddr*>(&server_), sizeof(server_));
    }

    void send_plain(PacketKind kind, BufferView body) {
        std::vector<Byte> packet(kHeaderSize + body.size());
        PacketHeader header;
        header.kind = kind;
        header.length = static_cast<std::uint32_t>(body.size());
        encode_header(header, packet.data());
        std::copy(body.begin(), body.end(), packet.begin() + kHeaderSize);
        ::sendto(fd_, packet.data(), packet.size(), 0, reinterpret_cast<const sockaddr*>(&server_), sizeof(server_));
    }

private:
    void open() {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in own{};
        own.sin_family = AF_INET;
        own.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd_, reinterpret_cast<const sockaddr*>(&own), sizeof(own));
    }

    int fd_ = -1;
    std::uint8_t suites_;
    sockaddr_in server_{};
    Identity identity_;
    std::optional<Handshake> handshake_;
    std::vector<Byte> response_;
    SendKeys tx_;
};

}  // namespace zephyr
#endif
