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
#include <vector>

#include "zephyr/crypto/cipher.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/pipeline/header.hpp"

namespace zephyr {

class RawPeer {
public:
    explicit RawPeer(std::uint16_t server_port) {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        server_.sin_family = AF_INET;
        server_.sin_port = htons(server_port);
        server_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    ~RawPeer() {
        if (fd_ >= 0) ::close(fd_);
    }

    bool handshake() {
        Handshake handshake(Handshake::Role::Initiator, identity_);
        const auto init = handshake.init();
        send_plain(PacketKind::HandshakeInit, init);
        std::vector<Byte> reply;
        if (!receive(reply) || reply.size() != kHeaderSize + Handshake::kResponseSize) return false;
        const auto response = decode_header(reply);
        if (!response || response->kind != PacketKind::HandshakeResponse) return false;
        const auto finish = handshake.finish_initiator(BufferView(reply.data() + kHeaderSize, Handshake::kResponseSize));
        if (!finish) return false;
        tx_.init(handshake.keys().send, handshake.suite());
        send_plain(PacketKind::HandshakeFinish, finish.value());
        std::vector<Byte> done;
        return receive(done) && done.size() >= kHeaderSize;  // HandshakeDone, sealed; not opened here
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

private:
    void send_plain(PacketKind kind, BufferView body) {
        std::vector<Byte> packet(kHeaderSize + body.size());
        PacketHeader header;
        header.kind = kind;
        header.length = static_cast<std::uint32_t>(body.size());
        encode_header(header, packet.data());
        std::copy(body.begin(), body.end(), packet.begin() + kHeaderSize);
        ::sendto(fd_, packet.data(), packet.size(), 0, reinterpret_cast<const sockaddr*>(&server_), sizeof(server_));
    }

    bool receive(std::vector<Byte>& out) {
        pollfd p{fd_, POLLIN, 0};
        if (::poll(&p, 1, 3000) <= 0) return false;
        out.resize(2048);
        const ssize_t n = ::recv(fd_, out.data(), out.size(), 0);
        if (n <= 0) return false;
        out.resize(static_cast<std::size_t>(n));
        return true;
    }

    int fd_ = -1;
    sockaddr_in server_{};
    Identity identity_;
    SendKeys tx_;
};

}  // namespace zephyr
#endif
