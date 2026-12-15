#pragma once

// File transfer on top of a Node (header only): resumable, with flow control and an end-to-end check.
//
// Like Rpc, a FileTransfer does not take over Node::on_message: the application forwards each message to handle(),
// which returns true when the message was a transfer message and consumed it.
//
//     FileTransfer files(node);
//     files.on_offer([](PeerHandle, const std::string& name, std::uint64_t size) -> std::optional<std::filesystem::path> {
//         return std::filesystem::path("downloads") / std::filesystem::path(name).filename();   // refuse with nullopt
//     });
//     files.on_received([](PeerHandle, std::uint32_t id, const std::filesystem::path& file, Result<void> result) { ... });
//     node.on_message([&](PeerHandle p, BufferView data, MessageInfo info) {
//         if (!files.handle(p, data, info)) application_message(p, data, info);
//     });
//     files.send(peer, "big.iso", [](std::uint32_t id, Result<void> result) { ... });
//
// Flow control: the sender keeps at most `window` bytes not yet acknowledged by the receiver, so a slow receiver (or a
// slow disk) does not make the sender queue a whole file in memory. Resume: if the destination file already exists and
// is shorter than the offer, the receiver asks for the data from that offset on; a transfer that was cut starts again
// where it stopped. End to end: the sender sends a 64-bit FNV-1a hash of the whole file, and the receiver reads its file
// back and compares it, so a resume over a stale or damaged partial file ends with Error::ProtocolViolation instead of a
// silent bad copy. (FNV is a checksum, not authentication: the session already authenticates every message.)
//
// The offered name comes from the peer: the on_offer handler decides where the file goes and must not trust it (take
// `.filename()`, or refuse). Without an on_offer handler every offer is refused.
//
// Wire format: u8 0xF7, u8 kind, u32 id, then
//   offer (0): u64 size, u32 sender window, name;  accept (1): u64 offset to resume from;  reject (2);  chunk (3): u64 offset, data;
//   ack (4): u64 bytes received so far;  finish (5): u64 hash;  result (6): u8 1 ok, 0 bad;  cancel (7).
// Chunks of one transfer go out reliable and ordered on one channel; a chunk that is not the next expected one cancels
// the transfer.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "zephyr/core/endian.hpp"
#include "zephyr/node.hpp"

namespace zephyr::extras {

class FileTransfer {
public:
    struct Config {
        std::size_t chunk = 16 * 1024;           // payload of one message
        std::size_t window = 1024 * 1024;        // bytes in flight, not yet acknowledged
        std::uint8_t channel = 0;
    };
    using Completion = std::function<void(std::uint32_t id, Result<void>)>;
    using Progress = std::function<void(std::uint32_t id, std::uint64_t done, std::uint64_t total, bool incoming)>;
    using OfferHandler =
        std::function<std::optional<std::filesystem::path>(PeerHandle, const std::string& name, std::uint64_t size)>;
    using ReceivedHandler =
        std::function<void(PeerHandle, std::uint32_t id, const std::filesystem::path&, Result<void>)>;

    explicit FileTransfer(Node& node) : FileTransfer(node, Config{}) {}
    FileTransfer(Node& node, Config config) : node_(node), config_(config) {
        config_.chunk = std::clamp<std::size_t>(config_.chunk, 512, 1u << 20);
        config_.window = std::max(config_.window, config_.chunk);
    }
    FileTransfer(const FileTransfer&) = delete;
    FileTransfer& operator=(const FileTransfer&) = delete;
    ~FileTransfer() { fail_all(Error::Closed); }

    void on_offer(OfferHandler handler) {
        std::lock_guard lock(mutex_);
        offer_ = std::move(handler);
    }
    void on_received(ReceivedHandler handler) {
        std::lock_guard lock(mutex_);
        received_ = std::move(handler);
    }
    void on_progress(Progress handler) {
        std::lock_guard lock(mutex_);
        progress_ = std::move(handler);
    }

    // Offers a file to a peer. `done` runs exactly once: when the receiver verified the copy, or with the error.
    Result<std::uint32_t> send(PeerHandle peer, const std::filesystem::path& file, Completion done = {}) {
        std::error_code ec;
        const auto size = std::filesystem::file_size(file, ec);
        if (ec) return Error::InvalidArgument;
        const auto hash = hash_file(file);
        if (!hash) return Error::InvalidArgument;
        Outgoing out;
        out.peer = peer;
        out.file.open(file, std::ios::binary);
        if (!out.file) return Error::InvalidArgument;
        out.size = size;
        out.hash = *hash;
        out.done = std::move(done);
        const std::string name = file.filename().string();
        std::uint32_t id = 0;
        {
            std::lock_guard lock(mutex_);
            id = ++next_id_;
            outgoing_.emplace(id, std::move(out));
        }
        std::vector<Byte> offer = header(kOffer, id, 12 + name.size());
        store_le64(offer.data() + 6, size);
        store_le32(offer.data() + 14, static_cast<std::uint32_t>(std::min<std::size_t>(config_.window, 0xFFFFFFFFu)));
        std::memcpy(offer.data() + 18, name.data(), name.size());
        if (auto sent = node_.send_to(peer, offer, SendFlags::Reliable, config_.channel); !sent) {
            finish_outgoing(id, sent.error());
            return sent.error();
        }
        return id;
    }

    // Stops a transfer this side started; the receiver is told and keeps its partial file, for a resume.
    void cancel(std::uint32_t id) {
        std::vector<Out> messages;
        std::vector<Event> events;
        {
            std::lock_guard lock(mutex_);
            if (const auto it = outgoing_.find(id); it != outgoing_.end()) {
                messages.push_back({it->second.peer, header(kCancel, id, 0)});
                events.push_back(close_outgoing(it, Error::Closed));
            }
        }
        flush(messages);
        run(events);
    }

    // Returns true when the message is a transfer message, handled here.
    bool handle(PeerHandle peer, BufferView data, const MessageInfo& = {}) {
        if (data.size() < 6 || data[0] != kMagic) return false;
        const std::uint8_t kind = data[1];
        const std::uint32_t id = load_le32(data.data() + 2);
        const BufferView body = data.subspan(6);
        std::vector<Out> messages;
        std::vector<Event> events;
        {
            std::lock_guard lock(mutex_);
            switch (kind) {
                case kOffer: on_offer_message(peer, id, body, messages, events); break;
                case kAccept: on_accept(peer, id, body, messages, events); break;
                case kReject: end_outgoing(peer, id, Error::PeerNotAllowed, events); break;
                case kChunk: on_chunk(peer, id, body, messages, events); break;
                case kAck: on_ack(peer, id, body, messages, events); break;
                case kFinish: on_finish(peer, id, body, messages, events); break;
                case kResult:
                    if (body.size() >= 1) end_outgoing(peer, id, body[0] ? Error::None : Error::ProtocolViolation, events);
                    break;
                case kCancel: drop_incoming(peer, id, Error::Closed, events); end_outgoing(peer, id, Error::Closed, events); break;
                default: break;
            }
        }
        flush(messages);
        run(events);
        return true;
    }

    // Retries sends that the node refused for lack of room (Error::WouldBlock). Call it from a timer if the node is
    // under heavy pressure; acknowledgements restart a stalled transfer too.
    void poll() {
        std::vector<Out> messages;
        std::vector<Event> events;
        {
            std::lock_guard lock(mutex_);
            for (auto& [id, out] : outgoing_) {
                if (out.accepted) pump(id, out, messages, events);
            }
        }
        flush(messages);
        run(events);
    }

    // Fails every transfer with one peer, for use when it disconnects. An incoming partial file stays on disk.
    void peer_gone(PeerHandle peer, Error reason = Error::Closed) {
        std::vector<Event> events;
        {
            std::lock_guard lock(mutex_);
            for (auto it = outgoing_.begin(); it != outgoing_.end();) {
                if (it->second.peer == peer) {
                    auto next = std::next(it);
                    events.push_back(close_outgoing(it, reason));
                    it = next;
                } else {
                    ++it;
                }
            }
            if (const auto it = incoming_.find(peer); it != incoming_.end()) {
                std::vector<std::uint32_t> ids;
                for (const auto& [id, in] : it->second) ids.push_back(id);
                for (const std::uint32_t id : ids) drop_incoming(peer, id, reason, events);
            }
        }
        run(events);
    }

    std::size_t active() const {
        std::lock_guard lock(mutex_);
        std::size_t n = outgoing_.size();
        for (const auto& [peer, transfers] : incoming_) n += transfers.size();
        return n;
    }

    // The checksum of a file (the same one the receiver compares).
    static std::optional<std::uint64_t> hash_file(const std::filesystem::path& file) {
        std::ifstream in(file, std::ios::binary);
        if (!in) return std::nullopt;
        std::uint64_t hash = 0xcbf29ce484222325ull;
        std::vector<char> block(64 * 1024);
        while (in) {
            in.read(block.data(), static_cast<std::streamsize>(block.size()));
            const auto n = static_cast<std::size_t>(in.gcount());
            for (std::size_t i = 0; i < n; ++i) hash = (hash ^ static_cast<std::uint8_t>(block[i])) * 0x100000001b3ull;
        }
        return in.bad() ? std::nullopt : std::optional<std::uint64_t>(hash);
    }

private:
    static constexpr Byte kMagic = 0xF7;
    enum : Byte { kOffer, kAccept, kReject, kChunk, kAck, kFinish, kResult, kCancel };

    struct Out {
        PeerHandle peer;
        std::vector<Byte> data;
    };
    struct Outgoing {
        PeerHandle peer;
        std::ifstream file;
        std::uint64_t size = 0;
        std::uint64_t hash = 0;
        std::uint64_t sent = 0;
        std::uint64_t acked = 0;
        bool accepted = false;
        bool finished = false;  // finish message queued
        Completion done;
    };
    struct Incoming {
        std::fstream file;
        std::filesystem::path path;
        std::uint64_t size = 0;
        std::uint64_t received = 0;
        std::uint64_t acked = 0;
        std::uint64_t ack_every = 1;
    };
    using Event = std::function<void()>;

    std::vector<Byte> header(Byte kind, std::uint32_t id, std::size_t extra) const {
        std::vector<Byte> message(6 + extra);
        message[0] = kMagic;
        message[1] = kind;
        store_le32(message.data() + 2, id);
        return message;
    }

    void flush(std::vector<Out>& messages) {
        for (Out& m : messages) {
            if (const auto sent = node_.send_to(m.peer, m.data, SendFlags::Reliable, config_.channel); !sent) {
                if (sent.error() != Error::WouldBlock) fail_peer_transfers(m.peer, sent.error());
            }
        }
    }
    static void run(std::vector<Event>& events) {
        for (Event& e : events) e();
    }

    // A transfer whose message could not be sent (the peer is gone, say) fails with that error.
    void fail_peer_transfers(PeerHandle peer, Error error) {
        std::vector<Event> events;
        {
            std::lock_guard lock(mutex_);
            for (auto it = outgoing_.begin(); it != outgoing_.end();) {
                if (it->second.peer == peer) {
                    auto next = std::next(it);
                    events.push_back(close_outgoing(it, error));
                    it = next;
                } else {
                    ++it;
                }
            }
        }
        run(events);
    }

    void fail_all(Error reason) {
        std::vector<Event> events;
        {
            std::lock_guard lock(mutex_);
            for (auto it = outgoing_.begin(); it != outgoing_.end();) {
                auto next = std::next(it);
                events.push_back(close_outgoing(it, reason));
                it = next;
            }
            incoming_.clear();
        }
        run(events);
    }

    void finish_outgoing(std::uint32_t id, Error result) {
        std::vector<Event> events;
        {
            std::lock_guard lock(mutex_);
            if (const auto it = outgoing_.find(id); it != outgoing_.end()) events.push_back(close_outgoing(it, result));
        }
        run(events);
    }

    // Removes a transfer under the lock and returns the callback to run once the lock is released.
    Event close_outgoing(std::unordered_map<std::uint32_t, Outgoing>::iterator it, Error result) {
        const std::uint32_t id = it->first;
        Completion done = std::move(it->second.done);
        outgoing_.erase(it);
        return [done = std::move(done), id, result] {
            if (done) done(id, result == Error::None ? Result<void>() : Result<void>(result));
        };
    }

    void end_outgoing(PeerHandle peer, std::uint32_t id, Error result, std::vector<Event>& events) {
        const auto it = outgoing_.find(id);
        if (it == outgoing_.end() || it->second.peer != peer) return;  // a peer cannot end another peer's transfer
        events.push_back(close_outgoing(it, result));
    }

    void drop_incoming(PeerHandle peer, std::uint32_t id, Error reason, std::vector<Event>& events) {
        const auto peer_it = incoming_.find(peer);
        if (peer_it == incoming_.end()) return;
        const auto it = peer_it->second.find(id);
        if (it == peer_it->second.end()) return;
        const std::filesystem::path path = it->second.path;
        peer_it->second.erase(it);
        if (peer_it->second.empty()) incoming_.erase(peer_it);
        if (received_) events.push_back([cb = received_, peer, id, path, reason] { cb(peer, id, path, Result<void>(reason)); });
    }

    void on_offer_message(PeerHandle peer, std::uint32_t id, BufferView body, std::vector<Out>& messages,
                          std::vector<Event>& events) {
        const auto refuse = [&] { messages.push_back({peer, header(kReject, id, 0)}); };
        if (body.size() < 12 || !offer_ || incoming_[peer].count(id)) return refuse();
        const std::uint64_t size = load_le64(body.data());
        const std::uint32_t window = load_le32(body.data() + 8);
        const std::string name(reinterpret_cast<const char*>(body.data() + 12), body.size() - 12);
        const auto path = offer_(peer, name, size);
        if (!path) return refuse();

        // Resume from what is already on disk when it is a proper prefix candidate; a longer file starts over.
        std::error_code ec;
        std::uint64_t have = std::filesystem::exists(*path, ec) ? std::filesystem::file_size(*path, ec) : 0;
        if (ec || have > size) have = 0;
        Incoming in;
        in.path = *path;
        in.size = size;
        in.received = in.acked = have;
        in.ack_every = std::max<std::uint64_t>(window / 4, 1);  // the sender's window, not ours
        const auto mode = have > 0 ? (std::ios::in | std::ios::out | std::ios::binary) : (std::ios::out | std::ios::binary | std::ios::trunc);
        in.file.open(*path, mode);
        if (!in.file) return refuse();
        in.file.seekp(static_cast<std::streamoff>(have));
        incoming_[peer].emplace(id, std::move(in));
        std::vector<Byte> accept = header(kAccept, id, 8);
        store_le64(accept.data() + 6, have);
        messages.push_back({peer, std::move(accept)});
        if (progress_) events.push_back([cb = progress_, id, have, size] { cb(id, have, size, true); });
    }

    void on_accept(PeerHandle peer, std::uint32_t id, BufferView body, std::vector<Out>& messages,
                   std::vector<Event>& events) {
        const auto it = outgoing_.find(id);
        if (it == outgoing_.end() || it->second.peer != peer || it->second.accepted || body.size() < 8) return;
        Outgoing& out = it->second;
        const std::uint64_t from = load_le64(body.data());
        if (from > out.size) return end_outgoing(peer, id, Error::ProtocolViolation, events);
        out.accepted = true;
        out.sent = out.acked = from;
        out.file.seekg(static_cast<std::streamoff>(from));
        pump(id, out, messages, events);
    }

    // Queues chunks while the window allows, then the finish message once everything is out.
    void pump(std::uint32_t id, Outgoing& out, std::vector<Out>& messages, std::vector<Event>& events) {
        while (out.sent < out.size && out.sent - out.acked < config_.window) {
            const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(config_.chunk, out.size - out.sent));
            std::vector<Byte> chunk = header(kChunk, id, 8 + n);
            store_le64(chunk.data() + 6, out.sent);
            out.file.read(reinterpret_cast<char*>(chunk.data() + 14), static_cast<std::streamsize>(n));
            if (static_cast<std::size_t>(out.file.gcount()) != n) return end_outgoing(out.peer, id, Error::SocketFailure, events);
            out.sent += n;
            messages.push_back({out.peer, std::move(chunk)});
        }
        if (out.sent == out.size && !out.finished) {
            out.finished = true;
            std::vector<Byte> finish = header(kFinish, id, 8);
            store_le64(finish.data() + 6, out.hash);
            messages.push_back({out.peer, std::move(finish)});
        }
        if (progress_) events.push_back([cb = progress_, id, done = out.acked, total = out.size] { cb(id, done, total, false); });
    }

    void on_chunk(PeerHandle peer, std::uint32_t id, BufferView body, std::vector<Out>& messages,
                  std::vector<Event>& events) {
        const auto peer_it = incoming_.find(peer);
        if (peer_it == incoming_.end()) return;
        const auto it = peer_it->second.find(id);
        if (it == peer_it->second.end()) return;
        Incoming& in = it->second;
        if (body.size() < 8) return;
        const std::uint64_t offset = load_le64(body.data());
        const BufferView data = body.subspan(8);
        if (offset != in.received || data.size() > in.size - in.received) {
            messages.push_back({peer, header(kCancel, id, 0)});
            return drop_incoming(peer, id, Error::ProtocolViolation, events);
        }
        in.file.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        if (!in.file) {
            messages.push_back({peer, header(kCancel, id, 0)});
            return drop_incoming(peer, id, Error::SocketFailure, events);
        }
        in.received += data.size();
        if (in.received - in.acked >= in.ack_every) {
            in.acked = in.received;
            std::vector<Byte> ack = header(kAck, id, 8);
            store_le64(ack.data() + 6, in.received);
            messages.push_back({peer, std::move(ack)});
            if (progress_) events.push_back([cb = progress_, id, done = in.received, total = in.size] { cb(id, done, total, true); });
        }
    }

    void on_ack(PeerHandle peer, std::uint32_t id, BufferView body, std::vector<Out>& messages,
                std::vector<Event>& events) {
        const auto it = outgoing_.find(id);
        if (it == outgoing_.end() || it->second.peer != peer || !it->second.accepted || body.size() < 8) return;
        Outgoing& out = it->second;
        const std::uint64_t acked = load_le64(body.data());
        if (acked < out.acked || acked > out.sent) return;  // never backwards, never past what was sent
        out.acked = acked;
        pump(id, out, messages, events);
    }

    void on_finish(PeerHandle peer, std::uint32_t id, BufferView body, std::vector<Out>& messages,
                   std::vector<Event>& events) {
        const auto peer_it = incoming_.find(peer);
        if (peer_it == incoming_.end() || body.size() < 8) return;
        const auto it = peer_it->second.find(id);
        if (it == peer_it->second.end()) return;
        Incoming& in = it->second;
        const std::uint64_t expected = load_le64(body.data());
        in.file.flush();
        in.file.close();
        const bool complete = in.received == in.size;
        const auto actual = complete ? hash_file(in.path) : std::nullopt;
        const bool ok = actual && *actual == expected;
        std::vector<Byte> result = header(kResult, id, 1);
        result[6] = ok ? 1 : 0;
        messages.push_back({peer, std::move(result)});
        const std::filesystem::path path = in.path;
        peer_it->second.erase(it);
        if (peer_it->second.empty()) incoming_.erase(peer_it);
        if (received_) {
            events.push_back([cb = received_, peer, id, path, ok] {
                cb(peer, id, path, ok ? Result<void>() : Result<void>(Error::ProtocolViolation));
            });
        }
    }

    Node& node_;
    Config config_;
    mutable std::mutex mutex_;
    std::uint32_t next_id_ = 0;
    OfferHandler offer_;
    ReceivedHandler received_;
    Progress progress_;
    std::unordered_map<std::uint32_t, Outgoing> outgoing_;
    std::unordered_map<PeerHandle, std::unordered_map<std::uint32_t, Incoming>> incoming_;
};

}  // namespace zephyr::extras
