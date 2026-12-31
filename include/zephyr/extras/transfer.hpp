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
// slow disk) does not make the sender queue a whole file in memory. Where it goes: the data is written beside the
// destination, in "<destination>.zephyr-part", which takes the destination's name only once it is complete and verified:
// a peer can neither truncate nor damage a file that is already there. An offer for a destination that exists is refused,
// unless Config::overwrite lets a verified copy replace it. Resume: if the partial file of an earlier attempt is there
// and not longer than the offer, the receiver asks for the data from that offset on. End to end: both ends compute a
// 64-bit FNV-1a hash of the whole content as it goes by, the sender sends its own at the end and the receiver compares,
// so a resume over a stale or damaged partial file ends with Error::ProtocolViolation (and removes it: the next attempt starts over) instead of a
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
#include <chrono>
#include <memory>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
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
        // Bytes per second all the outgoing transfers of this object share (0: no limit). Chunks leave in rounds, one per
        // transfer in turn, so several files progress together instead of one after the other. A budget needs poll()
        // called from a timer (every 10 to 50 ms): the acknowledgements alone do not refill it.
        std::uint64_t max_bytes_per_second = 0;
        // May a received file replace one that is already at its destination? Otherwise such an offer is refused.
        bool overwrite = false;
        // Files one peer may be sending to us at a time (each holds an open file); more offers are refused.
        std::size_t max_incoming_per_peer = 64;
    };
    // Where a transfer's bytes come from: fills `size` bytes of the source starting at `offset` (resume asks for any
    // offset the receiver already has, so it must be able to seek). false: the source failed.
    using Source = std::function<bool(std::uint64_t offset, Byte* out, std::size_t size)>;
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
    ~FileTransfer() {
        {
            std::lock_guard lock(jobs_mutex_);
            stopping_ = true;
        }
        jobs_ready_.notify_all();
        if (worker_.joinable()) worker_.join();
        fail_all(Error::Closed);
    }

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
        const auto written = std::filesystem::last_write_time(file, ec);
        if (ec) return Error::InvalidArgument;
        auto in = std::make_shared<std::ifstream>(file, std::ios::binary);
        if (!*in) return Error::InvalidArgument;
        Source source = [in](std::uint64_t offset, Byte* out, std::size_t n) {
            in->clear();
            in->seekg(static_cast<std::streamoff>(offset));
            in->read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(n));
            return static_cast<std::size_t>(in->gcount()) == n;
        };
        // The hash is made from what is read while sending: a file rewritten meanwhile would be received torn and pass.
        auto unchanged = [file, size, written] {
            std::error_code error;
            return std::filesystem::file_size(file, error) == size && !error &&
                   std::filesystem::last_write_time(file, error) == written && !error;
        };
        return start(peer, file.filename().string(), size, std::nullopt, std::move(source), std::move(done),
                     std::move(unchanged));
    }

    // Offers bytes that are in memory (the buffer is copied). The receiver stores them under `name` like a file.
    Result<std::uint32_t> send_buffer(PeerHandle peer, const std::string& name, BufferView data, Completion done = {}) {
        auto copy = std::make_shared<std::vector<Byte>>(data.begin(), data.end());
        Source source = [copy](std::uint64_t offset, Byte* out, std::size_t n) {
            if (offset > copy->size() || n > copy->size() - offset) return false;
            if (n > 0) std::memcpy(out, copy->data() + offset, n);
            return true;
        };
        return start(peer, name, copy->size(), std::nullopt, std::move(source), std::move(done));
    }

    // Offers a stream that is not a file: generated data, a pipe, a database cursor. The size and the checksum
    // (hash_bytes over the whole content, or the same FNV-1a computed as the data is produced) must be known up front:
    // the receiver verifies the copy against it. `source` is called from the thread that handles the peer's messages.
    // (For send() and send_buffer() nothing is read up front. A resumed transfer first reads what the receiver already
    // has, on a thread of this object, which then runs `source` and the progress callback.)
    Result<std::uint32_t> send_stream(PeerHandle peer, const std::string& name, std::uint64_t size, std::uint64_t hash,
                                      Source source, Completion done = {}) {
        if (!source) return Error::InvalidArgument;
        return start(peer, name, size, hash, std::move(source), std::move(done));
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
            enqueue(messages);
        }
        flush();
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
            enqueue(messages);
        }
        flush();
        run(events);
        return true;
    }

    // A message the node refuses for lack of room (Error::WouldBlock) is kept and sent later, in order: by this, or by
    // the next transfer message handled. Call it from a timer on both ends if the node is under heavy pressure.
    void poll() {
        std::vector<Out> messages;
        std::vector<Event> events;
        {
            std::lock_guard lock(mutex_);
            if (config_.max_bytes_per_second == 0) {
                std::vector<std::uint32_t> ids;  // a source that fails removes its transfer from the map
                for (const auto& [id, out] : outgoing_) {
                    if (out.accepted) ids.push_back(id);
                }
                for (const std::uint32_t id : ids) {
                    if (const auto it = outgoing_.find(id); it != outgoing_.end()) pump(id, it->second, messages, events);
                }
            } else {
                // Rounds of one chunk per transfer, so the budget is shared instead of going to the first in the map.
                std::vector<std::uint32_t> ids;
                for (const auto& [id, out] : outgoing_) {
                    if (out.accepted) ids.push_back(id);
                }
                std::sort(ids.begin(), ids.end());
                // The turn continues where the last poll stopped: the first transfer does not always get the first chunk.
                std::size_t at = static_cast<std::size_t>(
                    std::upper_bound(ids.begin(), ids.end(), last_served_) - ids.begin());
                bool progress = !ids.empty();
                std::size_t idle = 0;
                while (progress && idle < ids.size()) {
                    if (at >= ids.size()) at = 0;
                    const std::uint32_t id = ids[at++];
                    const auto it = outgoing_.find(id);
                    if (it == outgoing_.end()) { ++idle; continue; }
                    if (pump(id, it->second, messages, events, 1) > 0) {
                        last_served_ = id;
                        idle = 0;
                    } else {
                        ++idle;
                    }
                }
            }
            enqueue(messages);
        }
        flush();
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

    // The checksum of bytes in memory (FNV-1a 64, the one hash_file computes over a file's content).
    static std::uint64_t hash_bytes(BufferView data, std::uint64_t seed = 0xcbf29ce484222325ull) {
        std::uint64_t hash = seed;
        for (const Byte b : data) hash = (hash ^ b) * 0x100000001b3ull;
        return hash;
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
    static constexpr std::uint64_t kHashSeed = 0xcbf29ce484222325ull;
    static constexpr const char* kPartSuffix = ".zephyr-part";
    enum : Byte { kOffer, kAccept, kReject, kChunk, kAck, kFinish, kResult, kCancel };

    struct Out {
        PeerHandle peer;
        std::vector<Byte> data;
    };
    struct Outgoing {
        PeerHandle peer;
        Source read;
        std::uint64_t size = 0;
        std::uint64_t hash = kHashSeed;  // of what was read so far, unless the caller gave it
        bool hash_given = false;
        bool hashing = false;  // the worker is reading what the receiver already has
        std::function<bool()> unchanged;  // a file: still the one that was offered?
        std::uint64_t sent = 0;
        std::uint64_t acked = 0;
        bool accepted = false;
        bool finished = false;  // finish message queued
        Completion done;
    };
    struct Incoming {
        std::fstream file;
        std::filesystem::path path;  // the destination
        std::filesystem::path part;  // where the data is until it is verified
        std::uint64_t size = 0;
        std::uint64_t received = 0;
        std::uint64_t acked = 0;
        std::uint64_t ack_every = 1;
        std::uint64_t hash = kHashSeed;  // of the first `received` bytes
        bool ready = false;              // accepted: the hash of what was already there is known
    };
    using Event = std::function<void()>;

    std::vector<Byte> header(Byte kind, std::uint32_t id, std::size_t extra) const {
        std::vector<Byte> message(6 + extra);
        message[0] = kMagic;
        message[1] = kind;
        store_le32(message.data() + 2, id);
        return message;
    }

    Result<std::uint32_t> start(PeerHandle peer, const std::string& name, std::uint64_t size,
                                std::optional<std::uint64_t> hash, Source source, Completion done,
                                std::function<bool()> unchanged = {}) {
        Outgoing out;
        out.peer = peer;
        out.read = std::move(source);
        out.size = size;
        out.hash = hash.value_or(kHashSeed);
        out.hash_given = hash.has_value();
        out.unchanged = std::move(unchanged);
        out.done = std::move(done);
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

    // Under mutex_, in the same critical section that made the messages: the queue keeps the order they were made in.
    void enqueue(std::vector<Out>& messages) {
        for (Out& m : messages) backlog_.push_back(std::move(m));
    }

    // Sends what is queued, without mutex_. One thread at a time, so messages leave in order; a peer whose queue is full
    // keeps its messages, and the others go on.
    void flush() {
        std::vector<std::pair<PeerHandle, Error>> failed;
        {
            std::lock_guard sending(send_mutex_);
            std::vector<PeerHandle> blocked;
            for (std::size_t i = 0;;) {
                const Out* next = nullptr;  // stays valid: others only append, and only the holder of send_mutex_ erases
                {
                    std::lock_guard lock(mutex_);
                    if (i >= backlog_.size()) break;
                    next = &backlog_[i];
                }
                if (std::find(blocked.begin(), blocked.end(), next->peer) != blocked.end()) {
                    ++i;
                    continue;
                }
                const auto sent = node_.send_to(next->peer, next->data, SendFlags::Reliable, config_.channel);
                if (!sent && sent.error() == Error::WouldBlock) {
                    blocked.push_back(next->peer);
                    ++i;
                    continue;
                }
                if (!sent) failed.emplace_back(next->peer, sent.error());
                std::lock_guard lock(mutex_);
                backlog_.erase(backlog_.begin() + static_cast<std::ptrdiff_t>(i));
            }
        }
        // Outside send_mutex_: the callbacks of the failed transfers may start new ones.
        for (const auto& [peer, error] : failed) fail_peer_transfers(peer, error);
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
        if (body.size() < 12 || !offer_) return refuse();
        if (const auto known = incoming_.find(peer); known != incoming_.end()) {
            if (known->second.count(id) != 0 || known->second.size() >= config_.max_incoming_per_peer) return refuse();
        }
        const std::uint64_t size = load_le64(body.data());
        const std::uint32_t window = load_le32(body.data() + 8);
        const std::string name(reinterpret_cast<const char*>(body.data() + 12), body.size() - 12);
        // The system would stop reading the name at a zero byte: what is checked and what is opened would differ.
        if (name.find('\0') != std::string::npos) return refuse();
        std::optional<std::filesystem::path> path;
        try {
            path = offer_(peer, name, size);
        } catch (const std::system_error&) {
            // std::filesystem throws on a name it cannot convert, and the peer chose the name: it must not end the program.
        }
        if (!path) return refuse();

        // A name that ends like a partial file could be the partial file of another transfer.
        if (!path->has_filename() || names_part(*path)) return refuse();
        std::error_code ec;
        const bool taken = std::filesystem::exists(*path, ec);
        if (ec || (taken && (!config_.overwrite || !std::filesystem::is_regular_file(*path, ec)))) return refuse();
        std::filesystem::path part = *path;
        part += kPartSuffix;
        if (being_received(part)) return refuse();  // two writers would damage each other's data

        // Resume from the partial file when it can be a prefix of the offer; a longer one starts over.
        std::uint64_t have = std::filesystem::exists(part, ec) ? std::filesystem::file_size(part, ec) : 0;
        if (ec || have > size) have = 0;
        Incoming in;
        in.path = *path;
        in.part = part;
        in.size = size;
        in.received = in.acked = have;
        in.ack_every = std::max<std::uint64_t>(window / 4, 1);  // the sender's window, not ours
        const auto mode = have > 0 ? (std::ios::in | std::ios::out | std::ios::binary) : (std::ios::out | std::ios::binary | std::ios::trunc);
        in.file.open(part, mode);
        if (!in.file) return refuse();
        in.file.seekp(static_cast<std::streamoff>(have));
        in.ready = have == 0;
        incoming_[peer].emplace(id, std::move(in));
        if (have == 0) return accept_incoming(peer, id, 0, size, messages, events);
        post([this, peer, id, part, have, size] { resume_incoming(peer, id, part, have, size); });
    }

    void accept_incoming(PeerHandle peer, std::uint32_t id, std::uint64_t have, std::uint64_t size,
                         std::vector<Out>& messages, std::vector<Event>& events) {
        std::vector<Byte> accept = header(kAccept, id, 8);
        store_le64(accept.data() + 6, have);
        messages.push_back({peer, std::move(accept)});
        if (progress_) events.push_back([cb = progress_, id, have, size] { cb(id, have, size, true); });
    }

    // Worker thread: the hash of the partial file, then the accept.
    void resume_incoming(PeerHandle peer, std::uint32_t id, const std::filesystem::path& part, std::uint64_t have,
                         std::uint64_t size) {
        auto file = std::make_shared<std::ifstream>(part, std::ios::binary);
        const auto hash = hash_prefix(
            [file](std::uint64_t, Byte* out, std::size_t n) {
                file->read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(n));
                return static_cast<std::size_t>(file->gcount()) == n;
            },
            have);
        std::vector<Out> messages;
        std::vector<Event> events;
        {
            std::lock_guard lock(mutex_);
            const auto peer_it = incoming_.find(peer);
            if (peer_it == incoming_.end()) return;  // cancelled meanwhile
            const auto it = peer_it->second.find(id);
            if (it == peer_it->second.end() || it->second.ready || it->second.part != part) return;
            if (hash) {
                it->second.hash = *hash;
                it->second.ready = true;
                accept_incoming(peer, id, have, size, messages, events);
            } else {
                messages.push_back({peer, header(kCancel, id, 0)});
                drop_incoming(peer, id, Error::SocketFailure, events);
            }
            enqueue(messages);
        }
        flush();
        run(events);
    }

    // Worker thread: the hash of what the receiver already has, then the rest is sent.
    void resume_outgoing(PeerHandle peer, std::uint32_t id, const Source& source, std::uint64_t from) {
        const auto hash = hash_prefix(source, from);
        std::vector<Out> messages;
        std::vector<Event> events;
        {
            std::lock_guard lock(mutex_);
            const auto it = outgoing_.find(id);
            if (it == outgoing_.end()) return;
            if (hash) {
                it->second.hash = *hash;
                begin_sending(id, it->second, messages, events);
            } else {
                messages.push_back({peer, header(kCancel, id, 0)});
                end_outgoing(peer, id, Error::SocketFailure, events);
            }
            enqueue(messages);
        }
        flush();
        run(events);
    }

    // The first `length` bytes of a source. Empty: it failed, or this object is going away.
    std::optional<std::uint64_t> hash_prefix(const Source& source, std::uint64_t length) const {
        std::vector<Byte> block(64 * 1024);
        std::uint64_t hash = kHashSeed;
        for (std::uint64_t at = 0; at < length;) {
            const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(block.size(), length - at));
            if (stopping_ || !source(at, block.data(), n)) return std::nullopt;
            hash = hash_bytes(BufferView(block.data(), n), hash);
            at += n;
        }
        return hash;
    }

    void post(std::function<void()> job) {
        std::lock_guard lock(jobs_mutex_);
        jobs_.push_back(std::move(job));
        if (!worker_.joinable()) worker_ = std::thread([this] { work(); });  // only a resume needs it
        jobs_ready_.notify_one();
    }

    void work() {
        for (;;) {
            std::function<void()> job;
            {
                std::unique_lock lock(jobs_mutex_);
                jobs_ready_.wait(lock, [this] { return stopping_ || !jobs_.empty(); });
                if (stopping_) return;
                job = std::move(jobs_.front());
                jobs_.pop_front();
            }
            try {
                job();
            } catch (...) {  // a source or a callback of the application: it must not end the program
            }
        }
    }

    // Compared on the native characters, in any case and without the trailing dots and spaces Windows ignores: a
    // conversion to a narrow string can throw.
    static bool names_part(const std::filesystem::path& path) {
        const auto& text = path.native();
        const std::string_view suffix(kPartSuffix);
        std::size_t end = text.size();
        while (end > 0 && (text[end - 1] == '.' || text[end - 1] == ' ')) --end;
        if (end < suffix.size()) return false;
        for (std::size_t i = 0; i < suffix.size(); ++i) {
            auto c = text[end - suffix.size() + i];
            if (c >= 'A' && c <= 'Z') c = static_cast<decltype(c)>(c - 'A' + 'a');
            if (c != static_cast<decltype(c)>(suffix[i])) return false;
        }
        return true;
    }

    bool being_received(const std::filesystem::path& part) const {
        for (const auto& [peer, transfers] : incoming_) {
            for (const auto& [id, in] : transfers) {
                std::error_code ec;
                if (in.part == part || std::filesystem::equivalent(in.part, part, ec)) return true;
            }
        }
        return false;
    }

    // The verified data takes its place. Error::None, or why it could not.
    Error settle(const Incoming& in) const {
        std::error_code ec;
        if (!config_.overwrite && std::filesystem::exists(in.path, ec)) return Error::PeerNotAllowed;  // appeared meanwhile
        std::filesystem::rename(in.part, in.path, ec);
        return ec ? Error::SocketFailure : Error::None;
    }

    void on_accept(PeerHandle peer, std::uint32_t id, BufferView body, std::vector<Out>& messages,
                   std::vector<Event>& events) {
        const auto it = outgoing_.find(id);
        if (it == outgoing_.end() || it->second.peer != peer || it->second.accepted || it->second.hashing || body.size() < 8) {
            return;
        }
        Outgoing& out = it->second;
        const std::uint64_t from = load_le64(body.data());
        if (from > out.size) return end_outgoing(peer, id, Error::ProtocolViolation, events);
        out.sent = out.acked = from;
        if (from == 0 || out.hash_given) return begin_sending(id, out, messages, events);
        out.hashing = true;
        post([this, peer, id, source = out.read, from] { resume_outgoing(peer, id, source, from); });
    }

    void begin_sending(std::uint32_t id, Outgoing& out, std::vector<Out>& messages, std::vector<Event>& events) {
        out.accepted = true;
        pump(id, out, messages, events, config_.max_bytes_per_second ? 0 : ~std::size_t{0});
    }

    // Bytes the shared budget still allows now (the whole window when there is no budget).
    std::uint64_t budget_now() {
        if (config_.max_bytes_per_second == 0) return ~0ull;
        const auto now = std::chrono::steady_clock::now();
        if (!budget_started_) {
            budget_started_ = true;
            budget_time_ = now;
            tokens_ = static_cast<double>(config_.chunk);
        }
        const double rate = static_cast<double>(config_.max_bytes_per_second);
        tokens_ = std::min(tokens_ + std::chrono::duration<double>(now - budget_time_).count() * rate,
                           std::max(rate / 10.0, static_cast<double>(config_.chunk)));  // at most 100 ms of burst
        budget_time_ = now;
        return tokens_ > 0 ? static_cast<std::uint64_t>(tokens_) : 0;
    }

    // Queues chunks while the window and the budget allow (at most `max_chunks` of them), then the finish message once
    // everything is out. Returns the chunks queued.
    std::size_t pump(std::uint32_t id, Outgoing& out, std::vector<Out>& messages, std::vector<Event>& events,
                     std::size_t max_chunks = ~std::size_t{0}) {
        std::size_t queued = 0;
        while (queued < max_chunks && out.sent < out.size && out.sent - out.acked < config_.window) {
            const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(config_.chunk, out.size - out.sent));
            if (config_.max_bytes_per_second != 0) {
                budget_now();
                if (tokens_ <= 0) break;  // out of budget: poll() continues
            }
            std::vector<Byte> chunk = header(kChunk, id, 8 + n);
            store_le64(chunk.data() + 6, out.sent);
            if (!out.read(out.sent, chunk.data() + 14, n)) {
                end_outgoing(out.peer, id, Error::SocketFailure, events);
                return queued;
            }
            if (!out.hash_given) out.hash = hash_bytes(BufferView(chunk.data() + 14, n), out.hash);
            if (config_.max_bytes_per_second != 0) tokens_ -= static_cast<double>(n);
            out.sent += n;
            ++queued;
            messages.push_back({out.peer, std::move(chunk)});
        }
        if (out.sent == out.size && !out.finished) {
            if (out.unchanged && !out.unchanged()) {
                messages.push_back({out.peer, header(kCancel, id, 0)});
                end_outgoing(out.peer, id, Error::SocketFailure, events);
                return queued;
            }
            out.finished = true;
            std::vector<Byte> finish = header(kFinish, id, 8);
            store_le64(finish.data() + 6, out.hash);
            messages.push_back({out.peer, std::move(finish)});
        }
        if (progress_) events.push_back([cb = progress_, id, done = out.acked, total = out.size] { cb(id, done, total, false); });
        return queued;
    }

    void on_chunk(PeerHandle peer, std::uint32_t id, BufferView body, std::vector<Out>& messages,
                  std::vector<Event>& events) {
        const auto peer_it = incoming_.find(peer);
        if (peer_it == incoming_.end()) return;
        const auto it = peer_it->second.find(id);
        if (it == peer_it->second.end()) return;
        Incoming& in = it->second;
        if (body.size() < 8 || !in.ready) return;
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
        in.hash = hash_bytes(data, in.hash);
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
        pump(id, out, messages, events, config_.max_bytes_per_second ? 0 : ~std::size_t{0});
    }

    void on_finish(PeerHandle peer, std::uint32_t id, BufferView body, std::vector<Out>& messages,
                   std::vector<Event>& events) {
        const auto peer_it = incoming_.find(peer);
        if (peer_it == incoming_.end() || body.size() < 8) return;
        const auto it = peer_it->second.find(id);
        if (it == peer_it->second.end()) return;
        Incoming& in = it->second;
        if (!in.ready) return;
        const std::uint64_t expected = load_le64(body.data());
        in.file.flush();
        const bool written = static_cast<bool>(in.file);
        in.file.close();
        std::error_code size_error;
        const bool complete = in.received == in.size;
        const bool stored = written && std::filesystem::file_size(in.part, size_error) == in.size && !size_error;
        Error outcome = Error::ProtocolViolation;
        if (complete && stored && in.hash == expected) {
            outcome = settle(in);
        } else if (complete) {
            std::error_code ec;
            std::filesystem::remove(in.part, ec);  // all there and wrong: resuming from it would fail for ever
        }
        const bool ok = outcome == Error::None;
        std::vector<Byte> result = header(kResult, id, 1);
        result[6] = ok ? 1 : 0;
        messages.push_back({peer, std::move(result)});
        const std::filesystem::path path = in.path;
        peer_it->second.erase(it);
        if (peer_it->second.empty()) incoming_.erase(peer_it);
        if (received_) {
            events.push_back([cb = received_, peer, id, path, outcome] {
                cb(peer, id, path, outcome == Error::None ? Result<void>() : Result<void>(outcome));
            });
        }
    }

    Node& node_;
    Config config_;
    std::mutex jobs_mutex_;  // under mutex_ at most, never the other way round
    std::condition_variable jobs_ready_;
    std::deque<std::function<void()>> jobs_;
    std::atomic<bool> stopping_{false};
    std::thread worker_;
    mutable std::mutex mutex_;
    std::mutex send_mutex_;  // taken before mutex_, by flush()
    std::deque<Out> backlog_;  // under mutex_
    std::uint32_t next_id_ = 0;
    bool budget_started_ = false;
    std::chrono::steady_clock::time_point budget_time_{};
    double tokens_ = 0;
    std::uint32_t last_served_ = 0;
    OfferHandler offer_;
    ReceivedHandler received_;
    Progress progress_;
    std::unordered_map<std::uint32_t, Outgoing> outgoing_;
    std::unordered_map<PeerHandle, std::unordered_map<std::uint32_t, Incoming>> incoming_;
};

}  // namespace zephyr::extras
