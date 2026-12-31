#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <vector>

#include <zephyr/zephyr.hpp>

namespace {

namespace fs = std::filesystem;

constexpr std::uint8_t kBegin = 'B';
constexpr std::uint8_t kChunk = 'C';
constexpr std::uint8_t kEnd = 'E';
constexpr std::uint8_t kDone = 'D';
constexpr std::size_t kChunkSize = 128 * 1024;

struct Incoming {
    std::ofstream file;
    fs::path path;
    std::uint64_t expected = 0;
    std::uint64_t received = 0;
    std::chrono::steady_clock::time_point started;
};

std::uint64_t read_u64(const std::uint8_t* in) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(in[i]) << (8 * i);
    return v;
}

void write_u64(std::uint8_t* out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) out[i] = static_cast<std::uint8_t>(v >> (8 * i));
}

double megabytes_per_second(std::uint64_t bytes, std::chrono::steady_clock::duration elapsed) {
    const double seconds = std::chrono::duration<double>(elapsed).count();
    return seconds > 0 ? static_cast<double>(bytes) / (1024.0 * 1024.0) / seconds : 0.0;
}

int receive(std::uint16_t port, const fs::path& directory) {
    zephyr::NodeConfig config;
    config.port = port;
    zephyr::Node node(config);
    std::unordered_map<zephyr::PeerHandle, Incoming> transfers;

    node.on_peer_disconnected([&transfers](zephyr::PeerHandle peer, zephyr::Error) { transfers.erase(peer); });

    node.on_message([&](zephyr::PeerHandle peer, std::span<const std::uint8_t> data, zephyr::MessageInfo) {
        if (data.empty()) return;
        auto& transfer = transfers[peer];

        switch (data[0]) {
            case kBegin: {
                if (data.size() < 11) return;
                const std::uint64_t size = read_u64(data.data() + 1);
                const std::size_t name_length = data[9] | (data[10] << 8);
                if (data.size() != 11 + name_length) return;
                const std::string raw(reinterpret_cast<const char*>(data.data() + 11), name_length);
                // Anyone who connects may send: the name stays in the directory and never replaces a file.
                transfer = Incoming{};
                if (raw.find('\0') != std::string::npos) return;
                std::string shown;
                try {
                    const fs::path name = fs::path(raw).filename();
                    if (name.empty() || name == "." || name == "..") return;
                    transfer.path = directory / name;
                    shown = transfer.path.string();
                } catch (const std::system_error&) {
                    return;  // a name this system cannot represent
                }
                std::error_code ec;
                if (fs::exists(transfer.path, ec) || ec) {
                    std::cout << "refused " << shown << ": already there\n";
                    return;
                }
                transfer.file.open(transfer.path, std::ios::binary | std::ios::trunc);
                transfer.expected = size;
                transfer.started = std::chrono::steady_clock::now();
                std::cout << "receiving " << shown << " (" << size << " bytes)\n";
                break;
            }
            case kChunk:
                if (!transfer.file.is_open() || data.size() - 1 > transfer.expected - transfer.received) return;
                transfer.file.write(reinterpret_cast<const char*>(data.data() + 1),
                                    static_cast<std::streamsize>(data.size() - 1));
                transfer.received += data.size() - 1;
                break;
            case kEnd: {
                transfer.file.close();
                const auto elapsed = std::chrono::steady_clock::now() - transfer.started;
                std::cout << "received " << transfer.received << "/" << transfer.expected << " bytes at "
                          << megabytes_per_second(transfer.received, elapsed) << " MiB/s\n";
                std::uint8_t reply[9];
                reply[0] = kDone;
                write_u64(reply + 1, transfer.received);
                (void)node.send_to(peer, reply, zephyr::SendFlags::LowLatency);
                break;
            }
            default:
                break;
        }
    });

    if (const auto started = node.start(); !started) {
        std::cerr << "cannot start: " << zephyr::to_string(started.error()) << "\n";
        return 1;
    }
    std::cout << "listening on port " << node.port() << ", identity " << zephyr::to_hex(node.public_key()) << "\n";

    while (node.running()) std::this_thread::sleep_for(std::chrono::seconds(1));
    return 0;
}

int send(const std::string& address, const fs::path& path, bool compress) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        std::cerr << "cannot open " << path.string() << "\n";
        return 1;
    }
    const std::uint64_t size = fs::file_size(path);

    zephyr::NodeConfig config;
    zephyr::Node node(config);
    std::atomic<bool> connected{false};
    std::atomic<bool> finished{false};
    std::atomic<bool> failed{false};
    std::atomic<std::uint64_t> acknowledged{0};

    node.on_peer_connected([&](zephyr::PeerHandle) { connected = true; });
    node.on_peer_disconnected([&](zephyr::PeerHandle, zephyr::Error) { failed = true; });
    node.on_error([&](const zephyr::Endpoint&, zephyr::Error error) {
        std::cerr << "connection failed: " << zephyr::to_string(error) << "\n";
        failed = true;
    });
    node.on_message([&](zephyr::PeerHandle, std::span<const std::uint8_t> data, zephyr::MessageInfo) {
        if (data.size() == 9 && data[0] == kDone) {
            acknowledged = read_u64(data.data() + 1);
            finished = true;
        }
    });

    if (const auto started = node.start(); !started) {
        std::cerr << "cannot start: " << zephyr::to_string(started.error()) << "\n";
        return 1;
    }
    const auto handle = node.connect(address);
    if (!handle) {
        std::cerr << "cannot connect: " << zephyr::to_string(handle.error()) << "\n";
        return 1;
    }
    while (!connected && !failed) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    if (failed) return 1;

    const auto push = [&](std::span<const std::span<const std::uint8_t>> parts, zephyr::SendFlags flags) {
        for (;;) {
            const auto result = node.send_to(handle.value(), parts, flags);
            if (result) return true;
            if (result.error() != zephyr::Error::WouldBlock || failed) return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    };

    const std::string name = path.filename().string();
    std::vector<std::uint8_t> begin(11 + name.size());
    begin[0] = kBegin;
    write_u64(begin.data() + 1, size);
    begin[9] = static_cast<std::uint8_t>(name.size());
    begin[10] = static_cast<std::uint8_t>(name.size() >> 8);
    std::memcpy(begin.data() + 11, name.data(), name.size());
    const std::span<const std::uint8_t> begin_parts[] = {begin};
    if (!push(begin_parts, zephyr::SendFlags::None)) return 1;

    const auto flags = compress ? zephyr::SendFlags::Compress : zephyr::SendFlags::None;
    const auto started = std::chrono::steady_clock::now();
    std::vector<std::uint8_t> chunk(kChunkSize);
    const std::uint8_t tag = kChunk;
    std::uint64_t sent = 0;

    while (file && !failed) {
        file.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
        const auto count = static_cast<std::size_t>(file.gcount());
        if (count == 0) break;
        const std::span<const std::uint8_t> parts[] = {std::span(&tag, 1), std::span(chunk.data(), count)};
        if (!push(parts, flags)) return 1;
        sent += count;
    }

    const std::uint8_t end = kEnd;
    const std::span<const std::uint8_t> end_parts[] = {std::span(&end, 1)};
    if (!push(end_parts, zephyr::SendFlags::LowLatency)) return 1;

    while (!finished && !failed) std::this_thread::sleep_for(std::chrono::milliseconds(2));
    if (!finished) return 1;

    const auto elapsed = std::chrono::steady_clock::now() - started;
    std::cout << "sent " << sent << " bytes, receiver confirmed " << acknowledged.load() << " bytes at "
              << megabytes_per_second(sent, elapsed) << " MiB/s\n";
    return acknowledged == size ? 0 : 1;
}

void usage() {
    std::cout << "usage:\n"
                 "  zephyr_filetransfer recv PORT OUTPUT_DIR\n"
                 "  zephyr_filetransfer send HOST:PORT FILE [--compress]\n";
}

}  // namespace

int main(int argc, char** argv) {
    if (argc >= 4 && std::string(argv[1]) == "recv") {
        return receive(static_cast<std::uint16_t>(std::stoi(argv[2])), argv[3]);
    }
    if (argc >= 4 && std::string(argv[1]) == "send") {
        const bool compress = argc >= 5 && std::string(argv[4]) == "--compress";
        return send(argv[2], argv[3], compress);
    }
    usage();
    return 1;
}
