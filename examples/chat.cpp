#include <atomic>
#include <csignal>
#include <iostream>
#include <mutex>
#include <string>
#include <vector>

#include <zephyr/zephyr.hpp>

namespace {

std::mutex g_print;

void print(const std::string& line) {
    std::lock_guard lock(g_print);
    std::cout << line << std::endl;
}

void usage() {
    std::cout << "usage: zephyr_chat [--port N] [--name NAME] [--udp] [--connect HOST:PORT]...\n"
                 "commands: /peers  /quit  (anything else is broadcast)\n";
}

}  // namespace

int main(int argc, char** argv) {
    zephyr::NodeConfig config;
    config.enable_compression = true;
    std::string name = "anonymous";
    std::vector<std::string> targets;
    zephyr::ConnectOptions options;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        const bool has_value = i + 1 < argc;
        if (arg == "--port" && has_value) {
            config.port = static_cast<std::uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--name" && has_value) {
            name = argv[++i];
        } else if (arg == "--connect" && has_value) {
            targets.emplace_back(argv[++i]);
        } else if (arg == "--udp") {
            options.transport = zephyr::Transport::Udp;
            options.hole_punch = true;
        } else {
            usage();
            return arg == "--help" ? 0 : 1;
        }
    }

    zephyr::Node node(config);

    node.on_peer_connected([&node](zephyr::PeerHandle peer) {
        const auto endpoint = node.remote_endpoint(peer);
        const auto key = node.peer_identity(peer);
        print("* peer " + std::to_string(peer.id.value) + " connected from " +
              (endpoint ? endpoint->to_string() : "?") + " key " +
              (key ? zephyr::to_hex(key.value()).substr(0, 16) : "?"));
    });

    node.on_peer_disconnected([](zephyr::PeerHandle peer, zephyr::Error reason) {
        print("* peer " + std::to_string(peer.id.value) + " left (" + std::string(zephyr::to_string(reason)) + ")");
    });

    node.on_message([](zephyr::PeerHandle peer, std::span<const std::uint8_t> data, zephyr::MessageInfo) {
        print("[" + std::to_string(peer.id.value) + "] " + std::string(data.begin(), data.end()));
    });

    node.on_error([](const zephyr::Endpoint& endpoint, zephyr::Error error) {
        print("* connection to " + endpoint.to_string() + " failed: " + std::string(zephyr::to_string(error)));
    });

    if (const auto started = node.start(); !started) {
        std::cerr << "cannot start: " << zephyr::to_string(started.error()) << "\n";
        return 1;
    }

    print("* listening on port " + std::to_string(node.port()) + ", identity " + zephyr::to_hex(node.public_key()));

    for (const auto& target : targets) {
        if (const auto handle = node.connect(target, options); !handle) {
            print("* cannot connect to " + target + ": " + std::string(zephyr::to_string(handle.error())));
        }
    }

    std::string line;
    while (std::getline(std::cin, line)) {
        if (line == "/quit") break;
        if (line == "/peers") {
            for (const auto peer : node.peers()) {
                const auto endpoint = node.remote_endpoint(peer);
                print("  " + std::to_string(peer.id.value) + " " + (endpoint ? endpoint->to_string() : "?"));
            }
            continue;
        }
        if (line.empty()) continue;

        const std::string text = name + ": " + line;
        const auto bytes = std::as_bytes(std::span(text));
        const std::span<const std::uint8_t> view(reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size());
        node.broadcast(view, zephyr::SendFlags::Compress | zephyr::SendFlags::Reliable | zephyr::SendFlags::LowLatency);
    }

    node.stop();
    return 0;
}
