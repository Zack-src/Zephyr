#include <atomic>
#include <memory>
#include <mutex>
#include <thread>

#include <enet/enet.h>

#include "harness.hpp"
#include "relay.hpp"

namespace cmp {

namespace {

constexpr enet_uint8 kReliableChannel = 0;
constexpr enet_uint8 kUnreliableChannel = 1;
constexpr std::size_t kMaxQueuedCommands = 8192;

std::once_flag g_enet_init;

class EnetLink : public Link {
public:
    ~EnetLink() override {
        running_ = false;
        if (server_thread_.joinable()) server_thread_.join();
        if (client_thread_.joinable()) client_thread_.join();
        std::lock_guard lock(mutex_);
        if (client_) enet_host_destroy(client_);
        if (server_) enet_host_destroy(server_);
    }

    bool open(const LinkOptions& options, std::string& error) {
        std::call_once(g_enet_init, [] { enet_initialize(); });

        ENetAddress bind_address{};
        enet_address_set_host_ip(&bind_address, "127.0.0.1");
        bind_address.port = 0;
        server_ = enet_host_create(&bind_address, 4, 2, 0, 0);
        client_ = enet_host_create(nullptr, 1, 2, 0, 0);
        if (!server_ || !client_) {
            error = "enet_host_create";
            return false;
        }
        ENetAddress server_address{};
        enet_socket_get_address(server_->socket, &server_address);

        ENetAddress target{};
        enet_address_set_host_ip(&target, "127.0.0.1");
        target.port = server_address.port;
        if (options.loss > 0) {
            relay_ = std::make_unique<LossyRelay>("127.0.0.1", server_address.port, options.loss);
            if (!relay_->ok()) {
                error = "relay";
                return false;
            }
            target.port = relay_->port();
        }

        {
            std::lock_guard lock(mutex_);
            to_server_ = enet_host_connect(client_, &target, 2, 0);
        }
        if (!to_server_) {
            error = "enet_host_connect";
            return false;
        }
        server_thread_ = std::thread([this] { service(server_, Side::Server); });
        client_thread_ = std::thread([this] { service(client_, Side::Client); });
        if (!wait_for([&] { return client_connected_ && to_client_ != nullptr; }, std::chrono::seconds(10))) {
            error = "connect timeout";
            return false;
        }
        return true;
    }

    bool send(Side from, Bytes data, Mode mode) override {
        std::lock_guard lock(mutex_);
        ENetPeer* peer = from == Side::Client ? to_server_ : to_client_.load();
        ENetHost* host = from == Side::Client ? client_ : server_;
        if (!peer || enet_list_size(&peer->outgoingCommands) > kMaxQueuedCommands) return false;
        const enet_uint32 flags = mode == Mode::Reliable ? ENET_PACKET_FLAG_RELIABLE : ENET_PACKET_FLAG_UNRELIABLE_FRAGMENT;
        ENetPacket* packet = enet_packet_create(data.data(), data.size(), flags);
        if (!packet) return false;
        if (enet_peer_send(peer, mode == Mode::Reliable ? kReliableChannel : kUnreliableChannel, packet) != 0) {
            enet_packet_destroy(packet);
            return false;
        }
        enet_host_flush(host);
        return true;
    }

    std::size_t max_unreliable_payload() const override { return 60 * 1024; }

private:
    void service(ENetHost* host, Side side) {
        while (running_) {
            enet_uint32 condition = ENET_SOCKET_WAIT_RECEIVE | ENET_SOCKET_WAIT_INTERRUPT;
            enet_socket_wait(host->socket, &condition, 1);
            std::lock_guard lock(mutex_);
            ENetEvent event;
            while (enet_host_service(host, &event, 0) > 0) {
                switch (event.type) {
                    case ENET_EVENT_TYPE_CONNECT:
                        if (side == Side::Server) {
                            to_client_ = event.peer;
                        } else {
                            client_connected_ = true;
                        }
                        break;
                    case ENET_EVENT_TYPE_RECEIVE:
                        deliver(side, Bytes(event.packet->data, event.packet->dataLength),
                                event.channelID == kReliableChannel ? Mode::Reliable : Mode::Unreliable);
                        enet_packet_destroy(event.packet);
                        break;
                    default:
                        break;
                }
            }
        }
    }

    std::recursive_mutex mutex_;
    std::atomic<bool> running_{true};
    std::unique_ptr<LossyRelay> relay_;
    ENetHost* server_ = nullptr;
    ENetHost* client_ = nullptr;
    ENetPeer* to_server_ = nullptr;
    std::atomic<ENetPeer*> to_client_{nullptr};
    std::atomic<bool> client_connected_{false};
    std::thread server_thread_;
    std::thread client_thread_;
};

}  // namespace

std::unique_ptr<Link> open_enet(const LinkOptions& options, std::string& error) {
    auto link = std::make_unique<EnetLink>();
    if (!link->open(options, error)) return nullptr;
    return link;
}

}  // namespace cmp
