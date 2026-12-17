#include <atomic>
#include <memory>

#include "harness.hpp"
#include "relay.hpp"
#include "zephyr/zephyr.hpp"

namespace cmp {

namespace {

class ZephyrLink : public Link {
public:
    explicit ZephyrLink(zephyr::Transport transport) : transport_(transport) {}

    bool open(const LinkOptions& options, std::string& error) {
        std::atomic<bool> client_ready{false};
        client_.on_peer_connected([&](zephyr::PeerHandle) { client_ready = true; });
        server_.on_peer_connected([this](zephyr::PeerHandle peer) { to_client_ = peer.id.value; });
        client_.on_message([this](zephyr::PeerHandle, std::span<const std::uint8_t> data, zephyr::MessageInfo info) {
            deliver(Side::Client, data, info.reliable ? Mode::Reliable : Mode::Unreliable);
        });
        server_.on_message([this](zephyr::PeerHandle, std::span<const std::uint8_t> data, zephyr::MessageInfo info) {
            deliver(Side::Server, data, info.reliable ? Mode::Reliable : Mode::Unreliable);
        });

        if (const auto r = server_.start(); !r) return fail(error, "server start", r.error());
        if (const auto r = client_.start(); !r) return fail(error, "client start", r.error());

        zephyr::Endpoint target;
        target.address = {127, 0, 0, 1};
        target.port = server_.port();
        if (options.loss > 0) {
            relay_ = std::make_unique<LossyRelay>("127.0.0.1", server_.port(), options.loss);
            if (!relay_->ok()) {
                error = "relay";
                return false;
            }
            target.port = relay_->port();
        }

        zephyr::ConnectOptions connect;
        connect.transport = transport_;
        const auto handle = client_.connect(target, connect);
        if (!handle) return fail(error, "connect", handle.error());
        to_server_ = handle.value();
        if (!wait_for([&] { return client_ready && to_client_ != 0; }, std::chrono::seconds(10))) {
            error = "handshake timeout";
            return false;
        }
        client_.on_peer_connected(nullptr);
        server_.on_peer_connected(nullptr);
        return true;
    }

    bool send(Side from, Bytes data, Mode mode) override {
        zephyr::SendFlags flags = zephyr::SendFlags::None;
        if (transport_ == zephyr::Transport::Udp) {
            flags = mode == Mode::Reliable ? zephyr::SendFlags::Reliable : zephyr::SendFlags::Sequenced;
        } else {
            flags = zephyr::SendFlags::LowLatency;
        }
        if (from == Side::Client) return static_cast<bool>(client_.send_to(to_server_, data, flags));
        return static_cast<bool>(server_.send_to(zephyr::PeerHandle{zephyr::PeerId{to_client_.load()}}, data, flags));
    }

    std::size_t max_unreliable_payload() const override { return 60 * 1024; }

private:
    static bool fail(std::string& error, const char* step, zephyr::Error code) {
        error = std::string(step) + ": " + std::string(zephyr::to_string(code));
        return false;
    }

    zephyr::Transport transport_;
    std::unique_ptr<LossyRelay> relay_;
    zephyr::Node client_;
    zephyr::Node server_;
    zephyr::PeerHandle to_server_;
    std::atomic<std::uint64_t> to_client_{0};
};

std::unique_ptr<Link> open_zephyr(zephyr::Transport transport, const LinkOptions& options, std::string& error) {
    auto link = std::make_unique<ZephyrLink>(transport);
    if (!link->open(options, error)) return nullptr;
    return link;
}

}  // namespace

std::unique_ptr<Link> open_zephyr_udp(const LinkOptions& options, std::string& error) {
    return open_zephyr(zephyr::Transport::Udp, options, error);
}

std::unique_ptr<Link> open_zephyr_tcp(const LinkOptions& options, std::string& error) {
    return open_zephyr(zephyr::Transport::Tcp, options, error);
}

}  // namespace cmp
