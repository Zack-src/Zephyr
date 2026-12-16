#include <atomic>
#include <memory>
#include <mutex>
#include <sstream>
#include <vector>

#include <rtc/rtc.hpp>

#include "harness.hpp"
#include "relay.hpp"

namespace cmp {

namespace {

constexpr std::size_t kMaxBuffered = 16 * 1024 * 1024;

std::once_flag g_rtc_logger;

struct ParsedCandidate {
    std::vector<std::string> tokens;
    bool udp_host_ipv4 = false;
};

ParsedCandidate parse(const std::string& text) {
    ParsedCandidate parsed;
    std::string body = text;
    if (body.rfind("a=", 0) == 0) body = body.substr(2);
    std::istringstream stream(body);
    for (std::string token; stream >> token;) parsed.tokens.push_back(token);
    if (parsed.tokens.size() >= 8) {
        const std::string& transport = parsed.tokens[2];
        const std::string& address = parsed.tokens[4];
        parsed.udp_host_ipv4 = (transport == "UDP" || transport == "udp") && parsed.tokens[7] == "host" &&
                               address.find(':') == std::string::npos;
    }
    return parsed;
}

std::string join(const std::vector<std::string>& tokens) {
    std::string out;
    for (const auto& token : tokens) {
        if (!out.empty()) out += ' ';
        out += token;
    }
    return out;
}

class WebRtcLink : public Link {
public:
    ~WebRtcLink() override {
        std::lock_guard lock(channels_mutex_);
        for (auto* channel : {&client_reliable_, &client_unreliable_, &server_reliable_, &server_unreliable_}) {
            if (*channel) {
                (*channel)->resetCallbacks();
                (*channel)->close();
            }
        }
        for (auto* peer : {&client_, &server_}) {
            if (*peer) {
                (*peer)->resetCallbacks();
                (*peer)->close();
            }
        }
    }

    bool open(const LinkOptions& options, std::string& error) {
        std::call_once(g_rtc_logger, [] { rtc::InitLogger(rtc::LogLevel::Error); });
        rtc::Configuration config;
        client_ = std::make_shared<rtc::PeerConnection>(config);
        server_ = std::make_shared<rtc::PeerConnection>(config);
        lossy_ = options.loss > 0;
        loss_ = options.loss;

        std::weak_ptr<rtc::PeerConnection> client = client_;
        std::weak_ptr<rtc::PeerConnection> server = server_;
        client_->onLocalDescription([server](rtc::Description description) {
            if (auto peer = server.lock()) peer->setRemoteDescription(description);
        });
        server_->onLocalDescription([client](rtc::Description description) {
            if (auto peer = client.lock()) peer->setRemoteDescription(description);
        });
        client_->onLocalCandidate([this, server](rtc::Candidate candidate) {
            if (lossy_) return;
            if (auto peer = server.lock()) peer->addRemoteCandidate(candidate);
        });
        server_->onLocalCandidate([this, client](rtc::Candidate candidate) {
            auto peer = client.lock();
            if (!peer) return;
            if (!lossy_) {
                peer->addRemoteCandidate(candidate);
                return;
            }
            ParsedCandidate parsed = parse(candidate.candidate());
            std::lock_guard lock(relay_mutex_);
            if (!parsed.udp_host_ipv4 || relay_) return;
            relay_ = std::make_unique<LossyRelay>(parsed.tokens[4], static_cast<std::uint16_t>(std::stoi(parsed.tokens[5])), loss_);
            if (!relay_->ok()) return;
            parsed.tokens[4] = "127.0.0.1";
            parsed.tokens[5] = std::to_string(relay_->port());
            peer->addRemoteCandidate(rtc::Candidate(join(parsed.tokens), candidate.mid()));
        });
        server_->onDataChannel([this](std::shared_ptr<rtc::DataChannel> channel) {
            const bool reliable = channel->label() == "reliable";
            attach(channel, Side::Server, reliable ? Mode::Reliable : Mode::Unreliable);
            std::lock_guard lock(channels_mutex_);
            (reliable ? server_reliable_ : server_unreliable_) = channel;
        });

        rtc::DataChannelInit unreliable;
        unreliable.reliability.unordered = true;
        unreliable.reliability.maxRetransmits = 0;
        client_reliable_ = client_->createDataChannel("reliable");
        client_unreliable_ = client_->createDataChannel("unreliable", unreliable);
        attach(client_reliable_, Side::Client, Mode::Reliable);
        attach(client_unreliable_, Side::Client, Mode::Unreliable);

        const bool ready = wait_for([&] {
            std::lock_guard lock(channels_mutex_);
            return client_reliable_->isOpen() && client_unreliable_->isOpen() && server_reliable_ && server_reliable_->isOpen() &&
                   server_unreliable_ && server_unreliable_->isOpen();
        }, std::chrono::seconds(15));
        if (!ready) {
            error = "data channels did not open";
            return false;
        }
        return true;
    }

    bool send(Side from, Bytes data, Mode mode) override {
        std::shared_ptr<rtc::DataChannel> channel;
        {
            std::lock_guard lock(channels_mutex_);
            if (from == Side::Client) {
                channel = mode == Mode::Reliable ? client_reliable_ : client_unreliable_;
            } else {
                channel = mode == Mode::Reliable ? server_reliable_ : server_unreliable_;
            }
        }
        if (!channel || channel->bufferedAmount() > kMaxBuffered) return false;
        try {
            channel->send(reinterpret_cast<const rtc::byte*>(data.data()), data.size());
        } catch (const std::exception&) {
            return false;
        }
        return true;
    }

    std::size_t max_unreliable_payload() const override { return 60 * 1024; }

private:
    void attach(const std::shared_ptr<rtc::DataChannel>& channel, Side side, Mode mode) {
        channel->onMessage(
            [this, side, mode](rtc::binary data) {
                deliver(side, Bytes(reinterpret_cast<const std::uint8_t*>(data.data()), data.size()), mode);
            },
            [](rtc::string) {});
    }

    std::shared_ptr<rtc::PeerConnection> client_;
    std::shared_ptr<rtc::PeerConnection> server_;
    std::mutex channels_mutex_;
    std::shared_ptr<rtc::DataChannel> client_reliable_;
    std::shared_ptr<rtc::DataChannel> client_unreliable_;
    std::shared_ptr<rtc::DataChannel> server_reliable_;
    std::shared_ptr<rtc::DataChannel> server_unreliable_;
    std::mutex relay_mutex_;
    std::unique_ptr<LossyRelay> relay_;
    std::atomic<bool> lossy_{false};
    double loss_ = 0;
};

}  // namespace

std::unique_ptr<Link> open_webrtc(const LinkOptions& options, std::string& error) {
    auto link = std::make_unique<WebRtcLink>();
    if (!link->open(options, error)) return nullptr;
    return link;
}

}  // namespace cmp
