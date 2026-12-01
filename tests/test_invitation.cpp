// Signed, expiring invitations (roadmap F9): the token itself, and a rendezvous service that requires it.

#include <atomic>
#include <future>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "test.hpp"
#include "zephyr/invitation.hpp"
#include "zephyr/rendezvous.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace std::chrono_literals;

namespace {

constexpr std::uint64_t kNow = 1'800'000'000;  // a fixed "now", Unix seconds

InvitationRequest request_for(const PublicKey& holder) {
    InvitationRequest request;
    request.holder = holder;
    request.valid_for = 10min;
    return request;
}

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

NodeConfig local_config() {
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    return config;
}

}  // namespace

ZTEST(invitation_survives_encoding_and_checks_out) {
    const Identity issuer;
    const Identity holder;
    InvitationRequest request = request_for(holder.public_key());
    request.room = "friday-night";
    const Invitation invitation = Invitation::issue(issuer, request, kNow);
    ZCHECK(invitation.encode().size() <= Invitation::kMaxSize);

    const auto bytes = invitation.encode();
    const auto again = Invitation::decode(BufferView(bytes.data(), bytes.size()));
    ZCHECK(again);
    ZCHECK(again->holder == holder.public_key());
    ZCHECK(again->issuer == issuer.public_key());
    ZCHECK_EQ(again->expires - again->not_before, 600u);
    ZCHECK(again->room == "friday-night");
    ZCHECK(again->id == invitation.id);
    const auto from_hex = Invitation::from_hex(invitation.to_hex());
    ZCHECK(from_hex && from_hex->id == invitation.id);

    const std::vector<PublicKey> trusted = {issuer.public_key()};
    ZCHECK(again->check(trusted, holder.public_key(), kNow + 1, "friday-night") == InvitationStatus::Valid);
    // Two invitations of one request differ: the id is random.
    ZCHECK(Invitation::issue(issuer, request, kNow).id != invitation.id);
}

ZTEST(invitation_is_refused_for_every_way_it_can_be_wrong) {
    const Identity issuer;
    const Identity other_issuer;
    const Identity holder;
    const Identity stranger;
    const Identity peer;
    InvitationRequest request = request_for(holder.public_key());
    request.room = "room";
    request.audience = peer.public_key();
    const Invitation invitation = Invitation::issue(issuer, request, kNow);
    const std::vector<PublicKey> trusted = {issuer.public_key()};
    const std::vector<PublicKey> others = {other_issuer.public_key()};
    const std::vector<PublicKey> nobody;
    const PublicKey& key = holder.public_key();

    ZCHECK(invitation.check(trusted, key, kNow, "room", &peer.public_key()) == InvitationStatus::Valid);
    ZCHECK(invitation.check(others, key, kNow, "room") == InvitationStatus::UntrustedIssuer);
    ZCHECK(invitation.check(nobody, key, kNow, "room") == InvitationStatus::UntrustedIssuer);
    ZCHECK(invitation.check(trusted, stranger.public_key(), kNow, "room") == InvitationStatus::WrongHolder);
    ZCHECK(invitation.check(trusted, key, kNow - 5, "room") == InvitationStatus::NotYetValid);
    ZCHECK(invitation.check(trusted, key, kNow + 599, "room") == InvitationStatus::Valid);
    ZCHECK(invitation.check(trusted, key, kNow + 600, "room") == InvitationStatus::Expired);
    ZCHECK(invitation.check(trusted, key, kNow, "another") == InvitationStatus::WrongRoom);
    ZCHECK(invitation.check(trusted, key, kNow, "") == InvitationStatus::WrongRoom);  // it names a room
    ZCHECK(invitation.check(trusted, key, kNow, "room", &stranger.public_key()) == InvitationStatus::WrongPeer);
    ZCHECK(invitation.allows(peer.public_key()) && !invitation.allows(stranger.public_key()));

    // An invitation without room or audience works anywhere, with anyone.
    const Invitation open = Invitation::issue(issuer, request_for(key), kNow);
    ZCHECK(open.check(trusted, key, kNow, "any", &stranger.public_key()) == InvitationStatus::Valid);

    // Changing any byte of it breaks the signature (or the format).
    const auto bytes = invitation.encode();
    int broken = 0;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        auto copy = bytes;
        copy[i] ^= 0x01;
        const auto decoded = Invitation::decode(BufferView(copy.data(), copy.size()));
        if (!decoded || decoded->check(trusted, key, kNow, "room", &peer.public_key()) != InvitationStatus::Valid) {
            ++broken;
        }
    }
    ZCHECK_EQ(broken, static_cast<int>(bytes.size()));
    // Truncated, extended and absurd input.
    ZCHECK(!Invitation::decode(BufferView(bytes.data(), bytes.size() - 1)));
    auto longer = bytes;
    longer.push_back(0);
    ZCHECK(!Invitation::decode(BufferView(longer.data(), longer.size())));
    ZCHECK(!Invitation::decode(BufferView(bytes.data(), 3)));
    ZCHECK(!Invitation::from_hex("zz"));
    ZCHECK(!Invitation::from_hex("abc"));
}

ZTEST(rendezvous_service_requires_an_invitation_when_it_trusts_an_issuer) {
    const Identity issuer;
    RendezvousConfig config;
    config.trusted_issuers = {issuer.public_key()};
    RendezvousService service(std::move(config));  // a copy trips a false -Warray-bounds in g++ 13
    ZCHECK(service.start(0, "127.0.0.1"));
    const Endpoint server = loopback(service.port());

    Node alice(local_config());
    Node bob(local_config());
    Node mallory(local_config());
    ZCHECK(alice.start());
    ZCHECK(bob.start());
    ZCHECK(mallory.start());

    RendezvousOptions options;
    options.timeout = 5s;
    options.retry_interval = 100ms;

    // No invitation: refused at once.
    ZCHECK(mallory.rendezvous(server, "room", options).error() == Error::InvitationRejected);
    // An invitation issued to someone else, or by someone nobody trusts.
    options.invitation = Invitation::issue(issuer, request_for(alice.public_key())).encode();
    ZCHECK(mallory.rendezvous(server, "room", options).error() == Error::InvitationRejected);
    options.invitation = Invitation::issue(Identity{}, request_for(mallory.public_key())).encode();
    ZCHECK(mallory.rendezvous(server, "room", options).error() == Error::InvitationRejected);
    ZCHECK(service.stats().invitations_refused >= 3);

    // With their own invitations, two nodes meet.
    RendezvousOptions alice_options = options;
    alice_options.invitation = Invitation::issue(issuer, request_for(alice.public_key())).encode();
    RendezvousOptions bob_options = options;
    bob_options.invitation = Invitation::issue(issuer, request_for(bob.public_key())).encode();
    auto bob_met = std::async(std::launch::async, [&] { return bob.rendezvous(server, "room", bob_options); });
    std::this_thread::sleep_for(150ms);
    const auto alice_met = alice.rendezvous(server, "room", alice_options);
    const auto bob_result = bob_met.get();
    ZCHECK(alice_met);
    ZCHECK(bob_result);
    ZCHECK(alice_met->peer_key == bob.public_key());
}

ZTEST(rendezvous_service_lets_an_invitation_meet_only_the_key_it_names) {
    const Identity issuer;
    RendezvousConfig config;
    config.trusted_issuers = {issuer.public_key()};
    RendezvousService service(std::move(config));  // a copy trips a false -Warray-bounds in g++ 13
    ZCHECK(service.start(0, "127.0.0.1"));
    const Endpoint server = loopback(service.port());

    Node alice(local_config());
    Node bob(local_config());
    Node carol(local_config());
    ZCHECK(alice.start());
    ZCHECK(bob.start());
    ZCHECK(carol.start());

    // Alice may only meet Bob.
    InvitationRequest for_alice = request_for(alice.public_key());
    for_alice.audience = bob.public_key();
    RendezvousOptions alice_options;
    alice_options.timeout = 6s;
    alice_options.retry_interval = 100ms;
    alice_options.invitation = Invitation::issue(issuer, for_alice).encode();
    RendezvousOptions open_options;
    open_options.timeout = 6s;
    open_options.retry_interval = 100ms;

    auto alice_waits = std::async(std::launch::async, [&] { return alice.rendezvous(server, "table", alice_options); });
    std::this_thread::sleep_for(200ms);
    // Carol has a perfectly good invitation, but not for Alice.
    open_options.invitation = Invitation::issue(issuer, request_for(carol.public_key())).encode();
    ZCHECK(carol.rendezvous(server, "table", open_options).error() == Error::PeerNotAllowed);
    ZCHECK_EQ(service.stats().peers_not_allowed, 1u);
    ZCHECK_EQ(service.rooms(), 1u);  // Alice is still waiting
    // Bob is the one.
    open_options.invitation = Invitation::issue(issuer, request_for(bob.public_key())).encode();
    const auto bob_met = bob.rendezvous(server, "table", open_options);
    ZCHECK(bob_met);
    const auto alice_met = alice_waits.get();
    ZCHECK(alice_met);
    ZCHECK(alice_met->peer_key == bob.public_key());
}

ZTEST(rendezvous_service_refuses_a_revoked_invitation_and_an_expired_one) {
    const Identity issuer;
    std::atomic<std::uint64_t> clock{kNow};
    RendezvousConfig config;
    config.trusted_issuers = {issuer.public_key()};
    config.unix_time = [&] { return clock.load(); };
    RendezvousService service(std::move(config));  // a copy trips a false -Warray-bounds in g++ 13
    ZCHECK(service.start(0, "127.0.0.1"));
    const Endpoint server = loopback(service.port());

    Node alice(local_config());
    ZCHECK(alice.start());
    RendezvousOptions options;
    options.timeout = 700ms;  // nobody joins: a valid invitation times out, an invalid one is refused at once
    options.retry_interval = 100ms;

    const Invitation invitation = Invitation::issue(issuer, request_for(alice.public_key()), kNow);
    options.invitation = invitation.encode();
    ZCHECK(alice.rendezvous(server, "room", options).error() == Error::Timeout);  // accepted: it waited

    clock = kNow + 601;  // past the ten minutes
    ZCHECK(alice.rendezvous(server, "room", options).error() == Error::InvitationRejected);

    clock = kNow + 10;
    ZCHECK(alice.rendezvous(server, "room", options).error() == Error::Timeout);
    service.revoke_invitation(invitation.id);
    ZCHECK(alice.rendezvous(server, "room", options).error() == Error::InvitationRejected);
    // A fresh invitation of the same key is another id.
    options.invitation = Invitation::issue(issuer, request_for(alice.public_key()), kNow).encode();
    ZCHECK(alice.rendezvous(server, "room", options).error() == Error::Timeout);
    service.revoke_holder(alice.public_key());
    ZCHECK(alice.rendezvous(server, "room", options).error() == Error::InvitationRejected);
}

ZTEST(rendezvous_service_without_trusted_issuers_ignores_invitations) {
    RendezvousService service;
    ZCHECK(service.start(0, "127.0.0.1"));
    Node alice(local_config());
    ZCHECK(alice.start());
    RendezvousOptions options;
    options.timeout = 600ms;
    options.retry_interval = 100ms;
    options.invitation = {1, 2, 3};  // garbage: not even looked at
    ZCHECK(alice.rendezvous(loopback(service.port()), "room", options).error() == Error::Timeout);
}
