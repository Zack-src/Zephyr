// zephyr_invite: makes the keys and the invitations of roadmap F9 (zephyr/invitation.hpp), so that a rendezvous server
// started with --trust-issuer only lets in the nodes the issuer chose.
//
//   zephyr_invite keygen
//   zephyr_invite issue --issuer-seed HEX --holder HEX [--audience HEX] [--room NAME] [--valid-for SECONDS]
//   zephyr_invite inspect HEX

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

#include <zephyr/invitation.hpp>
#include <zephyr/zephyr.hpp>

namespace {

void usage() {
    std::cout << "usage:\n"
                 "  zephyr_invite keygen\n"
                 "      A new issuer key: the seed (secret, keep it on the issuing server) and the public key (give it to\n"
                 "      zephyr_rendezvous --trust-issuer).\n"
                 "  zephyr_invite issue --issuer-seed HEX --holder HEX [--audience HEX] [--room NAME] [--valid-for SECONDS]\n"
                 "      An invitation for the node whose public key is --holder (the key a probe prints as 'key:'),\n"
                 "      valid 600 s by default, only in --room and only to meet --audience when given. Prints it in\n"
                 "      hexadecimal: give it to the node (--invitation HEX).\n"
                 "  zephyr_invite inspect HEX\n"
                 "      What an invitation says.\n";
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        usage();
        return 2;
    }
    const std::string_view command = argv[1];
    if (command == "keygen") {
        const zephyr::Identity issuer;
        std::cout << "seed   " << zephyr::to_hex(issuer.seed()) << "\npublic " << zephyr::to_hex(issuer.public_key())
                  << "\n";
        return 0;
    }
    if (command == "pubkey") {
        // The public key of a seed (zephyr_probe --seed HEX): the holder to give to `issue`.
        const auto seed = argc == 3 ? zephyr::public_key_from_hex(argv[2]) : zephyr::Result<zephyr::PublicKey>(zephyr::Error::InvalidArgument);
        if (!seed) {
            std::cerr << "usage: zephyr_invite pubkey SEED_HEX (64 hexadecimal characters)\n";
            return 2;
        }
        std::cout << zephyr::to_hex(zephyr::Identity(*seed).public_key()) << "\n";
        return 0;
    }
    if (command == "inspect") {
        if (argc != 3) {
            usage();
            return 2;
        }
        const auto invitation = zephyr::Invitation::from_hex(argv[2]);
        if (!invitation) {
            std::cerr << "not an invitation\n";
            return 1;
        }
        std::cout << "issuer   " << zephyr::to_hex(invitation->issuer) << "\nholder   " << zephyr::to_hex(invitation->holder)
                  << "\naudience " << zephyr::to_hex(invitation->audience) << "  (all zero: anyone)\nroom     "
                  << (invitation->room.empty() ? "(any)" : invitation->room) << "\nvalid    " << invitation->not_before
                  << " to " << invitation->expires << " (Unix seconds), now " << zephyr::unix_now() << "\nid       "
                  << invitation->id << "\n";
        return 0;
    }
    if (command == "issue") {
        std::string seed_hex;
        std::string holder_hex;
        std::string audience_hex;
        std::string room;
        long long valid_for = 600;
        for (int i = 2; i < argc; ++i) {
            const std::string_view arg = argv[i];
            if (i + 1 >= argc) {
                std::cerr << "missing value for " << arg << "\n";
                return 2;
            }
            const std::string value = argv[++i];
            if (arg == "--issuer-seed") {
                seed_hex = value;
            } else if (arg == "--holder") {
                holder_hex = value;
            } else if (arg == "--audience") {
                audience_hex = value;
            } else if (arg == "--room") {
                room = value;
            } else if (arg == "--valid-for") {
                valid_for = std::atoll(value.c_str());
                if (valid_for < 1) {
                    std::cerr << "invalid --valid-for\n";
                    return 2;
                }
            } else {
                std::cerr << "unknown option: " << arg << "\n";
                return 2;
            }
        }
        const auto seed = zephyr::public_key_from_hex(seed_hex);  // 32 bytes of hex, like a public key
        const auto holder = zephyr::public_key_from_hex(holder_hex);
        if (!seed || !holder) {
            std::cerr << "--issuer-seed and --holder are required, 64 hexadecimal characters each\n";
            return 2;
        }
        zephyr::InvitationRequest request;
        request.holder = *holder;
        request.room = room;
        request.valid_for = std::chrono::seconds(valid_for);
        if (!audience_hex.empty()) {
            const auto audience = zephyr::public_key_from_hex(audience_hex);
            if (!audience) {
                std::cerr << "invalid --audience\n";
                return 2;
            }
            request.audience = *audience;
        }
        const zephyr::Identity issuer(*seed);
        std::cout << zephyr::Invitation::issue(issuer, request).to_hex() << "\n";
        return 0;
    }
    usage();
    return 2;
}
