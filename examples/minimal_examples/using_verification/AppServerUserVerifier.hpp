#ifndef _USING_VERIFICATION_APPSERVERUSERVERIFIER_HPP_
#define _USING_VERIFICATION_APPSERVERUSERVERIFIER_HPP_

#include <atomic>
#include <cstddef>
#include <string>
#include <vector>

#include <privmx/endpoint/core/Types.hpp>
#include <privmx/endpoint/core/UserVerifierInterface.hpp>

// The shape of a verifier backed by a service the application already trusts - its own server, or a PKI. It answers
// one bool per request, in the order the requests came: was this key that user's key, in that Context, at that date.
// verify() runs on library threads and must not call back into the endpoint, so the whole batch belongs in one round
// trip to the service rather than one call per request.
// A request whose date is now asks whether the key is the user's *right now*. That answer is the only thing that
// shuts out a key its owner has rotated away from or revoked, so it must not be served from a cache that outlives
// the change; the library already reuses it for up to a minute of its own.
// This one answers from a list it was handed, standing in for the call to such a service.
class AppServerUserVerifier : public privmx::endpoint::core::UserVerifierInterface {
public:
    explicit AppServerUserVerifier(std::vector<privmx::endpoint::core::UserWithPubKey> known)
        : _known(std::move(known)) {}

    std::vector<bool> verify(const std::vector<privmx::endpoint::core::VerificationRequest>& request) override {
        _answered += request.size();
        std::vector<bool> answers;
        answers.reserve(request.size());
        for (const auto& one : request) {
            answers.push_back(isKnown(one.senderId, one.senderPubKey));
        }
        return answers;
    }

    std::size_t answered() const { return _answered; }

private:
    bool isKnown(const std::string& userId, const std::string& pubKey) const {
        for (const auto& user : _known) {
            if (user.userId == userId && user.pubKey == pubKey) {
                return true;
            }
        }
        return false;
    }

    std::vector<privmx::endpoint::core::UserWithPubKey> _known;
    std::atomic<std::size_t> _answered{0};
};

#endif // _USING_VERIFICATION_APPSERVERUSERVERIFIER_HPP_
