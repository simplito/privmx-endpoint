/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_CORE_KEYCONTINUITYVERIFIER_HPP_
#define _PRIVMXLIB_ENDPOINT_CORE_KEYCONTINUITYVERIFIER_HPP_

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "privmx/endpoint/core/UserVerifierInterface.hpp"

namespace privmx {
namespace endpoint {
namespace core {

// The verifier Connection::useKeyContinuity sets: trust on first use, then continuity. The first key a user of a
// Context is seen with is taken as theirs if the Bridge lists it for that user and it is not pinned to another;
// any other key is refused until the application accepts the change (Connection::acceptKeyChange). A key replaced
// that way stays good for what was dated before the change, and for nothing after.
// SECURITY: the first key is never taken from the request alone — the request's key comes from what is being
// verified, so anyone in the Context could otherwise sign as "ceo" and have their key pinned as ceo's.
// It proves nothing about the first key beyond the Bridge's word: an application that can ask its own server or a
// PKI should set a UserVerifierInterface that does.
// ponytail: kept in memory for the connection's lifetime, so every new connection trusts first use again; seal the
// map into the PinStore next to the group pins when that matters.
class KeyContinuityVerifier : public virtual UserVerifierInterface {
public:
    // userId -> public key (Base58DER) the Bridge lists in a Context, for the users asked about (one not listed
    // there is left out).
    using ListedKeys = std::function<
        std::map<std::string, std::string>(const std::string& contextId, const std::vector<std::string>& userIds)>;

    // `ownUserId`: this connection's user id in a Context, or "" when it cannot be told. `listedKeys`: asked once
    // per `verify` call and Context, never cached across calls. Null, or throwing: no first use is accepted.
    explicit KeyContinuityVerifier(
        std::function<std::string(const std::string& contextId)> ownUserId = nullptr,
        ListedKeys listedKeys = nullptr
    );

    std::vector<bool> verify(const std::vector<VerificationRequest>& request) override;

    // A key of this connection's own user: the one it connected with (`current`), or one it was told it had before,
    // which stays good for what is dated up to now. Without this a user who changed key is refused their own work.
    void trustOwn(const std::string& pubKey, bool current);

    // `newPubKey` becomes the user's key; `previousPubKey` stays good for what is dated up to now. Throws
    // InvalidParamsException when `previousPubKey` is not the key this verifier knows the user by.
    void accept(
        const std::string& contextId,
        const std::string& userId,
        const std::string& previousPubKey,
        const std::string& newPubKey
    );

private:
    static constexpr std::int64_t CURRENT = -1;
    struct Known {
        std::string pubKey;
        std::int64_t validUntil; // CURRENT, or the time its replacement was accepted (ms)
    };

    bool isPinned(const std::string& contextId, const std::string& userId);

    // Under _mutex.
    bool pinnedToAnother(const std::string& contextId, const std::string& userId, const std::string& pubKey);

    std::mutex _mutex;
    std::function<std::string(const std::string&)> _ownUserId;
    ListedKeys _listedKeys;
    std::map<std::string, std::int64_t> _own; // own public key -> CURRENT, or when it was adopted as a previous one
    std::map<std::pair<std::string, std::string>, std::vector<Known>> _keys; // (contextId, userId)
};

} // namespace core
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_CORE_KEYCONTINUITYVERIFIER_HPP_
