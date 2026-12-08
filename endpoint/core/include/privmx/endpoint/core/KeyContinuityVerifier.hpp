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
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "privmx/endpoint/core/UserVerifierInterface.hpp"

namespace privmx {
namespace endpoint {
namespace core {

// The verifier Connection::useKeyContinuity sets: trust on first use, then continuity. The first key a user of a
// Context is seen with is taken as theirs if the Bridge lists it for that user and it is not pinned to another;
// any other key is refused until the application accepts the change (Connection::acceptKeyChange), which is held to
// those same two conditions. A key replaced that way stays good for what was dated before the change, not after.
// SECURITY: no key is pinned on the word of what is being verified — the request's key, and the pair an envelope's
// failure reports, both come from the writer, so anyone in the Context could otherwise be pinned as "ceo".
// It proves nothing about the first key beyond the Bridge's word: an application that can ask its own server or a
// PKI should set a UserVerifierInterface that does.
// The pins live in memory, and in the connection's PinStore when it has one (ConnectionImpl seals them next to the
// group pins), so a new connection keeps knowing every key it pinned instead of trusting first use again.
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

    // `newPubKey` becomes the user's key, if the Bridge lists it for them and neither key is pinned to another user
    // there; `previousPubKey` stays good for what is dated up to now. Throws InvalidParamsException otherwise.
    void accept(
        const std::string& contextId,
        const std::string& userId,
        const std::string& previousPubKey,
        const std::string& newPubKey
    );

    // The pins as one body to seal, in the layout `load` reads. The own keys are not in it: the connection knows them.
    std::string save();
    // Takes in pins kept by an earlier connection. A user pinned there keeps that key; a key retired on either side
    // stays retired. Throws std::out_of_range on a malformed body.
    void load(const std::string& body);
    // Two bodies joined as `load` joins one into memory: where both pinned a first key, `stored` wins.
    static std::string join(const std::optional<std::string>& stored, const std::string& mine);
    // Called after a key was pinned or a change accepted, outside the verifier's lock. An exception from it is
    // logged, never passed to the caller of `verify` or `accept`.
    void onChange(std::function<void()> callback);

private:
    static constexpr std::int64_t CURRENT = -1;
    struct Known {
        std::string pubKey;
        std::int64_t validUntil; // CURRENT, or the time its replacement was accepted (ms)
    };
    using Pins = std::map<std::pair<std::string, std::string>, std::vector<Known>>; // (contextId, userId)
    static Pins parse(const std::string& body);
    static std::string write(const Pins& pins);
    // `base` with `other` folded in: retirements on either side kept, `base`'s current key kept over `other`'s.
    static Pins combine(Pins base, const Pins& other);
    void changed();
    std::function<void()> _onChange; // under _mutex

    bool isPinned(const std::string& contextId, const std::string& userId);

    // Not under _mutex: it asks the Bridge. False when there is no listing to ask, or it does not answer.
    bool listsKeyFor(const std::string& contextId, const std::string& userId, const std::string& pubKey);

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
