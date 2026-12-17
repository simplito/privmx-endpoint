#ifndef _PRIVMXLIB_ENDPOINT_GROUP_ENCRYPTORS_GROUP_GROUPDATASCHEMAMAPPER_HPP_
#define _PRIVMXLIB_ENDPOINT_GROUP_ENCRYPTORS_GROUP_GROUPDATASCHEMAMAPPER_HPP_

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <Poco/Dynamic/Var.h>
#include <privmx/endpoint/core/BaseModuleDataSchemaMapper.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/CoreTypes.hpp>
#include <privmx/endpoint/core/DynamicTypes.hpp>
#include <privmx/endpoint/core/KeyProvider.hpp>
#include <privmx/endpoint/core/TimestampValidator.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/encryptors/DIO/DIOEncryptorV1.hpp>
#include <privmx/endpoint/core/encryptors/DataEncryptorV4.hpp>

#include "privmx/endpoint/group/ServerTypes.hpp"
#include "privmx/endpoint/group/Types.hpp"
#include "privmx/endpoint/group/encryptors/group/DynamicTypes.hpp"
#include "privmx/endpoint/group/encryptors/group/GroupDataEncryptorV5.hpp"
#include "privmx/endpoint/group/keytree/TreeCommits.hpp"

namespace privmx {
namespace endpoint {
namespace group {

// The verified read a committer made before its own commit: the served rules, the roster and both
// metadata planes as they stood then. A carry-forward judges an entry identical to the one it read by these, so a
// plane honestly written before a narrowing or by a member just removed is carried, and nothing else.
struct PriorRole {
    keytree::GroupRules rules;
    std::vector<std::string> users;
    std::vector<std::string> managers;
    server::GroupMetaEntry publicMeta;
    server::GroupMetaEntry privateMeta;
};

class GroupDataSchemaMapper : public core::BaseModuleDataSchemaMapper {
public:
    GroupDataSchemaMapper(const core::PrivateKey& userPrivKey, const core::Connection& connection);

    // Takes no key: no field of the public plane is encrypted, each is covered by the DIO's checksum. The content
    // key still binds the entry to its epoch and version, through the `publicMetaTag` the caller puts in `data.meta`.
    Poco::Dynamic::Var encryptPublicMeta(const GroupPublicMetaToEncryptV5& data);

    Poco::Dynamic::Var encryptPrivateMeta(const GroupPrivateMetaToEncryptV5& data, const core::EncKey& key);

    Poco::Dynamic::Var encryptRoster(const GroupRosterToEncryptV5& data, const core::EncKey& key);

    // Returns the roster head's DIO it had to decode anyway, so a caller that needs it does not verify twice.
    // Compares the counters against the version pins but does not move them; see `storeVersionPins`.
    core::DataIntegrityObject assertDataIntegrity(const server::GroupInfo& groupInfo);

    // Moves the pins to this response's counters. Call only once every check of the read has passed; compares
    // again under the lock, so a concurrent verification that got further makes this one a fork.
    void storeVersionPins(const server::GroupInfo& groupInfo);

    // The version pins per group (rosterVersion, publicMetaVersion, privateMetaVersion) for the pin blob, and
    // stored ones merged back per counter by max. `onPinsMoved` runs when a counter rose.
    std::map<std::string, std::array<std::int64_t, 3>> exportVersionPins();
    void importVersionPins(const std::map<std::string, std::array<std::int64_t, 3>>& stored);
    void onPinsMoved(std::function<void(bool major)> callback) { _onPinsMoved = std::move(callback); }

    // Reads the roster head's `membership` block, which carries no signature of its own: call only after
    // `assertDataIntegrity` on the same `groupInfo`, whose DIO checksum is what makes the block authentic.
    void assertRosterIsAttested(const server::GroupInfo& groupInfo, const core::DecryptedEncKeyV2& rosterKey);

    // A plane's author and whoever wrapped its key must be on the attested roster, and the author must hold the
    // plane's rule under the group's served rules. With `prior`, an entry identical to that read is judged by it.
    void assertPublicMetaIsAttested(
        const server::GroupInfo& groupInfo,
        const core::DecryptedEncKeyV2& publicMetaKey,
        const std::optional<PriorRole>& prior = std::nullopt
    );

    void assertPrivateMetaIsAttested(
        const server::GroupInfo& groupInfo,
        const core::DecryptedEncKeyV2& privateMetaKey,
        const std::optional<PriorRole>& prior = std::nullopt
    );

    // The same entry as one read before: version, author, key and data. The guard of every carry-forward.
    static bool sameEntry(const server::GroupMetaEntry& now, const server::GroupMetaEntry& then);

    // `HMAC(subkey, epoch | rosterVersion | members)`: users and managers as one sorted, deduplicated, counted list.
    // Not their roles, which are the bridge's and change without a new roster entry; `rosterVersion` binds the
    // counter the monotone pin checks.
    //
    // The suite comes first because it decides what the tag *is*, and it is the container's, never this
    // build's: both ends read it off the key entry they already hold (`EncKey::suite`), so a writer and a
    // reader configured differently still compute the same tag.
    static std::string rosterTag(
        core::CryptoSuite suite,
        const std::string& key,
        int64_t keyVersion,
        int64_t rosterVersion,
        const std::vector<std::string>& users,
        const std::vector<std::string>& managers
    );

    // `rosterTag` has to be computed over exactly the fields the block declares. One builder for all three
    // roster writers, so the tag inputs and the declared values cannot drift apart.
    static dynamic::MembershipBlock buildMembershipBlock(
        const core::EncKey& key,
        const std::string& groupPubKey,
        int64_t keyVersion,
        int64_t rosterVersion,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers
    );

    // The plane's rule (`editPublicMeta` or `editPrivateMeta`).
    static const std::string& editRule(const keytree::GroupRules& rules, bool publicPlane) {
        return publicPlane ? rules.editPublicMeta : rules.editPrivateMeta;
    }

    // The served group's rules. Throws GroupDataIntegrityException on rules that do not parse.
    static keytree::GroupRules rulesOf(const server::GroupInfo& group);

    // The read's rules, roster and planes (a verified read's, but in a plan's prologue, see `rulesOf`).
    static PriorRole priorOf(const server::GroupInfo& group);

    // `HMAC(subkey, "publicMeta" | epoch | publicMetaVersion)`. Key-bound rather than merely signed: nothing in
    // this plane is encrypted, so a bridge with a keypair of its own could otherwise re-author the envelope.
    static std::string publicMetaTag(
        core::CryptoSuite suite,
        const std::string& key,
        int64_t keyVersion,
        int64_t metaVersion
    );

    // `HMAC(subkey, "privateMeta" | epoch | privateMetaVersion)`. This plane also encrypts `privateMeta` under the
    // content key.
    static std::string privateMetaTag(
        core::CryptoSuite suite,
        const std::string& key,
        int64_t keyVersion,
        int64_t metaVersion
    );

    // One subkey per tag purpose, derived from the epoch's content key, which is also the AES key for the meta
    // planes. The suite's KDF gives distinct purposes independent keys, so preimages cannot collide by prefix.
    static std::string tagSubkey(core::CryptoSuite suite, const std::string& contentKey, const std::string& purpose);

    // The status code, plus the roster head's DIO when that code is 0.
    std::pair<std::optional<core::Error>, core::DataIntegrityObject> validateDataIntegrity(
        const server::GroupInfo& groupInfo
    );

    // The routes to the head, publicMeta and privateMeta keys only: every other epoch's key would cost a grant-key
    // resolution for nothing, so a read stays O(1) in the group's epochs.
    static void addReadKeys(
        core::KeyDecryptionAndVerificationRequest& request,
        const server::GroupInfo& g,
        const core::EncKeyLocation& location
    );

    std::vector<Group> validateDecryptAndConvertGroups(
        const std::vector<server::GroupInfo>& groups,
        const std::shared_ptr<core::KeyProvider>& keyProvider,
        const core::KeyProvider::GroupPrivKeyResolver& groupPrivKeyResolver = nullptr,
        const std::optional<PriorRole>& prior = std::nullopt,
        // false: compare with the version pins but never move them (an answer the caller may still refuse).
        bool storePins = true
    );

    Group validateDecryptAndConvertGroup(
        const server::GroupInfo& groupInfo,
        const std::shared_ptr<core::KeyProvider>& keyProvider,
        const core::KeyProvider::GroupPrivKeyResolver& groupPrivKeyResolver = nullptr,
        const std::optional<PriorRole>& prior = std::nullopt,
        // false: compare with the version pins but never move them (an answer the caller may still refuse).
        bool storePins = true
    );

    // Deliberately does not open the metadata entry: that plane may sit at an older epoch, and waiting on its
    // descent would recouple the two planes on the write path. Throws rather than reporting a status.
    std::pair<std::vector<std::string>, std::vector<std::string>> validateAndGetAttestedRoster(
        const server::GroupInfo& groupInfo,
        const std::shared_ptr<core::KeyProvider>& keyProvider,
        const core::KeyProvider::GroupPrivKeyResolver& groupPrivKeyResolver = nullptr
    );

    static Group toLibGroup(
        const server::GroupInfo& info,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const std::optional<core::Error>& error,
        int64_t schemaVersion
    );

    // Straight across: a summary carries no encrypted data, no key entries and no history, so there is nothing
    // to decrypt, verify or checkpoint here.
    static GroupSummary toLibGroupSummary(const server::GroupSummary& info);

    // The public view of a served rules object; empty strings when it does not parse (the caller's status code, or
    // for a listing its being unverified, says what it is worth).
    static GroupRules toLibRules(const Poco::Dynamic::Var& policy);

    // Overrides base to parse the group's roster envelope instead of EncryptedModuleDataV5.
    core::ModuleInternalMetaV5 decryptInternalMeta(
        const Poco::Dynamic::Var& data,
        const core::DecryptedEncKey& encKey
    ) override;

private:
    // A plane's key opened, the plane and its key written by somebody on the roster, and the plane's author holding
    // the plane's rule under the served rules. With `prior`, an entry identical to `readBefore` is judged by it.
    static void assertWrittenByMember(
        bool publicPlane,
        const server::GroupInfo& groupInfo,
        const server::GroupMetaEntry& entry,
        const server::GroupMetaEntry* readBefore,
        const core::DecryptedEncKeyV2& key,
        const std::optional<PriorRole>& prior
    );

    // One preimage builder for both metadata planes, so the canonical form cannot drift between them. `domain`
    // names the plane in both the subkey label and the payload.
    static std::string metaPlaneTag(
        core::CryptoSuite suite,
        const char* domain,
        const std::string& key,
        int64_t keyVersion,
        int64_t metaVersion
    );

    // Both metadata planes at once, each DIO verified once. Only the private plane needs a key; the public plane's
    // key is what attests it. Returns the lib object plus both planes, for the attestation and the randomId sweep.
    std::tuple<Group, DecryptedGroupPublicMetaV5, DecryptedGroupPrivateMetaV5> decryptMetaPlanes(
        const server::GroupInfo& groupInfo,
        const core::DecryptedEncKey& privateMetaKey
    );
    DecryptedGroupPublicMetaV5 openPublicPlane(const server::GroupInfo& groupInfo);
    DecryptedGroupPrivateMetaV5 openPrivatePlane(const server::GroupInfo& groupInfo, const std::string& key);

    // Both planes' attestation, on the meta block the plane's verified DIO covered (absent when it did not verify).
    void assertMetaIsAttested(
        bool publicPlane,
        const server::GroupInfo& groupInfo,
        const core::DecryptedEncKeyV2& key,
        const std::optional<PriorRole>& prior,
        const std::optional<dynamic::MetaBlock>& meta
    );

    // Throws GroupHistoryForkException when a counter is below its pin. Call with `_pinMutex` held.
    void assertNotBelowPins(const server::GroupInfo& groupInfo);

    GroupDataEncryptorV5 _groupEncryptor;
    // Monotone pins per group: roster, publicMeta and privateMeta version. A tag stays valid forever, so only a pin
    // refuses a genuinely tagged rollback. The counters move independently, so each is compared on its own.
    using VersionPin = std::array<std::int64_t, 3>;
    std::mutex _pinMutex;
    std::map<std::string, VersionPin> _versionPins;
    std::function<void(bool)> _onPinsMoved;
};

} // namespace group
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_GROUP_ENCRYPTORS_GROUP_GROUPDATASCHEMAMAPPER_HPP_
