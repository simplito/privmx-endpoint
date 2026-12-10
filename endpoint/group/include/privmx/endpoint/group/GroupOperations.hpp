/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_GROUP_GROUPOPERATIONS_HPP_
#define _PRIVMXLIB_ENDPOINT_GROUP_GROUPOPERATIONS_HPP_

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <privmx/crypto/ecc/PrivateKey.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/KeyProvider.hpp>

#include "privmx/endpoint/group/CommitEngine.hpp"
#include "privmx/endpoint/group/DeferredWork.hpp"
#include "privmx/endpoint/group/GroupApiHooks.hpp"
#include "privmx/endpoint/group/GroupKeys.hpp"
#include "privmx/endpoint/group/GroupMetadata.hpp"
#include "privmx/endpoint/group/GroupSession.hpp"
#include "privmx/endpoint/group/ServerApi.hpp"
#include "privmx/endpoint/group/VerifiedGroup.hpp"
#include "privmx/endpoint/group/encryptors/group/GroupDataSchemaMapper.hpp"
#include "privmx/endpoint/group/keytree/TreeKeyCache.hpp"
#include "privmx/endpoint/group/keytree/TreeKeys.hpp"
#include "privmx/endpoint/group/keytree/TreeVerifier.hpp"

namespace privmx {
namespace endpoint {
namespace group {

// The tree operations of one GroupApiImpl. Each app operation is one attempt (`commitWithRetry` re-runs it from a fresh
// read): read and settle (CommitEngine), plan on the verified read (in the order its checks refuse; an unseated read is
// refused where the climb would be), then chain, sign and submit. References into the GroupApiImpl, for its lifetime;
// the closures an operation hands the engine capture copies and the units they use.
class GroupOperations {
public:
    GroupOperations(
        const GroupDeps& deps,
        GroupDataSchemaMapper& mapper,
        const std::shared_ptr<core::KeyProvider>& keyProvider,
        const core::KeyProvider::GroupPrivKeyResolver& groupPrivKeyResolver,
        const GroupKeys& keys,
        DeferredWork& deferred,
        const GroupMetadata& metadata,
        const CommitEngine& engine
    )
        : deps(deps), mapper(mapper), keyProvider(keyProvider), groupPrivKeyResolver(groupPrivKeyResolver), keys(keys),
          deferred(deferred), metadata(metadata), engine(engine) {}

    // The whole create: the group has no chain to settle or retry against yet. Returns the new group's id.
    std::string create(
        const std::string& contextId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const GroupRulesUpdate& rules,
        // The name the group is created under instead of a random one: its id follows from it (TreeCommits::groupId).
        const std::optional<std::string>& resourceId = std::nullopt,
        const std::optional<std::string>& visibleTo = std::nullopt
    ) const;

    void add(const std::string& groupId, const std::vector<GroupMemberToAdd>& newMembers) const;
    // Returns whether the removal abandoned history (the caller held no current grant key); nullopt when an earlier
    // attempt of the same removal turned out to have landed. `reseat`: the subjects stay seated and on the roster.
    std::optional<bool> remove(
        const std::string& groupId,
        const std::vector<std::string>& userIds,
        PriorRole& prior,
        bool reseat = false
    ) const;
    // Moves members between the two lists: the bridge's state, not a commit (`context/groupSetRoles`). `carry` is set
    // when a metadata plane's author loses that plane's rule with its role.
    void setRoles(
        const std::string& groupId,
        const std::vector<GroupRoleChange>& changes,
        std::optional<PendingCarry>& carry
    ) const;
    // `prior` is what the attempt read, for `carryMetadataForward`. False when an earlier attempt of a rotation turned
    // out to have landed (`settle` ran its metadata refresh then).
    bool rotate(const std::string& groupId, PriorRole& prior) const;
    // A self-update; with `previousKey`, the leaf renewal: a climb with the previous key over a call-local cache,
    // signed with the session's (new) key. False when there was nothing to commit.
    bool selfUpdate(
        const std::string& groupId,
        const privmx::crypto::PrivateKey* previousKey,
        const std::string& op,
        bool mayCompleteOther
    ) const;
    // The served rules with `update`'s set fields replaced, sent as the bridge's state, not a commit
    // (`context/groupUpdatePolicy`). `carry` is set when the change narrows a plane's rule under that plane's author.
    void updateRules(
        const std::string& groupId,
        const GroupRulesUpdate& update,
        std::optional<PendingCarry>& carry
    ) const;

    // `update`'s set fields over `base` (nullptr: the defaults, "managers" for every rule): what a creator sends,
    // and what a rules change is judged by.
    static Poco::Dynamic::Var rulesObject(const GroupRulesUpdate& update, const keytree::GroupRules* base);
    static std::vector<const std::optional<std::string>*> fieldsOf(const GroupRulesUpdate& update);

    // Refuses (GroupUnauthorizedSignerException) when the caller, on `group`'s served roles and rules, does not hold
    // `rule`: the Bridge enforces it too, this only refuses before anything is sent.
    static void assertRule(
        const server::GroupInfo& group,
        std::string keytree::GroupRules::* rule,
        const char* ruleName,
        const std::string& what
    );
    // `changeVisibility` on a verified read of `groupId`. Throws InvalidParamsException for a non-member.
    void assertMayChangeVisibility(const std::string& groupId) const;

    // `group` comes from a verified read at plan scope. `removing`: a climb that fails on the served edges is logged
    // and the state returned anyway. `climbKey`: climb with it instead of the session's key.
    keytree::TreeGroupState climbForPlanning(
        const VerifiedGroup& group,
        const std::shared_ptr<keytree::TreeKeyCache>& cache,
        const std::vector<std::string>* removing = nullptr,
        const privmx::crypto::PrivateKey* climbKey = nullptr
    ) const;
    // Whether one of the previous identity keys (ConnectionImpl::previousIdentities) climbs `state` to its grant
    // key. Climbs on a scratch cache, so nothing derived from a previous key reaches a reader.
    bool climbsWithPreviousIdentity(const keytree::TreeGroupState& state, const std::string& memberId) const;

    // The new epoch's rungs, each checked to open with `newGrantKey` to the key the chain (never the cache) names for
    // its target before anything is submitted. On failure GroupDataIntegrityException is thrown.
    std::vector<keytree::ArchiveRung> buildRotationRungs(
        const VerifiedGroup& group,
        std::uint32_t newEpoch,
        const privmx::crypto::PrivateKey& newGrantKey,
        const std::optional<privmx::crypto::PrivateKey>& previousEpochKey,
        const std::string& author,
        keytree::TreeKeyCache& cache
    ) const;

    // The `UnresolvedCommit::landed` of a commit that opened `statement.keyVersion`: pins it before anything reads the
    // group again and keeps the new grant key. `roster` is the one the statement signed.
    std::function<void()> landedEpoch(
        const std::string& contextId,
        const keytree::CommitStatement& statement,
        const RosterAfterChange& roster,
        const privmx::crypto::PrivateKey& grantKey
    ) const;

    // The long-term keys a commit wraps to: the caller's own from its key, newcomers' from the arguments (left out
    // here), everybody else's from the Context user list.
    std::map<std::string, std::string> commitRecipientKeys(
        const server::GroupInfo& group,
        const std::vector<std::string>& recipients,
        const std::string& ownUserId,
        const std::set<std::string>& newcomers = {}
    ) const;

private:
    // A rotation's floor off an archive read after the group's. Past the group's epoch, an era cut and rotation came
    // in between: planned again on a fresh read. Throws StalePlan.
    static std::uint32_t rotationFloorOf(
        const server::GroupInfo& group,
        const server::GroupGetKeyArchiveResult& archive
    );

    // The rules the caller asks for: an unknown value is the caller's error.
    static keytree::GroupRules requestedRules(const Poco::Dynamic::Var& policy);

    // The planes of `group` whose author loses the plane's rule under `rules`: nullopt when none. Throws
    // InvalidParamsException when the caller (`self`) would lose the rule of a plane it has to carry.
    static std::optional<PendingCarry> narrowing(
        const server::GroupInfo& group,
        const Group& mapped,
        const keytree::GroupRules& rules,
        const std::vector<std::string>& managers,
        const PriorRole& prior,
        const std::string& self
    );

    // `send` with `carry` registered in the session first, dropped again on the Bridge's refusal.
    void sendWithCarry(
        const std::string& groupId,
        const std::optional<PendingCarry>& carry,
        const std::function<void()>& send
    ) const;

    // An unseated read is refused here, at the point of the plan where the climb would be: a group without a key
    // tree, one with a tree this client does not support, or a caller without a seat.
    static const VerifiedGroup& requireVerified(const GroupRead& read);

    // One leaf per user id, sorted by it; a manager listed as a user too gets one leaf, not two. Throws
    // InvalidParamsException when one id is listed with two different keys.
    static std::vector<keytree::TreeMember> toTreeMembers(
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers
    );

    // The keytree module reports impossible requests as `std::invalid_argument`. Letting one escape the SDK boundary
    // would `std::terminate` a caller catching core::Exception.
    template<typename TPlan>
    static TPlan planOrThrow(const std::function<TPlan()>& build) {
        try {
            return build();
        } catch (const std::invalid_argument& e) {
            throw core::EncryptionKeyValidationException(
                std::string("key tree operation is not possible: ") + e.what()
            );
        }
    }

    const GroupDeps& deps;
    GroupDataSchemaMapper& mapper;
    const std::shared_ptr<core::KeyProvider>& keyProvider;
    // Resolves the group's grant keys for the key provider (the roster and metadata keys).
    const core::KeyProvider::GroupPrivKeyResolver& groupPrivKeyResolver;
    const GroupKeys& keys;
    DeferredWork& deferred;
    const GroupMetadata& metadata;
    const CommitEngine& engine;
};

} // namespace group
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_GROUP_GROUPOPERATIONS_HPP_
