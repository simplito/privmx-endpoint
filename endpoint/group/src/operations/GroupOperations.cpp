/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include "privmx/endpoint/group/GroupOperations.hpp"

#include <algorithm>

#include <privmx/endpoint/core/ConnectionImpl.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/EndpointUtils.hpp>
#include <privmx/endpoint/core/Factory.hpp>
#include <privmx/utils/Utils.hpp>

#include "privmx/endpoint/group/Constants.hpp"
#include "privmx/endpoint/group/GroupException.hpp"
#include "privmx/endpoint/group/keytree/GroupKeyResolver.hpp"
#include "privmx/endpoint/group/keytree/LadderKeys.hpp"
#include "privmx/endpoint/group/keytree/LadderMath.hpp"
#include "privmx/endpoint/group/keytree/TreeCommits.hpp"
#include "privmx/endpoint/group/keytree/TreeMath.hpp"
#include "privmx/endpoint/group/keytree/TreeWire.hpp"
#include "privmx/utils/Logger.hpp"

using namespace privmx::endpoint;
using namespace group;

std::uint32_t GroupOperations::rotationFloorOf(
    const server::GroupInfo& group,
    const server::GroupGetKeyArchiveResult& archive
) {
    const std::uint32_t floor = keytree::GroupKeyResolver::ladderFloor(
        archive.eraFloor, keytree::GroupKeyResolver::newestEpoch(group, archive)
    );
    if (floor > group.keyVersion) {
        throw privmx::endpoint::group::StalePlan{};
    }
    return floor;
}

keytree::GroupRules GroupOperations::requestedRules(const Poco::Dynamic::Var& policy) {
    try {
        return keytree::TreeCommits::parseRules(policy);
    } catch (const std::invalid_argument& e) { throw core::InvalidParamsException(e.what()); }
}

// The update's fields in `TreeCommits::ruleFields` order.
std::vector<const std::optional<std::string>*> GroupOperations::fieldsOf(const GroupRulesUpdate& update) {
    return {&update.addMembers,  &update.removeMembers,    &update.replaceMemberKeys, &update.changeRoles,
            &update.changeRules, &update.changeVisibility, &update.editPublicMeta,    &update.editPrivateMeta};
}

Poco::Dynamic::Var GroupOperations::rulesObject(const GroupRulesUpdate& update, const keytree::GroupRules* base) {
    Poco::JSON::Object::Ptr object = new Poco::JSON::Object();
    const auto fields = fieldsOf(update);
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const std::string& name = keytree::TreeCommits::ruleFields().at(i);
        object->set(
            name,
            fields[i]->has_value() ? fields[i]->value() :
                base               ? keytree::TreeCommits::ruleOf(*base, name) :
                                     std::string("managers")
        );
    }
    return object;
}

void GroupOperations::assertRule(
    const server::GroupInfo& group,
    std::string keytree::GroupRules::* rule,
    const char* ruleName,
    const std::string& what
) {
    const std::optional<std::string> self = keytree::GroupKeyResolver::ownUserId(group);
    const bool manager = self.has_value() &&
        std::find(group.managers.begin(), group.managers.end(), self.value()) != group.managers.end();
    if (!self.has_value() ||
        !keytree::TreeCommits::allows(GroupDataSchemaMapper::rulesOf(group).*rule, true, manager)) {
        throw GroupUnauthorizedSignerException(what + " needs the " + ruleName + " rule");
    }
}

void GroupOperations::assertMayChangeVisibility(const std::string& groupId) const {
    GroupRead read = deps.facade.read(VerifiedGroup::pathRead(groupId), keytree::TreeVerifier::Scope::Path, false);
    if (!read.verified.has_value()) {
        throw core::InvalidParamsException("only a member of a group can change its visibility");
    }
    assertRule(
        read.verified.value(), &keytree::GroupRules::changeVisibility, "changeVisibility", "a visibility change"
    );
}

std::optional<PendingCarry> GroupOperations::narrowing(
    const server::GroupInfo& group,
    const Group& mapped,
    const keytree::GroupRules& rules,
    const std::vector<std::string>& managers,
    const PriorRole& prior,
    const std::string& self
) {
    if (mapped.error.has_value()) {
        return std::nullopt; // nothing attested to carry
    }
    const auto keeps = [&](const std::string& userId, bool publicPlane) {
        const bool manager = std::find(managers.begin(), managers.end(), userId) != managers.end();
        return keytree::TreeCommits::allows(GroupDataSchemaMapper::editRule(rules, publicPlane), true, manager);
    };
    PendingCarry carry{
        .publicPlane = !keeps(group.publicMeta.author, true),
        .privatePlane = !keeps(group.privateMeta.author, false),
        .prior = prior
    };
    if (!carry.publicPlane && !carry.privatePlane) {
        return std::nullopt;
    }
    if ((carry.publicPlane && !keeps(self, true)) || (carry.privatePlane && !keeps(self, false))) {
        throw GroupChangeNeedsAnotherManagerException(
            "this change would strand metadata whose author loses the rule to write it, and the caller loses that, "
            "so nobody would carry the metadata forward: a member that keeps the rule, a manager under "
            "the default rules, has to make the change"
        );
    }
    return carry;
}

const VerifiedGroup& GroupOperations::requireVerified(const GroupRead& read) {
    if (read.verified.has_value()) {
        return read.verified.value();
    }
    if (!keytree::GroupKeyResolver::hasTree(read.unseated)) {
        throw core::EncryptionKeyValidationException("this group is not backed by a key tree");
    }
    if (!keytree::GroupKeyResolver::hasSupportedTree(read.unseated)) {
        keytree::ResolveResult asResolve;
        asResolve.failure = keytree::ResolveFailure::UnsupportedTreeVersion;
        throw core::EncryptionKeyValidationException(GroupKeys::describeResolveFailure(asResolve));
    }
    throw core::EncryptionKeyValidationException("caller holds no leaf in this group's key tree");
}

std::vector<keytree::TreeMember> GroupOperations::toTreeMembers(
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers
) {
    std::vector<keytree::TreeMember> members;
    std::map<std::string, std::string> seen; // user id -> the key that took their leaf

    std::vector<core::UserWithPubKey> all;
    all.insert(all.end(), users.begin(), users.end());
    all.insert(all.end(), managers.begin(), managers.end());
    std::sort(all.begin(), all.end(), [](const core::UserWithPubKey& a, const core::UserWithPubKey& b) {
        return a.userId < b.userId;
    });
    for (const core::UserWithPubKey& user : all) {
        const auto inserted = seen.emplace(user.userId, user.pubKey);
        if (!inserted.second) {
            if (inserted.first->second != user.pubKey) {
                throw core::InvalidParamsException(
                    "user '" + user.userId + "' is listed with two different public keys"
                );
            }
            continue; // a manager listed as a user too gets one leaf, not two
        }
        members.push_back(keytree::TreeMember{user.userId, core::PublicKey::fromBase58DER(user.pubKey)});
    }
    return members;
}

std::map<std::string, std::string> GroupOperations::commitRecipientKeys(
    const server::GroupInfo& group,
    const std::vector<std::string>& recipients,
    const std::string& ownUserId,
    const std::set<std::string>& newcomers
) const {
    std::vector<std::string> toResolve;
    for (const std::string& userId : recipients) {
        if (userId != ownUserId && newcomers.count(userId) == 0) {
            toResolve.push_back(userId);
        }
    }
    std::map<std::string, std::string> recipientKeys = deps.facade.resolveMemberKeys(group.contextId, toResolve);
    recipientKeys[ownUserId] = deps.userPrivKey.getPublicKey().toBase58DER();
    return recipientKeys;
}

bool GroupOperations::climbsWithPreviousIdentity(
    const keytree::TreeGroupState& state,
    const std::string& memberId
) const {
    const std::vector<core::PrivateKey> previous = deps.connection.getImpl()->previousIdentities();
    return std::any_of(previous.begin(), previous.end(), [&](const core::PrivateKey& key) {
        keytree::TreeKeyCache scratch;
        return keytree::TreeKeys(scratch).climbToGrantKey(state, memberId, key, false).failure ==
            keytree::ClimbFailure::None;
    });
}

keytree::TreeGroupState GroupOperations::climbForPlanning(
    const VerifiedGroup& group,
    const std::shared_ptr<keytree::TreeKeyCache>& cache,
    const std::vector<std::string>* removing,
    const core::PrivateKey* climbKey
) const {
    // A verified read holds the caller's seat in a tree this client supports.
    const auto identity = keytree::GroupKeyResolver::ownUserId(group);
    const keytree::TreeGroupState state = keytree::GroupKeyResolver::toTreeState(group);
    keytree::TreeKeys tree(*cache);
    // Walk even when the grant key is already cached: a plan needs the node keys along the path, and the cache
    // would otherwise satisfy the request without ever recovering them.
    const keytree::ClimbResult climb = tree.climbToGrantKey(
        state, identity.value(), climbKey != nullptr ? *climbKey : deps.userPrivKey, false
    );
    if (climb.failure != keytree::ClimbFailure::None || !climb.grantKey.has_value()) {
        keytree::ResolveResult asResolve;
        asResolve.failure = keytree::ResolveFailure::ClimbFailed;
        asResolve.climb = climb.failure;
        if (climb.failure == keytree::ClimbFailure::Tampered ||
            climb.failure == keytree::ClimbFailure::DecryptFailed ||
            climb.failure == keytree::ClimbFailure::LeafDidNotOpen) {
            asResolve.blame = keytree::GroupKeyResolver::tamperedBy(group, climb.tamperedNode);
        }
        if (climbKey != nullptr && climb.failure == keytree::ClimbFailure::LeafDidNotOpen) {
            // A renewal: the previous key does not open the leaf either, so renewLeaf cannot help here.
            throw core::EncryptionKeyValidationException(
                "Group key unavailable: the edge to your own leaf opens neither with your current key nor with the "
                "previous one; ask a manager to remove and re-add you, or remove the member that wrote it" +
                GroupKeys::blameSuffix(asResolve.blame)
            );
        }
        // Garbled wraps must not let whoever garbled them block their own removal: the state is verified, and a
        // removal wraps only fresh keys to public ones, so it plans without the climb. One exception: renewLeaf.
        if (removing != nullptr && climb.failure != keytree::ClimbFailure::NotAMember) {
            const auto cachedGrantKey = cache->getGrantKey(keytree::GroupKeyResolver::epochOf(group->keyVersion));
            const bool historyStillReachable = cachedGrantKey.has_value() &&
                cachedGrantKey->getPublicKey().toBase58DER() == keytree::TreeVerifier::canonicalKey(group->groupPubKey);
            const bool ownKeyChange = climb.failure == keytree::ClimbFailure::LeafDidNotOpen &&
                !historyStillReachable &&
                climbsWithPreviousIdentity(state, identity.value());
            if (!ownKeyChange) {
                LOG_WARN(
                    "[climbForPlanning] planning without the climb: ", GroupKeys::describeResolveFailure(asResolve)
                )
                return state;
            }
        }
        throw core::EncryptionKeyValidationException(GroupKeys::describeResolveFailure(asResolve));
    }
    if (climbKey == nullptr) {
        deferred.scheduleSelfUpdateIfNeeded(group->id, group);
    }
    return state;
}

std::string GroupOperations::create(
    const std::string& contextId,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const core::Buffer& publicMeta,
    const core::Buffer& privateMeta,
    const GroupRulesUpdate& rulesUpdate,
    const std::optional<std::string>& resourceId,
    const std::optional<std::string>& visibleTo
) const {
    // The creator commits from a seat of its own, like any committer. Checked by
    // key first, which needs no request; the id the seat is planned under is checked again once it is known.
    const std::vector<keytree::TreeMember> members = toTreeMembers(users, managers);
    const core::PublicKey ownKey = deps.userPrivKey.getPublicKey();
    if (std::none_of(members.begin(), members.end(), [&](const keytree::TreeMember& m) {
            return m.publicKey == ownKey;
        })) {
        throw core::InvalidParamsException("the creator of a group must be one of its users or managers");
    }
    // The algorithm a group is made of is settled here and never again — refused before the first request,
    // because a group that cannot wrap to one of its own members is not worth creating on the bridge first.
    for (const keytree::TreeMember& member : members) {
        keytree::TreeKeys::assertCanReceiveGroupKeys(member.publicKey, deps.userPrivKey, member.userId);
    }

    // Empty rosters: the metadata key is wrapped once to the group's own grant key, and members open it by climbing.
    // A group's `policy` field holds its rules, not a container policy, so there is nothing here that could
    // name a crypto suite: the metadata key is minted under this build's default. Every later read takes the
    // suite from the key's own frame, so the group keeps the format it was created with.
    auto ctx = deps.facade.prepareCreate(contextId, std::nullopt);
    if (resourceId.has_value()) {
        // Before anything is signed: the first statement, the DIOs and the roster entry all name the group by it.
        ctx.resourceId = resourceId.value();
        ctx.dio.resourceId = resourceId.value();
    }
    const std::string creatorId = ctx.dio.creatorUserId;
    if (std::none_of(members.begin(), members.end(), [&](const keytree::TreeMember& m) {
            return m.userId == creatorId && m.publicKey == ownKey;
        })) {
        throw core::InvalidParamsException("the creator of a group must be one of its users or managers");
    }
    // Each seat is filled to the key given for it, and those keys are as good as the listing they came from.
    deps.facade.assertUserKeysVerified(contextId, core::EndpointUtils::uniqueListUserWithPubKey(users, managers));
    keytree::TreeKeyCache scratch; // the group has no id yet
    keytree::TreeKeys builder(scratch);
    const keytree::CommitPlan plan = planOrThrow<keytree::CommitPlan>([&] {
        return builder.planCreate(members, creatorId, deps.userPrivKey);
    });
    const std::string groupPubKeyStr = plan.grantKey.getPublicKey().toBase58DER();

    // All three planes start at 1 under the same epoch-1 content key, with `internalMeta` on the roster only.
    // The three DIOs must not share a `randomId`, or a replay check sees them as one entry served three times.
    const core::ModuleInternalMetaV5 internalMeta{
        .secret = ctx.secret, .resourceId = ctx.resourceId, .randomId = ctx.dio.randomId
    };
    core::DataIntegrityObject publicMetaDio = ctx.dio;
    publicMetaDio.randomId = core::EndpointUtils::generateDIORandomId();
    core::DataIntegrityObject privateMetaDio = ctx.dio;
    privateMetaDio.randomId = core::EndpointUtils::generateDIORandomId();
    GroupRosterToEncryptV5 rosterToEncrypt{
        .internalMeta = internalMeta,
        .dio = ctx.dio,
        .membership = GroupDataSchemaMapper::buildMembershipBlock(ctx.key, groupPubKeyStr, 1, 1, users, managers)
    };
    GroupPublicMetaToEncryptV5 publicMetaToEncrypt{
        .publicMeta = publicMeta,
        .dio = publicMetaDio,
        .meta = dynamic::MetaBlock{
            .metaTag = GroupDataSchemaMapper::publicMetaTag(ctx.key.suite, ctx.key.key, 1, 1),
            .keyId = ctx.key.id,
            .keyVersion = 1,
            .metaVersion = 1
        },
        .suite = ctx.key.suite
    };
    GroupPrivateMetaToEncryptV5 privateMetaToEncrypt{
        .privateMeta = privateMeta,
        .dio = privateMetaDio,
        .meta = dynamic::MetaBlock{
            .metaTag = GroupDataSchemaMapper::privateMetaTag(ctx.key.suite, ctx.key.key, 1, 1),
            .keyId = ctx.key.id,
            .keyVersion = 1,
            .metaVersion = 1
        }
    };

    server::GroupCreateModel model;
    model.resourceId = ctx.resourceId;
    model.contextId = contextId;
    model.keyId = ctx.key.id;
    model.data = mapper.encryptRoster(rosterToEncrypt, ctx.key);
    model.publicMeta = mapper.encryptPublicMeta(publicMetaToEncrypt);
    model.privateMeta = mapper.encryptPrivateMeta(privateMetaToEncrypt, ctx.key);
    model.users = core::EndpointUtils::usersWithPubKeyToIds(users);
    model.managers = core::EndpointUtils::usersWithPubKeyToIds(managers);
    model.groupPubKey = groupPubKeyStr;
    model.visibleTo = visibleTo;
    model.type = GROUP_TYPE_FILTER_FLAG;
    const auto selfAddressed = deps.facade.buildGroupKeyEntries(
        {core::GroupGrantWithKey{
            .groupId = std::string(),
            .role = "manager",
            .groupPubKey = groupPubKeyStr,
            .groupEpoch = 1,
        }},
        ctx.key, ctx.dio, contextId, ctx.resourceId, ctx.secret
    );
    model.groupKeys = server::GroupKeyEntrySetForNewGroup{
        .keyId = selfAddressed.at(0).keyId, .groupEpoch = 1, .data = selfAddressed.at(0).data
    };
    model.tree = keytree::TreeWire::toCreateTree(plan);
    // The rules are the bridge's, sent beside the statement and not signed.
    const Poco::Dynamic::Var policy = rulesObject(rulesUpdate, nullptr);
    const keytree::GroupRules rules = requestedRules(policy);
    model.policy = policy;
    // Commit B: a creator who could not write its own metadata would leave every member's read of the new group
    // refused. Refused before anything is signed.
    const std::vector<std::string> managerIds = core::EndpointUtils::usersWithPubKeyToIds(managers);
    const bool creatorManages = std::find(managerIds.begin(), managerIds.end(), creatorId) != managerIds.end();
    if (!keytree::TreeCommits::allows(rules.editPublicMeta, true, creatorManages) ||
        !keytree::TreeCommits::allows(rules.editPrivateMeta, true, creatorManages)) {
        throw core::InvalidParamsException(
            "the creator must hold editPublicMeta and editPrivateMeta under the group's rules to write its metadata"
        );
    }
    // The group has no id until the bridge stores it, so the first statement names the resourceId instead.
    std::vector<std::string> memberIds;
    for (const keytree::TreeMember& member : members) {
        memberIds.push_back(member.userId);
    }
    keytree::CommitStatement statement = keytree::TreeCommits::statementFor(
        plan, keytree::CommitOp::Create, ctx.resourceId, CommitEngine::commitDate(), 1, groupPubKeyStr, 1, memberIds,
        creatorId, {}, {} // the genesis members are bound by rosterHash; the bridge serves them beside the chain
    );
    keytree::TreeCommits::sign(statement, deps.userPrivKey);
    model.commit = keytree::TreeCommits::toWire(statement);

    auto result = deps.serverApi.groupCreate(model);
    // The bridge derives the id from the signed resourceId; any other id is not the group this statement created.
    if (result.groupId != keytree::TreeCommits::deriveGroupId(contextId, ctx.resourceId)) {
        throw GroupDataIntegrityException("the new group's id does not follow from its resourceId");
    }
    deps.treeVerifier.pinCommitted(result.groupId, contextId, statement, memberIds);
    deps.facade.savePins(); // an own commit is in the store before the call returns
    const auto cache = deps.sessions.getOrCreate(result.groupId)->treeKeys();
    cache->putGrantKey(1, plan.grantKey);
    return result.groupId;
}

void GroupOperations::add(const std::string& groupId, const std::vector<GroupMemberToAdd>& newMembers) const {
    // What the caller asked for, as `settle` tells one op from another: each newcomer's id, role and key, by id.
    std::vector<const GroupMemberToAdd*> byId;
    for (const GroupMemberToAdd& newMember : newMembers) {
        byId.push_back(&newMember);
    }
    std::stable_sort(byId.begin(), byId.end(), [](const GroupMemberToAdd* a, const GroupMemberToAdd* b) {
        return a->user.userId < b->user.userId;
    });
    std::vector<std::string> opParts;
    for (const GroupMemberToAdd* newMember : byId) {
        opParts.insert(opParts.end(), {newMember->user.userId, newMember->role, newMember->user.pubKey});
    }
    const std::string op = keytree::TreeCommits::opKey("add", opParts);
    // One read, not two: the bridge holds the roster, so it allocates the seats and serves every node record the
    // plan resolves through in the same answer.
    const std::optional<GroupRead> settled = engine.readForCommit(
        VerifiedGroup::planRead(groupId, std::nullopt, static_cast<std::int64_t>(newMembers.size())),
        keytree::TreeVerifier::Scope::Plan, op
    );
    if (!settled.has_value()) {
        return;
    }
    const GroupRead& read = settled.value();
    const server::GroupInfo& currentGroup = read.group();
    const auto resourceId = currentGroup.resourceId.value_or(core::EndpointUtils::generateId());
    const int64_t currentEpoch = currentGroup.keyVersion;
    // The bridge pins this in its compare-and-swap, so the entry lands here or the call is refused — which is
    // what lets the tag below commit to it.
    const int64_t newRosterVersion = currentGroup.rosterVersion + 1;

    // The roster this call signs has to be the one the head attests to, not one the caller restated or the bridge
    // asserted. Roster plane only — seating a member is not a metadata edit, so it does not open that entry.
    const auto [attestedUsers, attestedManagers] = mapper.validateAndGetAttestedRoster(
        currentGroup, keyProvider, groupPrivKeyResolver
    );
    keytree::TreeVerifier::assertSeatsMatchRoster(currentGroup, attestedUsers, attestedManagers);
    // And never anybody already on it: an addition cannot promote a member, and a seat cannot be planned twice.
    for (const GroupMemberToAdd& newMember : newMembers) {
        for (const auto* list : {&attestedUsers, &attestedManagers}) {
            if (std::find(list->begin(), list->end(), newMember.user.userId) != list->end()) {
                throw core::InvalidParamsException("user '" + newMember.user.userId + "' is already a member");
            }
        }
    }

    const auto& allocated = currentGroup.nextFreeSeats;
    if (!allocated.has_value() || allocated.value().size() != newMembers.size()) {
        throw core::Exception("bridge did not allocate a seat for every newcomer");
    }

    const auto cache = deps.sessions.getOrCreate(groupId)->treeKeys();
    const VerifiedGroup& verified = requireVerified(read);
    const keytree::TreeGroupState state = climbForPlanning(verified, cache);
    // The bridge's seat numbers index the plan's arrays: each must be a free seat of the tree the newcomers grow (H2).
    const auto seatLimit = static_cast<std::int64_t>(state.numLeaves) + static_cast<std::int64_t>(newMembers.size());
    std::vector<std::uint32_t> positions;
    for (const std::int64_t seat : allocated.value()) {
        if (seat < 0 ||
            seat >= seatLimit ||
            (seat < static_cast<std::int64_t>(state.numLeaves) && state.leafAssignment.at(seat).has_value())) {
            throw GroupDataIntegrityException("the bridge allocated a seat that is taken or out of range");
        }
        positions.push_back(static_cast<std::uint32_t>(seat));
    }
    const std::string adderId = keytree::GroupKeyResolver::ownUserId(currentGroup).value();

    // The roster after the change, derived rather than restated. Bare ids: nothing here wraps a key to them,
    // so the public keys the caller used to supply were never read.
    RosterAfterChange roster = RosterAfterChange::bare(attestedUsers, attestedManagers);
    server::GroupAddMembersModel model;
    std::vector<core::UserWithPubKey> newcomerKeys;
    std::vector<keytree::TreeMember> treeNewcomers;
    std::vector<std::string> newcomerIds;
    for (const GroupMemberToAdd& newMember : newMembers) {
        const std::string& id = newMember.user.userId;
        const bool manager = newMember.role == "manager";
        newcomerKeys.push_back(newMember.user);
        treeNewcomers.push_back(
            keytree::TreeMember{id, core::PublicKey::fromBase58DER(newMember.user.pubKey)}
        );
        // A newcomer of another algorithm cannot be given the group's keys at all, so the refusal belongs
        // here, where the key is first parsed, and not at the wrap half a plan later.
        keytree::TreeKeys::assertCanReceiveGroupKeys(treeNewcomers.back().publicKey, deps.userPrivKey, id);
        newcomerIds.push_back(id);
        (manager ? roster.managers : roster.users)
            .push_back(core::UserWithPubKey{.userId = id, .pubKey = std::string()});
        model.members.push_back(server::GroupAddMemberEntry{.userId = id, .role = newMember.role});
    }
    // The newcomers' paths are filled to these keys, as the caller's word for them; existing members' keys go through
    // the same check in `commitRecipientKeys`.
    deps.facade.assertUserKeysVerified(currentGroup.contextId, newcomerKeys);
    keytree::TreeKeys tree(*cache);
    // Only the members the minted nodes wrap to, which the buckets keep to a handful per node.
    tree.setMemberKeyStrings(commitRecipientKeys(
        currentGroup, planOrThrow<std::vector<std::string>>([&] {
            return keytree::TreeKeys::recipients(
                state, keytree::TreeKeys::shapeAddition(state, newcomerIds, positions, adderId)
            );
        }),
        adderId, std::set<std::string>(newcomerIds.begin(), newcomerIds.end())
    ));
    const keytree::CommitPlan plan = planOrThrow<keytree::CommitPlan>([&] {
        return tree.planAddition(state, treeNewcomers, positions, adderId, deps.userPrivKey);
    });

    // No new epoch
    auto ctx = deps.facade.prepareUpdate(currentGroup, resourceId, roster, false);
    // Roster only. The metadata entry is not read, not re-encrypted and not re-signed — that is the separation
    // that stops a concurrent metadata write from stranding this write at a version it never committed to.
    GroupRosterToEncryptV5 rosterToEncrypt{
        .internalMeta = core::
            ModuleInternalMetaV5{.secret = ctx.secret, .resourceId = resourceId, .randomId = ctx.dio.randomId},
        .dio = ctx.dio,
        .membership = GroupDataSchemaMapper::buildMembershipBlock(
            ctx.key, currentGroup.groupPubKey, currentEpoch, newRosterVersion, roster.users, roster.managers
        )
    };

    model.id = groupId;
    model.keyId = ctx.key.id;
    model.data = mapper.encryptRoster(rosterToEncrypt, ctx.key);
    model.transition = keytree::TreeWire::toAdditionTransition(plan, currentEpoch);
    model.expectedKeyVersion = currentEpoch;
    model.expectedRosterVersion = currentGroup.rosterVersion;
    // Who joins is signed; in which role is the bridge's, taken from `model.members`.
    const std::vector<std::string> members = roster.memberIds();
    keytree::CommitStatement statement = keytree::TreeCommits::statementFor(
        plan, keytree::CommitOp::Add, groupId, CommitEngine::commitDate(), static_cast<std::uint64_t>(currentEpoch),
        currentGroup.groupPubKey, static_cast<std::uint64_t>(newRosterVersion), members, adderId, newcomerIds, {}
    );
    engine.chainTo(statement, verified);
    keytree::TreeCommits::sign(statement, deps.userPrivKey);
    model.commit = keytree::TreeCommits::toWire(statement);
    const auto sent = std::make_shared<const server::GroupAddMembersModel>(std::move(model));
    engine.submit(
        groupId, statement,
        UnresolvedCommit{
            .op = op,
            .namesEndState = true,
            .kind = "add",
            .contextId = currentGroup.contextId,
            .newcomers = newcomerKeys,
            .send = [&serverApi = deps.serverApi, sent] { serverApi.groupAddMembers(*sent); },
            .landed =
                [&treeVerifier = deps.treeVerifier, invalidate = deps.facade.invalidateModuleKeys, groupId,
                 contextId = currentGroup.contextId, statement, members] {
                    treeVerifier.pinCommitted(groupId, contextId, statement, members);
                    invalidate(groupId);
                }
        }
    );
}

std::vector<keytree::ArchiveRung> GroupOperations::buildRotationRungs(
    const VerifiedGroup& group,
    std::uint32_t newEpoch,
    const core::PrivateKey& newGrantKey,
    const std::optional<core::PrivateKey>& previousEpochKey,
    const std::string& author,
    keytree::TreeKeyCache& cache
) const {
    keytree::LadderKeys ladder(cache);
    // Never a floor lower than one this session has seen: a bridge under-reporting it gets no rung below it.
    std::uint32_t floor = cache.raiseFloor(
        keytree::GroupKeyResolver::ladderFloor(group->eraFloor.value_or(1), group->keyVersion)
    );
    // What the rungs are checked against before submitting: the chain, never the cache. Without skip targets that is
    // the verified group's own key (the unit rung's target); with them, the openers' keys (`fetchKeyArchive`).
    std::vector<keytree::EpochRegistryEntry> registry{
        {keytree::GroupKeyResolver::epochOf(group->keyVersion),
         core::PublicKey::fromBase58DER(group->groupPubKey)}
    };
    const std::vector<std::uint32_t> targets = keytree::LadderKeys::requiredSkipTargets(newEpoch, floor);
    if (!targets.empty()) {
        // The gather descends from the previous epoch through each target not held yet, nearest first: those
        // canonical paths are all it reads. Only if a rung on them fails is the whole window read, as before.
        std::vector<keytree::RungSpan> path;
        std::uint32_t from = newEpoch - 1;
        for (const std::uint32_t target : targets) {
            if (!cache.getGrantKey(target).has_value()) {
                const auto leg = keytree::LadderMath::canonicalDescent(from, target, floor);
                path.insert(path.end(), leg.begin(), leg.end());
            }
            from = target;
        }
        server::GroupGetKeyArchiveResult archive = keys.fetchKeyArchive(group, path);
        floor = cache.raiseFloor(rotationFloorOf(group, archive));
        registry = keytree::GroupKeyResolver::registryFromArchive(group, archive);
        keytree::RungKeyGathering gathered = ladder.gatherRungKeys(
            newEpoch, keytree::GroupKeyResolver::toDownwardRungs(archive), registry, floor
        );
        if (!gathered.complete) {
            archive = keys.fetchKeyArchive(
                group, static_cast<int64_t>(targets.back()), static_cast<int64_t>(newEpoch - 1)
            );
            floor = cache.raiseFloor(rotationFloorOf(group, archive));
            registry = keytree::GroupKeyResolver::registryFromArchive(group, archive);
            gathered = ladder.gatherRungKeys(
                newEpoch, keytree::GroupKeyResolver::toDownwardRungs(archive), registry, floor
            );
        }
        LOG_DEBUG(
            "ladder gather for epoch ",
            std::to_string(newEpoch) +
                ": " +
                std::to_string(gathered.unwraps) +
                " unwraps for " +
                std::to_string(targets.size()) +
                " skip target(s)"
        )
        if (!gathered.complete) {
            throw IncompleteEpochLadderException();
        }
    }
    if (floor > group->keyVersion) {
        throw StalePlan{}; // a floor seen since by another read of this session: the same race
    }
    const std::vector<keytree::ArchiveRung> rungs = planOrThrow<std::vector<keytree::ArchiveRung>>([&] {
        return ladder.buildRungs(
            newEpoch, newGrantKey.getPublicKey(), previousEpochKey, floor, author, deps.userPrivKey
        );
    });
    // A rung is publishable only at its own epoch, so one sealing a wrong cached key (a client bug) would be a broken
    // rung forever. Nothing is submitted then; the target is forgotten so the next attempt re-gathers it by descent.
    if (const auto bad = keytree::LadderKeys::firstRungNotOpeningToTheChain(rungs, newGrantKey, registry)) {
        cache.forgetGrantKey(bad->target);
        throw GroupDataIntegrityException(
            "a rung of this commit does not open to its target's key: " +
            std::to_string(bad->at) +
            "->" +
            std::to_string(bad->target)
        );
    }
    return rungs;
}

std::optional<bool> GroupOperations::remove(
    const std::string& groupId,
    const std::vector<std::string>& userIds,
    PriorRole& prior,
    bool reseat
) const {
    // Every departing member's path, because one commit covers their union — and one epoch covers the batch, where
    // removing them one at a time would stale every container the group can read once per member.
    std::vector<std::string> leavingIds = userIds;
    std::sort(leavingIds.begin(), leavingIds.end());
    leavingIds.erase(std::unique(leavingIds.begin(), leavingIds.end()), leavingIds.end());
    const std::string op = keytree::TreeCommits::opKey(reseat ? "reseat" : "remove", leavingIds);
    const std::optional<GroupRead> settled = engine.readForCommit(
        VerifiedGroup::planRead(groupId, userIds), keytree::TreeVerifier::Scope::Plan, op
    );
    if (!settled.has_value()) {
        return std::nullopt;
    }
    const GroupRead& read = settled.value();
    const server::GroupInfo& currentGroup = read.group();
    // The verified read's rules and roster judge the planes the removal carries (the removed with the role they had).
    prior = GroupDataSchemaMapper::priorOf(currentGroup);
    // Refused before anything is planned: the remover mints the next epoch's grant key, so a member removing itself
    // would walk out holding the key meant to lock it out. The bridge refuses it too.
    const std::string self = deps.connection.getImpl()->getMyUserId(currentGroup.contextId);
    if (std::find(userIds.begin(), userIds.end(), self) != userIds.end()) {
        throw core::InvalidParamsException("a member cannot remove themselves from a group");
    }
    const int64_t currentEpoch = currentGroup.keyVersion;
    const int64_t newEpoch = currentEpoch + 1;
    const int64_t newRosterVersion = currentGroup.rosterVersion + 1;

    const auto cache = deps.sessions.getOrCreate(groupId)->treeKeys();
    const VerifiedGroup& verified = requireVerified(read);
    const keytree::TreeGroupState state = climbForPlanning(verified, cache, &userIds);
    // Without the current grant key (a broken climb and nothing cached) the removal still goes through, and the
    // epochs before it become unreachable. A malicious bridge could destroy history anyway.
    auto currentGrantKey = cache->getGrantKey(keytree::GroupKeyResolver::epochOf(currentEpoch));
    if (currentGrantKey.has_value() &&
        currentGrantKey->getPublicKey().toBase58DER() !=
            keytree::TreeVerifier::canonicalKey(currentGroup.groupPubKey)) {
        currentGrantKey.reset(); // not the epoch's key: wrapped into the unit rung it would cut history off anyway
    }
    const bool abandonHistory = !currentGrantKey.has_value();
    // Abandoning history needs changeRules and both edit rules beside the removal's own: refused here before
    // signing, or anyone holding removeMembers could wipe history by claiming a lost key.
    if (abandonHistory) {
        const std::string what = "a removal without the group's current key (it abandons the group's history)";
        try {
            assertRule(verified, &keytree::GroupRules::changeRules, "changeRules", what);
            assertRule(verified, &keytree::GroupRules::editPublicMeta, "editPublicMeta", what);
            assertRule(verified, &keytree::GroupRules::editPrivateMeta, "editPrivateMeta", what);
        } catch (const GroupUnauthorizedSignerException& e) {
            throw GroupUnauthorizedSignerException(
                std::string(e.what()) +
                ": this session has lost the group's current key. Recover it with renewLeaf if your identity key "
                "changed, or leave the removal to a member who still holds the key or has changeRules, "
                "editPublicMeta and editPrivateMeta"
            );
        }
    }
    // Roster plane only: a removal must not wait on a metadata entry that may sit at an older epoch. With history
    // abandoned the entry cannot be opened; the served roster, bound to the latest statement, stands in for it.
    const auto [attestedUsers, attestedManagers] = abandonHistory ?
        std::make_pair(currentGroup.users, currentGroup.managers) :
        mapper.validateAndGetAttestedRoster(currentGroup, keyProvider, groupPrivKeyResolver);
    keytree::TreeVerifier::assertSeatsMatchRoster(currentGroup, attestedUsers, attestedManagers);
    const std::string removerId = keytree::GroupKeyResolver::ownUserId(currentGroup).value();

    keytree::TreeKeys tree(*cache);
    // Only the members the remover's path wraps to — never the departing ones, whose seats resolve to nobody.
    tree.setMemberKeyStrings(commitRecipientKeys(
        currentGroup, planOrThrow<std::vector<std::string>>([&] {
            return keytree::TreeKeys::recipients(
                state, keytree::TreeKeys::shapeRemoval(state, userIds, removerId, reseat)
            );
        }),
        removerId
    ));
    const keytree::CommitPlan plan = planOrThrow<keytree::CommitPlan>([&] {
        return tree.planRemoval(state, userIds, removerId, deps.userPrivKey, reseat);
    });
    const std::vector<keytree::ArchiveRung> rungs = abandonHistory ?
        std::vector<keytree::ArchiveRung>{} :
        buildRotationRungs(
            verified, keytree::GroupKeyResolver::epochOf(newEpoch), plan.grantKey, currentGrantKey, removerId, *cache
        );
    // The roster that remains, derived from the verified head rather than restated by the caller.
    // A reseat's subjects stay on it.
    const std::set<std::string> leaving = reseat ? std::set<std::string>() :
                                                   std::set<std::string>(userIds.begin(), userIds.end());
    RosterAfterChange roster = RosterAfterChange::bare(attestedUsers, attestedManagers);
    const auto drop = [&](std::vector<core::UserWithPubKey>& list) {
        list.erase(
            std::remove_if(
                list.begin(), list.end(), [&](const core::UserWithPubKey& u) { return leaving.count(u.userId) > 0; }
            ),
            list.end()
        );
    };
    drop(roster.users);
    drop(roster.managers);

    const std::string newGroupPubKeyStr = plan.grantKey.getPublicKey().toBase58DER();
    const NewEpochRoster sealed = metadata.sealRosterForNewEpoch(
        currentGroup, roster, newGroupPubKeyStr, newEpoch, newRosterVersion, abandonHistory
    );

    // Seats come from the plan, which resolved them from the roster the bridge served. `subjectLeafPositions`
    // carries the same answer; keeping the plan as the single source stops the two from ever disagreeing.
    server::GroupRemoveMembersModel model;
    model.id = groupId;
    model.userIds = userIds;
    model.groupPubKey = newGroupPubKeyStr;
    model.keyId = sealed.keyId;
    model.data = sealed.data;
    model.transition = keytree::TreeWire::toRemovalTransition(plan, currentEpoch);
    model.rungs = keytree::TreeWire::toWire(rungs);
    if (abandonHistory) {
        model.abandonHistory = true;
    }
    model.groupKeys = sealed.groupKeys;
    model.expectedKeyVersion = currentEpoch;
    model.expectedRosterVersion = currentGroup.rosterVersion;
    keytree::CommitStatement statement = keytree::TreeCommits::statementFor(
        plan, reseat ? keytree::CommitOp::Reseat : keytree::CommitOp::Remove, groupId, CommitEngine::commitDate(),
        static_cast<std::uint64_t>(newEpoch), newGroupPubKeyStr, static_cast<std::uint64_t>(newRosterVersion),
        roster.memberIds(), removerId, {}, userIds
    );
    engine.chainTo(statement, verified);
    keytree::TreeCommits::sign(statement, deps.userPrivKey);
    model.commit = keytree::TreeCommits::toWire(statement);
    const auto sent = std::make_shared<const server::GroupRemoveMembersModel>(std::move(model));
    engine.submit(
        groupId, statement,
        UnresolvedCommit{
            .op = op,
            .namesEndState = true,
            .kind = reseat ? "reseat" : "remove",
            .contextId = currentGroup.contextId,
            .send = [&serverApi = deps.serverApi, sent,
                     reseat] { reseat ? serverApi.groupReseat(*sent) : serverApi.groupRemoveMembers(*sent); },
            // Pinned before anything reads the group again, or the next read could be the state with the leaver
            // still in.
            .landed = landedEpoch(currentGroup.contextId, statement, roster, plan.grantKey),
            .after = [&metadata = metadata, groupId, abandonHistory,
                      prior] { metadata.carryMetadataForward(groupId, CarryScope::NewEpoch, abandonHistory, prior); }
        }
    );
    return abandonHistory;
}

std::function<void()> GroupOperations::landedEpoch(
    const std::string& contextId,
    const keytree::CommitStatement& statement,
    const RosterAfterChange& roster,
    const core::PrivateKey& grantKey
) const {
    return
        [&treeVerifier = deps.treeVerifier, &sessions = deps.sessions, &deferred = deferred,
         invalidate = deps.facade.invalidateModuleKeys, contextId, statement, members = roster.memberIds(), grantKey] {
            const std::string& groupId = statement.groupId;
            treeVerifier.pinCommitted(groupId, contextId, statement, members);
            // Looked up now, not when planned: `settle` may run this long after, with the group's cache replaced
            // meanwhile.
            const auto session = sessions.getOrCreate(groupId);
            session->treeKeys()->putGrantKey(static_cast<std::uint32_t>(statement.keyVersion), grantKey);
            // Minted here and accepted at exactly this epoch (the CAS), so it is the epoch's published key: the
            // metadata refresh that follows opens it without a read.
            session->epochKeys.set(static_cast<int64_t>(statement.keyVersion), grantKey);
            // Its rungs passed the self-check against the chain (`buildRotationRungs`) before it was submitted: nothing
            // for the observed-rotation check to look at.
            deferred.markLadderChecked(groupId, static_cast<std::uint32_t>(statement.keyVersion));
            invalidate(groupId);
        };
}

bool GroupOperations::rotate(const std::string& groupId, PriorRole& prior) const {
    // Every record, because the statement signs the tree hash, which a rotation leaves as it is.
    const std::string op = keytree::TreeCommits::opKey("rotate");
    const std::optional<GroupRead> settled = engine.readForCommit(
        VerifiedGroup::planRead(groupId), keytree::TreeVerifier::Scope::Plan, op
    );
    if (!settled.has_value()) {
        return false;
    }
    const GroupRead& read = settled.value();
    const server::GroupInfo& currentGroup = read.group();
    prior = GroupDataSchemaMapper::priorOf(currentGroup);
    const int64_t currentEpoch = currentGroup.keyVersion;
    const int64_t newEpoch = currentEpoch + 1;
    const int64_t newRosterVersion = currentGroup.rosterVersion + 1;

    // Unlike a removal, a rotation never abandons history: the point is a new key for the same members, and the
    // climb (a verified root key and the current grant key) is what the rungs down to the old epochs are made from.
    const auto cache = deps.sessions.getOrCreate(groupId)->treeKeys();
    const VerifiedGroup& verified = requireVerified(read);
    const keytree::TreeGroupState state = climbForPlanning(verified, cache);
    const auto currentGrantKey = cache->getGrantKey(keytree::GroupKeyResolver::epochOf(currentEpoch));
    if (!currentGrantKey.has_value() ||
        currentGrantKey->getPublicKey().toBase58DER() !=
            keytree::TreeVerifier::canonicalKey(currentGroup.groupPubKey)) {
        throw core::EncryptionKeyValidationException("rotating the group key needs the current grant key");
    }
    const auto [attestedUsers, attestedManagers] = mapper.validateAndGetAttestedRoster(
        currentGroup, keyProvider, groupPrivKeyResolver
    );
    keytree::TreeVerifier::assertSeatsMatchRoster(currentGroup, attestedUsers, attestedManagers);
    const std::string rotatorId = keytree::GroupKeyResolver::ownUserId(currentGroup).value();

    keytree::TreeKeys tree(*cache);
    const keytree::CommitPlan plan = planOrThrow<keytree::CommitPlan>([&] {
        return tree.planRotation(state, rotatorId, deps.userPrivKey);
    });
    const std::vector<keytree::ArchiveRung> rungs = buildRotationRungs(
        verified, keytree::GroupKeyResolver::epochOf(newEpoch), plan.grantKey, currentGrantKey, rotatorId, *cache
    );
    const RosterAfterChange roster = RosterAfterChange::bare(attestedUsers, attestedManagers);
    const std::string newGroupPubKeyStr = plan.grantKey.getPublicKey().toBase58DER();
    const NewEpochRoster sealed = metadata.sealRosterForNewEpoch(
        currentGroup, roster, newGroupPubKeyStr, newEpoch, newRosterVersion, false
    );

    server::GroupGenerateNewKeyModel model;
    model.id = groupId;
    model.groupPubKey = newGroupPubKeyStr;
    model.keyId = sealed.keyId;
    model.data = sealed.data;
    model.grantEdge = keytree::TreeWire::toWire(plan.edges.at(0));
    model.rungs = keytree::TreeWire::toWire(rungs);
    model.groupKeys = sealed.groupKeys;
    model.expectedKeyVersion = currentEpoch;
    model.expectedRosterVersion = currentGroup.rosterVersion;
    keytree::CommitStatement statement = keytree::TreeCommits::statementFor(
        plan, keytree::CommitOp::Rotate, groupId, CommitEngine::commitDate(), static_cast<std::uint64_t>(newEpoch),
        newGroupPubKeyStr, static_cast<std::uint64_t>(newRosterVersion), roster.memberIds(), rotatorId, {}, {}
    );
    engine.chainTo(statement, verified);
    keytree::TreeCommits::sign(statement, deps.userPrivKey);
    model.commit = keytree::TreeCommits::toWire(statement);
    const auto sent = std::make_shared<const server::GroupGenerateNewKeyModel>(std::move(model));
    engine.submit(
        groupId, statement,
        UnresolvedCommit{
            .op = op,
            .kind = "rotation",
            .contextId = currentGroup.contextId,
            .send = [&serverApi = deps.serverApi, sent] { serverApi.groupGenerateNewKey(*sent); },
            // Pinned before anything reads the group again: the state under the replaced key is refused from here on.
            .landed = landedEpoch(currentGroup.contextId, statement, roster, plan.grantKey),
            .after = [&metadata = metadata, groupId,
                      prior] { metadata.carryMetadataForward(groupId, CarryScope::NewEpoch, false, prior); }
        }
    );
    return true;
}

bool GroupOperations::selfUpdate(
    const std::string& groupId,
    const core::PrivateKey* previousKey,
    const std::string& op,
    bool mayCompleteOther
) const {
    const server::GroupGetModel getModel = VerifiedGroup::planRead(groupId);
    std::optional<VerifiedGroup> read;
    keytree::TreeGroupState state;
    std::pair<std::vector<std::string>, std::vector<std::string>> roster;
    // What the plan climbs over: the group's shared cache, or the renewal's call-local one, so nothing derived from
    // the previous key ever reaches a reader, a deferred self-update or a failed renewal's next call.
    std::shared_ptr<keytree::TreeKeyCache> planCache = deps.sessions.getOrCreate(groupId)->treeKeys();
    if (previousKey == nullptr) {
        // The need first, on the small path view: by now the node's healer, or anybody's commit through it, has most
        // likely refilled it, and the plan view carries every node record of the tree.
        const GroupRead pathView = deps.facade.read(
            VerifiedGroup::pathRead(groupId), keytree::TreeVerifier::Scope::Path, false
        );
        if (!pathView.verified.has_value()) {
            return false;
        }
        // Before the need check: an unresolved self-update of ours is resent (or found landed), never planned again.
        switch (engine.settle(groupId, op, mayCompleteOther)) {
        case Settled::Proceed:
            break;
        case Settled::Deferred:
            LOG_DEBUG("[selfUpdate] deferred: an earlier commit of this client to the group has no known outcome yet")
            return false;
        default:
            return false;
        }
        if (!keytree::GroupKeyResolver::nodeNeedingSelfUpdate(pathView.group()).has_value()) {
            return false;
        }
        GroupRead planView = deps.facade.read(getModel, keytree::TreeVerifier::Scope::Plan, false);
        const server::GroupInfo& group = planView.group();
        // Re-checked on a fresh read: somebody's commit through the same nodes may have refilled them meanwhile.
        if (!keytree::GroupKeyResolver::hasTree(group) ||
            !keytree::GroupKeyResolver::hasSupportedTree(group) ||
            !keytree::GroupKeyResolver::nodeNeedingSelfUpdate(group).has_value()) {
            return false;
        }
        // A self-update wraps to whoever is seated, so it needs the seats proven against the roster like any commit.
        roster = mapper.validateAndGetAttestedRoster(group, keyProvider, groupPrivKeyResolver);
        keytree::TreeVerifier::assertSeatsMatchRoster(group, roster.first, roster.second);
        state = climbForPlanning(requireVerified(planView), planCache);
        read = std::move(planView.verified);
    } else {
        // Leaf renewal. No need gate: the need is the leaf not opening with the session's key, checked below.
        std::optional<GroupRead> renewalView = engine.readForCommit(
            getModel, keytree::TreeVerifier::Scope::Plan, op, mayCompleteOther,
            [] { throw core::EncryptionKeyValidationException("caller holds no leaf in this group's key tree"); }
        );
        if (!renewalView.has_value()) {
            return true;
        }
        read = std::move(renewalView->verified); // set: an unseated read was refused above
        const server::GroupInfo& group = **read;
        // Renewed already: a commit after the directory change wrapped the leaf to the session's key.
        const keytree::TreeGroupState current = keytree::GroupKeyResolver::toTreeState(group);
        keytree::TreeKeys sharedTree(*planCache);
        const std::string ownId = keytree::GroupKeyResolver::ownUserId(group).value();
        if (sharedTree.climbToGrantKey(current, ownId, deps.userPrivKey, false).failure ==
            keytree::ClimbFailure::None) {
            return false;
        }
        planCache = std::make_shared<keytree::TreeKeyCache>();
        const ClimbWith with{planCache, previousKey};
        state = climbForPlanning(read.value(), planCache, nullptr, previousKey);
        // After the climb (the roster key resolves only through the grant key it recovered) and on the same read, so
        // a concurrent epoch change cannot make it check a different state.
        roster = mapper.validateAndGetAttestedRoster(group, keyProvider, keys.resolverOver(&read.value(), &with));
        keytree::TreeVerifier::assertSeatsMatchRoster(group, roster.first, roster.second);
    }
    // `state` was climbed over `planCache`; `roster` is the attested one, proven against the seats.
    const VerifiedGroup& verified = read.value();
    const server::GroupInfo& group = *verified;
    const bool renewal = previousKey != nullptr;
    const auto& [attestedUsers, attestedManagers] = roster;
    const std::string memberId = keytree::GroupKeyResolver::ownUserId(group).value();

    keytree::TreeKeys tree(*planCache);
    // Own key: the session's, taken locally (`commitRecipientKeys`), never the directory's.
    tree.setMemberKeyStrings(commitRecipientKeys(
        group, keytree::TreeKeys::recipients(state, keytree::TreeKeys::shapeSelfUpdate(state, memberId)), memberId
    ));
    const keytree::CommitPlan plan = planOrThrow<keytree::CommitPlan>([&] {
        return tree.planSelfUpdate(state, memberId, deps.userPrivKey);
    });

    server::GroupSelfUpdateModel model;
    model.id = groupId;
    model.expectedKeyVersion = group.keyVersion;
    model.transition = keytree::TreeWire::toSelfUpdateTransition(plan, group.keyVersion);
    const std::vector<std::string> members = keytree::TreeCommits::memberIds(attestedUsers, attestedManagers);
    keytree::CommitStatement statement = keytree::TreeCommits::statementFor(
        plan, keytree::CommitOp::SelfUpdate, groupId, CommitEngine::commitDate(),
        static_cast<std::uint64_t>(group.keyVersion), group.groupPubKey,
        static_cast<std::uint64_t>(group.rosterVersion), members, memberId, {}, {}
    );
    engine.chainTo(statement, verified);
    keytree::TreeCommits::sign(statement, deps.userPrivKey);
    model.commit = keytree::TreeCommits::toWire(statement);
    const auto sent = std::make_shared<const server::GroupSelfUpdateModel>(std::move(model));
    engine.submit(
        groupId, statement,
        UnresolvedCommit{
            .op = op,
            // A renewal names its end state (the leaf opens with the session's key): found landed, it is done.
            .namesEndState = renewal,
            .kind = renewal ? "leaf renewal" : "self-update",
            .contextId = group.contextId,
            .send = [&serverApi = deps.serverApi, sent] { serverApi.groupSelfUpdate(*sent); },
            .landed =
                [&treeVerifier = deps.treeVerifier, &sessions = deps.sessions, groupId, contextId = group.contextId,
                 statement, members, grantKey = plan.grantKey] {
                    treeVerifier.pinCommitted(groupId, contextId, statement, members);
                    // The epoch's own grant key, now landed. A renewal plans on a scratch cache, so without this
                    // the next removal would ask the leaf again and could be refused after every renewal.
                    sessions.getOrCreate(groupId)->treeKeys()->putGrantKey(
                        static_cast<std::uint32_t>(statement.keyVersion), grantKey
                    );
                }
        }
    );
    return true;
}

void GroupOperations::updateRules(
    const std::string& groupId,
    const GroupRulesUpdate& update,
    std::optional<PendingCarry>& carry
) const {
    // Only the rules named go out; the Bridge merges them into its own.
    Poco::JSON::Object::Ptr named = new Poco::JSON::Object();
    const auto fields = fieldsOf(update);
    for (std::size_t i = 0; i < fields.size(); ++i) {
        if (fields[i]->has_value()) {
            named->set(keytree::TreeCommits::ruleFields().at(i), fields[i]->value());
        }
    }
    if (named->size() == 0) {
        throw core::InvalidParamsException("field:rules names no rule to change");
    }
    // The read is for the rules in force and the planes a narrowing strands.
    GroupRead read = deps.facade.read(VerifiedGroup::pathRead(groupId), keytree::TreeVerifier::Scope::Path, false);
    if (!read.verified.has_value()) {
        throw core::InvalidParamsException("only a member of a group can change its rules");
    }
    const VerifiedGroup& verified = read.verified.value();
    const server::GroupInfo& group = *verified;
    const keytree::GroupRules current = GroupDataSchemaMapper::rulesOf(verified);
    // Merged here only to judge the narrowing (and to check each value named). A rules change landing between this
    // read and the request can leave a plane without its carry.
    const keytree::GroupRules newRules = requestedRules(rulesObject(update, &current));
    const PriorRole prior = GroupDataSchemaMapper::priorOf(verified);
    const Group mapped = mapper.validateDecryptAndConvertGroup(group, keyProvider, keys.resolverOver(&verified), prior);
    const std::string self = keytree::GroupKeyResolver::ownUserId(group).value();
    carry = narrowing(group, mapped, newRules, group.managers, prior, self);
    sendWithCarry(groupId, carry, [&] {
        deps.serverApi.groupUpdatePolicy(server::GroupUpdatePolicyModel{.id = groupId, .policy = named});
    });
}

// Registered before the request goes out, so a reply lost after the change landed leaves it for
// `retryPendingCarry`. The Bridge's own refusal (a "Server" error) means nothing landed: the carry goes with it.
void GroupOperations::sendWithCarry(
    const std::string& groupId,
    const std::optional<PendingCarry>& carry,
    const std::function<void()>& send
) const {
    const auto session = deps.sessions.getOrCreate(groupId);
    std::optional<PendingCarry> earlier;
    if (carry.has_value()) {
        std::lock_guard<std::mutex> lock(session->mutex);
        earlier = session->pendingCarry;
        session->pendingCarry = carry;
    }
    try {
        send();
    } catch (const core::Exception& e) {
        // An answer the Bridge coded (server::EndpointServerException, 0xF000, or EndpointServerRequestException,
        // 0xFFFF): nothing landed. An HTTP-level or network failure may hide a change that did.
        const unsigned int family = e.getCode() >> 16;
        if (carry.has_value() && (family == 0xF000 || family == 0xFFFF)) {
            std::lock_guard<std::mutex> lock(session->mutex);
            session->pendingCarry = earlier;
        }
        throw;
    }
}

void GroupOperations::setRoles(
    const std::string& groupId,
    const std::vector<GroupRoleChange>& changes,
    std::optional<PendingCarry>& carry
) const {
    for (const GroupRoleChange& change : changes) {
        if (change.role != "user" && change.role != "manager") {
            throw core::InvalidParamsException("a role is \"user\" or \"manager\"");
        }
    }
    // The read is for the planes a demotion strands (a demoted manager under the default rules).
    GroupRead read = deps.facade.read(VerifiedGroup::pathRead(groupId), keytree::TreeVerifier::Scope::Path, false);
    if (!read.verified.has_value()) {
        throw core::InvalidParamsException("only a member of a group can change roles in it");
    }
    const VerifiedGroup& verified = read.verified.value();
    const server::GroupInfo& group = *verified;
    const std::vector<std::string> all = keytree::TreeCommits::memberIds(group.users, group.managers);
    const std::set<std::string> members(all.begin(), all.end());
    std::set<std::string> managers(group.managers.begin(), group.managers.end());
    server::GroupSetRolesModel model{.id = groupId, .changes = {}};
    for (const GroupRoleChange& change : changes) {
        if (members.count(change.userId) == 0) {
            throw core::InvalidParamsException("user '" + change.userId + "' is not a member");
        }
        if (change.role == "manager") {
            managers.insert(change.userId);
        } else {
            managers.erase(change.userId);
        }
        model.changes.push_back(server::GroupAddMemberEntry{.userId = change.userId, .role = change.role});
    }
    const PriorRole prior = GroupDataSchemaMapper::priorOf(verified);
    const Group mapped = mapper.validateDecryptAndConvertGroup(group, keyProvider, keys.resolverOver(&verified), prior);
    const std::string self = keytree::GroupKeyResolver::ownUserId(group).value();
    carry = narrowing(
        group, mapped, GroupDataSchemaMapper::rulesOf(verified), {managers.begin(), managers.end()}, prior, self
    );
    // A role can decide which containers' keys a member is handed: nothing cached outlives it, whatever the reply.
    struct InvalidateAfter {
        const std::function<void(const std::string&)>& invalidate;
        const std::string& groupId;
        ~InvalidateAfter() { invalidate(groupId); }
    } after{deps.facade.invalidateModuleKeys, groupId};
    sendWithCarry(groupId, carry, [&] { deps.serverApi.groupSetRoles(model); });
}
