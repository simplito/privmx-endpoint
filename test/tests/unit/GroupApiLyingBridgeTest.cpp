/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

/**
 * GroupApiImpl's own wiring against a bridge that lies. Each client is a real GroupApiImpl on a real ConnectionImpl
 * (`connectOver`) whose gateway answers from one in-memory bridge: the key tree by the storage rule in
 * TreeFakeBridge.hpp, everything else stored as sent. A test then rolls the bridge back, swaps a group under the same
 * id, relabels an event or holds back a metadata entry, and checks what the client does with it.
 */

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <set>
#include <thread>

#include <privmx/crypto/Crypto.hpp>
#include <privmx/crypto/ecc/PrivateKey.hpp>
#include <privmx/crypto/utils/Base58.hpp>
#include <privmx/utils/Utils.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/ConnectionImpl.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/EventQueueImpl.hpp>
#include <privmx/endpoint/core/UserVerifierInterface.hpp>
#include <privmx/endpoint/core/encryptors/EncKey/EncKeyEncryptorV2.hpp>
#include <privmx/endpoint/group/Events.hpp>
#include <privmx/endpoint/group/GroupApi.hpp>
#include <privmx/endpoint/group/GroupApiImpl.hpp>
#include <privmx/endpoint/group/GroupAwareModuleApi.hpp>
#include <privmx/endpoint/group/GroupException.hpp>
#include <privmx/endpoint/group/encryptors/envelope/GroupEnvelopeEncryptor.hpp>
#include <privmx/endpoint/group/keytree/GroupKeyResolver.hpp>
#include <privmx/endpoint/group/keytree/LadderKeys.hpp>
#include <privmx/endpoint/group/keytree/TreeKeys.hpp>
#include <privmx/privfs/gateway/RpcGateway.hpp>

#include <privmx/endpoint/core/LocalSeal.hpp>
#include <privmx/endpoint/group/keytree/PinBlob.hpp>
#include <privmx/endpoint/group/varinterface/GroupApiVarInterface.hpp>
#include <privmx/endpoint/core/VarSerializer.hpp>

#include "GroupApiImplTestAccess.hpp"
#include "TreeTestOps.hpp"
#include "MemoryPinStore.hpp"
#include "TestHelpers.hpp"
#include "TreeFakeBridge.hpp"

namespace core = privmx::endpoint::core;
using privmx::crypto::PublicKey;
using privmx::endpoint::group::GroupApiImplTestAccess;

// What the cases about keys and trees use for the parts of an envelope they are not about: bound to no location,
// any author accepted. The cases about locations and authors say their own.
static const privmx::endpoint::group::Path NOWHERE = privmx::endpoint::group::GroupApiImpl::noLocation();
static const privmx::endpoint::group::DecryptOptions ANY{.expectedAuthor = "", .anyAuthor = true, .currentEpochOnly = false};

namespace {

const std::string CONTEXT = "ctx-lying";

// An optional Error read as a code, 0 for none, so an assertion names the code it expects.
int64_t codeOf(const std::optional<core::Error>& error) {
    return error.has_value() ? (int64_t)error->code : 0;
}

// Rules as the API takes them: those given set, the rest left to their defaults (or as they are).
GroupRulesUpdate policyWith(const std::map<std::string, std::string>& rules) {
    GroupRulesUpdate update;
    using Field = std::optional<std::string> GroupRulesUpdate::*;
    static const std::map<std::string, Field> fields{
        {"addMembers", &GroupRulesUpdate::addMembers},
        {"removeMembers", &GroupRulesUpdate::removeMembers},
        {"replaceMemberKeys", &GroupRulesUpdate::replaceMemberKeys},
        {"changeRoles", &GroupRulesUpdate::changeRoles},
        {"changeRules", &GroupRulesUpdate::changeRules},
        {"changeVisibility", &GroupRulesUpdate::changeVisibility},
        {"editPublicMeta", &GroupRulesUpdate::editPublicMeta},
        {"editPrivateMeta", &GroupRulesUpdate::editPrivateMeta},
    };
    for (const auto& [field, rule] : rules) {
        update.*fields.at(field) = rule;
    }
    return update;
}

// OPEN_POLICY as the API takes it: every rule "members".
const GroupRulesUpdate OPEN = [] {
    std::map<std::string, std::string> all;
    for (const std::string& field : TreeCommits::ruleFields()) {
        all[field] = "members";
    }
    return policyWith(all);
}();
// Narrows both metadata rules to the managers.
const GroupRulesUpdate METADATA_TO_MANAGERS = policyWith({{"editPublicMeta", "managers"}, {"editPrivateMeta", "managers"}});

srv::GroupArchiveInvalidException archiveInvalid() {
    return srv::GroupArchiveInvalidException();
}

// One group's bridge, shared by every client. Every request is answered under one lock (`sync`), so the clients'
// threads never interleave inside it; a test touching the bridge while one may run takes it too. A copy shares the lock and never answers.
struct Bridge {
    struct Sync {
        std::mutex m;
        std::condition_variable cv; // notified on every plan read
    };
    std::shared_ptr<Sync> sync = std::make_shared<Sync>();
    std::map<std::string, PrivateKey> users; // the Context user list
    // Keys each user held before `changeUserKey`, with the time each was replaced (ms), for the Verifier.
    std::map<std::string, std::vector<std::pair<std::string, std::int64_t>>> retiredKeys;
    // What `contextListUsers` serves for a user instead of its key in `users` (a lying listing).
    std::map<std::string, PrivateKey> listedKeys;
    FakeBridge tree;
    server::GroupInfo rest; // everything but the tree, as sent
    bool visibleToContext = false; // `visibleTo` as created: whether `groupGetPublicKey` serves non-members
    std::vector<std::pair<std::string, server::GroupSendCustomEventModel>> events; // (sender, as sent)
    // Hooks run under the lock. `beforeRemoval` may wait on `sync->cv` with it; the others throw to refuse, `onAdd`
    // and `onSelfUpdate` before the commit is applied, `afterRemoval` after.
    std::function<void(std::unique_lock<std::mutex>&)> beforeRemoval = [](std::unique_lock<std::mutex>&) {};
    std::function<void()> afterRemoval = [] {};
    std::function<void()> beforeRotation = [] {}; // runs as a rotation arrives, before it is checked
    // Edits a rotation's statement as stored.
    std::function<void(server::GroupTreeCommit&)> onRotationCommit = [](server::GroupTreeCommit&) {};
    std::function<void()> afterRotation = [] {};  // runs once the rotation is applied; throws to lose the answer
    std::function<void()> onAdd = [] {};
    std::function<void()> afterAdd = [] {}; // runs once the add is applied; throws to lose the answer
    std::function<void()> onSelfUpdate = [] {};
    // Before a policy commit is applied; may release the lock (to let another client commit) and throw to refuse.
    std::function<void(std::unique_lock<std::mutex>&)> onPolicy = [](std::unique_lock<std::mutex>&) {};
    // After a rules or roles change is stored: a failure here is a reply lost after the change landed.
    std::function<void()> afterPolicy = [] {};
    std::function<void()> afterRoles = [] {};
    // Every statement a client sent with an add, a removal, a rotation or a self-update, in order, applied or not.
    std::vector<server::GroupTreeCommit> received;
    int planReads = 0; // `groupGet`s in the "plan" scope
    std::function<void(server::GroupInfo&)> onPlanRead = [](server::GroupInfo&) {}; // edits what a plan read serves
    // Edits what any `groupGet` serves `caller`.
    std::function<void(const std::string&, server::GroupInfo&)> onRead = [](const std::string&, server::GroupInfo&) {};
    std::function<void()> onMetaWrite = [] {}; // before a metadata write is stored; throws to refuse
    std::function<void()> onSetVisibility = [] {}; // before a visibility change is stored; throws to refuse
    std::shared_ptr<std::atomic<int>> verifierCalls = std::make_shared<std::atomic<int>>(0);
    std::function<void()> onVerify = [] {}; // runs inside every UserVerifier call, on the caller's thread
    struct Call {
        std::string caller;
        std::string method;
        Poco::JSON::Object::Ptr params;
    };
    std::vector<Call> calls;
    // The Epoch Ladder as stored: author set to the caller of the operation that stored each rung, as the bridge does.
    std::vector<server::GroupArchiveRung> rungs;
    std::int64_t eraFloor = 1;
    // Whether `groupGetKeyArchive` honours `spans` (false: an older bridge's answer to them, no rungs at all).
    bool servesSpans = true;
    // Edits what `groupGetEpochKeys` serves.
    std::function<void(server::GroupGetEpochKeysResult&)> onEpochKeys = [](server::GroupGetEpochKeysResult&) {};
    // Edits what `groupGetTreeCommits` serves for (fromSeq, toSeq].
    std::function<void(std::uint64_t, std::uint64_t, server::GroupGetTreeCommitsResult&)> onCommits =
        [](std::uint64_t, std::uint64_t, server::GroupGetTreeCommitsResult&) {};
    // Edits what `groupList` serves.
    std::function<void(server::GroupSummary&)> onList = [](server::GroupSummary&) {};
    // Runs as `groupGetPublicKey` refuses a caller outside a members-only group; throws to pick the refusal.
    std::function<void()> onPublicRead = [] {};
    // Edits what `groupGetKeyArchive` serves for an ask.
    std::function<void(const server::GroupGetKeyArchiveModel&, server::GroupGetKeyArchiveResult&)> onArchive =
        [](const server::GroupGetKeyArchiveModel&, server::GroupGetKeyArchiveResult&) {};
    // Spaces, as stored: key entries (earlier versions' pruned by a manager's rotation), every version's rungs, and
    // the statements; served as the Bridge serves them (`spaceGet` the current entries, `spaceGetKeyArchive` the
    // rungs and the caller's own entries, at most `spaceKeysPage` versions a page). A rotation must carry exactly the canonical rungs, an addition only current-version entries.
    struct StoredSpace {
        server::SpaceInfo info;
        std::vector<server::SpaceKeyEntry> keys;
        std::vector<server::SpaceRung> rungs;
        std::vector<server::SpaceStatement> statements;
    };
    // Edits a rotation as it arrives (`caller`, the request), before it is checked and stored.
    std::function<void(const std::string&, server::SpaceRotateKeyModel&)> onSpaceRotate =
        [](const std::string&, server::SpaceRotateKeyModel&) {};
    // Edits what `spaceGetKeyArchive` serves.
    std::function<void(server::SpaceGetKeyArchiveResult&)> onSpaceArchive = [](server::SpaceGetKeyArchiveResult&) {};
    std::map<std::string, StoredSpace> spaces;
    std::int64_t spaceKeysPage = 256;
    // Requests a test may make before a client is taken to loop on the bridge: failed, not hung.
    static constexpr std::size_t MAX_CALLS = 20000;

    std::size_t count(const std::string& caller, const std::string& method) const {
        return static_cast<std::size_t>(std::count_if(calls.begin(), calls.end(), [&](const Call& call) {
            return call.caller == caller && call.method == method;
        }));
    }

    // The new state of a stored Space after a statement: its deltas applied to the stored recipients, which must
    // hash to the statement's rosterHash (as the Bridge refuses SPACE_STATEMENT_INVALID), its version and position.
    // The added recipients' roles come from the request (`recipients`), as the Bridge takes them: no statement has one.
    static void applyStatement(
        StoredSpace& space,
        const server::SpaceStatement& statement,
        const std::string& caller,
        const std::vector<server::SpaceRecipient>& recipients = {}
    ) {
        const auto roleOf = [&](bool isGroup, const std::string& id) {
            for (const auto& r : recipients) {
                if ((isGroup ? r.groupId : r.userId) == std::optional<std::string>(id)) {
                    return r.role;
                }
            }
            return std::string("user");
        };
        auto groups = space.info.groups;
        auto users = space.info.users;
        for (const auto& id : statement.removedGroups) {
            groups.erase(
                std::remove_if(groups.begin(), groups.end(), [&](const auto& g) { return g.groupId == id; }), groups.end()
            );
        }
        for (const auto& id : statement.removedUsers) {
            users.erase(std::remove_if(users.begin(), users.end(), [&](const auto& u) { return u.userId == id; }), users.end());
        }
        for (const auto& refresh : statement.refreshedGroups) {
            for (auto& g : groups) {
                if (g.groupId == refresh.groupId) {
                    g.groupKeyVersion = refresh.groupKeyVersion;
                    g.groupPubKey = refresh.groupPubKey;
                }
            }
        }
        for (const auto& g : statement.addedGroups) {
            groups.push_back(server::SpaceGroup{
                .groupId = g.groupId,
                .role = roleOf(true, g.groupId),
                .groupKeyVersion = g.groupKeyVersion,
                .groupPubKey = g.groupPubKey,
            });
        }
        for (const auto& u : statement.addedUsers) {
            users.push_back(server::SpaceUser{.userId = u.userId, .pubKey = u.pubKey, .role = roleOf(false, u.userId)});
        }
        std::vector<SpaceLogGroup> rosterGroups;
        for (const auto& g : groups) {
            rosterGroups.push_back(SpaceLogGroup{
                .groupId = g.groupId,
                .groupKeyVersion = static_cast<std::uint64_t>(g.groupKeyVersion),
                .groupPubKey = g.groupPubKey.value_or(""),
            });
        }
        std::vector<SpaceLogUser> rosterUsers;
        for (const auto& u : users) {
            rosterUsers.push_back(SpaceLogUser{.userId = u.userId, .pubKey = u.pubKey});
        }
        if (privmx::utils::Hex::from(SpaceLog::rosterHash(rosterGroups, rosterUsers)) != statement.rosterHash) {
            throw std::runtime_error("SPACE_STATEMENT_INVALID");
        }
        space.statements.push_back(statement);
        space.info.seq = statement.seq;
        space.info.keyVersion = statement.keyVersion;
        space.info.groups = groups;
        space.info.users = users;
        space.info.lastModifier = caller;
    }

    Poco::Dynamic::Var answerSpace(const std::string& caller, const std::string& method, Poco::JSON::Object::Ptr params) {
        if (method == "spaceCreate") {
            const auto model = server::SpaceCreateModel::fromJSON(params);
            const std::string id = TreeCommits::deriveSpaceId(model.contextId, model.resourceId);
            StoredSpace& space = spaces[id];
            space.info.id = id;
            space.info.contextId = model.contextId;
            space.info.creator = caller;
            space.info.keyId = model.keyId;
            space.info.keyIsStale = false;
            space.info.publicMeta = model.publicMeta;
            space.info.privateMeta = model.privateMeta;
            space.info.publicMetaVersion = 1;
            space.info.privateMetaVersion = 1;
            space.info.keysPrunedBelow = 0;
            space.keys = model.keys;
            if (model.rules.has_value()) {
                const auto& r = model.rules.value();
                space.info.rules = server::SpaceRules{
                    r.addGroupRecipients.value(), r.addUserRecipients.value(), r.removeRecipients.value(),
                    r.changeRoles.value(), r.changeRules.value(), r.rotateKey.value(), r.editPublicMeta.value(),
                    r.editPrivateMeta.value()
                };
            }
            applyStatement(space, model.statement, caller, model.recipients);
            return server::SpaceCreateResult{.spaceId = id}.toJSON();
        }
        const std::string id = params->getValue<std::string>("id");
        if (spaces.count(id) == 0) {
            bridgeError<srv::SpaceDoesNotExistException>();
        }
        StoredSpace& space = spaces.at(id);
        if (method == "spaceGet") {
            server::SpaceInfo info = space.info;
            info.keys.clear();
            for (const auto& entry : space.keys) {
                if (entry.keyVersion == info.keyVersion) {
                    info.keys.push_back(entry);
                }
            }
            return server::SpaceGetResult{.space = info}.toJSON();
        }
        if (method == "spaceGetKeyArchive") {
            const auto model = server::SpaceGetKeyArchiveModel::fromJSON(params);
            const std::int64_t from = model.fromKeyVersion.value_or(1);
            const std::int64_t to = std::min(model.toKeyVersion.value_or(INT64_MAX), space.info.keyVersion);
            const std::int64_t limit = std::min(model.limit.value_or(256), spaceKeysPage);
            server::SpaceGetKeyArchiveResult result;
            std::int64_t version = from;
            for (; version <= to && version < from + limit; ++version) {
                for (const auto& rung : space.rungs) {
                    if (rung.atKeyVersion == version) {
                        result.rungs.push_back(rung);
                    }
                }
            }
            if (version <= to) {
                result.nextKeyVersion = version;
            }
            for (const auto& entry : space.keys) {
                // The caller's own (this fake serves every group's: the client opens only those it holds).
                if (entry.keyVersion >= from && entry.keyVersion < version &&
                    (entry.recipient.groupId.has_value() || entry.recipient.userId.value_or("") == caller)) {
                    result.keys.push_back(entry);
                }
            }
            onSpaceArchive(result);
            return result.toJSON();
        }
        if (method == "spaceGetStatements") {
            const auto model = server::SpaceGetStatementsModel::fromJSON(params);
            server::SpaceGetStatementsResult result;
            for (std::int64_t i = model.fromSeq; i < model.fromSeq + model.limit &&
                 i < static_cast<std::int64_t>(space.statements.size());
                 ++i) {
                result.statements.push_back(space.statements[static_cast<std::size_t>(i)]);
            }
            return result.toJSON();
        }
        if (method == "spaceRotateKey" || method == "spaceRemoveRecipients") {
            auto model = server::SpaceRotateKeyModel::fromJSON(params);
            onSpaceRotate(caller, model);
            const std::int64_t next = space.info.keyVersion + 1;
            std::vector<RungSpan> spans;
            for (const auto& rung : model.rungs) {
                spans.push_back(RungSpan{
                    static_cast<std::uint32_t>(rung.atKeyVersion), static_cast<std::uint32_t>(rung.targetKeyVersion)
                });
            }
            const auto repairs = model.repairRungs.value_or(std::vector<server::SpaceRung>{});
            if (!LadderMath::validateRungSet(spans, static_cast<std::uint32_t>(next), 1).ok ||
                spans.size() != LadderMath::rungSpansFor(static_cast<std::uint32_t>(next), 1).size() ||
                spans.size() + repairs.size() > 64 ||
                std::any_of(model.keys.begin(), model.keys.end(), [&](const auto& e) { return e.keyVersion != next; })) {
                throw std::runtime_error("SPACE_KEYS_INVALID");
            }
            // A Space rung is exactly iv(12) || ciphertext(32) || tag(16); a span keeps at most four.
            for (const auto* list : std::initializer_list<const std::vector<server::SpaceRung>*>{&model.rungs, &repairs}) {
                for (const auto& rung : *list) {
                    if (privmx::utils::Base64::toString(rung.data).size() != 60) {
                        throw std::runtime_error("SPACE_KEYS_INVALID");
                    }
                }
            }
            for (const auto& repair : repairs) {
                if (std::count_if(space.rungs.begin(), space.rungs.end(), [&](const auto& r) {
                        return r.atKeyVersion == repair.atKeyVersion && r.targetKeyVersion == repair.targetKeyVersion;
                    }) >= 4) {
                    throw std::runtime_error("SPACE_KEYS_INVALID");
                }
            }
            for (const auto& repair : repairs) {
                const auto owed = LadderMath::rungSpansFor(static_cast<std::uint32_t>(repair.atKeyVersion), 1);
                if (repair.atKeyVersion < 2 || repair.atKeyVersion >= next ||
                    std::none_of(owed.begin(), owed.end(), [&](const RungSpan& span) {
                        return span.target == static_cast<std::uint32_t>(repair.targetKeyVersion);
                    })) {
                    throw std::runtime_error("SPACE_KEYS_INVALID");
                }
            }
            // Repair rungs and a prune only from a manager (the Bridge's roles); a manager's rotation prunes only when
            // asked.
            const bool byManager = model.statement.via.empty() ?
                std::any_of(space.info.users.begin(), space.info.users.end(), [&](const auto& u) {
                    return u.userId == model.statement.signer && u.role == "manager";
                }) :
                std::any_of(space.info.groups.begin(), space.info.groups.end(), [&](const auto& g) {
                    return g.groupId == model.statement.via && g.role == "manager";
                });
            if (!byManager && (model.prune.value_or(false) || !repairs.empty())) {
                throw std::runtime_error("SPACE_STATEMENT_INVALID");
            }
            if (model.prune.value_or(false)) {
                space.keys.clear();
                space.info.keysPrunedBelow = next;
            }
            space.keys.insert(space.keys.end(), model.keys.begin(), model.keys.end());
            // Append-only, several per span: every one is served.
            space.rungs.insert(space.rungs.end(), model.rungs.begin(), model.rungs.end());
            space.rungs.insert(space.rungs.end(), repairs.begin(), repairs.end());
            space.info.keyId = model.keyId;
            applyStatement(space, model.statement, caller);
            return server::SpaceRotateKeyResult{.keyVersion = space.info.keyVersion}.toJSON();
        }
        if (method == "spaceAddRecipients") {
            const auto model = server::SpaceAddRecipientsModel::fromJSON(params);
            // The kind's rule, as the Bridge enforces it (no rules stored: the defaults, managers).
            const bool manager = std::any_of(space.info.users.begin(), space.info.users.end(), [&](const auto& u) {
                return u.userId == caller && u.role == "manager";
            });
            for (const auto& recipient : model.recipients) {
                const std::string rule = !space.info.rules.has_value() ? std::string("managers") :
                    recipient.groupId.has_value()                     ? space.info.rules->addGroupRecipients :
                                                                        space.info.rules->addUserRecipients;
                if (rule == "nobody" || (rule == "managers" && !manager)) {
                    bridgeError<srv::AccessDeniedException>();
                }
            }
            if (std::any_of(model.keys.begin(), model.keys.end(), [&](const auto& e) {
                    return e.keyVersion != space.info.keyVersion;
                })) {
                throw std::runtime_error("SPACE_KEYS_INVALID");
            }
            space.keys.insert(space.keys.end(), model.keys.begin(), model.keys.end());
            applyStatement(space, model.statement, caller, model.recipients);
            return Poco::Dynamic::Var();
        }
        if (method == "spaceSetRoles") {
            for (const auto& change : server::SpaceSetRolesModel::fromJSON(params).changes) {
                for (auto& g : space.info.groups) {
                    g.role = change.groupId == std::optional<std::string>(g.groupId) ? change.role : g.role;
                }
                for (auto& u : space.info.users) {
                    u.role = change.userId == std::optional<std::string>(u.userId) ? change.role : u.role;
                }
            }
            return Poco::Dynamic::Var();
        }
        if (method == "spaceUpdateRules") {
            // Merged: only the rules named change; an empty update is refused, as the Bridge does.
            const auto update = server::SpaceUpdateRulesModel::fromJSON(params).rules;
            if (update.toJSON()->size() == 0) {
                bridgeError<srv::InvalidParamsException>();
            }
            server::SpaceRules merged = space.info.rules.value_or(server::SpaceRules{
                "managers", "managers", "managers", "managers", "managers", "members", "managers", "managers"
            });
            for (auto [field, value] : std::initializer_list<std::pair<const std::optional<std::string>*, std::string*>>{
                     {&update.addGroupRecipients, &merged.addGroupRecipients},
                     {&update.addUserRecipients, &merged.addUserRecipients},
                     {&update.removeRecipients, &merged.removeRecipients},
                     {&update.changeRoles, &merged.changeRoles},
                     {&update.changeRules, &merged.changeRules},
                     {&update.rotateKey, &merged.rotateKey},
                     {&update.editPublicMeta, &merged.editPublicMeta},
                     {&update.editPrivateMeta, &merged.editPrivateMeta},
                 }) {
                if (field->has_value()) {
                    *value = field->value();
                }
            }
            space.info.rules = merged;
            return Poco::Dynamic::Var();
        }
        throw std::runtime_error("the fake bridge has no " + method);
    }

    server::GroupInfo serve(const std::string& userId, bool plan) const {
        server::GroupInfo info = tree.serve(userId, plan);
        info.type = rest.type;
        info.createDate = info.lastModificationDate = 1;
        info.data = rest.data;
        info.history = rest.history;
        // As the bridge does: only the current epoch and the ones the metadata heads sit at. Any other epoch's key
        // comes from `groupGetEpochKeys`.
        info.groupKeys = std::vector<core::server::GroupKeysEntry>{};
        for (const auto& entry : rest.groupKeys.value_or(std::vector<core::server::GroupKeysEntry>{})) {
            core::server::GroupKeysEntry served{.group = entry.group, .keys = {}};
            for (const auto& key : entry.keys) {
                const std::int64_t epoch = key.groupEpoch.value_or(0);
                if (epoch == static_cast<std::int64_t>(tree.state.epoch) || epoch == rest.publicMeta.keyVersion ||
                    epoch == rest.privateMeta.keyVersion) {
                    served.keys.push_back(key);
                }
            }
            info.groupKeys->push_back(served);
        }
        info.publicMeta = rest.publicMeta;
        info.privateMeta = rest.privateMeta;
        info.publicMetaVersion = rest.publicMetaVersion;
        info.privateMetaVersion = rest.privateMetaVersion;
        return info;
    }

    // The roster entry, history and self-addressed metadata key a removal or a rotation publishes for its epoch.
    template<typename Model>
    void storeNewEpoch(const std::string& caller, const Model& model) {
        for (server::GroupArchiveRung rung : model.rungs) {
            if (rung.author.has_value()) {
                throw archiveInvalid(); // not a field a client may send
            }
            rung.author = caller;
            rungs.push_back(rung);
        }
        server::GroupDataEntry head;
        head.keyId = model.keyId;
        head.data = model.data;
        rest.data.push_back(head);
        rest.history.push_back(
            {model.keyId, model.groupPubKey, privmx::utils::Utils::getNowTimestamp(), caller, tree.rosterVersion,
             static_cast<int64_t>(tree.state.epoch)}
        );
        rest.groupKeys->at(0).keys.push_back(
            {.keyId = model.groupKeys->keyId, .data = model.groupKeys->data, .groupEpoch = model.groupKeys->groupEpoch}
        );
    }

    // The registrar's `context/addUserToContext` upsert: one key per user, the old one replaced.
    void changeUserKey(const std::string& user, const PrivateKey& newKey) {
        std::unique_lock<std::mutex> lock(sync->m);
        retiredKeys[user].emplace_back(users.at(user).getPublicKey().toBase58DER(), privmx::utils::Utils::getNowTimestamp());
        users.at(user) = newKey;
    }

    // `sessionPub`: the key the caller's session logged in with. The bridge resolves the caller by it
    // (CloudAccessValidator), so a session of a key the Context no longer lists is refused everything.
    Poco::Dynamic::Var answer(
        const std::string& caller,
        const std::string& sessionPub,
        const std::string& method,
        Poco::JSON::Object::Ptr params
    ) {
        std::unique_lock<std::mutex> lock(sync->m);
        calls.push_back({caller, method, params});
        if (calls.size() > MAX_CALLS) {
            ADD_FAILURE() << "a client keeps asking the bridge: " << method;
            throw std::runtime_error("the fake bridge stops answering a client that loops");
        }
        if (users.count(caller) == 0 || users.at(caller).getPublicKey().toBase58DER() != sessionPub) {
            bridgeError<srv::AccessDeniedException>();
        }
        const std::string group = method.substr(std::string("context.").size());
        if (method == "context.contextGet") {
            return core::server::ContextGetResult{.context = {.userId = caller, .contextId = CONTEXT}}.toJSON();
        }
        if (method == "context.contextListUsers") {
            core::server::ContextListUsersResult result;
            for (const auto& [id, key] : users) {
                core::server::UserIdentityWithStatusAndAction user;
                user.id = id;
                const auto listed = listedKeys.find(id);
                user.pub = (listed != listedKeys.end() ? listed->second : key).getPublicKey().toBase58DER();
                user.status = "inactive";
                result.users.push_back(user);
            }
            result.count = static_cast<int64_t>(result.users.size());
            return result.toJSON();
        }
        if (method == "subscribeToChannels") {
            core::server::SubscribeToChannelsResult result;
            for (const auto& channel : core::server::SubscribeToChannelsModel::fromJSON(params).channels) {
                result.subscriptions.push_back({.subscriptionId = "sub:" + channel, .channel = channel});
            }
            return result.toJSON();
        }
        if (group == "groupCreate") {
            const auto model = server::GroupCreateModel::fromJSON(params);
            tree = FakeBridge{};
            tree.keyOf = [this](const std::string& id) { return users.at(id).getPublicKey(); };
            tree.resourceId = model.resourceId;
            tree.contextId = model.contextId;
            tree.groupId = TreeCommits::deriveGroupId(model.contextId, model.resourceId);
            tree.create(
                model.tree, PublicKey::fromBase58DER(model.groupPubKey), caller, model.commit,
                std::set<std::string>(model.managers.begin(), model.managers.end()), model.policy
            );
            rest = server::GroupInfo{};
            visibleToContext = model.visibleTo == std::optional<std::string>("context");
            rest.type = model.type;
            rest.creator = caller;
            server::GroupDataEntry head;
            head.keyId = model.keyId;
            head.data = model.data;
            rest.data = {head};
            rest.history = {{model.keyId, model.groupPubKey, privmx::utils::Utils::getNowTimestamp(), caller, 1, 1}};
            rest.groupKeys = std::vector<core::server::GroupKeysEntry>{
                {.group = tree.groupId,
                 .keys = {{.keyId = model.groupKeys->keyId, .data = model.groupKeys->data, .groupEpoch = 1}}}
            };
            rest.publicMeta = {1, model.keyId, 1, model.publicMeta, 1, caller};
            rest.privateMeta = {1, model.keyId, 1, model.privateMeta, 1, caller};
            rest.publicMetaVersion = rest.privateMetaVersion = 1;
            return server::GroupCreateResult{.groupId = tree.groupId}.toJSON();
        }
        if (group == "groupGet") {
            if (tree.commits.empty()) {
                // No group created yet: refused as a bridge refuses an id it does not know.
                bridgeError<srv::GroupDoesNotExistException>();
            }
            const auto model = server::GroupGetModel::fromJSON(params);
            if (model.groupId != tree.groupId) {
                bridgeError<srv::GroupDoesNotExistException>(); // the one group this bridge serves is another
            }
            const bool plan = model.scope == std::optional<std::string>("plan");
            server::GroupInfo info = serve(caller, plan);
            if (model.forNewMembers.has_value()) {
                std::vector<std::int64_t> seats;
                for (const std::uint32_t seat :
                     treetest::choosePositions(tree.state, static_cast<std::uint32_t>(model.forNewMembers.value()))) {
                    seats.push_back(seat);
                }
                info.nextFreeSeats = seats;
            }
            onRead(caller, info);
            if (plan) {
                onPlanRead(info);
                ++planReads;
                sync->cv.notify_all();
            }
            return server::GroupGetResult{.group = info}.toJSON();
        }
        if (group == "groupGetPublicKey") {
            // The public read, honest: what `serve` holds, in the public shape, to a member or for a group visible
            // to the Context.
            const server::GroupInfo info = serve(tree.state.leafAssignment.at(0).value_or(caller), false);
            if (!visibleToContext && !TreeCommits::onRoster(info.users, info.managers, caller)) {
                onPublicRead();
                bridgeError<srv::AccessDeniedException>();
            }
            server::GroupPublicInfo pub;
            pub.id = info.id;
            pub.contextId = info.contextId;
            pub.resourceId = info.resourceId;
            pub.creator = rest.creator;
            pub.users = info.users;
            pub.managers = info.managers;
            pub.rosterVersion = info.rosterVersion;
            pub.keyVersion = info.keyVersion;
            pub.groupPubKey = info.groupPubKey;
            pub.policy = info.policy;
            pub.visibleTo = "context";
            pub.treeCommit = info.treeCommit.value();
            return server::GroupGetPublicKeyResult{.group = pub}.toJSON();
        }
        if (group == "groupGetTreeCommits") {
            const auto model = server::GroupGetTreeCommitsModel::fromJSON(params);
            const auto from = static_cast<std::uint64_t>(model.fromSeq);
            const auto to = static_cast<std::uint64_t>(model.toSeq.value_or(INT64_MAX));
            server::GroupGetTreeCommitsResult result = tree.commitsBetween(from, to);
            onCommits(from, to, result);
            return result.toJSON();
        }
        if (group == "groupList") {
            const server::GroupInfo info = serve(tree.state.leafAssignment.at(0).value_or(caller), false);
            // A members-only group is not listed to somebody outside it, as the Bridge lists none.
            if (!visibleToContext && !TreeCommits::onRoster(info.users, info.managers, caller)) {
                return server::GroupListResult{.groups = {}, .count = 0}.toJSON();
            }
            server::GroupSummary summary;
            summary.id = info.id;
            summary.groupPubKey = info.groupPubKey;
            summary.contextId = info.contextId;
            summary.resourceId = info.resourceId;
            summary.type = info.type;
            summary.creator = info.creator;
            summary.lastModifier = info.creator;
            summary.createDate = summary.lastModificationDate = 1;
            summary.publicMetaVersion = info.publicMetaVersion;
            summary.privateMetaVersion = info.privateMetaVersion;
            summary.rosterVersion = info.rosterVersion;
            summary.keyVersion = info.keyVersion;
            summary.policy = info.policy;
            onList(summary);
            return server::GroupListResult{.groups = {summary}, .count = 1}.toJSON();
        }
        if (group == "groupAddMembers") {
            const auto model = server::GroupAddMembersModel::fromJSON(params);
            received.push_back(model.commit);
            onAdd();
            std::vector<std::string> ids;
            std::vector<std::string> newManagers;
            for (const server::GroupAddMemberEntry& member : model.members) {
                ids.push_back(member.userId);
                if (member.role == "manager") {
                    newManagers.push_back(member.userId);
                }
            }
            std::vector<std::uint32_t> positions;
            for (const std::int64_t position : model.transition.positions) {
                positions.push_back(static_cast<std::uint32_t>(position));
            }
            std::vector<server::GroupTreeRefreshedNode> refreshed;
            for (const server::GroupTreeSeatedNode& node : model.transition.seatedNodes) {
                refreshed.push_back({node.nodeIndex, node.fromGeneration, node.generation, node.publicKey});
            }
            tree.commit(
                CommitOp::Add, caller, ids, positions, refreshed, model.transition.edges, std::nullopt, model.commit,
                newManagers
            );
            server::GroupDataEntry head;
            head.keyId = model.keyId;
            head.data = model.data;
            rest.data.push_back(head);
            rest.history.push_back(
                {model.keyId, rest.history.back().groupPubKey, privmx::utils::Utils::getNowTimestamp(), caller,
                 tree.rosterVersion, static_cast<int64_t>(tree.state.epoch)}
            );
            afterAdd();
            return Poco::Dynamic::Var();
        }
        if (group == "groupSelfUpdate") {
            const auto commit = server::GroupTreeCommit::fromJSON(params->getObject("commit"));
            received.push_back(commit);
            onSelfUpdate();
            // A key revocation (a later fix) sends no transition; every self-update here does.
            if (params->has("transition")) {
                const auto transition = server::GroupTreeSelfUpdateTransition::fromJSON(
                    params->getObject("transition")
                );
                tree.commit(
                    CommitOp::SelfUpdate, caller, {}, {}, transition.refreshedNodes, transition.edges, std::nullopt,
                    commit
                );
            }
            return Poco::Dynamic::Var();
        }
        if (group == "groupRemoveMembers") {
            const auto model = server::GroupRemoveMembersModel::fromJSON(params);
            received.push_back(model.commit);
            beforeRemoval(lock);
            tree.commit(
                CommitOp::Remove, caller, model.userIds, {}, model.transition.refreshedNodes,
                model.transition.edges, PublicKey::fromBase58DER(model.groupPubKey), model.commit
            );
            storeNewEpoch(caller, model);
            afterRemoval();
            return Poco::Dynamic::Var();
        }
        if (group == "groupGenerateNewKey") {
            const auto model = server::GroupGenerateNewKeyModel::fromJSON(params);
            received.push_back(model.commit);
            beforeRotation();
            tree.rotate(caller, model.grantEdge, PublicKey::fromBase58DER(model.groupPubKey), model.commit);
            onRotationCommit(tree.commits.back());
            storeNewEpoch(caller, model);
            afterRotation();
            return Poco::Dynamic::Var();
        }
        if (group == "groupUpdatePolicy") {
            const auto model = server::GroupUpdatePolicyModel::fromJSON(params);
            onPolicy(lock);
            tree.changePolicy(caller, model.policy);
            afterPolicy();
            return Poco::Dynamic::Var();
        }
        if (group == "groupSetRoles") {
            tree.setRoles(caller, server::GroupSetRolesModel::fromJSON(params).changes);
            afterRoles();
            return Poco::Dynamic::Var();
        }
        if (group == "groupUpdatePublicMeta" || group == "groupUpdatePrivateMeta") {
            const auto model = server::GroupUpdatePublicMetaModel::fromJSON(params);
            onMetaWrite();
            auto& plane = group == "groupUpdatePublicMeta" ? rest.publicMeta : rest.privateMeta;
            auto& version = group == "groupUpdatePublicMeta" ? rest.publicMetaVersion : rest.privateMetaVersion;
            version = model.version + 1;
            plane = {version, model.keyId, static_cast<int64_t>(tree.state.epoch), model.data, 1, caller};
            return Poco::Dynamic::Var();
        }
        if (group == "groupSendCustomEvent") {
            events.emplace_back(caller, server::GroupSendCustomEventModel::fromJSON(params));
            return Poco::Dynamic::Var();
        }
        if (group == "groupGetKeyArchive") {
            // `keyHistory` is left empty: the client takes past grant keys off the statements, never from here.
            const auto model = server::GroupGetKeyArchiveModel::fromJSON(params);
            server::GroupGetKeyArchiveResult result;
            result.keyVersion = static_cast<std::int64_t>(tree.state.epoch);
            result.eraFloor = eraFloor;
            if (model.spans.has_value()) {
                if (model.fromKeyVersion.has_value() || model.toKeyVersion.has_value() || model.spans->size() > 128) {
                    bridgeError<srv::InvalidParamsException>();
                }
                for (const server::GroupArchiveRung& rung : rungs) {
                    const bool asked = std::any_of(model.spans->begin(), model.spans->end(), [&](const auto& span) {
                        return span.at == rung.atKeyVersion && span.target == rung.targetKeyVersion;
                    });
                    if (servesSpans && asked && rung.targetKeyVersion >= eraFloor) {
                        result.rungs.push_back(rung);
                    }
                }
                onArchive(model, result);
                return result.toJSON();
            }
            std::vector<server::GroupArchiveRung> ascending = rungs;
            std::stable_sort(ascending.begin(), ascending.end(), [](const auto& a, const auto& b) {
                return a.atKeyVersion < b.atKeyVersion;
            });
            for (const server::GroupArchiveRung& rung : ascending) {
                if (rung.atKeyVersion >= model.fromKeyVersion.value_or(1) &&
                    rung.atKeyVersion <= model.toKeyVersion.value_or(INT64_MAX) && rung.targetKeyVersion >= eraFloor &&
                    result.rungs.size() < 256) { // a page, ascending, as the bridge serves a window
                    result.rungs.push_back(rung);
                }
            }
            onArchive(model, result);
            return result.toJSON();
        }
        if (group == "groupGetEpochKeys") {
            // The epochs whose key entry has one of the keyIds, or whose grant key is one of the given ones.
            const auto model = server::GroupGetEpochKeysModel::fromJSON(params);
            const auto keyIds = model.keyIds.value_or(std::vector<std::string>{});
            const auto pubKeys = model.groupPubKeys.value_or(std::vector<std::string>{});
            server::GroupGetEpochKeysResult result;
            result.keyVersion = static_cast<std::int64_t>(tree.state.epoch);
            for (const auto& entry : rest.groupKeys.value_or(std::vector<core::server::GroupKeysEntry>{})) {
                for (const auto& key : entry.keys) {
                    if (std::find(keyIds.begin(), keyIds.end(), key.keyId) != keyIds.end()) {
                        result.groupKeys.push_back({.group = entry.group, .keys = {key}});
                    }
                }
            }
            std::set<std::int64_t> listed;
            for (const auto& entry : rest.history) {
                if (std::find(pubKeys.begin(), pubKeys.end(), entry.groupPubKey) != pubKeys.end() &&
                    listed.insert(entry.keyVersion).second) {
                    result.keyHistory.push_back({.keyVersion = entry.keyVersion, .groupPubKey = entry.groupPubKey});
                }
            }
            onEpochKeys(result);
            return result.toJSON();
        }
        if (group == "groupRepairRung") {
            // The bridge's rules: a seated caller, a downward span at an existing epoch above the floor, one rung per
            // span per author, at most four per span.
            const auto model = server::GroupRepairRungModel::fromJSON(params);
            server::GroupArchiveRung rung = model.rung;
            if (!seatOf(tree.state, caller).has_value()) {
                bridgeError<srv::AccessDeniedException>();
            }
            if (rung.author.has_value() || rung.targetKeyVersion >= rung.atKeyVersion ||
                rung.atKeyVersion > static_cast<std::int64_t>(tree.state.epoch) || rung.targetKeyVersion < eraFloor) {
                throw archiveInvalid();
            }
            std::size_t inSpan = 0;
            for (const server::GroupArchiveRung& stored : rungs) {
                if (stored.atKeyVersion == rung.atKeyVersion && stored.targetKeyVersion == rung.targetKeyVersion) {
                    ++inSpan;
                    if (stored.author == std::optional<std::string>(caller)) {
                        throw archiveInvalid();
                    }
                }
            }
            if (inSpan >= 4) {
                throw archiveInvalid();
            }
            rung.author = caller;
            rungs.push_back(rung);
            return Poco::Dynamic::Var();
        }
        if (group == "groupDelete") {
            return Poco::Dynamic::Var();
        }
        if (group.rfind("space", 0) == 0) {
            return answerSpace(caller, group, params);
        }
        if (group == "groupSetVisibility") {
            onSetVisibility();
            visibleToContext = params->getValue<std::string>("visibleTo") == "context";
            return Poco::Dynamic::Var();
        }
        throw std::runtime_error("the fake bridge has no " + method);
    }
};

class Gateway : public privmx::privfs::RpcGateway {
public:
    Gateway(Bridge& bridge, const std::string& userId, const PrivateKey& sessionKey)
        : RpcGateway(privmx::rpc::AuthorizedConnection::Ptr(), std::nullopt), _bridge(bridge), _userId(userId),
          _sessionPub(sessionKey.getPublicKey().toBase58DER()) {}

    Poco::Dynamic::Var request(
        const std::string& method,
        Poco::JSON::Object::Ptr params,
        privmx::rpc::MessageSendOptionsEx,
        privmx::utils::CancellationToken::Ptr
    ) override {
        const Poco::Dynamic::Var result = _bridge.answer(_userId, _sessionPub, method, overTheWire(params));
        return result.isEmpty() ? result : Poco::Dynamic::Var(overTheWire(result));
    }
    bool isConnected() override { return true; }

private:
    Bridge& _bridge;
    std::string _userId;
    std::string _sessionPub;
};

// The application's: each user's real key, nobody else's. A key replaced by `changeUserKey` still vouches for what
// it signed before it was replaced, and for nothing after (the date is capped at now).
class Verifier : public core::UserVerifierInterface {
public:
    explicit Verifier(const Bridge& bridge) : _bridge(bridge) {}
    std::vector<bool> verify(const std::vector<core::VerificationRequest>& requests) override {
        ++*_bridge.verifierCalls;
        _bridge.onVerify();
        const std::int64_t now = privmx::utils::Utils::getNowTimestamp();
        std::vector<bool> verified;
        for (const auto& request : requests) {
            const auto user = _bridge.users.find(request.senderId);
            bool ok = user != _bridge.users.end() && user->second.getPublicKey().toBase58DER() == request.senderPubKey;
            if (const auto retired = _bridge.retiredKeys.find(request.senderId); !ok && retired != _bridge.retiredKeys.end()) {
                for (const auto& [pub, until] : retired->second) {
                    ok = ok || (pub == request.senderPubKey && std::min(request.date, now) <= until);
                }
            }
            verified.push_back(ok);
        }
        return verified;
    }

private:
    const Bridge& _bridge;
};

struct Client {
    std::shared_ptr<core::ConnectionImpl> connectionImpl = std::make_shared<core::ConnectionImpl>();
    core::Connection connection;
    GroupApi groupApi;
    std::shared_ptr<GroupApiImpl> api;

    // `store` set as the app sets it, right after connect; `identity` names the Bridge; `previous` is adopted
    // (Connection::adoptPreviousIdentity) before the GroupApi is created.
    Client(
        Bridge& bridge,
        const std::string& userId,
        const std::shared_ptr<core::PinStoreInterface>& store = nullptr,
        const std::optional<core::BridgeIdentity>& identity = std::nullopt,
        const std::optional<PrivateKey>& previous = std::nullopt
    ) {
        connectionImpl->setUserVerifier(std::make_shared<Verifier>(bridge));
        connectionImpl->connectOver(
            new Gateway(bridge, userId, bridge.users.at(userId)), bridge.users.at(userId), identity
        );
        connectionImpl->setPinStore(store);
        if (previous.has_value()) {
            connectionImpl->adoptPreviousIdentity(previous.value());
        }
        connection = ConnectionOf(connectionImpl);
        groupApi = GroupApi::create(connection);
        api = groupApi.getImpl();
    }

    std::string subscribe(const std::string& query) { return api->subscribeFor({query}).at(0); }

    void notify(const std::string& type, const Poco::Dynamic::Var& data, const std::string& subscription) {
        connectionImpl->getEventMiddleware()->emitNotificationEvent(
            type, core::NotificationEvent{
                      .source = core::EventSource::SERVER,
                      .type = type,
                      .data = overTheWire(data),
                      .version = 1,
                      .timestamp = 1,
                      .subscriptions = {subscription}
                  }
        );
    }
};

// Runs `body(i)` on `threads` threads released together, so their calls overlap as much as the scheduler allows.
void race(int threads, const std::function<void(int)>& body) {
    std::atomic<int> ready{0};
    std::vector<std::thread> running;
    for (int i = 0; i < threads; ++i) {
        running.emplace_back([&, i] {
            ready++;
            while (ready.load() < threads) {
                std::this_thread::yield();
            }
            body(i);
        });
    }
    for (auto& thread : running) {
        thread.join();
    }
}

std::string digestOf(const server::GroupTreeCommit& commit) {
    return TreeCommits::digest(TreeCommits::fromWire(commit));
}

std::string prevOf(const server::GroupTreeCommit& commit) {
    return TreeCommits::fromWire(commit).prevDigest;
}

// A bridge refusal that is not a lost race (`isRetryableCommitRejection`).
[[noreturn]] void refuse() {
    bridgeError<srv::AccessDeniedException>();
}

// `call` refused with `E` for `reason` (a fragment of `what()`): a SECURITY test that only checks the type passes
// when a later check throws the same type for another reason, and so misses the check it is about going away.
template<typename E>
void expectRefusal(const std::function<void()>& call, const std::string& reason) {
    try {
        call();
        ADD_FAILURE() << "not refused; expected: " << reason;
    } catch (const E& e) {
        EXPECT_NE(std::string(e.what()).find(reason), std::string::npos) << "refused for another reason: " << e.what();
    }
}

// Exposes the grantee resolution every container module runs on a create or an update.
class GrantingModule : public GroupAwareModuleApi {
public:
    using GroupAwareModuleApi::GroupAwareModuleApi;
    using GroupAwareModuleApi::resolveGroupEpochs;

private:
    std::pair<core::ModuleKeys, int64_t> getModuleKeysAndVersionFromServer(std::string) override {
        throw std::logic_error("not a module of its own");
    }
};

class GroupApiLyingBridge : public testing::Test {
protected:
    Bridge bridge;
    std::map<std::string, std::unique_ptr<Client>> clients;
    bool quiet = false; // every client's flush point (`runDueWork`) turned off as it is created
    // The device's store every client of this fixture gets (none by default), and the Bridge it names.
    std::shared_ptr<MemoryPinStore> store;
    std::optional<core::BridgeIdentity> bridgeIdentity;
    std::vector<std::unique_ptr<Client>> siblings; // further live clients of a user, on the same store

    void SetUp() override {
        for (const std::string id : {"alice", "bob", "carol"}) {
            bridge.users.emplace(id, PrivateKey::generateRandom());
        }
        core::EventQueueImpl::getInstance()->clear();
    }

    void TearDown() override {
        siblings.clear();
        clients.clear();
    }

    // Another live instance (a tab, a process) of `userId` on the fixture's store.
    GroupApiImpl& sibling(const std::string& userId) {
        siblings.push_back(std::make_unique<Client>(bridge, userId, store, bridgeIdentity));
        if (quiet) {
            GroupApiImplTestAccess::stopDueWork(*siblings.back()->api);
        }
        return *siblings.back()->api;
    }

    // A session gone without its destructor (a killed browser tab or mobile process): nothing saved on the way out.
    void kill(const std::string& userId) {
        (void)clients.at(userId).release();
        clients.erase(userId);
    }

    // The record `userId`'s slot (on the fixture's Bridge) holds for the group, opened with `key`.
    std::optional<TreeVerifier::Pin> storedPin(
        const std::string& groupId,
        const PrivateKey& key,
        const std::string& kind = "group-pins/"
    ) {
        const std::string slot = store->keyWith(kind, "/" + key.getPublicKey().toBase58DER());
        const auto body = core::LocalSeal(key, PinBlob::LABEL, PinBlob::VERSION, slot).open(store->get(slot));
        const auto pins = body.has_value() ? PinBlob::decode(body.value()) : std::nullopt;
        if (!pins.has_value() || pins->tree.count(groupId) == 0) {
            return std::nullopt;
        }
        return pins->tree.at(groupId);
    }

    std::size_t count(const std::string& caller, const std::string& method) {
        std::unique_lock<std::mutex> guard(bridge.sync->m);
        return bridge.count(caller, method);
    }

    int removeTwoOnOneHead(const std::string& groupId, const std::function<void()>& firstArrives);

    // Replaces every stored rung of the span with one that opens with no epoch's key.
    void corrupt(std::int64_t at, std::int64_t target) {
        std::unique_lock<std::mutex> guard(bridge.sync->m);
        for (server::GroupArchiveRung& rung : bridge.rungs) {
            if (rung.atKeyVersion == at && rung.targetKeyVersion == target) {
                rung.data = LadderKeys::sealRung(
                    PrivateKey::generateRandom(), RungSpan{static_cast<std::uint32_t>(at), static_cast<std::uint32_t>(target)},
                    PrivateKey::generateRandom().getPublicKey(), PrivateKey::generateRandom()
                );
            }
        }
    }

    // The group of four the repair tests start from, with bob holding epoch 1 and alice having removed dave since.
    std::string groupAtEpoch2WithBobHoldingEpoch1() {
        bridge.users.emplace("dave", PrivateKey::generateRandom());
        const std::string groupId = createGroup({"alice", "bob", "carol", "dave"});
        client("bob").resolveGroupPrivKey(groupId);
        client("alice").removeGroupMembers(groupId, {"dave"});
        return groupId;
    }

    GroupApiImpl& client(const std::string& userId) {
        auto& client = clients[userId];
        if (!client) {
            client = std::make_unique<Client>(bridge, userId, store, bridgeIdentity);
            if (quiet) {
                GroupApiImplTestAccess::stopDueWork(*client->api);
            }
        }
        return *client->api;
    }

    // A session of `userId` (whose identity key changed) that adopted `previous` right after connect
    // (Connection::adoptPreviousIdentity), replacing any session it had.
    GroupApiImpl& clientAdopting(const std::string& userId, const PrivateKey& previous) {
        auto& client = clients[userId];
        client = std::make_unique<Client>(bridge, userId, store, bridgeIdentity, previous);
        if (quiet) {
            GroupApiImplTestAccess::stopDueWork(*client->api);
        }
        return *client->api;
    }

    void addUsers(const std::vector<std::string>& ids) {
        for (const std::string& id : ids) {
            bridge.users.emplace(id, PrivateKey::generateRandom());
        }
    }

    // The bridge's state put back as it was at `snapshot` (the statement it took is gone).
    void rollBackTo(const Bridge& snapshot) {
        bridge.tree = snapshot.tree;
        bridge.rest = snapshot.rest;
    }

    // A member, other than the creator, whose own keyed path needs a self-update right after the group is created
    // (a node the creator set that it is not seated under). Empty if none.
    std::string memberNeedingSelfUpdate(const std::vector<std::string>& members) {
        for (const std::string& id : members) {
            if (id != "alice" && GroupKeyResolver::nodeNeedingSelfUpdate(bridge.serve(id, false)).has_value()) {
                return id;
            }
        }
        return {};
    }

    core::UserWithPubKey user(const std::string& id) {
        return {.userId = id, .pubKey = bridge.users.at(id).getPublicKey().toBase58DER()};
    }

    // Created by alice, a manager; the others users. Under the open policy unless a test says otherwise, so every
    // member may commit.
    std::string createGroup(
        const std::vector<std::string>& members,
        const std::optional<GroupRulesUpdate>& policy = OPEN,
        const std::vector<std::string>& managers = {"alice"}
    ) {
        std::vector<core::UserWithPubKey> users;
        std::vector<core::UserWithPubKey> managerKeys;
        for (const auto& id : members) {
            (std::find(managers.begin(), managers.end(), id) != managers.end() ? managerKeys : users).push_back(user(id));
        }
        return client("alice").createGroup(
            CONTEXT, users, managerKeys, core::Buffer::from("public"), core::Buffer::from("private"), policy
        );
    }

    // A self-update `committer` signs and the bridge stores: the next seq, with the epoch, roster and keys unchanged.
    void selfUpdateBy(const std::string& committer, std::optional<std::uint64_t> date = std::nullopt) {
        const PrivateKey& priv = bridge.users.at(committer);
        const TreeGroupState served = GroupKeyResolver::toTreeState(bridge.serve(committer, true));
        TreeKeyCache cache;
        TreeKeys keys(cache);
        ASSERT_EQ(keys.climbToGrantKey(served, committer, priv, false).failure, ClimbFailure::None);
        std::vector<TreeMember> members;
        for (const auto& [id, key] : bridge.users) {
            members.push_back(TreeMember{id, key.getPublicKey()});
        }
        treetest::setMemberKeys(keys, members);
        const CommitPlan plan = keys.planSelfUpdate(served, committer, priv);
        const auto wire = TreeWire::toSelfUpdateTransition(plan, bridge.tree.state.epoch);
        CommitStatement statement = TreeCommits::statementFor(
            plan, CommitOp::SelfUpdate, bridge.tree.groupId,
            date.value_or(static_cast<std::uint64_t>(privmx::utils::Utils::getNowTimestamp())), bridge.tree.state.epoch,
            bridge.tree.state.grantPublicKey.toBase58DER(), static_cast<std::uint64_t>(bridge.tree.rosterVersion),
            seatedIn(bridge.tree.state), committer, {}, {}
        );
        statement.prevDigest = TreeCommits::digest(TreeCommits::fromWire(bridge.tree.commits.back()));
        TreeCommits::sign(statement, priv);
        bridge.tree.commit(
            CommitOp::SelfUpdate, committer, {}, {}, wire.refreshedNodes, wire.edges, std::nullopt,
            TreeCommits::toWire(statement)
        );
    }

    // A plan `committer` makes off the served plan view, as a client of its own would (no GroupApiImpl, so no check of
    // its role: a colluding member, or the bridge's own statement under a member's key).
    CommitPlan planBy(const std::string& committer, const std::function<CommitPlan(TreeKeys&, const TreeGroupState&)>& plan) {
        const PrivateKey& priv = bridge.users.at(committer);
        const TreeGroupState served = GroupKeyResolver::toTreeState(bridge.serve(committer, true));
        TreeKeyCache cache;
        TreeKeys keys(cache);
        EXPECT_EQ(keys.climbToGrantKey(served, committer, priv, false).failure, ClimbFailure::None);
        std::vector<TreeMember> members;
        for (const auto& [id, key] : bridge.users) {
            members.push_back(TreeMember{id, key.getPublicKey()});
        }
        treetest::setMemberKeys(keys, members);
        return plan(keys, served);
    }

    CommitStatement signedBy(const std::string& committer, CommitStatement statement) {
        statement.prevDigest = TreeCommits::digest(TreeCommits::fromWire(bridge.tree.commits.back()));
        TreeCommits::sign(statement, bridge.users.at(committer));
        return statement;
    }

    // A removal `committer` signs and the bridge stores (tree only), whatever the policy says.
    void removalBy(const std::string& committer, const std::vector<std::string>& leaving) {
        const CommitPlan plan = planBy(committer, [&](TreeKeys& keys, const TreeGroupState& served) {
            return keys.planRemoval(served, leaving, committer, bridge.users.at(committer));
        });
        std::vector<std::string> members;
        for (const std::string& id : seatedIn(bridge.tree.state)) {
            if (std::find(leaving.begin(), leaving.end(), id) == leaving.end()) {
                members.push_back(id);
            }
        }
        const CommitStatement statement = signedBy(committer, TreeCommits::statementFor(
            plan, CommitOp::Remove, bridge.tree.groupId, static_cast<std::uint64_t>(privmx::utils::Utils::getNowTimestamp()),
            bridge.tree.state.epoch + 1, plan.grantKey.getPublicKey().toBase58DER(),
            static_cast<std::uint64_t>(bridge.tree.rosterVersion + 1), members, committer, {}, leaving
        ));
        const auto wire = TreeWire::toRemovalTransition(plan, bridge.tree.state.epoch);
        bridge.tree.commit(
            CommitOp::Remove, committer, leaving, {}, wire.refreshedNodes, wire.edges, plan.grantKey.getPublicKey(),
            TreeCommits::toWire(statement)
        );
    }

    // `sender`'s custom event as the bridge delivers it to alice's subscription on `channel`, under `author`.
    GroupCustomEventData deliver(
        const std::string& groupId,
        const std::string& channel,
        std::size_t sent,
        const std::string& author
    ) {
        client("alice");
        Client& alice = *clients.at("alice");
        const std::string subscription = alice.subscribe(
            alice.api->buildCustomEventSubscriptionQuery(channel, EventSelectorType::GROUP_ID, groupId)
        );
        alice.notify(
            "custom",
            server::GroupCustomEventData{
                .id = groupId,
                .eventData = bridge.events.at(sent).second.data,
                .author = {.id = author, .pub = bridge.users.at(author).getPublicKey().toBase58DER()}
            }
                .toJSON(),
            subscription
        );
        return Events::extractGroupCustomEvent(nextEvent("groupCustom")).data;
    }
};

} // namespace

TEST_F(GroupApiLyingBridge, SECURITY_EveryKeyReadRefusesAStateRolledBackBelowThePin) {
    // `getGroup` and `readGroupForKeys` (under `encrypt`) verify the tree on the answer they use.
    const std::string groupId = createGroup({"alice", "bob"});
    const Bridge atSeq1 = bridge;
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId); // reads seq 2, pins it
    bridge.tree = atSeq1.tree;
    EXPECT_THROW(client("alice").getGroup(groupId), GroupHistoryForkException);
    EXPECT_THROW(client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("x"), {}), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, SECURITY_AKeyCachedBehindTheVerifiedEpochIsReadAgainBeforeSealing) {
    // `currentEncKey`: alice's cached head is from before carol's removal, which a later read of hers verified.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("warm"), {});
    client("bob").removeGroupMembers(groupId, {"carol"});
    client("alice").resolveGroupPrivKey(groupId); // pins epoch 2
    const Envelope sealed = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("after"), {});
    EXPECT_EQ(GroupEnvelopeEncryptor().peek(sealed).keyId, bridge.rest.data.back().keyId)
        << "sealed under the key carol still holds";
}

TEST_F(GroupApiLyingBridge, SECURITY_ADeletionEventLeavesThePinsInPlace) {
    // `groupDeleted` is the bridge's word alone; after it, the state from before the pin is still a rollback.
    const std::string groupId = createGroup({"alice", "bob"});
    const Bridge atSeq1 = bridge;
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId);
    Client& alice = *clients.at("alice");
    alice.notify(
        "groupDeleted", server::GroupDeletedEventData{.groupId = groupId, .contextId = CONTEXT}.toJSON(),
        alice.subscribe(alice.api->buildSubscriptionQuery(EventType::GROUP_DELETE, EventSelectorType::CONTEXT_ID, CONTEXT))
    );
    nextEvent("groupDeleted");
    bridge.tree = atSeq1.tree;
    EXPECT_THROW(client("alice").getGroup(groupId), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, SECURITY_ADeletedGroupsKeysAreNotServedToAGroupRecreatedUnderItsId) {
    // A former member who knows the resourceId re-creates the id; alice's memoized epoch 1 key is not its key.
    const std::string groupId = createGroup({"alice", "bob"});
    client("alice").resolveGroupPrivKey(groupId, 1);
    client("alice").deleteGroup(groupId);
    FakeBridge recreated = bridge.tree;
    recreated.commits.clear();
    TreeKeyCache cache;
    TreeKeys keys(cache);
    const PrivateKey& bob = bridge.users.at("bob");
    const CommitPlan plan = keys.planCreate(
        {TreeMember{"alice", bridge.users.at("alice").getPublicKey()}, TreeMember{"bob", bob.getPublicKey()}}, "bob", bob
    );
    CommitStatement genesis = TreeCommits::statementFor(
        plan, CommitOp::Create, recreated.resourceId, privmx::utils::Utils::getNowTimestamp(), 1,
        plan.grantKey.getPublicKey().toBase58DER(), 1, {"alice", "bob"}, "bob", {}, {}
    );
    TreeCommits::sign(genesis, bob);
    recreated.create(
        TreeWire::toCreateTree(plan), plan.grantKey.getPublicKey(), "bob", TreeCommits::toWire(genesis), {}, OPEN_POLICY
    );
    bridge.tree = recreated;
    EXPECT_THROW(client("alice").resolveGroupPrivKey(groupId, 1), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, SECURITY_AnEventIsTakenOnlyFromTheUserWhoseKeySignedIt) {
    // The bridge names the sender; the UserVerifier must vouch for that name with the key that signed.
    const std::string groupId = createGroup({"alice", "bob"});
    client("bob").sendCustomEvent(groupId, "chat", core::Buffer::from("hi"), {});
    const GroupCustomEventData honest = deliver(groupId, "chat", 0, "bob");
    EXPECT_FALSE(honest.error.has_value());
    EXPECT_EQ(honest.payload.stdString(), "hi");
    EXPECT_TRUE(deliver(groupId, "chat", 0, "carol").error.has_value()) << "bob's event passed off as carol's";
}

TEST_F(GroupApiLyingBridge, SECURITY_AnEventIsTakenOnlyOnTheChannelItWasSealedFor) {
    // The channel name is in the signed payload; the bridge moving an event to another channel is refused.
    const std::string groupId = createGroup({"alice", "bob"});
    client("bob").sendCustomEvent(groupId, "admin", core::Buffer::from("promote me"), {});
    EXPECT_TRUE(deliver(groupId, "chat", 0, "bob").error.has_value());
}

TEST_F(GroupApiLyingBridge, SECURITY_AnEventIsTakenOnlyUnderTheCurrentEpochsKey) {
    // A removed member still holds the epoch it was removed from, and seals events with it.
    const std::string groupId = createGroup({"alice", "bob"});
    client("bob").encrypt(groupId, NOWHERE, core::Buffer::from("warm"), {}); // bob's client caches the epoch 1 key
    client("alice").removeGroupMembers(groupId, {"bob"});
    client("bob").sendCustomEvent(groupId, "chat", core::Buffer::from("still here"), {});
    EXPECT_TRUE(deliver(groupId, "chat", 0, "bob").error.has_value());
}

TEST_F(GroupApiLyingBridge, SECURITY_AnEventIsNotTakenUnderAKeyCachedBehindThePinnedEpoch) {
    // alice's cached head is from before carol removed bob, which a later read of hers verified (epoch 2); bob still
    // seals under epoch 1. The cache alone must not make that key current.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("warm"), {}); // alice caches epoch 1's head
    client("bob").encrypt(groupId, NOWHERE, core::Buffer::from("warm"), {});   // and so does bob
    client("carol").removeGroupMembers(groupId, {"bob"});
    client("alice").resolveGroupPrivKey(groupId); // pins epoch 2; the cached head stays
    client("bob").sendCustomEvent(groupId, "chat", core::Buffer::from("still here"), {});
    EXPECT_TRUE(deliver(groupId, "chat", 0, "bob").error.has_value());
}

TEST_F(GroupApiLyingBridge, SECURITY_ACallersGrantKeyOtherThanThePinnedOneIsNotWrappedTo) {
    // A module granting a container to a group takes the caller's grant key only exactly at the pin.
    const std::string groupId = createGroup({"alice", "bob"});
    Client& alice = *clients.at("alice");
    GrantingModule module(
        alice.connectionImpl->getUserPrivKey(), alice.connectionImpl->getKeyProvider(), "",
        alice.connectionImpl->getEventMiddleware(), alice.connection, alice.groupApi
    );
    std::vector<core::GroupGrantWithKey> grants{{
        .groupId = groupId,
        .role = "manager",
        .groupPubKey = PrivateKey::generateRandom().getPublicKey().toBase58DER(),
        .groupEpoch = 1,
    }};
    std::unordered_map<std::string, core::GroupEpochInfo> cache;
    module.resolveGroupEpochs(CONTEXT, grants, cache);
    EXPECT_EQ(grants.at(0).groupPubKey, bridge.tree.state.grantPublicKey.toBase58DER());
}

TEST_F(GroupApiLyingBridge, SECURITY_ARemovalDoesNotReSignAPlaneTheRemovedMemberTaggedSince) {
    // Bob's entry v2 is what alice reads before removing him; v3, tagged by bob under the epoch 1 key he keeps,
    // is what the bridge serves her refresh. Re-signing it would launder bob's write into the new epoch.
    const std::string groupId = createGroup({"alice", "bob"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob, a member"), 1);
    const server::GroupMetaEntry v2 = bridge.rest.publicMeta;
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob, after the fact"), 2);
    const server::GroupMetaEntry v3 = bridge.rest.publicMeta;
    bridge.rest.publicMeta = v2;
    bridge.rest.publicMetaVersion = 2;
    bridge.afterRemoval = [&] {
        bridge.rest.publicMeta = v3;
        bridge.rest.publicMetaVersion = 3;
    };
    client("alice").removeGroupMembers(groupId, {"bob"});
    EXPECT_EQ(bridge.rest.publicMeta.author, "bob");
    EXPECT_EQ(bridge.rest.publicMeta.keyVersion, 1) << "alice re-signed bob's late entry under epoch 2";
}

TEST_F(GroupApiLyingBridge, SECURITY_NoSecondStatementIsSignedAtASeqTheBridgeCalledALostRace) {
    // The bridge takes alice's removal at seq 2, calls it a lost race and serves seq 1 again. A retry
    // planned there would sign a second statement at seq 2, a fork of the bridge's choosing.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge atSeq1 = bridge;
    int removals = 0;
    bridge.afterRemoval = [&] {
        ++removals;
        bridge.tree = atSeq1.tree;
        bridge.rest = atSeq1.rest;
        bridgeError<srv::GroupRotatedAlreadyException>();
    };
    EXPECT_THROW(client("alice").removeGroupMembers(groupId, {"carol"}), GroupDataIntegrityException);
    EXPECT_EQ(removals, 1);
}

TEST_F(GroupApiLyingBridge, SECURITY_ACommitAfterAStatementDatedAheadOfTheClockIsDatedAsIt) {
    // The client half: the bridge takes a date past its tolerance only when it equals the extended statement's,
    // so alice must sign exactly bob's forward date (chainTo's max), not her own clock and not anything later.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const auto ahead = static_cast<std::uint64_t>(privmx::utils::Utils::getNowTimestamp()) + 15 * 60 * 1000;
    selfUpdateBy("bob", ahead);
    client("alice").removeGroupMembers(groupId, {"carol"});
    const CommitStatement removal = TreeCommits::fromWire(bridge.tree.commits.back());
    EXPECT_EQ(removal.seq, 3u);
    EXPECT_EQ(removal.date, ahead);
}

// Without the handle's lock these race on one EnvelopeFileState: heap corruption, duplicate or skipped chunk
// indices, two envelopes from one handle. A plain build shows it in most runs; under ThreadSanitizer every run
// (configure a separate build dir with -DCMAKE_CXX_FLAGS="-fsanitize=thread -g -O1", as the commented-out lines at
// the top of CMakeLists.txt, and run --gtest_filter='*ConcurrentChunks*:*ConcurrentFinishes*').
TEST_F(GroupApiLyingBridge, SECURITY_ConcurrentChunksOnOneFileHandleSealOneWholeFile) {
    using E = GroupEnvelopeEncryptor;
    const std::string groupId = createGroup({"alice", "bob"});
    GroupApi& api = clients.at("alice")->groupApi;
    constexpr int THREADS = 8;
    constexpr int CALLS = 8;
    constexpr std::size_t PIECE = 1000;
    const core::Buffer piece = core::Buffer::from(std::string(PIECE, 'x'));

    // Encrypt: every call seals one chunk, whatever the interleaving.
    const FileHandle writer = api.beginFileEncryption(groupId, NOWHERE);
    std::mutex outMutex;
    std::vector<std::string> chunks;
    race(THREADS, [&](int) {
        for (int i = 0; i < CALLS; ++i) {
            std::string sealed = api.encryptFileChunk(writer, piece).stdString();
            std::lock_guard lock(outMutex);
            chunks.push_back(std::move(sealed));
        }
    });
    ASSERT_EQ(chunks.size(), static_cast<std::size_t>(THREADS * CALLS));
    const Envelope envelope = api.finishFileEncryption(writer);

    // The envelope lists every chunk once: each one opens at exactly one position, all positions distinct.
    const FileHandle probe = api.beginFileDecryption(groupId, NOWHERE, envelope, ANY);
    std::set<int> indices;
    for (const auto& chunk : chunks) {
        std::vector<int> opensAt;
        for (int k = 0; k < THREADS * CALLS; ++k) {
            api.seekInEncryptedFile(probe, k * PIECE);
            try {
                if (api.decryptFileChunk(probe, core::Buffer::from(chunk)).stdString() == std::string(PIECE, 'x')) {
                    opensAt.push_back(k);
                }
            } catch (const core::Exception&) {}
        }
        ASSERT_EQ(opensAt.size(), 1u);
        indices.insert(opensAt.at(0));
    }
    EXPECT_EQ(indices.size(), static_cast<std::size_t>(THREADS * CALLS));
    EXPECT_FALSE(api.finishFileDecryption(probe).complete);

    // Decrypt: four threads push the chunks of a well-formed file from a shared cursor while a fifth seeks back.
    // Chunk and index can mismatch, so refusals are expected; what must not happen is a crash or a wrong plaintext.
    constexpr std::size_t SEALED = encryptedChunkSizeFor(E::CHUNK_SIZE);
    const FileHandle sealer = api.beginFileEncryption(groupId, NOWHERE);
    const std::string whole =
        api.encryptFileChunk(sealer, core::Buffer::from(std::string(THREADS * E::CHUNK_SIZE, 'x'))).stdString();
    const Envelope ordered = api.finishFileEncryption(sealer);
    ASSERT_EQ(whole.size(), THREADS * SEALED);
    const FileHandle reader = api.beginFileDecryption(groupId, NOWHERE, ordered, ANY);
    std::atomic<int> cursor{0};
    std::atomic<int> wrong{0};
    race(5, [&](int thread) {
        if (thread == 4) {
            for (int i = 0; i < 4; ++i) {
                api.seekInEncryptedFile(reader, 0);
                std::this_thread::yield();
            }
            return;
        }
        for (int at = cursor++; at < THREADS; at = cursor++) {
            try {
                const core::Buffer chunk = core::Buffer::from(whole.substr(at * SEALED, SEALED));
                const std::string plain = api.decryptFileChunk(reader, chunk).stdString();
                if (plain.size() > E::CHUNK_SIZE || plain.find_first_not_of('x') != std::string::npos) {
                    wrong++;
                }
            } catch (const core::Exception&) {}
        }
    });
    EXPECT_EQ(wrong.load(), 0);
    try {
        api.finishFileDecryption(reader);
    } catch (const core::Exception&) {}
}

TEST_F(GroupApiLyingBridge, SECURITY_ConcurrentFinishesCloseAFileHandleOnce) {
    // The first finish closes the handle under its lock; the other is refused, never a second envelope.
    const std::string groupId = createGroup({"alice", "bob"});
    GroupApi& api = clients.at("alice")->groupApi;
    for (int iteration = 0; iteration < 300; ++iteration) {
        const FileHandle handle = api.beginFileEncryption(groupId, NOWHERE);
        api.encryptFileChunk(handle, core::Buffer::from(std::string(16, 'x')));
        std::atomic<int> envelopes{0};
        std::atomic<int> refused{0};
        race(2, [&](int) {
            try {
                api.finishFileEncryption(handle);
                envelopes++;
            } catch (const core::InvalidParamsException&) {
                refused++;
            }
        });
        ASSERT_EQ(envelopes.load(), 1) << "iteration " << iteration;
        ASSERT_EQ(refused.load(), 1) << "iteration " << iteration;
    }
}

TEST_F(GroupApiLyingBridge, AOneMemberGroupRotatesOntoItsMembersOwnKeyAndReadsBack) {
    // The one-leaf root is alice's own leaf, so the new grant key is wrapped to her own key; her metadata is
    // carried up to the new epoch, and a fresh client of hers, with nothing cached, reads the group.
    const std::string groupId = createGroup({"alice"});
    const std::string before = bridge.tree.state.grantPublicKey.toBase58DER();
    client("alice").rotateGroupKey(groupId);
    ASSERT_EQ(bridge.tree.state.epoch, 2u);
    EXPECT_NE(bridge.tree.state.grantPublicKey.toBase58DER(), before);
    ASSERT_EQ(bridge.tree.state.edges.size(), 1u);
    EXPECT_EQ(edgeIdentity(bridge.tree.state.edges[0]), "grant@2>user:alice");
    EXPECT_EQ(bridge.rest.privateMeta.keyVersion, 2) << "the metadata stayed under the replaced key";
    clients.erase("alice");
    const Group group = client("alice").getGroup(groupId);
    EXPECT_FALSE(group.error.has_value());
    EXPECT_EQ(group.keyVersion, 2);
    EXPECT_EQ(group.privateMeta.stdString(), "private");
}

TEST_F(GroupApiLyingBridge, ARotationOfALargerGroupIsReadByEveryMember) {
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("alice").rotateGroupKey(groupId);
    ASSERT_EQ(bridge.tree.state.epoch, 2u);
    for (const std::string id : {"bob", "carol"}) {
        const Group group = client(id).getGroup(groupId);
        EXPECT_FALSE(group.error.has_value()) << id;
        EXPECT_EQ(group.keyVersion, 2) << id;
    }
}

TEST_F(GroupApiLyingBridge, SECURITY_ARotationIsNotPlannedOnAStateRolledBackBelowThePin) {
    // The new grant key goes to the root the bridge serves: planned only on a state verified against the pin, or a
    // rolled-back root (a key a since-removed member may hold) would receive it.
    const std::string groupId = createGroup({"alice", "bob"});
    const Bridge atSeq1 = bridge;
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId); // reads seq 2, pins it
    bridge.tree = atSeq1.tree;
    EXPECT_THROW(client("alice").rotateGroupKey(groupId), GroupHistoryForkException);
    EXPECT_EQ(bridge.tree.commits.size(), 1u) << "nothing was committed";
}

TEST_F(GroupApiLyingBridge, AGrantKeySignedInItsUncompressedSpellingIsStillTheEpochsKey) {
    // bob's rotation is signed (by bob) with the new grant key spelled uncompressed, and served that way. alice's
    // cached grant key is the same point: she rotates and removes on, history kept.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    std::string spelled;
    bridge.onRotationCommit = [&](server::GroupTreeCommit& commit) {
        CommitStatement statement = TreeCommits::fromWire(commit);
        spelled = privmx::utils::Base58::encodeWithChecksum(
            PublicKey::fromBase58DER(statement.groupPubKey).getEcc().getPublicKey(false)
        );
        statement.groupPubKey = spelled;
        TreeCommits::sign(statement, bridge.users.at("bob"));
        commit = TreeCommits::toWire(statement);
    };
    bridge.onRead = [&](const std::string&, server::GroupInfo& info) {
        if (info.keyVersion == 2 && !spelled.empty()) {
            info.groupPubKey = spelled;
        }
    };
    try {
        client("bob").rotateGroupKey(groupId);
    } catch (...) {} // bob's own pin holds the statement as he signed it
    bridge.onRotationCommit = [](server::GroupTreeCommit&) {};
    ASSERT_FALSE(spelled.empty());
    ASSERT_EQ(bridge.tree.state.epoch, 2u);
    const Bridge atEpoch2 = bridge;
    EXPECT_NO_THROW(client("alice").rotateGroupKey(groupId));
    EXPECT_EQ(bridge.tree.state.epoch, 3u);
    rollBackTo(atEpoch2);
    bridge.rungs = atEpoch2.rungs;
    clients.erase("alice");
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    EXPECT_EQ(bridge.tree.state.epoch, 3u);
    EXPECT_TRUE(std::any_of(bridge.rungs.begin(), bridge.rungs.end(), [](const server::GroupArchiveRung& rung) {
        return rung.atKeyVersion == 3 && rung.targetKeyVersion == 2;
    })) << "the removal kept history: the unit rung down to epoch 2";
}

TEST_F(GroupApiLyingBridge, ARotationOvertakenByASelfUpdateIsPlannedAgain) {
    // bob's self-update re-keys the root between alice's read and her submit; keyVersion and rosterVersion stay, so
    // only the grant edge's child generation is stale. That is a lost race like any other: re-read, re-plan, commit.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    int rotations = 0;
    bridge.beforeRotation = [&] {
        if (++rotations == 1) {
            selfUpdateBy("bob");
        }
    };
    client("alice").rotateGroupKey(groupId);
    EXPECT_EQ(rotations, 2);
    ASSERT_EQ(bridge.tree.state.epoch, 2u);
    for (const std::string id : {"bob", "carol"}) {
        const Group group = client(id).getGroup(groupId);
        EXPECT_FALSE(group.error.has_value()) << id;
        EXPECT_EQ(group.keyVersion, 2) << id;
    }
}

// The client releases at most one statement per prevDigest while the first could still be applied. Each
// test turns the deferred self-updates off (`quiet`), so `received` holds only what the test's own calls sent.

TEST_F(GroupApiLyingBridge, SECURITY_AnErrorThatIsNotALostRaceMakesTheRetryResendTheSameStatement) {
    // The bridge takes the removal, then answers ACCESS_DENIED and serves seq 1 again. A retry planned there would be
    // a second statement at seq 2: a fork the bridge chose, with no concurrency needed.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge atSeq1 = bridge;
    int removals = 0;
    bridge.afterRemoval = [&] {
        if (removals++ == 0) {
            rollBackTo(atSeq1);
            refuse();
        }
    };
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    ASSERT_EQ(bridge.received.size(), 2u);
    EXPECT_EQ(bridge.received[1].serialize(), bridge.received[0].serialize()) << "the retry signed a new statement at seq 2";
}

TEST_F(GroupApiLyingBridge, SECURITY_ADroppedAnswerIsNotSignedAgain) {
    // The removal is applied and the answer lost; the retry finds its own statement at the head and sends nothing.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    int removals = 0;
    bridge.afterRemoval = [&] {
        if (removals++ == 0) {
            throw std::runtime_error("connection dropped");
        }
    };
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    EXPECT_EQ(bridge.received.size(), 1u);
}

TEST_F(GroupApiLyingBridge, SECURITY_ADifferentCommitCompletesTheUnresolvedOneFirst) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge atSeq1 = bridge;
    int removals = 0;
    bridge.afterRemoval = [&] {
        if (removals++ == 0) {
            rollBackTo(atSeq1);
            refuse();
        }
    };
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"bob"}));
    ASSERT_EQ(bridge.received.size(), 3u);
    EXPECT_EQ(bridge.received[1].serialize(), bridge.received[0].serialize()) << "carol's removal resent first";
    EXPECT_EQ(prevOf(bridge.received[2]), digestOf(bridge.received[0])) << "bob's removal extends it";
}

TEST_F(GroupApiLyingBridge, ADifferentCommitResendsTheUnresolvedOneOnceThenPlansAfresh) {
    // Carol's removal has no known outcome and the bridge keeps refusing it. bob's removal resends it
    // once, byte for byte, then drops it and plans its own statement at the same head. Two statements at one prevDigest
    // are then possible: the fork boundary (a bridge able to do this can as well withhold the removal).
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge atSeq1 = bridge;
    const std::string atP = digestOf(bridge.tree.commits.back());
    bridge.afterRemoval = [&] {
        rollBackTo(atSeq1);
        refuse();
    };
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"bob"}));
    ASSERT_EQ(bridge.received.size(), 3u);
    EXPECT_EQ(bridge.received[1].serialize(), bridge.received[0].serialize()) << "carol's removal resent first";
    EXPECT_EQ(prevOf(bridge.received[2]), atP) << "bob's removal planned at the same head";
    EXPECT_NE(bridge.received[2].serialize(), bridge.received[0].serialize());
}

namespace {
// Each distinct statement the bridge received at its own prevDigest (a resend is the same statement).
bool noTwoStatementsShareAPrevDigest(const std::vector<server::GroupTreeCommit>& received) {
    std::map<std::string, std::string> prevByDigest;
    for (const server::GroupTreeCommit& commit : received) {
        prevByDigest[digestOf(commit)] = prevOf(commit);
    }
    std::set<std::string> prevs;
    for (const auto& [digest, prev] : prevByDigest) {
        prevs.insert(prev);
    }
    return prevs.size() == prevByDigest.size();
}
} // namespace

// Two threads of alice's client, removing bob and carol. Whichever reaches the bridge first waits there until the
// other has read the head it was planned on, then `firstArrives` runs (it may throw to refuse). Returns the failures.
int GroupApiLyingBridge::removeTwoOnOneHead(const std::string& groupId, const std::function<void()>& firstArrives) {
    GroupApiImpl& alice = client("alice");
    const int readsBefore = bridge.planReads;
    bool waited = false;
    bool bothRead = false;
    bridge.beforeRemoval = [&](std::unique_lock<std::mutex>& lock) {
        if (std::exchange(waited, true)) {
            return;
        }
        // Bounded only so that a regression fails rather than hangs: the other thread's read takes no lock of ours.
        bothRead = bridge.sync->cv.wait_for(lock, std::chrono::seconds(30), [&] {
            return bridge.planReads >= readsBefore + 2;
        });
        firstArrives();
    };
    std::atomic<int> failures{0};
    std::thread other([&] {
        try {
            alice.removeGroupMembers(groupId, {"bob"});
        } catch (...) { ++failures; }
    });
    try {
        alice.removeGroupMembers(groupId, {"carol"});
    } catch (...) { ++failures; }
    other.join();
    EXPECT_TRUE(bothRead) << "the second removal did not read the head the first was planned on";
    return failures.load();
}

TEST_F(GroupApiLyingBridge, SECURITY_TwoCommitsOfOneClientToOneGroupNeverShareAPrevDigest) {
    // The first removal lands; the second, planned on the same head, must not be released at it.
    quiet = true;
    addUsers({"dave"});
    const std::string groupId = createGroup({"alice", "bob", "carol", "dave"});
    EXPECT_EQ(removeTwoOnOneHead(groupId, [] {}), 0);
    EXPECT_TRUE(noTwoStatementsShareAPrevDigest(bridge.received));
}

TEST_F(GroupApiLyingBridge, SECURITY_ACommitPlannedBeforeAnotherWasLeftUnresolvedIsNotReleasedAtItsSeq) {
    // M3: the first removal is refused with no known outcome (it stays unresolved and may still land at seq 2). The
    // second was planned on the same head before that: released as planned it would be a second statement at seq 2.
    // It re-plans instead, resending the unresolved one first and extending it.
    quiet = true;
    addUsers({"dave"});
    const std::string groupId = createGroup({"alice", "bob", "carol", "dave"});
    EXPECT_EQ(removeTwoOnOneHead(groupId, [] { refuse(); }), 1);
    EXPECT_TRUE(noTwoStatementsShareAPrevDigest(bridge.received));
    EXPECT_EQ(bridge.tree.state.epoch, 3u) << "both removals landed, one after the other";
}

TEST_F(GroupApiLyingBridge, SECURITY_AnUnverifiedHeadShowingTheUnresolvedRemovalIsNotTakenAsItsLanding) {
    // The bridge keeps alice's removal of carol unapplied and refuses it. carol moves the chain on with two
    // self-updates, which alice's client verifies, so her pin passes the removal's seq on a branch without it. Then
    // the retry's plan read serves the removal's own statement as the head of a group that fails verification (no
    // tree version). Nothing there is verified: the removal must not be reported done, with carol still a member on
    // alice's own pinned chain and the removal's never-published grant key kept for the epoch.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge atP = bridge;
    int removals = 0;
    bridge.afterRemoval = [&] {
        if (removals++ == 0) {
            rollBackTo(atP);
            refuse();
        }
    };
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    ASSERT_EQ(bridge.received.size(), 1u);
    selfUpdateBy("carol");
    selfUpdateBy("carol");
    client("alice").getGroup(groupId); // verifies P -> S_x -> S_y: the pin is past the removal's seq
    bridge.onPlanRead = [&](server::GroupInfo& info) {
        info.treeCommit = bridge.received[0];
        info.treeVersion = std::nullopt;
    };
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"carol"}))
        << "a removal reported done on a head nothing verified";
    bridge.onPlanRead = [](server::GroupInfo&) {};
    const Group group = client("alice").getGroup(groupId);
    EXPECT_EQ(group.keyVersion, 1);
    EXPECT_NE(std::find(group.users.begin(), group.users.end(), "carol"), group.users.end());
}

TEST_F(GroupApiLyingBridge, SECURITY_ARemovalThatNeverLandedIsNotTakenAsLandedBelowThePin) {
    // The same without the tampered plan read: the removal never landed and the pin passed its seq on a branch without
    // it, so it is not on the chain to the pin. The retry plans afresh and removes carol for real.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge atP = bridge;
    int removals = 0;
    bridge.afterRemoval = [&] {
        if (removals++ == 0) {
            rollBackTo(atP);
            refuse();
        }
    };
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    ASSERT_EQ(bridge.received.size(), 1u);
    selfUpdateBy("carol");
    selfUpdateBy("carol");
    client("alice").getGroup(groupId);
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    EXPECT_EQ(bridge.received.size(), 2u) << "the removal was taken as landed and not sent again";
    const Group group = client("alice").getGroup(groupId);
    EXPECT_EQ(std::find(group.users.begin(), group.users.end(), "carol"), group.users.end());
    EXPECT_EQ(group.keyVersion, 2);
}

TEST_F(GroupApiLyingBridge, AnOwnCommitLostToAnotherCommitMakesTheOneQueuedBehindItRePlan) {
    // Two removals of alice's planned on one head; the first is refused as a lost race to dave's self-update, which
    // took its seq. The second, waiting for the commit lock with a plan at that seq, re-plans: honest concurrency,
    // not an integrity failure.
    quiet = true;
    addUsers({"dave"});
    const std::string groupId = createGroup({"alice", "bob", "carol", "dave"});
    EXPECT_EQ(removeTwoOnOneHead(groupId, [&] {
        selfUpdateBy("dave");
        bridgeError<srv::GroupRotatedAlreadyException>();
    }), 0);
    EXPECT_TRUE(noTwoStatementsShareAPrevDigest(bridge.received));
    EXPECT_EQ(bridge.tree.state.epoch, 3u) << "both removals landed, one after the other";
}

TEST_F(GroupApiLyingBridge, ALandedAddIsNotReportedFailedOnceItsNewcomerIsNoLongerVouchedFor) {
    // alice's add of dave lands but its answer is lost; bob builds on it, alice's pin passes it, and only then does
    // the verifier stop vouching for dave's key. Retried, the add is found landed: success, nothing resent.
    quiet = true;
    addUsers({"dave"});
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const std::vector<GroupMemberToAdd> dave{GroupMemberToAdd{.user = user("dave"), .role = "user"}};
    bridge.afterAdd = [] { refuse(); };
    EXPECT_ANY_THROW(client("alice").addGroupMembers(groupId, dave));
    bridge.afterAdd = [] {};
    selfUpdateBy("bob");
    client("alice").getGroup(groupId);
    bridge.users["dave"] = PrivateKey::generateRandom();
    EXPECT_NO_THROW(client("alice").addGroupMembers(groupId, dave));
    EXPECT_EQ(bridge.received.size(), 1u);
}

TEST_F(GroupApiLyingBridge, SECURITY_ARotationCompletesAnUnresolvedRemovalFirst) {
    // The bridge takes the removal, then answers ACCESS_DENIED and serves the state before it. A rotation planned there
    // would be a second statement at the removal's prevDigest: a fork, through rotateGroupKey.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge atP = bridge;
    int removals = 0;
    bridge.afterRemoval = [&] {
        if (removals++ == 0) {
            rollBackTo(atP);
            refuse();
        }
    };
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    EXPECT_NO_THROW(client("alice").rotateGroupKey(groupId));
    ASSERT_EQ(bridge.received.size(), 3u);
    EXPECT_EQ(bridge.received[1].serialize(), bridge.received[0].serialize()) << "carol's removal resent first";
    EXPECT_EQ(TreeCommits::fromWire(bridge.received[2]).op, CommitOp::Rotate);
    EXPECT_EQ(prevOf(bridge.received[2]), digestOf(bridge.received[0])) << "the rotation extends the removal";
    EXPECT_EQ(bridge.tree.state.epoch, 3u);
}

TEST_F(GroupApiLyingBridge, SECURITY_ARetriedRotationResendsTheSameStatement) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    bridge.beforeRotation = [] { refuse(); };
    EXPECT_ANY_THROW(client("alice").rotateGroupKey(groupId));
    bridge.beforeRotation = [] {};
    EXPECT_NO_THROW(client("alice").rotateGroupKey(groupId));
    ASSERT_EQ(bridge.received.size(), 2u);
    EXPECT_EQ(bridge.received[1].serialize(), bridge.received[0].serialize()) << "the retry signed a new rotation";
    EXPECT_EQ(bridge.tree.state.epoch, 2u);
    EXPECT_EQ(bridge.rest.privateMeta.keyVersion, 2) << "the metadata stayed under the replaced key";
}

TEST_F(GroupApiLyingBridge, ARotationWhoseAnswerWasLostIsFoundLandedAndItsMetadataCarriedUp) {
    // Applied, answer lost: the retry finds its own statement pinned, sends nothing, and the metadata refresh the
    // first call never reached runs then.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    int rotations = 0;
    bridge.afterRotation = [&] {
        if (rotations++ == 0) {
            throw std::runtime_error("connection dropped");
        }
    };
    EXPECT_ANY_THROW(client("alice").rotateGroupKey(groupId));
    EXPECT_EQ(bridge.rest.privateMeta.keyVersion, 1);
    EXPECT_NO_THROW(client("alice").rotateGroupKey(groupId));
    EXPECT_EQ(bridge.received.size(), 1u);
    EXPECT_EQ(bridge.tree.state.epoch, 2u);
    EXPECT_EQ(bridge.rest.privateMeta.keyVersion, 2) << "the metadata stayed under the replaced key";
}

TEST_F(GroupApiLyingBridge, ARemovalWhoseAnswerWasLostAndThatWasBuiltUponIsFoundLanded) {
    // Applied, answer lost, then bob's self-update extends it and alice's read pins past it. The retry is not an
    // error ("not a member"): the removal is on the verified chain, so it is done and its metadata carried up.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    int removals = 0;
    bridge.afterRemoval = [&] {
        if (removals++ == 0) {
            throw std::runtime_error("connection dropped");
        }
    };
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    selfUpdateBy("bob");
    client("alice").getGroup(groupId); // pins seq 3, past the removal
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    EXPECT_EQ(bridge.received.size(), 1u);
    EXPECT_EQ(bridge.rest.privateMeta.keyVersion, 2) << "the metadata stayed under the key carol holds";
}

TEST_F(GroupApiLyingBridge, SECURITY_ALandedRotationWhoseAnswerWasLostStandsInForALaterCallOnlyInsideTheWindow) {
    // Applied, answer lost, pinned by a read, and nobody commits after it. Past the window a call is a new request
    // (the key it replaced may have leaked since): it rotates again instead of returning on the old rotation.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    int rotations = 0;
    bridge.afterRotation = [&] {
        if (rotations++ == 0) {
            throw std::runtime_error("connection dropped");
        }
    };
    EXPECT_ANY_THROW(client("alice").rotateGroupKey(groupId));
    client("alice").getGroup(groupId); // pins the rotation at epoch 2
    GroupApiImplTestAccess::ageUnresolved(client("alice"), groupId, GroupApiImplTestAccess::RELEASE_WINDOW_MS);
    EXPECT_NO_THROW(client("alice").rotateGroupKey(groupId));
    EXPECT_EQ(bridge.received.size(), 2u) << "returned on the old rotation without sending one";
    EXPECT_EQ(bridge.tree.state.epoch, 3u);
    EXPECT_EQ(bridge.rest.privateMeta.keyVersion, 3);
}

namespace {
// 49 members: above the 16-seat buckets the tree keys the root and, over seats 32-48, a child of it the creator (seat
// 0) does not sit under but set. Whoever sits there has a real self-update need from the start.
std::vector<std::string> crowd() {
    std::vector<std::string> members = {"alice", "bob", "carol"};
    for (int i = 0; members.size() < 49; ++i) {
        members.push_back("member" + std::to_string(i));
    }
    return members;
}
const std::vector<std::string> CROWD = crowd();
} // namespace

TEST_F(GroupApiLyingBridge, ADeferredSelfUpdateRunsAtTheEndOfAPublicCallOnTheGroup) {
    // Not quiet: the member's own getGroup records the self-update its path needs and, once its random delay (within
    // two background windows, 1 s each here) has passed, a later getGroup sends exactly one.
    addUsers({CROWD.begin() + 3, CROWD.end()});
    const std::string groupId = createGroup(CROWD);
    const std::string member = memberNeedingSelfUpdate(CROWD);
    ASSERT_FALSE(member.empty()) << "no member with a self-update need";
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (count(member, "context.groupSelfUpdate") == 0 && std::chrono::steady_clock::now() < deadline) {
        client(member).getGroup(groupId);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    client(member).getGroup(groupId);
    EXPECT_EQ(count(member, "context.groupSelfUpdate"), 1u);
    EXPECT_FALSE(GroupKeyResolver::nodeNeedingSelfUpdate(bridge.serve(member, false)).has_value());
}

TEST_F(GroupApiLyingBridge, SECURITY_ASelfUpdateNeverCompletesAnotherOpsUnresolvedCommit) {
    quiet = true;
    addUsers({CROWD.begin() + 3, CROWD.end()});
    const std::string groupId = createGroup(CROWD);
    const std::string member = memberNeedingSelfUpdate(CROWD);
    ASSERT_FALSE(member.empty()) << "no member with a self-update need";
    std::vector<std::string> others;
    for (const std::string& id : CROWD) {
        if (id != "alice" && id != member) {
            others.push_back(id);
        }
    }
    const Bridge atP = bridge;
    int removals = 0;
    bridge.afterRemoval = [&] {
        if (removals++ == 0) {
            rollBackTo(atP);
            refuse();
        }
    };
    EXPECT_ANY_THROW(client(member).removeGroupMembers(groupId, {others.at(0)}));
    ASSERT_EQ(bridge.received.size(), 1u);
    ASSERT_TRUE(GroupKeyResolver::nodeNeedingSelfUpdate(bridge.serve(member, false)).has_value());
    EXPECT_NO_THROW(GroupApiImplTestAccess::selfUpdate(client(member), groupId));
    EXPECT_EQ(bridge.received.size(), 1u) << "a self-update released at the removal's prevDigest";
    EXPECT_NO_THROW(client(member).removeGroupMembers(groupId, {others.at(1)}));
    ASSERT_EQ(bridge.received.size(), 3u);
    EXPECT_EQ(bridge.received[1].serialize(), bridge.received[0].serialize()) << "the unresolved removal is resent first";
    EXPECT_EQ(prevOf(bridge.received[2]), digestOf(bridge.received[0]));
}

TEST_F(GroupApiLyingBridge, SECURITY_ASecondSelfUpdateIsNeverReleasedAtOnePrevDigest) {
    quiet = true;
    addUsers({CROWD.begin() + 3, CROWD.end()});
    const std::string groupId = createGroup(CROWD);
    const std::string member = memberNeedingSelfUpdate(CROWD);
    ASSERT_FALSE(member.empty()) << "no member with a self-update need";
    bridge.onSelfUpdate = [] { refuse(); };
    EXPECT_ANY_THROW(GroupApiImplTestAccess::selfUpdate(client(member), groupId));
    ASSERT_EQ(bridge.received.size(), 1u);
    // An app op that passes `settle` (the self-update yields to it) and fails before it releases anything: eve's key
    // is not the one the UserVerifier vouches for.
    EXPECT_ANY_THROW(client(member).addGroupMembers(
        groupId,
        {GroupMemberToAdd{
            .user = {.userId = "eve", .pubKey = PrivateKey::generateRandom().getPublicKey().toBase58DER()},
            .role = "user"
        }}
    ));
    EXPECT_ANY_THROW(GroupApiImplTestAccess::selfUpdate(client(member), groupId));
    ASSERT_EQ(bridge.received.size(), 2u);
    EXPECT_EQ(bridge.received[1].serialize(), bridge.received[0].serialize()) << "a second self-update at one prevDigest";
}

TEST_F(GroupApiLyingBridge, SECURITY_ARefusedSelfUpdateNeverHoldsBackARemoval) {
    // A member draining the shared self-update budget must not hold back the remover's removal.
    quiet = true;
    addUsers({CROWD.begin() + 3, CROWD.end()});
    const std::string groupId = createGroup(CROWD);
    const std::string member = memberNeedingSelfUpdate(CROWD);
    ASSERT_FALSE(member.empty()) << "no member with a self-update need";
    const std::string atP = digestOf(bridge.tree.commits.back());
    bridge.onSelfUpdate = [] { bridgeError<srv::GroupRotationRateLimitException>(); };
    EXPECT_ANY_THROW(GroupApiImplTestAccess::selfUpdate(client(member), groupId));
    const std::string leaver = member == "carol" ? "bob" : "carol";
    EXPECT_NO_THROW(client(member).removeGroupMembers(groupId, {leaver}));
    ASSERT_EQ(bridge.received.size(), 2u) << "the refused self-update was resent";
    EXPECT_EQ(TreeCommits::fromWire(bridge.received[1]).op, CommitOp::Remove);
    EXPECT_EQ(prevOf(bridge.received[1]), atP);
}

TEST_F(GroupApiLyingBridge, SECURITY_AnAddIsResentOnlyToKeysTheVerifierStillVouchesFor) {
    quiet = true;
    addUsers({"dave"});
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    bridge.onAdd = [] { refuse(); };
    EXPECT_ANY_THROW(
        client("alice").addGroupMembers(groupId, {GroupMemberToAdd{.user = user("dave"), .role = "user"}})
    );
    bridge.onAdd = [] {};
    bridge.users["dave"] = PrivateKey::generateRandom(); // dave's key changed: the add's key is no longer vouched for
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"carol"})) << "the add is dropped, not resent";
    const auto adds = std::count_if(bridge.received.begin(), bridge.received.end(), [](const auto& commit) {
        return TreeCommits::fromWire(commit).op == CommitOp::Add;
    });
    EXPECT_EQ(adds, 1) << "the add was resent to a key the verifier no longer vouches for";
}

// ── repair rungs ───────────────────────────────────────────────────────────────────────────────────────────

TEST_F(GroupApiLyingBridge, SECURITY_AMemberHoldingThePreviousKeyRepairsABrokenUnitRung) {
    // A broken unit rung (2,1) cuts epoch 1 off for everybody not holding it in session memory. Bob holds it, and
    // repairs the rung at his next call on the group once he has seen the rotation; a fresh session of carol's then
    // reads epoch 1.
    const std::string groupId = groupAtEpoch2WithBobHoldingEpoch1();
    corrupt(2, 1);
    client("bob").resolveGroupPrivKey(groupId);
    EXPECT_EQ(count("bob", "context.groupRepairRung"), 0u) << "a key lookup only records the check";
    GroupApiImplTestAccess::runDueWorkNow(client("bob"), groupId);
    ASSERT_EQ(count("bob", "context.groupRepairRung"), 1u);
    const PrivateKey epoch1 = client("carol").resolveGroupPrivKey(groupId, 1);
    EXPECT_EQ(epoch1.getPublicKey().toBase58DER(), bridge.rest.history.at(0).groupPubKey);
}

TEST_F(GroupApiLyingBridge, ARepairRunsAtTheEndOfAPublicCallOnTheGroup) {
    // Liveness: no test hook makes the check due; bob's ordinary getGroup calls run it once its random delay (within
    // the group's background window, 1 s here) has passed.
    const std::string groupId = groupAtEpoch2WithBobHoldingEpoch1();
    corrupt(2, 1);
    client("bob").resolveGroupPrivKey(groupId); // records the check
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (count("bob", "context.groupRepairRung") == 0 && std::chrono::steady_clock::now() < deadline) {
        client("bob").getGroup(groupId);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_EQ(count("bob", "context.groupRepairRung"), 1u);
    EXPECT_EQ(
        client("carol").resolveGroupPrivKey(groupId, 1).getPublicKey().toBase58DER(), bridge.rest.history.at(0).groupPubKey
    );
}

TEST_F(GroupApiLyingBridge, SECURITY_AnEraFloorPastTheLastEpochIsRefusedNotWrapped) {
    // 2^32 + 1 cast to uint32 is 1: a floor the bridge raised past every epoch would read as no floor at all.
    quiet = true;
    const std::string groupId = groupAtEpoch2WithBobHoldingEpoch1();
    bridge.eraFloor = (std::int64_t{1} << 32) + 1;
    expectRefusal<GroupDataIntegrityException>(
        [&] { client("carol").resolveGroupPrivKey(groupId, 1); }, "a ladder floor past the last epoch"
    );
}

TEST_F(GroupApiLyingBridge, SECURITY_AnEraFloorAboveTheCurrentEpochIsRefusedBeforeARotationIsSigned) {
    // A floor above the verified epoch leaves the rotation no rung to build, not even the unit rung: signed, it
    // would cut every earlier epoch off.
    quiet = true;
    const std::string groupId = groupAtEpoch2WithBobHoldingEpoch1();
    bridge.onRead = [](const std::string&, server::GroupInfo& info) { info.eraFloor = 3; };
    const std::size_t before = bridge.received.size();
    expectRefusal<GroupDataIntegrityException>(
        [&] { client("alice").rotateGroupKey(groupId); }, "a ladder floor past the last epoch"
    );
    EXPECT_EQ(bridge.received.size(), before) << "nothing signed";
    EXPECT_EQ(bridge.tree.state.epoch, 2u);
}

TEST_F(GroupApiLyingBridge, ARepairIsNotSentWhenTheLadderIsIntact) {
    // The honest path costs one archive fetch per observed rotation: no statements read, no UserVerifier call.
    const std::string groupId = groupAtEpoch2WithBobHoldingEpoch1();
    client("bob").resolveGroupPrivKey(groupId);
    const int verified = bridge.verifierCalls->load();
    const std::size_t commitReads = count("bob", "context.groupGetTreeCommits");
    GroupApiImplTestAccess::runDueWorkNow(client("bob"), groupId);
    EXPECT_EQ(GroupApiImplTestAccess::queuedLadderChecks(client("bob")), 0u);
    EXPECT_EQ(count("bob", "context.groupGetKeyArchive"), 1u);
    EXPECT_EQ(count("bob", "context.groupRepairRung"), 0u);
    EXPECT_EQ(count("bob", "context.groupGetTreeCommits"), commitReads);
    EXPECT_EQ(bridge.verifierCalls->load(), verified);
}

// A commit opening an epoch and the bridge call that submits it.
struct EpochCommit {
    std::string name;
    std::string method;
    std::function<void(GroupApiImpl&, const std::string& groupId, const std::string& member)> commit;
};

class GroupApiLyingBridgeEpochCommit : public GroupApiLyingBridge, public testing::WithParamInterface<EpochCommit> {};

TEST_P(GroupApiLyingBridgeEpochCommit, SECURITY_AClientRefusesToCommitARungThatDoesNotOpenToTheChain) {
    // A wrong key in the committer's cache (a client bug) would be sealed into a skip rung no later commit can replace.
    // A removal and a rotation seal skip rungs alike, so both go through the same self-check.
    const EpochCommit& op = GetParam();
    addUsers({"dave", "erin"});
    const std::string groupId = createGroup({"alice", "bob", "carol", "dave", "erin"});
    op.commit(client("alice"), groupId, "dave");
    op.commit(client("alice"), groupId, "erin");
    ASSERT_EQ(LadderKeys::requiredSkipTargets(4, 1), std::vector<std::uint32_t>{2});
    const auto cache = GroupApiImplTestAccess::keyCacheOf(client("alice"), groupId);
    ASSERT_TRUE(cache->getGrantKey(2).has_value());
    cache->putGrantKey(2, PrivateKey::generateRandom());
    const std::size_t sent = count("alice", op.method);
    EXPECT_THROW(op.commit(client("alice"), groupId, "carol"), GroupDataIntegrityException);
    EXPECT_EQ(count("alice", op.method), sent) << "nothing submitted";
    EXPECT_FALSE(cache->getGrantKey(2).has_value()) << "forgotten, to be re-gathered by a verified descent";
    op.commit(client("alice"), groupId, "carol");
    EXPECT_EQ(bridge.tree.state.epoch, 4u);
}

INSTANTIATE_TEST_SUITE_P(
    ,
    GroupApiLyingBridgeEpochCommit,
    testing::Values(
        EpochCommit{
            "Removal", "context.groupRemoveMembers",
            [](GroupApiImpl& api, const std::string& groupId, const std::string& member) {
                api.removeGroupMembers(groupId, {member});
            }
        },
        EpochCommit{
            "Rotation", "context.groupGenerateNewKey",
            [](GroupApiImpl& api, const std::string& groupId, const std::string&) { api.rotateGroupKey(groupId); }
        }
    ),
    [](const testing::TestParamInfo<EpochCommit>& info) { return info.param.name; }
);

TEST_F(GroupApiLyingBridge, SECURITY_ARepairNeverSealsAKeyTheChainDoesNotName) {
    bridge.users.emplace("dave", PrivateKey::generateRandom());
    const std::string groupId = createGroup({"alice", "bob", "carol", "dave"});
    client("bob").resolveGroupPrivKey(groupId);
    const auto cache = GroupApiImplTestAccess::keyCacheOf(client("bob"), groupId);
    cache->putGrantKey(1, PrivateKey::generateRandom()); // a client bug: not epoch 1's key
    client("alice").removeGroupMembers(groupId, {"dave"});
    corrupt(2, 1);
    client("bob").resolveGroupPrivKey(groupId);
    GroupApiImplTestAccess::runDueWorkNow(client("bob"), groupId);
    ASSERT_FALSE(cache->getGrantKey(1).has_value()) << "checked against the chain, forgotten";
    EXPECT_EQ(count("bob", "context.groupRepairRung"), 0u);
}

TEST_F(GroupApiLyingBridge, SECURITY_ARepairIsNotSentBelowAFloorThisSessionHasSeen) {
    // The floor is the bridge's word. Lowering it after bob saw it must not make him seal a crossing rung.
    bridge.users.emplace("dave", PrivateKey::generateRandom());
    const std::string groupId = createGroup({"alice", "bob", "carol", "dave"});
    client("alice").removeGroupMembers(groupId, {"dave"});
    {
        std::unique_lock<std::mutex> guard(bridge.sync->m);
        bridge.eraFloor = 2;
    }
    EXPECT_ANY_THROW(client("bob").resolveGroupPrivKey(groupId, 1)) << "behind the era floor bob now remembers";
    {
        std::unique_lock<std::mutex> guard(bridge.sync->m);
        bridge.eraFloor = 1;
    }
    corrupt(2, 1);
    const PrivateKey epoch1 = GroupApiImplTestAccess::keyCacheOf(client("alice"), groupId)->getGrantKey(1).value();
    GroupApiImplTestAccess::keyCacheOf(client("bob"), groupId)->putGrantKey(1, epoch1);
    EXPECT_ANY_THROW(client("bob").resolveGroupPrivKey(groupId, 1)); // finds (2,1) broken, records a check
    GroupApiImplTestAccess::runDueWorkNow(client("bob"), groupId);
    ASSERT_GE(count("bob", "context.groupGetKeyArchive"), 3u) << "the check ran";
    EXPECT_EQ(count("bob", "context.groupRepairRung"), 0u);
}

TEST_F(GroupApiLyingBridge, ARotatorDoesNotCheckTheLadderOfItsOwnEpoch) {
    // Its rungs passed the self-check before submitting, as a remover's do: nothing for the observed-rotation check.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("alice").resolveGroupPrivKey(groupId);
    client("alice").rotateGroupKey(groupId);
    client("alice").resolveGroupPrivKey(groupId);
    EXPECT_EQ(GroupApiImplTestAccess::queuedLadderChecks(client("alice")), 0u);
    EXPECT_EQ(count("alice", "context.groupGetKeyArchive"), 0u);
}

// ── the group's rules and roles: the bridge's, not signed ──────────────────────────────────────────────────────────────────────────

TEST_F(GroupApiLyingBridge, ARemovalTheBridgeTookFromAMemberWithoutTheRoleIsTheBridgesWord) {
    // Default rules: only managers remove. bob, a plain user, signs carol's removal and the bridge takes it: the
    // rules are the bridge's to enforce, so a client verifies the chain (members, keys) and takes the rest on trust.
    const std::string groupId = createGroup({"alice", "bob", "carol"}, std::nullopt);
    client("alice").getGroup(groupId); // pinned
    removalBy("bob", {"carol"});
    EXPECT_NO_THROW(client("alice").getGroup(groupId));
}

TEST_F(GroupApiLyingBridge, TheServedRulesAndRolesAreTheBridgesWord) {
    // No statement signs them: a pinned and a fresh client both take what the bridge serves.
    const std::string groupId = createGroup({"alice", "bob", "carol"}, std::nullopt);
    client("alice").getGroup(groupId);
    bridge.tree.policy = policyOf({{"addMembers", "members"}, {"removeMembers", "members"}});
    bridge.tree.managers.insert("carol");
    const Group pinned = client("alice").getGroup(groupId);
    EXPECT_EQ(pinned.rules.addMembers, "members");
    EXPECT_EQ(client("carol").getGroup(groupId).rules.removeMembers, "members");
}

TEST_F(GroupApiLyingBridge, RolesAndRulesAreSentAsPlainRequests) {
    // No statement, no counter: a role or rules change leaves the chain where it was.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const std::size_t statements = bridge.tree.commits.size();
    const std::int64_t rosterVersion = bridge.tree.rosterVersion;
    client("alice").setGroupRoles(groupId, {GroupRoleChange{.userId = "bob", .role = "manager"}});
    EXPECT_EQ(bridge.tree.managers.count("bob"), 1u);
    client("alice").updateGroupRules(groupId, policyWith({{"addMembers", "nobody"}}));
    EXPECT_EQ(bridge.tree.rules().addMembers, "nobody");
    EXPECT_EQ(bridge.tree.commits.size(), statements);
    EXPECT_EQ(bridge.tree.rosterVersion, rosterVersion);
    EXPECT_EQ(count("alice", "context.groupSetRoles"), 1u);
    EXPECT_EQ(count("alice", "context.groupUpdatePolicy"), 1u);
    EXPECT_NO_THROW(client("carol").getGroup(groupId)) << "the members still verify the chain";
    // Only the rules named go out; one naming none is refused before sending.
    const auto sent = std::find_if(bridge.calls.rbegin(), bridge.calls.rend(), [](const auto& call) {
        return call.method == "context.groupUpdatePolicy";
    });
    ASSERT_NE(sent, bridge.calls.rend());
    EXPECT_EQ(sent->params->getObject("policy")->size(), 1u);
    EXPECT_THROW(client("alice").updateGroupRules(groupId, GroupRulesUpdate{}), core::InvalidParamsException);
    EXPECT_EQ(count("alice", "context.groupUpdatePolicy"), 1u);
}

TEST_F(GroupApiLyingBridge, ANarrowingWhoseReplyIsLostIsStillCarriedByTheNextCall) {
    // The carry is registered before the request: the change lands, its reply is lost, and the next call on the
    // group carries bob's plane up all the same.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob's"), 1);
    bool lose = true;
    bridge.afterPolicy = [&] {
        if (std::exchange(lose, false)) {
            throw std::runtime_error("connection dropped");
        }
    };
    EXPECT_ANY_THROW(client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS));
    EXPECT_EQ(bridge.tree.rules().editPublicMeta, "managers") << "the change landed";
    EXPECT_EQ(bridge.rest.publicMeta.author, "bob");
    client("alice").getGroup(groupId);
    EXPECT_EQ(bridge.rest.publicMeta.author, "alice");
    EXPECT_FALSE(client("carol").getGroup(groupId).error.has_value());
}

TEST_F(GroupApiLyingBridge, ANonMemberCannotChangeAGroupsPolicy) {
    addUsers({"dave"});
    const std::string groupId = createGroup({"alice", "bob"});
    EXPECT_THROW(client("dave").updateGroupRules(groupId, OPEN), core::InvalidParamsException);
    EXPECT_EQ(count("dave", "context.groupUpdatePolicy"), 0u);
}

TEST_F(GroupApiLyingBridge, AMemberWithoutTheRoleIsRefusedByTheBridgeNotTheClient) {
    // Roles and rules are the bridge's: the client sends, and the bridge (here: one that enforces nothing) decides.
    const std::string groupId = createGroup({"alice", "bob", "carol"}, std::nullopt);
    EXPECT_NO_THROW(client("bob").updateGroupRules(groupId, OPEN));
    EXPECT_EQ(count("bob", "context.groupUpdatePolicy"), 1u);
    EXPECT_NO_THROW(client("bob").removeGroupMembers(groupId, {"carol"}));
    EXPECT_EQ(count("bob", "context.groupRemoveMembers"), 1u);
}

TEST_F(GroupApiLyingBridge, SECURITY_RulesOutsideTheContractAreNeverSigned) {
    // The old grammar, and a value one rule does not take: refused before anything is signed.
    EXPECT_THROW(createGroup({"alice", "bob"}, policyWith({{"addMembers", ",manager"}})), core::InvalidParamsException);
    EXPECT_THROW(createGroup({"alice", "bob"}, policyWith({{"changeRules", "everybody"}})), core::InvalidParamsException);
    EXPECT_EQ(count("alice", "context.groupCreate"), 0u);
    const std::string groupId = createGroup({"alice", "bob"});
    EXPECT_THROW(
        client("alice").updateGroupRules(groupId, policyWith({{"removeMembers", "manager"}})), core::InvalidParamsException
    );
    EXPECT_EQ(count("alice", "context.groupUpdatePolicy"), 0u);
}

// The families `GroupOperations::sendWithCarry` tells a Bridge's coded answer by.
static_assert(srv::EndpointServerException::SCOPE_CODE == 0xF000);
static_assert(srv::EndpointServerRequestException::SCOPE_CODE == 0xFFFF);

TEST_F(GroupApiLyingBridge, ALostReplyKeepsTheCarryAndACodedRefusalDropsIt) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    // An HTTP-level failure after the change landed (a 502 from a proxy): the carry stays and runs on the next call.
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob's"), 1);
    bool fail = true;
    bridge.afterPolicy = [&] {
        if (std::exchange(fail, false)) {
            throw privmx::utils::InvalidHttpStatusException();
        }
    };
    EXPECT_ANY_THROW(client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS));
    client("alice").getGroup(groupId);
    EXPECT_EQ(bridge.rest.publicMeta.author, "alice") << "carried after an HTTP-level failure";

    // A demotion whose reply is lost to the network: the same.
    client("alice").updateGroupRules(groupId, policyWith({{"editPublicMeta", "members"}}));
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob again"), 2);
    client("alice").updateGroupRules(groupId, policyWith({{"editPublicMeta", "managers"}}));
    client("alice").setGroupRoles(groupId, {GroupRoleChange{.userId = "bob", .role = "manager"}});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob as manager"), 4);
    ASSERT_EQ(bridge.rest.publicMeta.author, "bob");
    fail = true;
    bridge.afterRoles = [&] {
        if (std::exchange(fail, false)) {
            throw std::runtime_error("connection dropped");
        }
    };
    EXPECT_ANY_THROW(client("alice").setGroupRoles(groupId, {GroupRoleChange{.userId = "bob", .role = "user"}}));
    client("alice").getGroup(groupId);
    EXPECT_EQ(bridge.rest.publicMeta.author, "alice") << "carried after a dropped connection";
}

TEST_F(GroupApiLyingBridge, AnEarlierPendingCarrySurvivesARefusedLaterChange) {
    // alice's narrowing lands, its reply is lost and so is the carry's write; a later change the Bridge refuses
    // (INVALID_PARAMS) must not take the earlier carry with it.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob's"), 1);
    bool lose = true;
    bridge.afterPolicy = [&] {
        if (std::exchange(lose, false)) {
            throw std::runtime_error("connection dropped");
        }
    };
    bool metaDown = true;
    bridge.onMetaWrite = [&] {
        if (metaDown) {
            throw std::runtime_error("connection dropped");
        }
    };
    EXPECT_ANY_THROW(client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS));
    bridge.onPolicy = [&](std::unique_lock<std::mutex>&) { bridgeError<srv::InvalidParamsException>(); };
    EXPECT_ANY_THROW(client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS)) << "its retry fails, then refused";
    EXPECT_EQ(bridge.rest.publicMeta.author, "bob");
    metaDown = false;
    client("alice").getGroup(groupId);
    EXPECT_EQ(bridge.rest.publicMeta.author, "alice") << "the earlier carry is still pending, and runs";
}

TEST_F(GroupApiLyingBridge, ARefusedNarrowingLeavesNoCarry) {
    // The Bridge refuses the change: nothing landed, so nothing is carried, now or by a later call; the next change
    // goes out on its own.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob's"), 1);
    int policies = 0;
    bridge.onPolicy = [&](std::unique_lock<std::mutex>&) {
        if (policies++ == 0) {
            refuse();
        }
    };
    EXPECT_ANY_THROW(client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS));
    const server::GroupMetaEntry before = bridge.rest.publicMeta;
    client("alice").getGroup(groupId);
    EXPECT_EQ(bridge.rest.publicMeta.author, "bob") << "nothing re-signed";
    EXPECT_EQ(bridge.rest.publicMeta.version, before.version);
    EXPECT_NO_THROW(client("alice").updateGroupRules(groupId, policyWith({{"addMembers", "managers"}})));
    EXPECT_EQ(policies, 2);
    EXPECT_EQ(bridge.tree.rules().editPublicMeta, "members") << "the refused change did not land";
}

TEST_F(GroupApiLyingBridge, SECURITY_ASeatTheBridgeAllocatesOutsideTheFreeSeatsIsRefusedBeforeSigning) {
    // H2: the seat numbers index the plan's arrays. -1 (0xFFFFFFFF as a seat) wrapped the leaf count to 0 and wrote
    // past the seats; a seat far out allocated gigabytes; a taken one would seat dave over a member.
    quiet = true;
    addUsers({"dave"});
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    for (const std::int64_t seat : {std::int64_t{-1}, std::int64_t{0}, std::int64_t{3 + 1}, std::int64_t{1} << 31}) {
        bridge.onPlanRead = [seat](server::GroupInfo& info) { info.nextFreeSeats = std::vector<std::int64_t>{seat}; };
        expectRefusal<GroupDataIntegrityException>(
            [&] { client("alice").addGroupMembers(groupId, {GroupMemberToAdd{.user = user("dave"), .role = "user"}}); },
            "the bridge allocated a seat that is taken or out of range"
        );
    }
    EXPECT_TRUE(bridge.received.empty()) << "a statement was signed";
    bridge.onPlanRead = [](server::GroupInfo&) {};
    EXPECT_NO_THROW(client("alice").addGroupMembers(groupId, {GroupMemberToAdd{.user = user("dave"), .role = "user"}}));
}

TEST_F(GroupApiLyingBridge, AnAdditionOfAnExistingMemberIsRefusedBeforeSigning) {
    addUsers({"dave"});
    const std::string groupId = createGroup({"alice", "bob"});
    EXPECT_THROW(
        client("alice").addGroupMembers(groupId, {GroupMemberToAdd{.user = user("bob"), .role = "manager"}}),
        core::InvalidParamsException
    ) << "a promotion";
    EXPECT_THROW(
        client("alice").addGroupMembers(
            groupId, {GroupMemberToAdd{.user = user("dave"), .role = "user"}, GroupMemberToAdd{.user = user("dave"), .role = "user"}}
        ),
        core::InvalidParamsException
    ) << "one user twice";
    EXPECT_EQ(count("alice", "context.groupAddMembers"), 0u);
}

// ── the editPublicMeta / editPrivateMeta rules for metadata plane authors ──────────────────────────

TEST_F(GroupApiLyingBridge, ANarrowingPolicyCarriesUpThePlanesOfAuthorsWhoLostTheRole) {
    // bob writes under the open rules; alice narrows both metadata rules to managers and carries bob's plane in her
    // name.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob's"), 1);
    client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS);
    EXPECT_EQ(bridge.rest.publicMeta.author, "alice");
    EXPECT_EQ(bridge.rest.privateMeta.author, "alice") << "the creator's own plane is not carried";
    const Group read = client("carol").getGroup(groupId);
    EXPECT_FALSE(read.error.has_value());
    EXPECT_EQ(read.publicMeta.stdString(), "bob's");
}

TEST_F(GroupApiLyingBridge, ANarrowingCarriesOnlyThePlaneWhoseRuleNarrowed) {
    // bob writes both planes; only editPublicMeta narrows, so only the public plane is refused and carried.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob's public"), 1);
    client("bob").updateGroupPrivateMeta(groupId, core::Buffer::from("bob's private"), 1);
    client("alice").updateGroupRules(groupId, policyWith({{"editPublicMeta", "managers"}}));
    EXPECT_EQ(bridge.rest.publicMeta.author, "alice");
    EXPECT_EQ(bridge.rest.privateMeta.author, "bob") << "bob keeps editPrivateMeta";
    const Group read = client("carol").getGroup(groupId);
    EXPECT_EQ(codeOf(read.error), 0);
    EXPECT_EQ(read.publicMeta.stdString(), "bob's public");
    EXPECT_EQ(read.privateMeta.stdString(), "bob's private");
    EXPECT_EQ(read.rules.editPublicMeta, "managers");
    EXPECT_EQ(read.rules.editPrivateMeta, "members");
    // A plane is judged by its own rule: bob may still write the private one, not the public one.
    EXPECT_NO_THROW(client("bob").updateGroupPrivateMeta(groupId, core::Buffer::from("again"), 2));
    EXPECT_EQ(codeOf(client("carol").getGroup(groupId).error), 0);
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("no role"), 2);
    EXPECT_NE(codeOf(client("carol").getGroup(groupId).error), 0);
}

TEST_F(GroupApiLyingBridge, SECURITY_ANarrowingDoesNotReSignAPlaneWrittenAfterItWasRead) {
    // As for a removal's carry: bob still holds the current key after the narrowing (no epoch moves). The bridge serves alice's
    // carry a v3 bob tagged after she read v2; re-signing it would launder it into a plane bob may no longer write.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("v2"), 1);
    const server::GroupMetaEntry v2 = bridge.rest.publicMeta;
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("v3"), 2);
    const server::GroupMetaEntry v3 = bridge.rest.publicMeta;
    bridge.rest.publicMeta = v2;
    bridge.rest.publicMetaVersion = 2;
    bridge.onPolicy = [&](std::unique_lock<std::mutex>&) {
        bridge.rest.publicMeta = v3;
        bridge.rest.publicMetaVersion = 3;
    };
    client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS);
    EXPECT_EQ(bridge.rest.publicMeta.author, "bob");
    EXPECT_EQ(bridge.rest.publicMeta.version, 3) << "alice re-signed bob's late entry";
    EXPECT_TRUE(client("carol").getGroup(groupId).error.has_value());
}

TEST_F(GroupApiLyingBridge, SECURITY_ANarrowingDoesNotCarryALosersPlaneWrittenAfterTheRead) {
    // bob, still holding `update`, writes a fresh plane between alice's read and her commit; it is not what she read.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("before"), 1);
    bool first = true;
    bridge.onPolicy = [&](std::unique_lock<std::mutex>& lock) {
        if (!std::exchange(first, false)) {
            return;
        }
        lock.unlock();
        client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("after the read"), 2);
        lock.lock();
    };
    client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS);
    EXPECT_EQ(bridge.rest.publicMeta.author, "bob");
    EXPECT_EQ(bridge.rest.publicMeta.version, 3);
    EXPECT_TRUE(client("carol").getGroup(groupId).error.has_value()) << "readers refuse it: bob lost update";
}

TEST_F(GroupApiLyingBridge, ANarrowingThatWouldStrandAPlaneIsRefusedBeforeSigning) {
    // alice may change the rules but would lose editPublicMeta herself: nobody would carry bob's plane.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob's"), 1);
    EXPECT_THROW(
        client("alice").updateGroupRules(groupId, policyWith({{"editPublicMeta", "nobody"}})),
        GroupChangeNeedsAnotherManagerException
    );
    EXPECT_EQ(count("alice", "context.groupUpdatePolicy"), 0u);
    EXPECT_NO_THROW(client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS))
        << "alice keeps the rule and carries it";
}

TEST_F(GroupApiLyingBridge, ACreationWhoseCreatorCannotWriteItsMetadataIsRefusedBeforeSigning) {
    EXPECT_THROW(createGroup({"alice", "bob"}, policyWith({{"editPublicMeta", "nobody"}})), core::InvalidParamsException);
    EXPECT_THROW(createGroup({"alice", "bob"}, policyWith({{"editPrivateMeta", "nobody"}})), core::InvalidParamsException);
    EXPECT_THROW(createGroup({"alice", "bob"}, std::nullopt, {}), core::InvalidParamsException)
        << "the creator in users only, under the defaults";
    EXPECT_EQ(count("alice", "context.groupCreate"), 0u);
    EXPECT_NO_THROW(createGroup({"alice", "bob"}, std::nullopt)) << "the creator a manager";
    EXPECT_NO_THROW(createGroup({"alice", "bob"}, OPEN, {})) << "the creator a plain member, metadata the members'";
}

TEST_F(GroupApiLyingBridge, SECURITY_ARemovalDoesNotCarryAPlaneWrittenWithoutTheRole) {
    // bob, a plain member under `editPublicMeta: managers`, writes a plane the bridge stores and every reader refuses.
    // Removing bob must not launder it into the new epoch under alice's name.
    const std::string groupId = createGroup({"alice", "bob", "carol"}, std::nullopt);
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("no role"), 1);
    ASSERT_TRUE(client("carol").getGroup(groupId).error.has_value()) << "refused already before the removal";
    client("alice").removeGroupMembers(groupId, {"bob"});
    EXPECT_EQ(bridge.rest.publicMeta.author, "bob") << "carried under alice's name";
    EXPECT_TRUE(client("carol").getGroup(groupId).error.has_value());
}

TEST_F(GroupApiLyingBridge, AFailedCarryIsRetriedByTheNextCall) {
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob's"), 1);
    bool refuse = true;
    bridge.onMetaWrite = [&] {
        if (std::exchange(refuse, false)) {
            bridgeError<srv::GroupVersionMismatchException>();
        }
    };
    EXPECT_NO_THROW(client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS));
    EXPECT_EQ(bridge.rest.publicMeta.author, "bob");
    EXPECT_TRUE(client("carol").getGroup(groupId).error.has_value()) << "until the carry completes";
    EXPECT_FALSE(client("alice").getGroup(groupId).error.has_value()) << "alice's next read retries it first";
    EXPECT_EQ(bridge.rest.publicMeta.author, "alice");
    EXPECT_FALSE(client("carol").getGroup(groupId).error.has_value());
}

TEST_F(GroupApiLyingBridge, AFailedCarryIsRetriedAfterADisconnect) {
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("bob's"), 1);
    bool refuse = true;
    bridge.onMetaWrite = [&] {
        if (std::exchange(refuse, false)) {
            bridgeError<srv::GroupVersionMismatchException>();
        }
    };
    EXPECT_NO_THROW(client("alice").updateGroupRules(groupId, METADATA_TO_MANAGERS));
    clients.at("alice")->connectionImpl->getEventMiddleware()->emitDisconnectedEvent();
    EXPECT_FALSE(client("alice").getGroup(groupId).error.has_value());
    EXPECT_EQ(bridge.rest.publicMeta.author, "alice") << "the carry was dropped with the connection";
    EXPECT_FALSE(client("carol").getGroup(groupId).error.has_value());
}

TEST_F(GroupApiLyingBridge, ASeatStrippedReadServingAWiderPolicyIsTheBridgesWord) {
    // An unseated answer is verified (verifyListed) before the mapper reads its policy and roster; the rules are not
    // signed, so a wider policy the bridge serves is taken, and with it a plane its author wrote without the rule.
    const std::string groupId = createGroup({"alice", "bob", "carol"}, std::nullopt);
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("no role"), 1);
    client("carol").getGroup(groupId); // carol holds the epoch's key from an honest read
    const auto stripCarol = [&](const std::string& caller, server::GroupInfo& info) {
        if (caller != "carol") {
            return;
        }
        auto seats = info.leafAssignment.value();
        std::replace(seats.begin(), seats.end(), std::string("carol"), std::string());
        info.leafAssignment = seats;
        info.ownLeafPosition.reset();
    };
    bridge.onRead = [&](const std::string& caller, server::GroupInfo& info) {
        stripCarol(caller, info);
        if (caller == "carol") {
            info.policy = policyOf({{"editPublicMeta", "members"}, {"editPrivateMeta", "members"}});
        }
    };
    const Group widened = client("carol").getGroup(groupId);
    EXPECT_FALSE(widened.error.has_value());
    EXPECT_EQ(widened.publicMeta.stdString(), "no role");
    bridge.onRead = stripCarol;
    EXPECT_TRUE(client("carol").getGroup(groupId).error.has_value()) << "the honest policy refuses bob's plane";
}

TEST_F(GroupApiLyingBridge, SECURITY_AServedCreatorOtherThanTheGenesisCommitterIsRefused) {
    // The creator is the committer of the seq-1 statement: an app trusts a group found under a derived id by it, so
    // neither a pinned client nor a fresh one takes another name for it.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("carol").getGroup(groupId); // pinned with its creator
    EXPECT_EQ(client("carol").getGroupPublicKey(CONTEXT, groupId).creator, "alice");
    bridge.onRead = [&](const std::string&, server::GroupInfo& info) { info.creator = "bob"; };
    const auto notBob = [&](const std::string& caller) {
        try {
            const Group read = client(caller).getGroup(groupId);
            return read.creator != "bob" || read.error.has_value();
        } catch (const GroupDataIntegrityException&) {
            return true;
        }
    };
    EXPECT_TRUE(notBob("carol")) << "a pinned client";
    EXPECT_TRUE(notBob("bob")) << "a first contact fetches the genesis statement";
    const auto publicCreator = [&](const std::string& caller) -> std::string {
        try {
            return client(caller).getGroupPublicKey(CONTEXT, groupId).creator;
        } catch (const GroupDataIntegrityException&) {
            return "refused";
        }
    };
    EXPECT_NE(publicCreator("carol"), "bob");
    EXPECT_NE(publicCreator("bob"), "bob");
    bridge.onRead = [](const std::string&, server::GroupInfo&) {};
    EXPECT_EQ(client("bob").getGroupPublicKey(CONTEXT, groupId).creator, "alice");
}

TEST_F(GroupApiLyingBridge, SECURITY_AnUnattestedReadMovesNoVersionPin) {
    // getGroup refuses an unseated answer whose statement is behind the pin as not attested; its metadata planes must
    // not move the version pins on the way (base: stored before the refusal, so a pin rose on a refused answer).
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("carol").getGroup(groupId);
    const server::GroupTreeCommit atSeq1 = bridge.tree.commits.back();
    selfUpdateBy("bob");
    ASSERT_FALSE(client("carol").getGroup(groupId).error.has_value()); // pinned at seq 2
    const std::array<std::int64_t, 3> before = GroupApiImplTestAccess::versionPins(client("carol"), groupId);
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("v2"), 1);
    bridge.onRead = [&](const std::string& caller, server::GroupInfo& info) {
        if (caller != "carol") {
            return;
        }
        auto seats = info.leafAssignment.value();
        std::replace(seats.begin(), seats.end(), std::string("carol"), std::string());
        info.leafAssignment = seats;
        info.ownLeafPosition.reset();
        info.treeCommit = atSeq1; // genuine, but behind carol's pin
    };
    const Group unattested = client("carol").getGroup(groupId);
    EXPECT_TRUE(unattested.error.has_value());
    EXPECT_TRUE(unattested.creator.empty()) << "no unverified creator handed out";
    EXPECT_EQ(GroupApiImplTestAccess::versionPins(client("carol"), groupId), before);
    bridge.onRead = [](const std::string&, server::GroupInfo&) {};
    EXPECT_FALSE(client("carol").getGroup(groupId).error.has_value());
    EXPECT_GT(GroupApiImplTestAccess::versionPins(client("carol"), groupId)[1], before[1]);
}


// ── leaf renewal after an identity key change ────────────────────────────────────────────────────────────

namespace {

// Bob's identity key changes in the Context; his session under the old key is dropped. Returns the old key.
PrivateKey changeKeyOf(Bridge& bridge, std::map<std::string, std::unique_ptr<Client>>& clients, const std::string& id) {
    const PrivateKey previous = bridge.users.at(id);
    bridge.changeUserKey(id, PrivateKey::generateRandom());
    clients.erase(id);
    return previous;
}

// `pins` sealed into `key`'s group-pins slot on `store`, next to `like` (a slot already saved there), as `key`'s own
// save would write them.
void plantSlot(MemoryPinStore& store, const PrivateKey& key, const PrivateKey& like, const TreeVerifier::PinSet& pins) {
    const std::string other = store.keyWith("group-pins/", "/" + like.getPublicKey().toBase58DER());
    const std::string slot = other.substr(0, other.rfind('/') + 1) + key.getPublicKey().toBase58DER();
    store.put(slot, core::LocalSeal(key, PinBlob::LABEL, PinBlob::VERSION, slot).seal(PinBlob::encode(pins)));
}

std::size_t sent(const Bridge& bridge) {
    return bridge.received.size();
}

} // namespace

TEST_F(GroupApiLyingBridge, SECURITY_ARenewalIsSignedWithTheNewKeyAndClimbsWithThePreviousOne) {
    quiet = true;
    // Bob creates the group, so statements under his previous key vouch for nodes the renewal does not re-key.
    const std::string groupId = client("bob").createGroup(
        CONTEXT, {user("bob"), user("carol")}, {user("alice")}, core::Buffer::from("public"),
        core::Buffer::from("private"), OPEN
    );
    const PrivateKey grant = client("alice").resolveGroupPrivKey(groupId); // alice and carol pin bob's statement
    client("carol").resolveGroupPrivKey(groupId);
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    EXPECT_THROW(client("bob").resolveGroupPrivKey(groupId), core::EncryptionKeyValidationException);

    EXPECT_TRUE(client("bob").renewLeaf(groupId, previous.toWIF()));
    ASSERT_EQ(sent(bridge), 1u);
    const CommitStatement renewal = TreeCommits::fromWire(bridge.received.back());
    EXPECT_EQ(renewal.op, CommitOp::SelfUpdate);
    EXPECT_EQ(renewal.committerPubKey, bridge.users.at("bob").getPublicKey().toBase58DER()) << "signed with the new key";
    EXPECT_EQ(renewal.keyVersion, 1u) << "no new epoch, nothing to re-key in containers";
    EXPECT_EQ(bridge.tree.commits.size(), 2u);

    clients.erase("bob"); // a fresh session of the new key: nothing cached from the renewal
    EXPECT_EQ(client("bob").resolveGroupPrivKey(groupId).getPublicKey(), grant.getPublicKey());
    EXPECT_FALSE(client("alice").getGroup(groupId).error.has_value())
        << "alice's pin sits at bob's old-key statement";
    EXPECT_EQ(client("alice").resolveGroupPrivKey(groupId).getPublicKey(), grant.getPublicKey());
    EXPECT_FALSE(client("carol").getGroup(groupId).error.has_value());
}

TEST_F(GroupApiLyingBridge, SECURITY_AfterRenewalThePreviousKeyOpensNoCurrentEdge) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    ASSERT_TRUE(client("bob").renewLeaf(groupId, previous.toWIF()));
    TreeKeyCache cache;
    TreeKeys keys(cache);
    const TreeGroupState served = GroupKeyResolver::toTreeState(bridge.serve("bob", true));
    EXPECT_EQ(keys.climbToGrantKey(served, "bob", previous, false).failure, ClimbFailure::LeafDidNotOpen);
}

namespace {

// The edge above `owner`'s leaf, which `garbler`'s commit wrote, now wraps a key nobody holds: `owner`'s climb fails
// with LeafDidNotOpen, exactly as after a change of `owner`'s identity key.
void garbleLeafEdgeOf(Bridge& bridge, const std::string& owner, const std::string& garbler) {
    std::size_t garbled = 0;
    for (TreeEdge& edge : bridge.tree.state.edges) {
        if (edge.childKind == EdgeChildKind::User && edge.childUserId == owner) {
            const PrivateKey somebodyElse = PrivateKey::generateRandom();
            edge.blob = TreeKeys::wrapKey(somebodyElse, somebodyElse.getPublicKey(), bridge.users.at(garbler));
            ++garbled;
        }
    }
    ASSERT_EQ(garbled, 1u);
}

// `wrapper` re-wraps the genuine key above `owner`'s leaf to `to` (a valid wrap, not garbage): the edges name no
// recipient key, so any member holding the parent can address `owner`'s edge to a key of its choice, e.g. `owner`'s
// previous public key. Needs `wrapper`'s own edge under the same parent (in up to 32 seats: the root).
void rewrapLeafEdgeOf(Bridge& bridge, const std::string& owner, const std::string& wrapper, const PublicKey& to) {
    const auto userEdge = [&](const std::string& id) {
        return std::find_if(bridge.tree.state.edges.begin(), bridge.tree.state.edges.end(), [&](const TreeEdge& e) {
            return e.childKind == EdgeChildKind::User && e.childUserId == id;
        });
    };
    const auto owners = userEdge(owner);
    const auto wrappers = userEdge(wrapper);
    ASSERT_NE(owners, bridge.tree.state.edges.end());
    ASSERT_NE(wrappers, bridge.tree.state.edges.end());
    ASSERT_EQ(owners->parentIndex, wrappers->parentIndex);
    const auto parent = TreeKeys::unwrapKey(wrappers->blob, bridge.users.at(wrapper));
    ASSERT_TRUE(parent.has_value());
    owners->blob = TreeKeys::wrapKey(parent.value(), to, bridge.users.at(wrapper));
}

void expectRemoved(const Bridge& bridge, const std::string& userId) {
    EXPECT_EQ(bridge.tree.state.epoch, 2u) << "the removal did not land";
    const auto users = bridge.tree.users();
    EXPECT_EQ(std::find(users.begin(), users.end(), userId), users.end()) << userId << " is still a member";
}

// alice changed key and, before renewLeaf, removes `leaving`.
void expectRefusedUntilRenewal(
    GroupApiImpl& alice,
    const Bridge& bridge,
    const std::string& groupId,
    const std::string& leaving
) {
    try {
        alice.removeGroupMembers(groupId, {leaving});
        ADD_FAILURE() << "the removal was not refused";
    } catch (const core::EncryptionKeyValidationException& e) {
        EXPECT_NE(std::string(e.what()).find("renewLeaf"), std::string::npos) << e.what();
    }
    EXPECT_EQ(bridge.tree.state.epoch, 1u) << "a removal landed, with abandonHistory";
}

} // namespace

// Nothing the Bridge serves (the blame, the statements) decides whether a removal whose own leaf does not open goes
// through; only an own key change this client was told about (adoptPreviousIdentity) refuses it. The next four tests
// hold that line.
TEST_F(GroupApiLyingBridge, SECURITY_AMemberWhoGarblesAManagersLeafEdgeCannotBlockItsOwnRemoval) {
    // Three seats: only the root is keyed, bob's self-update rewrote it, and no statement of alice stays served.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    selfUpdateBy("bob");
    garbleLeafEdgeOf(bridge, "alice", "bob");
    clients.erase("alice"); // a fresh session: no grant key cached
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"bob"}));
    expectRemoved(bridge, "bob");
}

TEST_F(GroupApiLyingBridge, SECURITY_AMemberWhoGarblesTheLeafEdgeOfAManagerWhoNeverCommittedCannotBlockItsOwnRemoval) {
    quiet = true;
    const std::string groupId = client("carol").createGroup( // alice has no statement in this group at all
        CONTEXT, {user("bob")}, {user("alice"), user("carol")}, core::Buffer::from("public"),
        core::Buffer::from("private"), OPEN
    );
    selfUpdateBy("bob");
    garbleLeafEdgeOf(bridge, "alice", "bob");
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"bob"}));
    expectRemoved(bridge, "bob");
}

TEST_F(GroupApiLyingBridge, SECURITY_ARemovalWithAGarbledOwnLeafEdgeGoesThroughWhateverTheBlame) {
    // The blame names bob; alice removes carol. The removal does not ask who broke the edge.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    selfUpdateBy("bob");
    garbleLeafEdgeOf(bridge, "alice", "bob");
    clients.erase("alice");
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    expectRemoved(bridge, "carol");
}

TEST_F(GroupApiLyingBridge, AManagerWhoChangedKeyWithoutAdoptingGetsTheBaseRemoval) {
    // Documented boundary: an app that changes the key without Connection::adoptPreviousIdentity gives this client
    // no way to tell its key change from a garbled edge, so the removal goes through and abandons history: nobody
    // can open epoch 1 afterwards.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    changeKeyOf(bridge, clients, "alice");
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"bob"}));
    expectRemoved(bridge, "bob");
    EXPECT_ANY_THROW(client("carol").resolveGroupPrivKey(groupId, 1)) << "history was kept";
}

TEST_F(GroupApiLyingBridge, SECURITY_AManagerWhoChangedKeyAndAdoptedCannotRemoveTheSiblingWhoHealedItsLeafEdge) {
    // After a key change the node over alice's leaf was last set by an honest member
    // (the creator, an adder, here a healing sibling). Removing it must not abandon every member's history.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    selfUpdateBy("bob"); // bob, alice's sibling, now set the node above alice's leaf
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    GroupApiImpl& alice = clientAdopting("alice", previous);
    expectRefusedUntilRenewal(alice, bridge, groupId, "bob");
    expectRefusedUntilRenewal(alice, bridge, groupId, "carol");

    ASSERT_TRUE(alice.renewLeaf(groupId, previous.toWIF()));
    EXPECT_NO_THROW(alice.removeGroupMembers(groupId, {"bob"}));
    expectRemoved(bridge, "bob");
    EXPECT_NO_THROW(client("carol").resolveGroupPrivKey(groupId, 1)) << "the removal after renewing cut the history";
}

TEST_F(GroupApiLyingBridge, SECURITY_AManagerWhoChangedKeyAndAdoptedCannotRemoveTheCreatorBeforeRenewing) {
    quiet = true;
    const std::string groupId = client("bob").createGroup( // bob, the creator, set every node
        CONTEXT, {user("bob"), user("carol")}, {user("alice")}, core::Buffer::from("public"),
        core::Buffer::from("private"), OPEN
    );
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    expectRefusedUntilRenewal(clientAdopting("alice", previous), bridge, groupId, "bob");
}

// An adopted key change refuses a removal only while renewLeaf can fix the leaf, i.e. while the previous key climbs
// it. A member that garbles the edge above the manager's leaf breaks it for both keys, so the removal goes through
// (abandoning history), in the session that adopted and after a renewal alike.
TEST_F(GroupApiLyingBridge, SECURITY_AGarblerCannotBlockItsRemovalByAManagerThatAdoptedAndHasNotRenewed) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    GroupApiImpl& alice = clientAdopting("alice", previous);
    selfUpdateBy("bob");
    garbleLeafEdgeOf(bridge, "alice", "bob");
    EXPECT_NO_THROW(alice.removeGroupMembers(groupId, {"bob"}));
    expectRemoved(bridge, "bob");
}

TEST_F(GroupApiLyingBridge, SECURITY_AGarblerCannotBlockItsRemovalByAManagerThatRenewedInThisSession) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    GroupApiImpl& alice = clientAdopting("alice", previous);
    ASSERT_TRUE(alice.renewLeaf(groupId, previous.toWIF()));
    selfUpdateBy("bob");
    garbleLeafEdgeOf(bridge, "alice", "bob");
    EXPECT_NO_THROW(alice.removeGroupMembers(groupId, {"bob"}));
    expectRemoved(bridge, "bob");
}

// The edges name no recipient key, so the garbler need not garble. After alice's renewal it wraps the genuine root to
// alice's PREVIOUS public key: the session key fails at the leaf and the previous key climbs. A landed renewal leaves
// the epoch's grant key in the group's cache, so the removal goes on with history kept rather than asking for
// another renewal.
TEST_F(GroupApiLyingBridge, SECURITY_AMemberCannotBlockItsRemovalByWrappingARenewedManagersLeafToThePreviousKey) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    GroupApiImpl& alice = clientAdopting("alice", previous);
    ASSERT_TRUE(alice.renewLeaf(groupId, previous.toWIF()));
    selfUpdateBy("bob");
    rewrapLeafEdgeOf(bridge, "alice", "bob", previous.getPublicKey());
    {
        TreeKeyCache cache;
        TreeKeys keys(cache);
        const TreeGroupState served = GroupKeyResolver::toTreeState(bridge.serve("alice", true));
        ASSERT_EQ(keys.climbToGrantKey(served, "alice", previous, false).failure, ClimbFailure::None)
            << "the previous key must climb, or this is the garbage case";
    }
    EXPECT_NO_THROW(alice.removeGroupMembers(groupId, {"bob"}));
    expectRemoved(bridge, "bob");
    EXPECT_NO_THROW(client("carol").resolveGroupPrivKey(groupId, 1)) << "the removal cut the history";
}

TEST_F(GroupApiLyingBridge, SECURITY_ARenewalWithAKeyThatDoesNotOpenTheLeafCommitsNothingAndCachesNothing) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    changeKeyOf(bridge, clients, "bob");
    EXPECT_THROW(
        client("bob").renewLeaf(groupId, PrivateKey::generateRandom().toWIF()), core::EncryptionKeyValidationException
    );
    EXPECT_EQ(sent(bridge), 0u);
    try {
        client("bob").resolveGroupPrivKey(groupId, 1);
        FAIL() << "the leaf opened";
    } catch (const core::EncryptionKeyValidationException& e) {
        EXPECT_NE(std::string(e.what()).find("renewLeaf"), std::string::npos) << e.what();
    }
}

TEST_F(GroupApiLyingBridge, SECURITY_AFailedRenewalLeavesNoGrantKeyCached) {
    // The previous-key climb goes through; the commit then fails on a recipient key. Nothing it derived may serve
    // this session afterwards: not the shared cache, not the epoch memo.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    bridge.listedKeys.emplace("carol", PrivateKey::generateRandom());
    EXPECT_THROW(client("bob").renewLeaf(groupId, previous.toWIF()), core::UserVerificationFailureException);
    EXPECT_EQ(sent(bridge), 0u);
    EXPECT_THROW(client("bob").resolveGroupPrivKey(groupId, 1), core::EncryptionKeyValidationException);
    EXPECT_THROW(client("bob").resolveGroupPrivKey(groupId), core::EncryptionKeyValidationException);
    EXPECT_ANY_THROW(client("bob").encrypt(groupId, NOWHERE, core::Buffer::from("x"), {}));
}

TEST_F(GroupApiLyingBridge, SECURITY_ARenewalWrapsOthersOnlyToKeysTheVerifierVouchesFor) {
    // The bridge lists a key of its own for carol; the renewal would wrap the fresh root to it.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    bridge.listedKeys.emplace("carol", PrivateKey::generateRandom());
    EXPECT_THROW(client("bob").renewLeaf(groupId, previous.toWIF()), core::UserVerificationFailureException);
    EXPECT_EQ(bridge.tree.commits.size(), 1u) << "nothing committed";
    bridge.listedKeys.clear();
    EXPECT_TRUE(client("bob").renewLeaf(groupId, previous.toWIF()));
}

TEST_F(GroupApiLyingBridge, ARenewalOfALeafThatAlreadyOpensCommitsNothing) {
    // carol's self-update after the change wrapped bob's leaf to his new key already.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    selfUpdateBy("carol");
    EXPECT_FALSE(client("bob").renewLeaf(groupId, previous.toWIF()));
    EXPECT_EQ(sent(bridge), 0u);
    EXPECT_EQ(bridge.tree.commits.size(), 2u);
}

TEST_F(GroupApiLyingBridge, ACommitBeforeTheDirectoryChangeIsOpenedByThePreviousKey) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    selfUpdateBy("carol"); // wraps bob's leaf to the key he holds now
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    EXPECT_TRUE(client("bob").renewLeaf(groupId, previous.toWIF()));
    clients.erase("bob");
    EXPECT_NO_THROW(client("bob").resolveGroupPrivKey(groupId));
}

TEST_F(GroupApiLyingBridge, SECURITY_ARenewalRefusesAStateRolledBackBelowThePin) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    const Bridge beforeRenewal = bridge;
    ASSERT_TRUE(client("bob").renewLeaf(groupId, previous.toWIF())); // pins the renewal
    rollBackTo(beforeRenewal);
    EXPECT_THROW(client("bob").renewLeaf(groupId, previous.toWIF()), GroupHistoryForkException);
    EXPECT_EQ(sent(bridge), 1u) << "nothing committed on the rolled-back state";
}

TEST_F(GroupApiLyingBridge, SECURITY_AnOldKeySessionCannotRenewAfterTheDirectoryChange) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").resolveGroupPrivKey(groupId);
    const std::unique_ptr<Client> oldSession = std::move(clients.at("bob"));
    const PrivateKey previous = bridge.users.at("bob");
    bridge.changeUserKey("bob", PrivateKey::generateRandom());
    EXPECT_ANY_THROW(oldSession->api->renewLeaf(groupId, PrivateKey::generateRandom().toWIF()));
    EXPECT_ANY_THROW(oldSession->api->rotateGroupKey(groupId));
    EXPECT_EQ(sent(bridge), 0u) << "the bridge refused the old key's session before any commit";
    EXPECT_THROW(oldSession->api->renewLeaf(groupId, previous.toWIF()), core::InvalidParamsException)
        << "the previous key is the session's own";
}

TEST_F(GroupApiLyingBridge, AOneMemberGroupRenews) {
    quiet = true;
    const std::string groupId = client("bob").createGroup(
        CONTEXT, {user("bob")}, {}, core::Buffer::from("public"), core::Buffer::from("private"), OPEN
    );
    const PrivateKey grant = client("bob").resolveGroupPrivKey(groupId);
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    EXPECT_TRUE(client("bob").renewLeaf(groupId, previous.toWIF()));
    clients.erase("bob");
    EXPECT_EQ(client("bob").resolveGroupPrivKey(groupId).getPublicKey(), grant.getPublicKey());
    EXPECT_FALSE(client("bob").renewLeaf(groupId, previous.toWIF())) << "renewed already";
}

// Pins that outlive a GroupApi, through the application's PinStore

namespace {

// The group pinned past bob's removal of carol by alice's session, which then ends; the bridge is put back to before
// the removal. What every rollback test below starts from.
struct PinnedPastARemoval {
    std::string groupId;
    Bridge beforeRemoval;
};

} // namespace

TEST_F(GroupApiLyingBridge, SECURITY_APinSavedByOneSessionRefusesARollbackInTheNext) {
    // R5 (second half): a member restarted after a removal is served the pre-removal state, and would seal under the
    // key carol still holds. Base: the next session is a first contact and takes it.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge beforeRemoval = bridge;
    client("bob").removeGroupMembers(groupId, {"carol"});
    client("alice").resolveGroupPrivKey(groupId); // pins epoch 2
    clients.erase("alice");                       // the session ends (its destructor saves)
    rollBackTo(beforeRemoval);
    EXPECT_THROW(client("alice").getGroup(groupId), GroupHistoryForkException);
    EXPECT_THROW(client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("x"), {}), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, WithoutAStoreEverySessionIsAFirstContact) {
    // The same flow with no store: what the test above closes.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge beforeRemoval = bridge;
    client("bob").removeGroupMembers(groupId, {"carol"});
    client("alice").resolveGroupPrivKey(groupId);
    clients.erase("alice");
    rollBackTo(beforeRemoval);
    EXPECT_FALSE(client("alice").getGroup(groupId).error.has_value());
}

TEST_F(GroupApiLyingBridge, SECURITY_AnOwnRemovalIsInTheStoreBeforeTheCallReturns) {
    // Saved synchronously: a session killed right after `removeGroupMembers` returns (no destructor) still
    // refuses the pre-removal state in the next one.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge beforeRemoval = bridge;
    client("alice").removeGroupMembers(groupId, {"carol"});
    const auto stored = storedPin(groupId, bridge.users.at("alice"));
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->seq, 2u) << "in the store before the call returned";
    kill("alice");
    rollBackTo(beforeRemoval);
    EXPECT_THROW(client("alice").getGroup(groupId), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, SECURITY_ALiveSiblingTakesTheRemovalAtItsNextSave) {
    // Two live instances of alice on one device. One verified the removal and saved it; the other meets that record
    // at its next save (they do not poll each other) and from then on refuses the pre-removal state.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    GroupApiImpl& alice2 = sibling("alice");
    alice2.encrypt(groupId, NOWHERE, core::Buffer::from("warm"), {}); // caches the epoch 1 key
    const Bridge beforeRemoval = bridge;
    client("bob").removeGroupMembers(groupId, {"carol"});
    client("alice").resolveGroupPrivKey(groupId); // alice1 pins epoch 2
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("alice")));
    rollBackTo(beforeRemoval);
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(alice2));
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(alice2, groupId), 2u);
    EXPECT_THROW(alice2.encrypt(groupId, NOWHERE, core::Buffer::from("x"), {}), GroupHistoryForkException);
    EXPECT_EQ(storedPin(groupId, bridge.users.at("alice"))->seq, 2u);
}

TEST_F(GroupApiLyingBridge, ALongerBranchShownToASiblingWinsTheSlot_ForkBoundary) {
    // The fork boundary, stated: the bridge shows alice1 bob's removal (seq 2) and alice2 two self-updates of carol on
    // the state before it (seq 3). The higher record wins the slot; the instances are not reconciled. A bridge able to
    // do this can as well withhold the removal from every instance.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    GroupApiImpl& alice2 = sibling("alice");
    const Bridge atSeq1 = bridge;
    client("bob").removeGroupMembers(groupId, {"carol"});
    const Bridge honest = bridge;
    client("alice").resolveGroupPrivKey(groupId);
    rollBackTo(atSeq1);
    selfUpdateBy("carol");
    selfUpdateBy("carol");
    alice2.resolveGroupPrivKey(groupId);
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("alice")));
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(alice2));
    EXPECT_EQ(storedPin(groupId, bridge.users.at("alice"))->seq, 3u);
    rollBackTo(honest);
    EXPECT_THROW(alice2.getGroup(groupId), GroupHistoryForkException) << "the honest state is refused, not taken";
}

TEST_F(GroupApiLyingBridge, HonestSiblingsAtDifferentSeqsConvergeWithoutAFork) {
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    GroupApiImpl& alice2 = sibling("alice");
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId); // seq 2
    selfUpdateBy("carol");
    selfUpdateBy("bob");
    alice2.resolveGroupPrivKey(groupId); // seq 4
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("alice")));
    const std::size_t pagesBefore = count("alice", "context.groupGetTreeCommits");
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(alice2));
    EXPECT_EQ(count("alice", "context.groupGetTreeCommits"), pagesBefore) << "a merge reads nothing";
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("alice"))); // meets alice2's record
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 4u);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(alice2, groupId), 4u);
    EXPECT_FALSE(client("alice").getGroup(groupId).error.has_value());
    EXPECT_FALSE(alice2.getGroup(groupId).error.has_value());
}

TEST_F(GroupApiLyingBridge, SECURITY_AnOwnRemovalOverASiblingsFirstContactIsSavedBeforeTheCallReturns) {
    // bob2 took the group by first contact and never saved it; bob1 then saved its own first contact (seq 1). bob2's
    // removal of carol (seq 2) must be in the slot, and stay in bob2's memory, when the call returns.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge beforeRemoval = bridge;
    GroupApiImpl& bob2 = sibling("bob");
    bob2.getGroup(groupId); // first contact
    client("bob").getGroup(groupId);
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("bob")));
    bob2.removeGroupMembers(groupId, {"carol"});
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(bob2, groupId), 2u) << "never below its own removal";
    const auto stored = storedPin(groupId, bridge.users.at("bob"));
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->seq, 2u) << "in the store before the call returned";
    rollBackTo(beforeRemoval);
    EXPECT_THROW(bob2.getGroup(groupId), GroupHistoryForkException);
    EXPECT_THROW(sibling("bob").getGroup(groupId), GroupHistoryForkException) << "and the next session";
}

TEST_F(GroupApiLyingBridge, SECURITY_AnOwnRemovalLinkedOverASiblingsSaveIsSavedBeforeTheCallReturns) {
    // alice2 saves bob's self-update (seq 2), alice1 then removes carol (seq 3): the higher record, written before the
    // call returns.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    GroupApiImpl& alice2 = sibling("alice");
    selfUpdateBy("bob");
    const Bridge beforeRemoval = bridge;
    alice2.resolveGroupPrivKey(groupId);
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(alice2));
    client("alice").removeGroupMembers(groupId, {"carol"});
    const auto stored = storedPin(groupId, bridge.users.at("alice"));
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->seq, 3u) << "in the store before the call returned";
    kill("alice");
    rollBackTo(beforeRemoval);
    EXPECT_THROW(sibling("alice").getGroup(groupId), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, SECURITY_AdoptionNeverLowersAPinThatMovedPastItsFirstContact) {
    // Under the new key alice took the group by first contact (seq 1), then verified bob's removal of carol (seq 2)
    // and saved it. The previous key's slot still holds seq 1; adopting it afterwards (renewLeaf adopts on every call)
    // must not bring the pin back below the removal.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"}); // seq 1 in the previous key's slot
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    const Bridge beforeRemoval = bridge;
    client("alice").getGroup(groupId); // the new key's first contact
    removalBy("bob", {"carol"});
    client("alice").getGroup(groupId); // seq 2, a verified step
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("alice")));
    client("alice").adoptPreviousIdentity(previous);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 2u);
    EXPECT_EQ(storedPin(groupId, bridge.users.at("alice"))->seq, 2u) << "the current slot is not lowered";
    rollBackTo(beforeRemoval);
    EXPECT_THROW(client("alice").getGroup(groupId), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, ABrokenStoreDoesNotStopTheClientAndIsRetried) {
    // A store that refuses saves leaves the pins in memory (as without a store); nothing throws, and the next save
    // once the store recovers writes them in full.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    store->failSaves = true;
    for (int i = 0; i < 3; ++i) {
        EXPECT_FALSE(GroupApiImplTestAccess::savePins(client("alice")));
    }
    EXPECT_NO_THROW(client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("x"), {}));
    client("bob").removeGroupMembers(groupId, {"carol"});
    client("alice").resolveGroupPrivKey(groupId);
    store->failSaves = false;
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("alice")));
    EXPECT_EQ(storedPin(groupId, bridge.users.at("alice"))->seq, 2u);
}

TEST_F(GroupApiLyingBridge, ARefusingStoreIsNotRetriedAtEveryVerification) {
    // A failed save is retried like a minor move (after the idle interval), not by every read that follows; an own
    // commit or a disconnect still saves at once.
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    store->failSaves = true;
    ASSERT_FALSE(GroupApiImplTestAccess::savePins(client("alice")));
    int attempts = 0;
    store->afterLoad = [&](const std::string&) { ++attempts; };
    for (int i = 0; i < 4; ++i) {
        selfUpdateBy(i % 2 == 0 ? "bob" : "carol");
        client("alice").getGroup(groupId);
    }
    store->afterLoad = [](const std::string&) {};
    EXPECT_EQ(attempts, 0) << "the refusing store was written at every verification";
    store->failSaves = false;
    clients.at("alice")->connectionImpl->getEventMiddleware()->emitDisconnectedEvent();
    const auto stored = storedPin(groupId, bridge.users.at("alice"));
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->seq, 5u);
}

TEST_F(GroupApiLyingBridge, AFailedPinSaveIsRetriedByAReadOnceTheIdleIntervalHasPassed) {
    // The store refuses, then recovers: the next read past the idle interval writes the pins, with no own commit or
    // disconnect needed.
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    selfUpdateBy("bob");
    store->failSaves = true;
    client("alice").getGroup(groupId);
    ASSERT_FALSE(GroupApiImplTestAccess::savePins(client("alice")));
    store->failSaves = false;
    GroupApiImplTestAccess::agePinSave(client("alice"));
    client("alice").getGroup(groupId);
    const auto stored = storedPin(groupId, bridge.users.at("alice"));
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->seq, 2u) << "the failed save was never retried";
}

TEST_F(GroupApiLyingBridge, SECURITY_AnEnvelopeNamingAGroupWithoutTheCallersSeatPinsNothing) {
    // The envelope's group id is unauthenticated. Served with somebody else's seat, the group is refused before the
    // verifier stores anything (base: pinned first, refused after).
    quiet = true;
    const std::string groupId = client("bob").createGroup(
        CONTEXT, {user("carol")}, {user("bob")}, core::Buffer::from("public"), core::Buffer::from("private"), OPEN
    );
    const Envelope sealed = client("bob").encrypt(groupId, NOWHERE, core::Buffer::from("not for alice"), {});
    bridge.onRead = [&](const std::string& caller, server::GroupInfo& info) {
        if (caller == "alice") {
            info = bridge.serve("bob", false);
        }
    };
    EXPECT_THROW(client("alice").decrypt(groupId, NOWHERE, sealed, ANY), GroupDataIntegrityException);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 0u);
}

TEST_F(GroupApiLyingBridge, SECURITY_AVersionPinSavedByOneSessionRefusesAnOlderMetadataPlaneInTheNext) {
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    const server::GroupMetaEntry v1 = bridge.rest.publicMeta;
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("v2"), 1);
    ASSERT_FALSE(client("alice").getGroup(groupId).error.has_value()); // pins publicMetaVersion 2
    clients.erase("alice");
    bridge.rest.publicMeta = v1; // a genuinely tagged older entry
    bridge.rest.publicMetaVersion = 1;
    const auto forked = client("alice").getGroup(groupId).error;
    ASSERT_TRUE(forked.has_value()) << "base: a first contact takes v1";
    EXPECT_EQ(forked->code, GroupHistoryForkException().getCode());
}

TEST_F(GroupApiLyingBridge, SECURITY_ARecreatedGroupIsAForkInTheNextSession) {
    // Across sessions: a former member who knows the resourceId re-creates the id.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    client("alice").resolveGroupPrivKey(groupId, 1);
    clients.erase("alice");
    FakeBridge recreated = bridge.tree;
    recreated.commits.clear();
    TreeKeyCache cache;
    TreeKeys keys(cache);
    const PrivateKey& bob = bridge.users.at("bob");
    const CommitPlan plan = keys.planCreate(
        {TreeMember{"alice", bridge.users.at("alice").getPublicKey()}, TreeMember{"bob", bob.getPublicKey()}}, "bob", bob
    );
    CommitStatement genesis = TreeCommits::statementFor(
        plan, CommitOp::Create, recreated.resourceId, privmx::utils::Utils::getNowTimestamp(), 1,
        plan.grantKey.getPublicKey().toBase58DER(), 1, {"alice", "bob"}, "bob", {}, {}
    );
    TreeCommits::sign(genesis, bob);
    recreated.create(
        TreeWire::toCreateTree(plan), plan.grantKey.getPublicKey(), "bob", TreeCommits::toWire(genesis), {}, OPEN_POLICY
    );
    bridge.tree = recreated;
    EXPECT_THROW(client("alice").resolveGroupPrivKey(groupId, 1), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, SECURITY_ADeletionEventLeavesThePersistedPinsInPlace) {
    // After `groupDeleted` (the bridge's word alone) and a restart, the state before the pin is a rollback.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    const Bridge atSeq1 = bridge;
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId);
    Client& alice = *clients.at("alice");
    alice.notify(
        "groupDeleted", server::GroupDeletedEventData{.groupId = groupId, .contextId = CONTEXT}.toJSON(),
        alice.subscribe(alice.api->buildSubscriptionQuery(EventType::GROUP_DELETE, EventSelectorType::CONTEXT_ID, CONTEXT))
    );
    nextEvent("groupDeleted");
    clients.erase("alice");
    bridge.tree = atSeq1.tree;
    EXPECT_THROW(client("alice").getGroup(groupId), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, SECURITY_AListingKeyIsHandedOutAcrossSessionsOnlyAtThePersistedState) {
    // Base hands out no listing key after a restart (no pin); with the store it does exactly at the pin.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge beforeRemoval = bridge;
    client("bob").removeGroupMembers(groupId, {"carol"});
    client("alice").resolveGroupPrivKey(groupId);
    clients.erase("alice");
    const auto listed = [&] { return client("alice").listGroups(CONTEXT, {.skip = 0, .limit = 10, .sortOrder = "asc"}); };
    EXPECT_EQ(listed().readItems.at(0).groupPubKey, bridge.tree.state.grantPublicKey.toBase58DER());
    clients.erase("alice");
    rollBackTo(beforeRemoval);
    EXPECT_TRUE(listed().readItems.at(0).groupPubKey.empty()) << "the key carol holds is not handed out";
}

TEST_F(GroupApiLyingBridge, SECURITY_PinsOfAnotherBridgeAreNotLoaded) {
    // One identity, one store, two Bridges: their slots are apart, so neither Bridge plants or erases the other's pins.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const core::BridgeIdentity a{.url = "https://a.example/api/v2.0", .pubKey = std::nullopt, .instanceId = "A"};
    const core::BridgeIdentity b{.url = "https://a.example/api/v2.0", .pubKey = std::nullopt, .instanceId = "B"};
    bridgeIdentity = a;
    const std::string groupId = createGroup({"alice", "bob"});
    const Bridge atSeq1 = bridge;
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId);
    clients.erase("alice");
    rollBackTo(atSeq1);
    bridgeIdentity = b;
    EXPECT_FALSE(client("alice").getGroup(groupId).error.has_value()) << "a first contact through Bridge B";
    clients.erase("alice");
    bridgeIdentity = a;
    EXPECT_THROW(client("alice").getGroup(groupId), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, ACorruptedStoreStartsTheSessionAsAFirstContact) {
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    const Bridge atSeq1 = bridge;
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId);
    clients.erase("alice");
    const std::string slot = store->keyWith("group-pins/", "/" + bridge.users.at("alice").getPublicKey().toBase58DER());
    std::string blob = store->get(slot);
    blob[blob.size() / 2] ^= 0x01;
    store->put(slot, blob);
    rollBackTo(atSeq1);
    EXPECT_FALSE(client("alice").getGroup(groupId).error.has_value());
}

TEST_F(GroupApiLyingBridge, ADisconnectFlushesThePins) {
    // A self-update seen is a minor move (saved once the idle interval has passed); a disconnect saves at once.
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    selfUpdateBy("bob");
    client("alice").getGroup(groupId); // seq 2, minor
    EXPECT_EQ(storedPin(groupId, bridge.users.at("alice"))->seq, 1u) << "not before the idle interval";
    clients.at("alice")->connectionImpl->getEventMiddleware()->emitDisconnectedEvent();
    EXPECT_EQ(storedPin(groupId, bridge.users.at("alice"))->seq, 2u);
}

TEST_F(GroupApiLyingBridge, ASelfUpdateStormIsSavedAtTheIdleInterval) {
    // S6: a 16k group self-heals for minutes; each seen self-update must not rewrite the blob.
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const std::string slot = store->keyWith("group-pins/", "/" + bridge.users.at("alice").getPublicKey().toBase58DER());
    const int before = store->savesOf(slot);
    for (int i = 0; i < 6; ++i) {
        selfUpdateBy(i % 2 == 0 ? "bob" : "carol");
        client("alice").getGroup(groupId); // each call ends at the flush point
    }
    EXPECT_EQ(store->savesOf(slot), before) << "no save before PIN_SAVE_IDLE_INTERVAL";
}

TEST_F(GroupApiLyingBridge, AMetadataVersionSeenByAReadIsSavedBeforeItReturns) {
    // A metadata write is rare: the version pin it raises is in the store when the read that saw it returns, not
    // PIN_SAVE_IDLE_INTERVAL later.
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    client("alice").getGroup(groupId);
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("v2"), 1);
    client("alice").getGroup(groupId);
    const PrivateKey& key = bridge.users.at("alice");
    const std::string slot = store->keyWith("group-pins/", "/" + key.getPublicKey().toBase58DER());
    const auto body = core::LocalSeal(key, PinBlob::LABEL, PinBlob::VERSION, slot).open(store->get(slot));
    const auto pins = body.has_value() ? PinBlob::decode(body.value()) : std::nullopt;
    ASSERT_TRUE(pins.has_value() && pins->planes.count(groupId) > 0);
    EXPECT_EQ(pins->planes.at(groupId)[1], 2);
}

TEST_F(GroupApiLyingBridge, SECURITY_AMetadataVersionSeenByAContainerKeyLookupIsSavedBeforeItReturns) {
    // The same on the container path: the version pin the roster attestation raises after the tree is verified.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    client("alice").getGroup(groupId);
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("alice")));
    kill("alice"); // a fresh session that loads the version pins and has no module keys cached
    client("bob").updateGroupPublicMeta(groupId, core::Buffer::from("v2"), 1);
    client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("x"), {}); // the group's module keys, read for the envelope
    const PrivateKey& key = bridge.users.at("alice");
    const std::string slot = store->keyWith("group-pins/", "/" + key.getPublicKey().toBase58DER());
    const auto body = core::LocalSeal(key, PinBlob::LABEL, PinBlob::VERSION, slot).open(store->get(slot));
    const auto pins = body.has_value() ? PinBlob::decode(body.value()) : std::nullopt;
    ASSERT_TRUE(pins.has_value() && pins->planes.count(groupId) > 0);
    EXPECT_EQ(pins->planes.at(groupId)[1], 2) << "saved before the lookup returned";
}

TEST_F(GroupApiLyingBridge, SECURITY_AMajorMoveSeenByAContainerKeyLookupIsSavedBeforeItReturns) {
    // A client that only uses containers resolves group keys and never calls GroupApi: a removal it verified there
    // must be in the store at once, so a session killed right after still refuses the pre-removal state.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge beforeRemoval = bridge;
    removalBy("bob", {"carol"});
    client("alice").resolveGroupPrivKey(groupId); // the container path (`_groupPrivKeyResolver`); a new epoch: major
    EXPECT_EQ(storedPin(groupId, bridge.users.at("alice"))->seq, 2u) << "saved before the lookup returned";
    kill("alice");
    rollBackTo(beforeRemoval);
    EXPECT_THROW(client("alice").resolveGroupPrivKey(groupId), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, AdoptPreviousIdentityCarriesThePinsToTheNewKey) {
    // After an identity-key change, Connection::adoptPreviousIdentity right after connect: the previous key's pins
    // keep refusing a rollback; without it the new key starts empty.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    const Bridge atSeq1 = bridge;
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId);
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    rollBackTo(atSeq1);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 0u) << "without adoption: nothing";
    clients.erase("alice");
    clients["alice"] = std::make_unique<Client>(bridge, "alice", store, bridgeIdentity, previous);
    GroupApiImplTestAccess::stopDueWork(*clients.at("alice")->api);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 2u);
    EXPECT_THROW(client("alice").getGroup(groupId), GroupHistoryForkException);
    const auto stored = storedPin(groupId, bridge.users.at("alice"));
    EXPECT_TRUE(!stored.has_value() || stored->seq == 0u) << "a hint is saved only once a read verified it";
}

TEST_F(GroupApiLyingBridge, AnAdoptedRecordNeverReplacesAFirstContactPin) {
    // The previous key's slot is writable by whoever holds that key: it only fills groups with no pin.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    const Bridge atSeq1 = bridge;
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId);
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    rollBackTo(atSeq1);
    client("alice").getGroup(groupId); // the new key's first contact: seq 1, on trust
    ASSERT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 1u);
    client("alice").adoptPreviousIdentity(previous);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 1u) << "the first contact stays";
}

TEST_F(GroupApiLyingBridge, SECURITY_AnAdoptedRecordNeverRaisesAnExistingPin) {
    // The previous key is the one an attacker may hold: with it and the store it can plant records in the previous
    // slot. They never replace or raise a pin verified under the current key.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    selfUpdateBy("bob");
    client("alice").getGroup(groupId); // seq 2 under the new key
    clients.erase("alice");            // saved; the next session loads it (not a first contact)
    TreeVerifier::PinSet planted;
    TreeVerifier::Pin pin = storedPin(groupId, bridge.users.at("alice")).value();
    pin.seq = 9;
    pin.digest = std::string(32, 'p');
    planted.tree[groupId] = pin;
    planted.planes[groupId] = {99, 99, 99};
    const std::array<std::int64_t, 3> versionsBefore = GroupApiImplTestAccess::versionPins(client("alice"), groupId);
    const std::string current = store->keyWith("group-pins/", "/" + bridge.users.at("alice").getPublicKey().toBase58DER());
    const std::string previousSlot = current.substr(0, current.rfind('/') + 1) + previous.getPublicKey().toBase58DER();
    store->put(
        previousSlot,
        core::LocalSeal(previous, PinBlob::LABEL, PinBlob::VERSION, previousSlot).seal(PinBlob::encode(planted))
    );
    client("alice").adoptPreviousIdentity(previous);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 2u);
    EXPECT_EQ(storedPin(groupId, bridge.users.at("alice"))->seq, 2u) << "the current slot is not raised";
    EXPECT_EQ(GroupApiImplTestAccess::versionPins(client("alice"), groupId), versionsBefore) << "nor the version pins";
    EXPECT_FALSE(client("alice").getGroup(groupId).error.has_value());
}

TEST_F(GroupApiLyingBridge, SECURITY_AnAdoptedRecordIsAHintNotAVerifiedState) {
    // M4: the thief of alice's previous key writes its slot: her real record for the group, but with a grant key of
    // its own and a lost-race seq that would block every commit. Adopted for a group with no pin, it must hand out no
    // grant key and keep no lost-race seq: only seq and digest, which the next read checks.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    const std::string thiefKey = PrivateKey::generateRandom().getPublicKey().toBase58DER();
    TreeVerifier::PinSet planted;
    TreeVerifier::Pin pin = storedPin(groupId, previous).value();
    pin.keyVersion = 7;
    pin.groupPubKey = thiefKey;
    pin.refusedSeq = 1000;
    planted.tree[groupId] = pin;
    const std::string slot = store->keyWith("group-pins/", "/" + previous.getPublicKey().toBase58DER());
    store->put(
        slot, core::LocalSeal(previous, PinBlob::LABEL, PinBlob::VERSION, slot).seal(PinBlob::encode(planted))
    );
    GroupApiImpl& alice = clientAdopting("alice", previous);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(alice, groupId), 1u) << "the hint still refuses what lies below it";
    EXPECT_EQ(alice.pinnedKeyVersion(groupId), 0u);
    EXPECT_FALSE(alice.agreesWithPin(groupId, CONTEXT, 7, thiefKey));
    const auto stored = storedPin(groupId, bridge.users.at("alice"));
    EXPECT_TRUE(!stored.has_value() || stored->refusedSeq == 0u) << "the lost-race seq was adopted";
    Client& session = *clients.at("alice");
    GrantingModule module(
        session.connectionImpl->getUserPrivKey(), session.connectionImpl->getKeyProvider(), "",
        session.connectionImpl->getEventMiddleware(), session.connection, session.groupApi
    );
    std::vector<core::GroupGrantWithKey> grants{{.groupId = groupId, .role = "user", .groupPubKey = thiefKey, .groupEpoch = 7}};
    std::unordered_map<std::string, core::GroupEpochInfo> cache;
    module.resolveGroupEpochs(CONTEXT, grants, cache);
    EXPECT_EQ(grants.at(0).groupPubKey, bridge.tree.state.grantPublicKey.toBase58DER()) << "wrapped to the thief's key";
    EXPECT_EQ(grants.at(0).groupEpoch, 1);
    EXPECT_TRUE(alice.agreesWithPin(groupId, CONTEXT, 1, bridge.tree.state.grantPublicKey.toBase58DER()))
        << "the read that checked the hint pins the group";
}

TEST_F(GroupApiLyingBridge, SECURITY_AHintIsCompletedOnlyOffTheChainFromGenesis) {
    // A hint at the served seq is not taken from the latest statement alone: the chain from genesis to it is
    // replayed first, and only then does it hold a grant key.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId); // seq 2 under the previous key
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    GroupApiImpl& alice = clientAdopting("alice", previous);
    ASSERT_EQ(GroupApiImplTestAccess::pinnedSeq(alice, groupId), 2u);
    ASSERT_EQ(alice.pinnedKeyVersion(groupId), 0u);
    const std::size_t fetched = count("alice", "context.groupGetTreeCommits");
    EXPECT_NO_THROW(alice.getGroup(groupId));
    EXPECT_GT(count("alice", "context.groupGetTreeCommits"), fetched) << "the chain to the hint was replayed";
    EXPECT_EQ(alice.pinnedKeyVersion(groupId), 1u);
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(alice));
    const auto stored = storedPin(groupId, bridge.users.at("alice"));
    ASSERT_TRUE(stored.has_value());
    EXPECT_EQ(stored->seq, 2u) << "verified, it is saved";
    EXPECT_EQ(stored->groupPubKey, bridge.tree.state.grantPublicKey.toBase58DER());
}

TEST_F(GroupApiLyingBridge, SECURITY_AHintOffTheServedChainFailsTheRead) {
    // A digest the served chain never had, at the served seq and below it: the read is refused as a fork, never taken
    // as a first contact (which would hand a forking bridge the trust the hint is there to deny), and the hint is
    // neither dropped nor saved.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    client("bob").getGroup(groupId);
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("bob")));
    TreeVerifier::PinSet planted;
    TreeVerifier::Pin hint;
    hint.contextId = CONTEXT;
    hint.seq = 1;
    hint.digest = std::string(32, 'p');
    planted.tree[groupId] = hint;
    plantSlot(*store, previous, bridge.users.at("bob"), planted);
    GroupApiImpl& alice = clientAdopting("alice", previous);
    for (const std::uint64_t seq : {1u, 2u}) {
        if (seq == 2u) {
            selfUpdateBy("bob");
        }
        EXPECT_THROW(alice.getGroup(groupId), GroupHistoryForkException) << "at seq " << seq;
        EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(alice, groupId), 1u);
        EXPECT_EQ(alice.pinnedKeyVersion(groupId), 0u);
        ASSERT_TRUE(GroupApiImplTestAccess::savePins(alice));
        const auto stored = storedPin(groupId, bridge.users.at("alice"));
        EXPECT_TRUE(!stored.has_value() || stored->seq == 0u) << "a hint is not saved before it is verified";
    }
}

TEST_F(GroupApiLyingBridge, SECURITY_AnAdoptedRecordsVersionPinsAreNotTaken) {
    // The previous key's version pins for a group with none under the current key: raised by whoever holds that key,
    // they would refuse every honest answer as a rollback.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    client("bob").getGroup(groupId);
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("bob")));
    TreeVerifier::PinSet planted;
    planted.planes[groupId] = {99, 99, 99};
    plantSlot(*store, previous, bridge.users.at("bob"), planted);
    GroupApiImpl& alice = clientAdopting("alice", previous);
    EXPECT_EQ(GroupApiImplTestAccess::versionPins(alice, groupId), (std::array<std::int64_t, 3>{0, 0, 0}));
    EXPECT_NO_THROW(alice.getGroup(groupId));
}

TEST_F(GroupApiLyingBridge, SECURITY_ACompactPinContinuesFromTheReplayedTreeHash) {
    // A compact record (no roster) is continued from its replay from genesis, tree hash included: a rotation next is
    // held to the tree the chain signed, not to whatever the record says.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    client("alice").getGroup(groupId);
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("alice")));
    TreeVerifier::Pin compact = storedPin(groupId, bridge.users.at("alice")).value();
    clients.erase("alice");
    compact.roster.members.clear();
    compact.generations.clear();
    compact.hasRoster = false;
    compact.treeHash = std::string(32, 't');
    TreeVerifier::PinSet pins;
    pins.tree[groupId] = compact;
    plantSlot(*store, bridge.users.at("alice"), bridge.users.at("alice"), pins);
    client("bob").rotateGroupKey(groupId);
    ASSERT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 1u);
    ASSERT_EQ(storedPin(groupId, bridge.users.at("alice"))->treeHash, std::string(32, 't'));
    EXPECT_FALSE(client("alice").getGroup(groupId).error.has_value());
    EXPECT_EQ(client("alice").pinnedKeyVersion(groupId), 2u);
}

TEST_F(GroupApiLyingBridge, SECURITY_ACorruptedPreviousIdentityBlobAbortsTheAdoption) {
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId);
    const PrivateKey previous = bridge.users.at("alice");
    clients.erase("alice");
    const std::string slot = store->keyWith("group-pins/", "/" + previous.getPublicKey().toBase58DER());
    const std::string good = store->get(slot);
    std::string bad = good;
    bad[bad.size() / 2] ^= 0x01;
    store->put(slot, bad);
    changeKeyOf(bridge, clients, "alice");
    EXPECT_THROW(client("alice").adoptPreviousIdentity(previous), core::LocalStateIntegrityException);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 0u) << "nothing adopted";
    EXPECT_TRUE(clients.at("alice")->connectionImpl->previousIdentities().empty()) << "the key recorded all the same";
    EXPECT_THROW(
        Client(bridge, "alice", store, bridgeIdentity, previous), core::LocalStateIntegrityException
    ) << "nor through the connection";
    store->put(slot, good);
    client("alice").adoptPreviousIdentity(previous);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 2u) << "a retry once the slot is fixed";
}

TEST_F(GroupApiLyingBridge, APreviousIdentityBlobOfAnEarlierLayoutIsTakenAsNoPins) {
    // A slot an earlier build sealed (version 2, the pins with the group rules): authentic, but nothing this build reads.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    client("alice").resolveGroupPrivKey(groupId);
    const PrivateKey previous = bridge.users.at("alice");
    clients.erase("alice");
    const std::string slot = store->keyWith("group-pins/", "/" + previous.getPublicKey().toBase58DER());
    ASSERT_EQ(PinBlob::VERSION, 3);
    store->put(slot, core::LocalSeal(previous, PinBlob::LABEL, 2, slot).seal("an earlier layout"));
    changeKeyOf(bridge, clients, "alice");
    EXPECT_NO_THROW(client("alice").adoptPreviousIdentity(previous));
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("alice"), groupId), 0u) << "nothing adopted";
    EXPECT_FALSE(clients.at("alice")->connectionImpl->previousIdentities().empty()) << "the key is recorded";
    // A blob neither version opens is still a corrupted slot.
    std::string bad = core::LocalSeal(previous, PinBlob::LABEL, 1, slot).seal("an earlier layout");
    bad[bad.size() / 2] ^= 0x01;
    store->put(slot, bad);
    clients.erase("alice");
    EXPECT_THROW(
        Client(bridge, "alice", store, bridgeIdentity, previous), core::LocalStateIntegrityException
    );
}

TEST_F(GroupApiLyingBridge, SECURITY_ARenewalAdoptsThePreviousKeysPinsFirst) {
    // An app that skipped Connection::adoptPreviousIdentity still renews on the previous key's pins, so the renewal
    // is never planned on a state rolled back below what the previous key verified.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge atSeq1 = bridge;
    selfUpdateBy("carol");
    client("bob").resolveGroupPrivKey(groupId); // pins seq 2 under bob's previous key
    clients.erase("bob");
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    rollBackTo(atSeq1);
    EXPECT_THROW(client("bob").renewLeaf(groupId, previous.toWIF()), GroupHistoryForkException);
    EXPECT_EQ(sent(bridge), 0u);
}

TEST_F(GroupApiLyingBridge, SECURITY_AdoptionNeverLowersAFirstContactToTheOlderRecord) {
    // bob's previous key pinned seq 1. Under the new key his first contact is alice's removal of carol (seq 3); then
    // the bridge serves the state before it (seq 2, carol's self-update), which continues seq 1. renewLeaf adopts
    // first: the older record must not replace the first contact. Base: it did, so seq 2 passed and the renewal was
    // planned and sent on a tree that still seats carol.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").resolveGroupPrivKey(groupId); // seq 1 under bob's previous key
    clients.erase("bob");
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    selfUpdateBy("carol"); // seq 2
    const Bridge beforeRemoval = bridge;
    client("alice").removeGroupMembers(groupId, {"carol"}); // seq 3
    client("bob").getGroup(groupId);                       // the new key's first contact
    ASSERT_EQ(GroupApiImplTestAccess::pinnedSeq(client("bob"), groupId), 3u);
    rollBackTo(beforeRemoval);
    const std::size_t before = sent(bridge);
    EXPECT_ANY_THROW(client("bob").renewLeaf(groupId, previous.toWIF()));
    EXPECT_EQ(sent(bridge), before) << "nothing planned on the pre-removal state";
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("bob"), groupId), 3u);
    const auto stored = storedPin(groupId, bridge.users.at("bob"));
    EXPECT_TRUE(!stored.has_value() || stored->seq == 3u) << "the slot is not lowered either";
}

TEST_F(GroupApiLyingBridge, AFirstContactAboveThePreviousKeysRecordStaysUsable) {
    // The same with an honest bridge: adoption leaves the first contact (seq 3) as it is, so the renewal and the reads
    // after it go on at seq 3.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").resolveGroupPrivKey(groupId);
    clients.erase("bob");
    const PrivateKey previous = changeKeyOf(bridge, clients, "bob");
    selfUpdateBy("carol");
    client("alice").removeGroupMembers(groupId, {"carol"});
    client("bob").getGroup(groupId);
    EXPECT_NO_THROW(client("bob").renewLeaf(groupId, previous.toWIF()));
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(client("bob"), groupId), 3u);
    EXPECT_FALSE(client("bob").getGroup(groupId).error.has_value());
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(client("bob")));
    EXPECT_EQ(storedPin(groupId, bridge.users.at("bob"))->seq, 3u);
}

// ── misc bridge lies ─────────────────────────────────────────────────────────────────────────

TEST_F(GroupApiLyingBridge, SECURITY_ARemovalDoesNotSealACachedGrantKeyThatIsNotTheEpochs) {
    // alice's leaf edge is garbled, so her removal plans without a climb, and her cache holds a key that is not
    // epoch 1's (a client bug). Sealed into the unit rung it would cut history off; the removal abandons it instead.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    selfUpdateBy("bob");
    garbleLeafEdgeOf(bridge, "alice", "bob");
    GroupApiImplTestAccess::keyCacheOf(client("alice"), groupId)->putGrantKey(1, PrivateKey::generateRandom());
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    expectRemoved(bridge, "carol");
    const auto removal = std::find_if(bridge.calls.rbegin(), bridge.calls.rend(), [](const Bridge::Call& call) {
        return call.method == "context.groupRemoveMembers";
    });
    ASSERT_NE(removal, bridge.calls.rend());
    EXPECT_TRUE(removal->params->optValue<bool>("abandonHistory", false));
}

// bob's own leaf does not open, so his removal would abandon history: beside removeMembers, changeRules and both
// edit rules. Refused before anything is sent without them; the Bridge enforces the same.
class GroupApiLyingBridgeAbandon : public GroupApiLyingBridge {
protected:
    bool bobRemovesCarolWithout(const std::string& missing) {
        quiet = true;
        std::map<std::string, std::string> rules;
        for (const std::string& field : TreeCommits::ruleFields()) {
            rules[field] = field == missing ? "managers" : "members";
        }
        const std::string groupId = createGroup({"alice", "bob", "carol"}, policyWith(rules));
        selfUpdateBy("alice");
        garbleLeafEdgeOf(bridge, "bob", "alice");
        try {
            client("bob").removeGroupMembers(groupId, {"carol"});
        } catch (const GroupUnauthorizedSignerException& e) {
            EXPECT_NE(std::string(e.what()).find("renewLeaf"), std::string::npos) << "not actionable: " << e.what();
            EXPECT_EQ(count("bob", "context.groupRemoveMembers"), 0u);
            return false;
        }
        expectRemoved(bridge, "carol");
        return true;
    }
};

TEST_F(GroupApiLyingBridgeAbandon, AllowedWithChangeRulesAndBothEditRules) {
    EXPECT_TRUE(bobRemovesCarolWithout(""));
}

TEST_F(GroupApiLyingBridgeAbandon, RefusedWithoutChangeRules) {
    EXPECT_FALSE(bobRemovesCarolWithout("changeRules"));
}

TEST_F(GroupApiLyingBridgeAbandon, RefusedWithoutEditPublicMeta) {
    EXPECT_FALSE(bobRemovesCarolWithout("editPublicMeta"));
}

TEST_F(GroupApiLyingBridgeAbandon, RefusedWithoutEditPrivateMeta) {
    EXPECT_FALSE(bobRemovesCarolWithout("editPrivateMeta"));
}

TEST_F(GroupApiLyingBridge, AVisibilityChangeLosingARaceIsSentAgain) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"}, std::nullopt);
    int calls = 0;
    bridge.onSetVisibility = [&] {
        if (calls++ == 0) {
            bridgeError<srv::GroupRotatedAlreadyException>();
        }
    };
    EXPECT_NO_THROW(client("alice").setGroupVisibility(groupId, "context"));
    EXPECT_EQ(count("alice", "context.groupSetVisibility"), 2u);
    EXPECT_TRUE(bridge.visibleToContext);
}

TEST_F(GroupApiLyingBridge, AVisibilityChangeNeedsChangeVisibility) {
    // The visibility is the Bridge's setting; the rule is signed, and checked on a verified read before the call.
    addUsers({"dave"});
    const std::string groupId = createGroup({"alice", "bob"}, std::nullopt);
    EXPECT_THROW(client("bob").setGroupVisibility(groupId, "context"), GroupUnauthorizedSignerException);
    EXPECT_EQ(count("bob", "context.groupSetVisibility"), 0u);
    EXPECT_THROW(client("dave").setGroupVisibility(groupId, "context"), core::InvalidParamsException) << "a non-member";
    EXPECT_EQ(count("dave", "context.groupSetVisibility"), 0u);
}

TEST(GroupRulesPreset, TheImmutablePresetClosesMembershipRolesAndRules) {
    const GroupRulesUpdate preset = GroupRulesUpdate::createImmutable();
    for (const auto* field : {&preset.addMembers, &preset.removeMembers, &preset.changeRoles, &preset.changeRules}) {
        EXPECT_EQ(field->value_or(""), "nobody");
    }
    for (const auto* field :
         {&preset.replaceMemberKeys, &preset.changeVisibility, &preset.editPublicMeta, &preset.editPrivateMeta}) {
        EXPECT_FALSE(field->has_value()) << "left to its default";
    }
    privmx::endpoint::group::GroupRules rules{
        "nobody", "nobody", "managers", "nobody", "nobody", "managers", "members", "managers"
    };
    EXPECT_TRUE(rules.isImmutable());
    rules.changeRules = "managers";
    EXPECT_FALSE(rules.isImmutable());
}

TEST_F(GroupApiLyingBridge, AnEnvelopeNamingAGroupWithNoKeysLeavesNoSessionBehind) {
    // The group id comes off the envelope: a key lookup that finds nothing must not grow the per-group state.
    GroupApiImpl& alice = client("alice");
    ASSERT_EQ(GroupApiImplTestAccess::sessionCount(alice), 0u);
    const PrivateKey stranger = PrivateKey::generateRandom();
    const std::string key(32, 'k');
    for (int i = 0; i < 3; ++i) {
        const std::string groupId = "unknown-" + std::to_string(i);
        EXPECT_ANY_THROW(alice.decrypt(
            groupId, NOWHERE,
            GroupEnvelopeEncryptor().packMemberEnvelope(
                groupId, "no-such-key", core::Buffer::from("x"), stranger, key, EnvelopeSeal{}
            )
            , ANY
        ));
        EXPECT_ANY_THROW(alice.decryptAnonymous(
            groupId, NOWHERE,
            alice.encryptAnonymously(groupId, stranger.getPublicKey().toBase58DER(), NOWHERE, core::Buffer::from("x"))
        ));
    }
    EXPECT_EQ(GroupApiImplTestAccess::sessionCount(alice), 0u);
}

TEST_F(GroupApiLyingBridge, SECURITY_AnEpochTheHistoryMislabelsIsNotRemembered) {
    // `keyHistory` is the bridge's word. Labelling epoch 1's grant key as epoch 2 must not make alice remember
    // epoch 2 for it: every later anonymous envelope to that key would then fail, with the bridge honest again.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const std::string epoch1 = bridge.tree.state.grantPublicKey.toBase58DER();
    const Envelope sealed = client("bob").encryptAnonymously(groupId, epoch1, NOWHERE, core::Buffer::from("to epoch 1"));
    client("alice").rotateGroupKey(groupId);
    // The epoch as `groupGetEpochKeys` serves it for the envelope's grant key: mislabelled, then as an honest bridge.
    std::int64_t labelled = 2;
    bridge.onEpochKeys = [&](server::GroupGetEpochKeysResult& result) {
        result.keyHistory = {{.keyVersion = labelled, .groupPubKey = epoch1}};
    };
    EXPECT_ANY_THROW(client("alice").decryptAnonymous(groupId, NOWHERE, sealed));
    labelled = 1;
    EXPECT_EQ(client("alice").decryptAnonymous(groupId, NOWHERE, sealed).data.stdString(), "to epoch 1");
    bridge.onEpochKeys = [](server::GroupGetEpochKeysResult&) {};
}

TEST_F(GroupApiLyingBridge, AnEnvelopeUnderAnEpochPastThePinButBehindTheCurrentOneOpensOnTheFirstCall) {
    // bob pinned epoch 1; two rotations later the envelope's key is epoch 2's, which groupGet no longer serves. The
    // lookup's entry is past bob's pin: the group read moves the pin to epoch 3, and the entry opened is still the one
    // looked up.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").getGroup(groupId);
    client("alice").rotateGroupKey(groupId);
    const Envelope sealed = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("at epoch 2"), {});
    client("alice").rotateGroupKey(groupId);
    for (const auto& key : bridge.serve("bob", false).groupKeys->at(0).keys) {
        ASSERT_NE(key.groupEpoch.value_or(0), 2) << "epoch 2 must not come with groupGet";
    }
    ASSERT_EQ(client("bob").pinnedKeyVersion(groupId), 1u);
    EXPECT_EQ(client("bob").decrypt(groupId, NOWHERE, sealed, ANY).data.stdString(), "at epoch 2");
    EXPECT_EQ(client("bob").pinnedKeyVersion(groupId), 3u);
}

TEST_F(GroupApiLyingBridge, AnEnvelopeUnderThePinnedEpochIsLookedUpWithoutReadingTheGroupAgain) {
    // The pinned epoch has its opener already: only an epoch past the pin is worth a group read.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").getGroup(groupId);
    client("alice").rotateGroupKey(groupId);
    const Envelope sealed = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("at epoch 2"), {});
    client("bob").resolveGroupPrivKey(groupId);
    ASSERT_EQ(client("bob").pinnedKeyVersion(groupId), 2u);
    const std::size_t reads = count("bob", "context.groupGet");
    const std::size_t lookups = count("bob", "context.groupGetEpochKeys");
    EXPECT_EQ(client("bob").decrypt(groupId, NOWHERE, sealed, ANY).data.stdString(), "at epoch 2");
    ASSERT_EQ(count("bob", "context.groupGetEpochKeys"), lookups + 1) << "the key came off the cache: no case here";
    // The key costs no group read. Naming the author does, once: bob's roster is from epoch 1, and whether alice
    // is still a member is a question about the group as it is now.
    EXPECT_EQ(count("bob", "context.groupGet"), reads + 1);
    EXPECT_EQ(client("bob").decrypt(groupId, NOWHERE, sealed, ANY).data.stdString(), "at epoch 2");
    EXPECT_EQ(count("bob", "context.groupGet"), reads + 1) << "a second envelope reads the group again";
    EXPECT_EQ(count("bob", "context.groupGetEpochKeys"), lookups + 1) << "a second envelope looks the key up again";
}

TEST_F(GroupApiLyingBridge, SECURITY_AKeyIsCheckedAgainstTheOpenerOfTheRouteThatOpenedIt) {
    // carol opened epoch 2 and was removed at 3. She seals a key of her own, under epoch 1's keyId, to epoch 1's grant
    // key, which she still holds; the bridge serves it as epoch 1 with a dummy epoch 2 route beside it. The key opens
    // through epoch 1, whose opener is alice: refused, even though carol opened another listed epoch. Nothing is
    // remembered, so the honest key opens afterwards.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Envelope honest = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("honest"), {});
    const auto epochEntry = [&](std::int64_t epoch) {
        for (const auto& key : bridge.rest.groupKeys->at(0).keys) {
            if (key.groupEpoch.value_or(0) == epoch) {
                return key;
            }
        }
        throw std::logic_error("no entry");
    };
    const std::string keyId = epochEntry(1).keyId;
    const std::string epoch1 = bridge.rest.history.at(0).groupPubKey;
    client("carol").rotateGroupKey(groupId);
    client("alice").removeGroupMembers(groupId, {"carol"});
    ASSERT_EQ(bridge.tree.state.epoch, 3u);

    const PrivateKey& carol = bridge.users.at("carol");
    const core::EncKey forgedKey{.id = keyId, .key = privmx::crypto::Crypto::randomBytes(32)};
    const core::DataIntegrityObject dio{
        .creatorUserId = "carol",
        .creatorPubKey = carol.getPublicKey().toBase58DER(),
        .contextId = CONTEXT,
        .resourceId = bridge.tree.resourceId,
        .timestamp = privmx::utils::Utils::getNowTimestamp(),
        .randomId = privmx::utils::Hex::from(privmx::crypto::Crypto::randomBytes(8)),
        .containerId = std::nullopt,
        .containerResourceId = std::nullopt,
        .bridgeIdentity = std::nullopt
    };
    const std::string keySecret = privmx::utils::Hex::from(privmx::crypto::Crypto::randomBytes(32));
    const Poco::Dynamic::Var forgedEntry = core::EncKeyEncryptorV2()
        .encrypt(
            core::EncKeyV2ToEncrypt{
                forgedKey, .dio = dio, .location = {.contextId = CONTEXT, .resourceId = bridge.tree.resourceId},
                .keySecret = keySecret, .secretHash = privmx::crypto::Crypto::hmacSha256("", keySecret)
            },
            PublicKey::fromBase58DER(epoch1), carol
        )
        .toJSON();
    const Envelope forged = GroupEnvelopeEncryptor().packMemberEnvelope(
        groupId, keyId, core::Buffer::from("forged"), carol, forgedKey.key, EnvelopeSeal{}
            );
    const auto dummy = epochEntry(2).data;
    bridge.onEpochKeys = [&](server::GroupGetEpochKeysResult& result) {
        result.groupKeys = {{.group = groupId,
                             .keys = {{.keyId = keyId, .data = forgedEntry, .groupEpoch = 1},
                                      {.keyId = keyId, .data = dummy, .groupEpoch = 2}}}};
    };
    expectRefusal<core::EncryptionKeyValidationException>(
        [&] { client("bob").decrypt(groupId, NOWHERE, forged, ANY); }, "was not wrapped by its epoch's opener"
    );
    bridge.onEpochKeys = [](server::GroupGetEpochKeysResult&) {};
    EXPECT_EQ(client("bob").decrypt(groupId, NOWHERE, honest, ANY).data.stdString(), "honest") << "the refused key was remembered";
}

TEST_F(GroupApiLyingBridge, SECURITY_AGrantKeyLabelledEpochZeroIsNotRemembered) {
    // Epoch 0 resolves to the current epoch. Remembered for the current grant key, it would hand every later envelope
    // to that key the key of whatever epoch is current then.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const std::string epoch1 = bridge.tree.state.grantPublicKey.toBase58DER();
    const Envelope sealed = client("bob").encryptAnonymously(groupId, epoch1, NOWHERE, core::Buffer::from("to epoch 1"));
    bridge.onEpochKeys = [&](server::GroupGetEpochKeysResult& result) {
        result.keyHistory = {{.keyVersion = 0, .groupPubKey = epoch1}};
    };
    EXPECT_ANY_THROW(client("alice").decryptAnonymous(groupId, NOWHERE, sealed));
    bridge.onEpochKeys = [](server::GroupGetEpochKeysResult&) {};
    client("alice").rotateGroupKey(groupId);
    EXPECT_EQ(client("alice").decryptAnonymous(groupId, NOWHERE, sealed).data.stdString(), "to epoch 1");
}

TEST_F(GroupApiLyingBridge, AListedGrantKeyIsHandedOutInItsOneSpelling) {
    // bob's rotation signs the new grant key uncompressed, and the bridge serves and lists it so: the same point,
    // another string. What listGroups and the grantee lookup hand out (pinned, or read and verified) is the key in its
    // one spelling.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    std::string spelled;
    bridge.onRotationCommit = [&](server::GroupTreeCommit& commit) {
        CommitStatement statement = TreeCommits::fromWire(commit);
        spelled = privmx::utils::Base58::encodeWithChecksum(
            PublicKey::fromBase58DER(statement.groupPubKey).getEcc().getPublicKey(false)
        );
        statement.groupPubKey = spelled;
        TreeCommits::sign(statement, bridge.users.at("bob"));
        commit = TreeCommits::toWire(statement);
    };
    bridge.onRead = [&](const std::string&, server::GroupInfo& info) {
        if (info.keyVersion == 2 && !spelled.empty()) {
            info.groupPubKey = spelled;
        }
    };
    bridge.onList = [&](server::GroupSummary& summary) {
        if (summary.keyVersion == 2 && !spelled.empty()) {
            summary.groupPubKey = spelled;
        }
    };
    try {
        client("bob").rotateGroupKey(groupId);
    } catch (...) {} // bob's own pin holds the statement as he signed it
    bridge.onRotationCommit = [](server::GroupTreeCommit&) {};
    ASSERT_EQ(bridge.tree.state.epoch, 2u);
    const std::string canonical = bridge.tree.state.grantPublicKey.toBase58DER();
    ASSERT_NE(spelled, canonical);
    client("alice").getGroup(groupId); // pins epoch 2
    const auto listed = client("alice").listGroups(CONTEXT, {.skip = 0, .limit = 10, .sortOrder = "desc"});
    ASSERT_EQ(listed.readItems.size(), 1u);
    EXPECT_EQ(listed.readItems[0].groupPubKey, canonical);
    for (const std::string id : {"alice", "carol"}) { // pinned, and read for the first time
        client(id);
        Client& session = *clients.at(id);
        GrantingModule module(
            session.connectionImpl->getUserPrivKey(), session.connectionImpl->getKeyProvider(), "",
            session.connectionImpl->getEventMiddleware(), session.connection, session.groupApi
        );
        std::vector<core::GroupGrantWithKey> grants{{.groupId = groupId, .role = "user", .groupPubKey = "", .groupEpoch = 0}};
        std::unordered_map<std::string, core::GroupEpochInfo> cache;
        try {
            module.resolveGroupEpochs(CONTEXT, grants, cache);
        } catch (const std::exception& e) { ADD_FAILURE() << id << ": " << e.what(); }
        EXPECT_EQ(grants.at(0).groupPubKey, canonical) << id;
    }
}

TEST_F(GroupApiLyingBridge, SECURITY_TheGroupKeyResolverPassesAForkThrough) {
    // A rollback is not "no key": the resolver the key provider calls must not turn it into a skipped entry.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    const Bridge atSeq1 = bridge;
    selfUpdateBy("bob");
    client("alice").resolveGroupPrivKey(groupId); // pins seq 2
    bridge.tree = atSeq1.tree;
    const auto resolver = GroupApiImplTestAccess::groupKeyResolver(client("alice"));
    EXPECT_THROW(resolver(groupId, 0), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, SECURITY_12B_APinMergedInDuringTheVerifierCallStillNeedsTheKeyValidNow) {
    // carol's session reads the group for the first time (no "now" question), and while the UserVerifier answers, a
    // sibling's save brings in a pin at seq 1. bob's statement at seq 2 then moves that pin, so bob's key must be
    // valid now, and it was replaced since.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    GroupApiImpl& carol = client("carol"); // its slot is empty: no pin
    ASSERT_FALSE(sibling("carol").getGroup(groupId).error.has_value());
    ASSERT_TRUE(GroupApiImplTestAccess::savePins(*siblings.back()->api)); // the slot holds seq 1
    selfUpdateBy("bob");
    bridge.changeUserKey("bob", PrivateKey::generateRandom());
    bool merged = false;
    bridge.onVerify = [&] {
        if (!std::exchange(merged, true)) {
            GroupApiImplTestAccess::savePins(carol); // merges the slot's seq 1 into carol's pins
        }
    };
    try {
        EXPECT_TRUE(carol.getGroup(groupId).error.has_value());
    } catch (const core::Exception&) {}
    bridge.onVerify = [] {};
    EXPECT_TRUE(merged);
    EXPECT_EQ(GroupApiImplTestAccess::pinnedSeq(carol, groupId), 1u) << "moved by a key not valid now";
}

// ── past epochs off groupGet: groupGetEpochKeys and the ladder by span ─────────────────────────────────────────

namespace {

// What `caller` asked `groupGetKeyArchive` for, in order.
std::vector<server::GroupGetKeyArchiveModel> archiveAsks(const Bridge& bridge, const std::string& caller) {
    std::vector<server::GroupGetKeyArchiveModel> asks;
    for (const Bridge::Call& call : bridge.calls) {
        if (call.caller == caller && call.method == "context.groupGetKeyArchive") {
            asks.push_back(server::GroupGetKeyArchiveModel::fromJSON(call.params));
        }
    }
    return asks;
}

std::vector<RungSpan> spansOf(const server::GroupGetKeyArchiveModel& ask) {
    std::vector<RungSpan> spans;
    for (const auto& span : ask.spans.value_or(std::vector<server::GroupArchiveSpan>{})) {
        spans.push_back(RungSpan{static_cast<std::uint32_t>(span.at), static_cast<std::uint32_t>(span.target)});
    }
    return spans;
}

// The stored rungs an ask is answered with: those of its spans, or of its window.
std::size_t rungsServed(const Bridge& bridge, const server::GroupGetKeyArchiveModel& ask) {
    const std::vector<RungSpan> spans = spansOf(ask);
    return static_cast<std::size_t>(std::count_if(bridge.rungs.begin(), bridge.rungs.end(), [&](const auto& rung) {
        const RungSpan span{static_cast<std::uint32_t>(rung.atKeyVersion), static_cast<std::uint32_t>(rung.targetKeyVersion)};
        return ask.spans.has_value() ?
            std::find(spans.begin(), spans.end(), span) != spans.end() :
            rung.atKeyVersion >= ask.fromKeyVersion.value_or(1) && rung.atKeyVersion <= ask.toKeyVersion.value_or(INT64_MAX);
    }));
}

constexpr std::uint32_t ROTATIONS = 40;

} // namespace

class GroupApiLyingBridgeOldEpochs : public GroupApiLyingBridge {
protected:
    std::string groupId;
    Envelope sealed;

    // A group of three whose epoch 1 alice wrote `sealed` under, `ROTATIONS` rotations ago: epoch 1 is then far below
    // what `groupGet` serves (the current epoch and the metadata heads', carried up by every rotation).
    void SetUp() override {
        GroupApiLyingBridge::SetUp();
        quiet = true;
        groupId = createGroup({"alice", "bob", "carol"});
        sealed = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("at epoch 1"), {});
        rotate();
        ASSERT_EQ(bridge.tree.state.epoch, ROTATIONS + 1);
    }

    void rotate(std::uint32_t times = ROTATIONS) {
        for (std::uint32_t i = 0; i < times; ++i) {
            client("alice").rotateGroupKey(groupId);
        }
        const server::GroupInfo read = bridge.serve("bob", false);
        for (const auto& key : read.groupKeys->at(0).keys) {
            ASSERT_GT(key.groupEpoch.value_or(0), 1) << "epoch 1 must not come with groupGet";
        }
    }
};

TEST_F(GroupApiLyingBridgeOldEpochs, AnEnvelopeSealedFarBelowWhatGroupGetServesOpensByItsKeyId) {
    EXPECT_EQ(client("bob").decrypt(groupId, NOWHERE, sealed, ANY).data.stdString(), "at epoch 1");
    EXPECT_EQ(count("bob", "context.groupGetEpochKeys"), 1u);
    const auto asks = archiveAsks(bridge, "bob");
    ASSERT_EQ(asks.size(), 1u) << "the path held";
    const std::vector<RungSpan> path = LadderMath::canonicalDescent(ROTATIONS + 1, 1, 1);
    EXPECT_EQ(spansOf(asks[0]), path) << "only the descent path is asked for";
    server::GroupGetKeyArchiveModel window;
    window.fromKeyVersion = 1;
    window.toKeyVersion = ROTATIONS + 1;
    const std::size_t served = rungsServed(bridge, asks[0]);
    const std::size_t windowed = rungsServed(bridge, window);
    std::cout << "[transfer] epoch 1 from epoch " << ROTATIONS + 1 << ": " << path.size() << " spans, " << served
              << " rungs; the closed window serves " << windowed << " rungs" << std::endl;
    EXPECT_EQ(served, path.size()) << "one rung per span on an honest ladder";
    EXPECT_LT(served * 4, windowed);
    // Cached as before: a second envelope under the same key asks nothing.
    const std::size_t calls = bridge.calls.size();
    EXPECT_EQ(client("bob").decrypt(groupId, NOWHERE, sealed, ANY).data.stdString(), "at epoch 1");
    EXPECT_EQ(bridge.calls.size(), calls);
}

TEST_F(GroupApiLyingBridgeOldEpochs, AnAnonymousEnvelopeToAFarOlderEpochOpensByItsGrantKey) {
    const std::string epoch1 = bridge.rest.history.at(0).groupPubKey;
    const Envelope anonymous = client("carol").encryptAnonymously(groupId, epoch1, NOWHERE, core::Buffer::from("to epoch 1"));
    EXPECT_EQ(client("bob").decryptAnonymous(groupId, NOWHERE, anonymous).data.stdString(), "to epoch 1");
    EXPECT_EQ(count("bob", "context.groupGetEpochKeys"), 1u);
    const auto asks = archiveAsks(bridge, "bob");
    ASSERT_EQ(asks.size(), 1u);
    EXPECT_EQ(spansOf(asks[0]), LadderMath::canonicalDescent(ROTATIONS + 1, 1, 1));
}

TEST_F(GroupApiLyingBridgeOldEpochs, AGarbageRungOnThePathIsRoutedRoundByADetourNotTheWindow) {
    const std::vector<RungSpan> path = LadderMath::canonicalDescent(ROTATIONS + 1, 1, 1);
    corrupt(path.at(1).at, path.at(1).target);
    EXPECT_EQ(client("bob").decrypt(groupId, NOWHERE, sealed, ANY).data.stdString(), "at epoch 1");
    const auto asks = archiveAsks(bridge, "bob");
    ASSERT_EQ(asks.size(), 2u) << "the path, then the ways round the epoch it stopped at";
    const std::vector<RungSpan> detour = spansOf(asks[1]);
    EXPECT_EQ(detour, LadderMath::detourSpans(path.at(1).at, 1, 1, path));
    EXPECT_FALSE(asks[1].fromKeyVersion.has_value());
    EXPECT_LE(detour.size(), GroupApiImplTestAccess::maxArchiveSpans());
}

TEST_F(GroupApiLyingBridgeOldEpochs, ABridgeServingNoSpanFallsBackToTheClosedWindowReadAPageAtATime) {
    rotate(3 * ROTATIONS); // more rungs than one page of 256
    ASSERT_GT(bridge.rungs.size(), 256u);
    const std::int64_t current = bridge.tree.state.epoch;
    bridge.servesSpans = false; // as if it ignored them
    EXPECT_EQ(client("bob").decrypt(groupId, NOWHERE, sealed, ANY).data.stdString(), "at epoch 1");
    const auto asks = archiveAsks(bridge, "bob");
    // The path, the detour (if the current epoch has any), then the window [1, current] page after page, each from
    // the top epoch of the one before.
    ASSERT_TRUE(asks.at(0).spans.has_value());
    const auto window = std::find_if(asks.begin(), asks.end(), [](const auto& ask) { return !ask.spans.has_value(); });
    ASSERT_NE(window, asks.end());
    EXPECT_EQ(window->fromKeyVersion, std::optional<std::int64_t>(1));
    ASSERT_GE(asks.end() - window, 2) << "more than one page";
    for (auto page = window; page != asks.end(); ++page) {
        EXPECT_FALSE(page->spans.has_value());
        EXPECT_EQ(page->toKeyVersion, std::optional<std::int64_t>(current));
        if (page != window) {
            EXPECT_GT(page->fromKeyVersion.value(), (page - 1)->fromKeyVersion.value()) << "every page moves on";
        }
    }
}

TEST_F(GroupApiLyingBridgeOldEpochs, SECURITY_AnEntryOfAnotherEpochServedForTheKeyIdIsRefused) {
    // The bridge answers the keyId lookup with what it likes. Whatever it serves goes through the same checks as
    // before: the key the entry opens with is its labelled epoch's, reached by the verified descent.
    const std::string keyId = bridge.rest.data.at(0).keyId;
    const auto epochEntry = [&](std::int64_t epoch) {
        for (const auto& key : bridge.rest.groupKeys->at(0).keys) {
            if (key.groupEpoch.value_or(0) == epoch) {
                return key;
            }
        }
        throw std::logic_error("no entry");
    };
    const std::vector<std::function<void(core::server::GroupKeyEntry&)>> lies{
        [](auto& key) { key.groupEpoch = 2; },                          // relabelled to a later epoch
        [&](auto& key) { key.data = epochEntry(2).data; },              // another epoch's entry under this label
        [&](auto& key) { key = epochEntry(2); key.keyId = keyId; },     // another epoch's entry under this keyId
        [&](auto& key) { key = epochEntry(ROTATIONS + 1); key.keyId = keyId; }, // the current one's
    };
    for (std::size_t i = 0; i < lies.size(); ++i) {
        bridge.onEpochKeys = [&](server::GroupGetEpochKeysResult& result) {
            for (auto& entry : result.groupKeys) {
                for (auto& key : entry.keys) {
                    lies[i](key);
                }
            }
        };
        EXPECT_ANY_THROW(client("bob").decrypt(groupId, NOWHERE, sealed, ANY)) << "lie " << i;
    }
    bridge.onEpochKeys = [](server::GroupGetEpochKeysResult&) {};
    EXPECT_EQ(client("bob").decrypt(groupId, NOWHERE, sealed, ANY).data.stdString(), "at epoch 1") << "the honest answer still opens it";
}

namespace {

// The window asks (no spans) `caller` made.
std::vector<server::GroupGetKeyArchiveModel> windowAsks(const Bridge& bridge, const std::string& caller) {
    std::vector<server::GroupGetKeyArchiveModel> asks = archiveAsks(bridge, caller);
    asks.erase(std::remove_if(asks.begin(), asks.end(), [](const auto& ask) { return ask.spans.has_value(); }), asks.end());
    return asks;
}

// A full page of copies of one stored rung, each at epoch `at`.
std::vector<server::GroupArchiveRung> fullPageAt(const Bridge& bridge, std::int64_t at) {
    std::vector<server::GroupArchiveRung> page(256, bridge.rungs.at(0));
    for (auto& rung : page) {
        rung.atKeyVersion = at;
    }
    return page;
}

} // namespace

TEST_F(GroupApiLyingBridgeOldEpochs, SECURITY_AWindowPageThatDoesNotMoveOnEndsTheReading) {
    // Every window page full, and all at one epoch: read once more from that epoch (the page's top), then given up.
    bridge.servesSpans = false;
    bridge.onArchive = [&](const server::GroupGetKeyArchiveModel& ask, server::GroupGetKeyArchiveResult& result) {
        if (!ask.spans.has_value()) {
            result.rungs = fullPageAt(bridge, 5);
        }
    };
    EXPECT_ANY_THROW(client("bob").decrypt(groupId, NOWHERE, sealed, ANY));
    const auto asks = windowAsks(bridge, "bob");
    ASSERT_EQ(asks.size(), 2u) << "the stuck page was asked for again";
    EXPECT_EQ(asks[0].fromKeyVersion, std::optional<std::int64_t>(1));
    EXPECT_EQ(asks[1].fromKeyVersion, std::optional<std::int64_t>(5)) << "the next page starts at the last one's top";
}

TEST_F(GroupApiLyingBridgeOldEpochs, SECURITY_WindowPagesThatNeverEndStopAtTheWindowsTop) {
    // Every page full and one epoch higher than asked, past the window's top too: at most one page per epoch of the
    // window, never a loop.
    bridge.servesSpans = false;
    bridge.onArchive = [&](const server::GroupGetKeyArchiveModel& ask, server::GroupGetKeyArchiveResult& result) {
        if (!ask.spans.has_value()) {
            result.rungs = fullPageAt(bridge, ask.fromKeyVersion.value_or(1) + 1);
        }
    };
    EXPECT_ANY_THROW(client("bob").decrypt(groupId, NOWHERE, sealed, ANY));
    const auto asks = windowAsks(bridge, "bob");
    ASSERT_FALSE(asks.empty());
    EXPECT_LE(asks.size(), static_cast<std::size_t>(ROTATIONS + 1));
    for (std::size_t i = 1; i < asks.size(); ++i) {
        EXPECT_EQ(asks[i].fromKeyVersion.value(), asks[i - 1].fromKeyVersion.value() + 1) << "page " << i;
        EXPECT_LE(asks[i].fromKeyVersion.value(), static_cast<std::int64_t>(ROTATIONS + 1)) << "asked past the window";
    }
}

TEST_F(GroupApiLyingBridgeOldEpochs, AFloorSetWithoutARotationReadsAsAnEraBoundaryNotTampering) {
    // A floor the Bridge raised with no statement of the group's (as after a removal that abandoned history): the
    // rungs below go. The group still reads cleanly; an envelope below the floor is out of reach as history, not a
    // broken ladder.
    bridge.eraFloor = static_cast<std::int64_t>(bridge.tree.state.epoch);
    bridge.rungs.erase(
        std::remove_if(
            bridge.rungs.begin(), bridge.rungs.end(),
            [&](const server::GroupArchiveRung& rung) { return rung.targetKeyVersion < bridge.eraFloor; }
        ),
        bridge.rungs.end()
    );
    bridge.onEpochKeys = [](server::GroupGetEpochKeysResult& result) { result = server::GroupGetEpochKeysResult{}; };
    const Group read = client("carol").getGroup(groupId);
    EXPECT_EQ(codeOf(read.error), 0);
    EXPECT_EQ(read.privateMeta.stdString(), "private");
    // The Bridge deletes the archived epoch keys below the floor too: the envelope's key is simply not published.
    try {
        client("carol").decrypt(groupId, NOWHERE, sealed, ANY);
        ADD_FAILURE() << "epoch 1 opened below the era floor";
    } catch (const GroupDataIntegrityException& e) {
        ADD_FAILURE() << "read as an integrity failure: " << e.what();
    } catch (const std::exception& e) {
        EXPECT_EQ(std::string(e.what()).find("verification failed"), std::string::npos) << e.what();
    }
    // With the epoch key still served the descent stops at the floor: out of reach, not tampered with.
    bridge.onEpochKeys = [](server::GroupGetEpochKeysResult&) {};
    try {
        client("bob").decrypt(groupId, NOWHERE, sealed, ANY);
        ADD_FAILURE() << "epoch 1 opened below the era floor";
    } catch (const GroupDataIntegrityException& e) {
        ADD_FAILURE() << "read as an integrity failure: " << e.what();
    } catch (const std::exception& e) {
        EXPECT_EQ(std::string(e.what()).find("verification failed"), std::string::npos) << e.what();
    }
}

TEST_F(GroupApiLyingBridgeOldEpochs, AFloorRaisedByARotationSinceTheGroupWasReadIsNoIntegrityFailure) {
    // Between bob's read of the group and of the archive another member cut the era and rotated: the archive's floor
    // is past the epoch bob read, not past the archive's own. Epoch 1 is then out of reach, which is all it means.
    const std::int64_t next = bridge.tree.state.epoch + 1;
    bridge.onArchive = [&](const server::GroupGetKeyArchiveModel&, server::GroupGetKeyArchiveResult& result) {
        result.eraFloor = next;
        result.keyVersion = next;
    };
    try {
        client("bob").resolveGroupPrivKey(groupId, 1);
        ADD_FAILURE() << "epoch 1 opened below the era floor";
    } catch (const std::exception& e) {
        EXPECT_EQ(std::string(e.what()).find("a ladder floor past the last epoch"), std::string::npos) << e.what();
    }
}

TEST_F(GroupApiLyingBridge, ARotationWhoseArchiveReadSawALaterEraCutIsPlannedAgain) {
    // The same race in a rotation's gather: planned again on a fresh read, not refused as an integrity failure, and
    // never signed with a floor that leaves it no rung.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    for (int i = 0; i < 2; ++i) { // epoch 3: the rotation to 4 needs a skip rung to 2
        client("alice").rotateGroupKey(groupId);
    }
    bool raced = false;
    bridge.onArchive = [&](const server::GroupGetKeyArchiveModel&, server::GroupGetKeyArchiveResult& result) {
        if (!std::exchange(raced, true)) {
            result.eraFloor = result.keyVersion + 1;
            result.keyVersion = result.keyVersion + 1;
        }
    };
    EXPECT_NO_THROW(client("bob").rotateGroupKey(groupId)); // bob holds no earlier epoch: his gather reads the archive
    EXPECT_TRUE(raced) << "the rotation read no archive: no case here";
    EXPECT_EQ(bridge.tree.state.epoch, 4u);
    EXPECT_TRUE(std::any_of(bridge.rungs.begin(), bridge.rungs.end(), [](const server::GroupArchiveRung& rung) {
        return rung.atKeyVersion == 4 && rung.targetKeyVersion == 3;
    })) << "signed without the unit rung";
}

TEST_F(GroupApiLyingBridge, SECURITY_AFloorAboveTheVerifiedEpochIsNotRememberedBeyondIt) {
    // Every archive answer names an epoch and a floor far above the one verified (2). Excused as a race where it is
    // read (bob's ladder check, carol's descent to epoch 1), it must not stay in the session: each one's next
    // rotation still carries its unit rung.
    const std::string groupId = groupAtEpoch2WithBobHoldingEpoch1(); // not quiet: bob's ladder check runs
    bridge.onArchive = [](const server::GroupGetKeyArchiveModel&, server::GroupGetKeyArchiveResult& result) {
        result.eraFloor = 10;
        result.keyVersion = 10;
    };
    client("bob").resolveGroupPrivKey(groupId); // records the ladder check
    GroupApiImplTestAccess::runDueWorkNow(client("bob"), groupId);
    try {
        client("carol").resolveGroupPrivKey(groupId, 1);
    } catch (...) {} // below that floor epoch 1 is out of reach, whatever the reason
    ASSERT_GT(count("bob", "context.groupGetKeyArchive"), 0u) << "no case here";
    ASSERT_GT(count("carol", "context.groupGetKeyArchive"), 0u) << "no case here";
    bridge.onArchive = [](const server::GroupGetKeyArchiveModel&, server::GroupGetKeyArchiveResult&) {};
    for (const std::string id : {"bob", "carol"}) {
        EXPECT_LE(GroupApiImplTestAccess::keyCacheOf(client(id), groupId)->raiseFloor(0), 2u) << id;
        const std::int64_t at = bridge.tree.state.epoch + 1;
        EXPECT_NO_THROW(client(id).rotateGroupKey(groupId)) << id;
        EXPECT_TRUE(std::any_of(bridge.rungs.begin(), bridge.rungs.end(), [&](const server::GroupArchiveRung& rung) {
            return rung.atKeyVersion == at && rung.targetKeyVersion == at - 1;
        })) << id << " signed without the unit rung";
    }
}

TEST_F(GroupApiLyingBridge, TheArchiveSpanLimitIsTheBridges) {
    EXPECT_EQ(GroupApiImplTestAccess::maxArchiveSpans(), 128u) << "MAX_ARCHIVE_SPANS in the Bridge's GroupLimits";
}

TEST_F(GroupApiLyingBridge, SECURITY_AChainFromTheUnresolvedRemovalThatEndsAtAnotherDigestIsNotItsLanding) {
    // As below, but asked whether the unresolved removal is on the chain to the pin, the bridge serves a seq-3
    // statement chained from the removal's digest. Its own digest is not the pin's: the removal did not land, and is
    // sent again.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Bridge atP = bridge;
    int removals = 0;
    bridge.afterRemoval = [&] {
        if (removals++ == 0) {
            rollBackTo(atP);
            refuse();
        }
    };
    EXPECT_ANY_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    ASSERT_EQ(bridge.received.size(), 1u);
    selfUpdateBy("carol");
    selfUpdateBy("carol");
    client("alice").getGroup(groupId);
    const std::string removal = digestOf(bridge.received[0]);
    bool asked = false;
    bridge.onCommits = [&](std::uint64_t from, std::uint64_t to, server::GroupGetTreeCommitsResult& result) {
        if (from == 2 && to == 3 && result.commits.size() == 1) {
            CommitStatement lie = TreeCommits::fromWire(result.commits[0]);
            lie.prevDigest = removal;
            TreeCommits::sign(lie, bridge.users.at("carol"));
            result.commits[0] = TreeCommits::toWire(lie);
            asked = true;
        }
    };
    EXPECT_NO_THROW(client("alice").removeGroupMembers(groupId, {"carol"}));
    bridge.onCommits = [](std::uint64_t, std::uint64_t, server::GroupGetTreeCommitsResult&) {};
    EXPECT_TRUE(asked) << "the chain to the pin was not asked for: no case here";
    EXPECT_EQ(bridge.received.size(), 2u) << "the removal was taken as landed and not sent again";
}

TEST_F(GroupApiLyingBridge, ARotatorHoldingEveryTargetAsksForNoSpanToThem) {
    // alice rotated the group to epoch 3 herself and holds every earlier grant key: her rotation to 4 needs the
    // key of epoch 2 (its skip rung) and asks the bridge for no rung to reach it.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("alice").rotateGroupKey(groupId);
    client("alice").rotateGroupKey(groupId);
    const std::size_t before = archiveAsks(bridge, "alice").size();
    client("alice").rotateGroupKey(groupId);
    ASSERT_EQ(bridge.tree.state.epoch, 4u);
    const auto asks = archiveAsks(bridge, "alice");
    for (std::size_t i = before; i < asks.size(); ++i) {
        EXPECT_TRUE(spansOf(asks[i]).empty()) << "a span asked for, ask " << i;
    }
}

TEST_F(GroupApiLyingBridge, ARotationWhoseGatherPathIsBrokenReadsTheWindow) {
    // bob rotates the group to 8 and needs the keys of 6 and 4 (its skip rungs). The canonical (6, 4) is garbage: the
    // gather reads the window [4, 7] and goes round it by (6, 5), (5, 4).
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    for (int i = 0; i < 6; ++i) {
        client("alice").rotateGroupKey(groupId);
    }
    ASSERT_EQ(bridge.tree.state.epoch, 7u);
    corrupt(6, 4);
    EXPECT_NO_THROW(client("bob").rotateGroupKey(groupId));
    EXPECT_EQ(bridge.tree.state.epoch, 8u);
    const auto asks = archiveAsks(bridge, "bob");
    EXPECT_TRUE(std::any_of(asks.begin(), asks.end(), [](const auto& ask) { return !ask.spans.has_value(); }))
        << "no window read";
}

TEST_F(GroupApiLyingBridge, SECURITY_AManagerHoldingTheGrantKeyRemovesWhateverTheSpellingOfTheServedKey) {
    // The garbler case below with epoch 2 opened by a rotation signed with the grant key spelled uncompressed, and
    // the latest statement (bob's) spelling it so too, as the bridge serves it: alice's cached key is the same point,
    // so history is still reachable and the removal goes on.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    std::string spelled;
    const auto respell = [&](server::GroupTreeCommit& commit, const std::string& signer) {
        CommitStatement statement = TreeCommits::fromWire(commit);
        spelled = privmx::utils::Base58::encodeWithChecksum(
            PublicKey::fromBase58DER(statement.groupPubKey).getEcc().getPublicKey(false)
        );
        statement.groupPubKey = spelled;
        TreeCommits::sign(statement, bridge.users.at(signer));
        commit = TreeCommits::toWire(statement);
    };
    bridge.onRotationCommit = [&](server::GroupTreeCommit& commit) { respell(commit, "carol"); };
    bridge.onRead = [&](const std::string&, server::GroupInfo& info) {
        info.groupPubKey = TreeCommits::fromWire(bridge.tree.commits.back()).groupPubKey; // as its statement spells it
    };
    try {
        client("carol").rotateGroupKey(groupId);
    } catch (...) {} // carol's own pin holds the statement as she signed it
    bridge.onRotationCommit = [](server::GroupTreeCommit&) {};
    ASSERT_EQ(bridge.tree.state.epoch, 2u);
    const PrivateKey previous = changeKeyOf(bridge, clients, "alice");
    GroupApiImpl& alice = clientAdopting("alice", previous);
    ASSERT_TRUE(alice.renewLeaf(groupId, previous.toWIF()));
    selfUpdateBy("bob");
    respell(bridge.tree.commits.back(), "bob");
    rewrapLeafEdgeOf(bridge, "alice", "bob", previous.getPublicKey());
    EXPECT_NO_THROW(alice.removeGroupMembers(groupId, {"bob"}));
    EXPECT_EQ(bridge.tree.state.epoch, 3u) << "the removal did not land";
}

TEST_F(GroupApiLyingBridge, AMemberRepairsARungUnderAnEpochWhoseKeyIsSpelledUncompressed) {
    // carol's rotation signs epoch 2's grant key uncompressed; the unit rung (2, 1) is broken. bob, holding epoch 1,
    // checks his cached key against the opener's statement as a point and repairs the rung.
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob").resolveGroupPrivKey(groupId);
    std::string spelled;
    bridge.onRotationCommit = [&](server::GroupTreeCommit& commit) {
        CommitStatement statement = TreeCommits::fromWire(commit);
        spelled = privmx::utils::Base58::encodeWithChecksum(
            PublicKey::fromBase58DER(statement.groupPubKey).getEcc().getPublicKey(false)
        );
        statement.groupPubKey = spelled;
        TreeCommits::sign(statement, bridge.users.at("carol"));
        commit = TreeCommits::toWire(statement);
    };
    bridge.onRead = [&](const std::string&, server::GroupInfo& info) {
        if (info.keyVersion == 2 && !spelled.empty()) {
            info.groupPubKey = spelled;
        }
    };
    try {
        client("carol").rotateGroupKey(groupId);
    } catch (...) {}
    bridge.onRotationCommit = [](server::GroupTreeCommit&) {};
    ASSERT_EQ(bridge.tree.state.epoch, 2u);
    corrupt(2, 1);
    client("bob").resolveGroupPrivKey(groupId);
    GroupApiImplTestAccess::runDueWorkNow(client("bob"), groupId);
    EXPECT_EQ(count("bob", "context.groupRepairRung"), 1u);
}

// ════════════════════════════════════════════════════════════════════════════════════════════════════════════
// Envelopes through the API: where a value lives, who wrote it, and which kind of envelope a call reads
// ════════════════════════════════════════════════════════════════════════════════════════════════════════════

namespace {

using privmx::endpoint::group::DecryptOptions;
using privmx::endpoint::group::Path;
using privmx::endpoint::group::PathSegment;

PathSegment name(const std::string& text) {
    return {false, core::Buffer::from(text)};
}
PathSegment id(const std::string& value) {
    return {true, GroupApiImpl::idFromString(value)};
}
Path message(const std::string& messageId) {
    return {name("chat"), id("c1"), name("message"), id(messageId), name("body")};
}
DecryptOptions from(const std::string& userId) {
    return DecryptOptions{.expectedAuthor = userId, .anyAuthor = false, .currentEpochOnly = false};
}

} // namespace

TEST_F(GroupApiLyingBridge, AMembersEnvelopeNamesItsAuthorAndTheirRole) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    const Envelope fromAlice = client("alice").encrypt(groupId, message("m1"), core::Buffer::from("hello"), {});
    const Envelope fromBob = client("bob").encrypt(groupId, message("m2"), core::Buffer::from("hi"), {});

    const DecryptedEnvelope read = client("bob").decrypt(groupId, message("m1"), fromAlice, from("alice"));
    EXPECT_EQ(read.data.stdString(), "hello");
    EXPECT_EQ(read.author.userId, "alice");
    EXPECT_EQ(read.author.pubKey, bridge.users.at("alice").getPublicKey().toBase58DER());
    EXPECT_EQ(read.author.role, "manager");
    EXPECT_EQ(read.keyVersion, 1);
    EXPECT_GT(read.encryptedAt, 0);
    EXPECT_TRUE(read.sharedWith.groups.empty());
    EXPECT_TRUE(read.sharedWith.users.empty());

    EXPECT_EQ(client("alice").decrypt(groupId, message("m2"), fromBob, ANY).author.role, "user");
}

TEST_F(GroupApiLyingBridge, SECURITY_AnEnvelopeMovedToAnotherRecordIsRefused) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    const Envelope sealed = client("alice").encrypt(groupId, message("m1"), core::Buffer::from("pay 100"), {});
    EXPECT_THROW(client("bob").decrypt(groupId, message("m2"), sealed, ANY), EnvelopeWrongLocationException);
    EXPECT_THROW(client("bob").decrypt(groupId, NOWHERE, sealed, ANY), EnvelopeWrongLocationException);
    EXPECT_NO_THROW(client("bob").decrypt(groupId, message("m1"), sealed, ANY));

    const Envelope unbound = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("x"), {});
    EXPECT_THROW(client("bob").decrypt(groupId, message("m1"), unbound, ANY), EnvelopeWrongLocationException);
}

TEST_F(GroupApiLyingBridge, ALocationHasToBeSaid) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    // Leaving the location out is not the same as binding to none.
    EXPECT_THROW(client("alice").encrypt(groupId, Path{}, core::Buffer::from("x"), {}), core::InvalidParamsException);
    EXPECT_THROW(
        client("alice").encrypt(groupId, Path{name("chat"), name("")}, core::Buffer::from("x"), {}),
        core::InvalidParamsException
    );
    EXPECT_THROW(client("alice").decrypt(groupId, Path{}, core::Buffer::from("x"), ANY), core::InvalidParamsException);
}

TEST_F(GroupApiLyingBridge, SECURITY_AnEnvelopeOfAnotherGroupIsRefusedBeforeAnyKeyIsLookedUp) {
    // The caller names the group it is reading for. An envelope of another group is refused on its plain header:
    // it must not steer the client into reads against a group id of the envelope's choosing.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    const Envelope sealed = client("alice").encrypt(groupId, message("m1"), core::Buffer::from("x"), {});
    client("bob").getGroup(groupId);
    const std::size_t lookups = count("bob", "context.groupGetEpochKeys");
    const std::size_t reads = count("bob", "context.groupGet");
    EXPECT_THROW(client("bob").decrypt("another-group", message("m1"), sealed, ANY), EnvelopeWrongGroupException);
    EXPECT_EQ(count("bob", "context.groupGetEpochKeys"), lookups);
    EXPECT_EQ(count("bob", "context.groupGet"), reads);
}

TEST_F(GroupApiLyingBridge, SECURITY_AReadSaysWhoseWritingItExpects) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Envelope sealed = client("alice").encrypt(groupId, message("m1"), core::Buffer::from("x"), {});

    // The server files alice's envelope under carol's name.
    EXPECT_THROW(client("bob").decrypt(groupId, message("m1"), sealed, from("carol")), EnvelopeWrongAuthorException);
    EXPECT_NO_THROW(client("bob").decrypt(groupId, message("m1"), sealed, from("alice")));
    // The question cannot be skipped, nor answered twice.
    EXPECT_THROW(
        client("bob").decrypt(groupId, message("m1"), sealed, DecryptOptions{}), EnvelopeAuthorNotStatedException
    );
    EXPECT_THROW(
        client("bob").decrypt(
            groupId, message("m1"), sealed, DecryptOptions{.expectedAuthor = "alice", .anyAuthor = true}
        ),
        EnvelopeAuthorNotStatedException
    );
}

TEST_F(GroupApiLyingBridge, SECURITY_AMemberCannotSignAsAnotherMember) {
    // Carol holds the group key, so she can seal anything. She writes "alice" into the header and signs with her
    // own key: the UserVerifier knows that key is not alice's.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const core::DecryptedEncKeyV2 key = GroupApiImplTestAccess::currentEncKey(client("carol"), groupId);
    const Envelope forged = GroupEnvelopeEncryptor().packMemberEnvelope(
        groupId, key.id, core::Buffer::from("approved"), bridge.users.at("carol"), key.key,
        EnvelopeSeal{.binding = {}, .keyVersion = 1, .encryptedAt = 1, .authorUserId = "alice"}
    );
    EXPECT_THROW(client("bob").decrypt(groupId, NOWHERE, forged, from("alice")), EnvelopeUnverifiedAuthorException);
    EXPECT_THROW(client("bob").decrypt(groupId, NOWHERE, forged, ANY), EnvelopeUnverifiedAuthorException);
}

TEST_F(GroupApiLyingBridge, SECURITY_KeyContinuityKeepsItsPinsAcrossSessionsInThePinStore) {
    // Bob reads alice once with key continuity on. In his next session PrivMX Bridge lists carol's key as alice's and
    // carol signs as alice: the key pinned in the store refuses it, where a new session used to trust first use.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob");
    clients["bob"]->connectionImpl->useKeyContinuity();
    const Envelope real = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("hi"), {});
    ASSERT_NO_THROW(client("bob").decrypt(groupId, NOWHERE, real, from("alice")));
    EXPECT_FALSE(store->keyWith("key-pins/", bridge.users.at("bob").getPublicKey().toBase58DER()).empty());
    clients.erase("bob");

    const core::DecryptedEncKeyV2 key = GroupApiImplTestAccess::currentEncKey(client("carol"), groupId);
    const Envelope forged = GroupEnvelopeEncryptor().packMemberEnvelope(
        groupId, key.id, core::Buffer::from("approved"), bridge.users.at("carol"), key.key,
        EnvelopeSeal{.binding = {}, .keyVersion = 1, .encryptedAt = 1, .authorUserId = "alice"}
    );
    bridge.listedKeys.emplace("alice", bridge.users.at("carol"));

    client("bob");
    clients["bob"]->connectionImpl->useKeyContinuity();
    EXPECT_THROW(client("bob").decrypt(groupId, NOWHERE, forged, from("alice")), EnvelopeUnverifiedAuthorException);
    EXPECT_NO_THROW(client("bob").decrypt(groupId, NOWHERE, real, from("alice")));
}

TEST_F(GroupApiLyingBridge, SECURITY_AcceptingAKeyChangeOffAFailuresDetailsPinsNothing) {
    // Carol signs an envelope naming "alice" as its author. Bob's failure reports that pair - alice with carol's
    // key - and an application that hands it straight to acceptKeyChange must not have carol pinned as alice.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob");
    clients["bob"]->connectionImpl->useKeyContinuity();
    const Envelope real = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("hi"), {});
    ASSERT_NO_THROW(client("bob").decrypt(groupId, NOWHERE, real, from("alice")));
    const core::DecryptedEncKeyV2 key = GroupApiImplTestAccess::currentEncKey(client("carol"), groupId);
    const Envelope forged = GroupEnvelopeEncryptor().packMemberEnvelope(
        groupId, key.id, core::Buffer::from("approved"), bridge.users.at("carol"), key.key,
        EnvelopeSeal{.binding = {}, .keyVersion = 1, .encryptedAt = 1, .authorUserId = "alice"}
    );
    const std::vector<privmx::endpoint::group::DecryptResult> results =
        client("bob").decryptMany(groupId, {{.envelope = forged, .location = NOWHERE, .options = from("alice")}});
    ASSERT_EQ(results.size(), 1u);
    ASSERT_EQ(codeOf(results[0].error), static_cast<int64_t>(EnvelopeUnverifiedAuthorException::FULL_CODE));
    EXPECT_EQ(results[0].details.userId, "alice") << "the author the envelope claims, not who signed it";

    const std::string alicePub = bridge.users.at("alice").getPublicKey().toBase58DER();
    EXPECT_THROW(
        {
            clients["bob"]->connectionImpl->acceptKeyChange(
                CONTEXT, results[0].details.userId, alicePub, results[0].details.pubKey
            );
        },
        core::InvalidParamsException
    );
    EXPECT_THROW(client("bob").decrypt(groupId, NOWHERE, forged, from("alice")), EnvelopeUnverifiedAuthorException);
    EXPECT_NO_THROW(client("bob").decrypt(groupId, NOWHERE, real, from("alice"))) << "alice is still herself";
}

TEST_F(GroupApiLyingBridge, AKeyChangeTheBridgeListsIsAccepted) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    client("bob");
    clients["bob"]->connectionImpl->useKeyContinuity();
    const Envelope real = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("hi"), {});
    ASSERT_NO_THROW(client("bob").decrypt(groupId, NOWHERE, real, from("alice")));

    const std::string alicePub = bridge.users.at("alice").getPublicKey().toBase58DER();
    const PrivateKey renewed = PrivateKey::generateRandom();
    bridge.changeUserKey("alice", renewed);
    const std::string renewedPub = renewed.getPublicKey().toBase58DER();
    const auto verifier = clients["bob"]->connectionImpl->getUserVerifier();
    EXPECT_THROW(verifier->assertKeysVerified(CONTEXT, {{.userId = "alice", .pubKey = renewedPub}}), core::Exception);
    ASSERT_NO_THROW(clients["bob"]->connectionImpl->acceptKeyChange(CONTEXT, "alice", alicePub, renewedPub));
    EXPECT_NO_THROW(verifier->assertKeysVerified(CONTEXT, {{.userId = "alice", .pubKey = renewedPub}}));
}

TEST_F(GroupApiLyingBridge, SECURITY_KeyPinsThatDoNotOpenAreNotIgnored) {
    // Whoever can write the store must not be able to turn continuity back into first use by corrupting the slot.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    client("bob");
    clients["bob"]->connectionImpl->useKeyContinuity();
    const Envelope real = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("hi"), {});
    ASSERT_NO_THROW(client("bob").decrypt(groupId, NOWHERE, real, from("alice")));
    clients.erase("bob");
    const std::string slot = store->keyWith("key-pins/", bridge.users.at("bob").getPublicKey().toBase58DER());
    ASSERT_FALSE(slot.empty());
    std::string blob = store->get(slot);
    blob.back() = static_cast<char>(blob.back() ^ 1);
    store->put(slot, blob);

    client("bob");
    EXPECT_THROW(clients["bob"]->connectionImpl->useKeyContinuity(), core::LocalStateIntegrityException);
}

TEST_F(GroupApiLyingBridge, SECURITY_AKeyPinSlotThatStoppedOpeningIsNotOverwritten) {
    // The slot is corrupted after this session read it. Saving the next pin must leave it alone (and report it),
    // not replace it with this session's view.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    client("bob");
    clients["bob"]->connectionImpl->useKeyContinuity();
    const Envelope fromAlice = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("a"), {});
    ASSERT_NO_THROW(client("bob").decrypt(groupId, NOWHERE, fromAlice, from("alice")));
    const std::string slot = store->keyWith("key-pins/", bridge.users.at("bob").getPublicKey().toBase58DER());
    std::string corrupted = store->get(slot);
    corrupted.back() = static_cast<char>(corrupted.back() ^ 1);
    store->put(slot, corrupted);

    const Envelope fromCarol = client("carol").encrypt(groupId, NOWHERE, core::Buffer::from("c"), {});
    EXPECT_NO_THROW(client("bob").decrypt(groupId, NOWHERE, fromCarol, from("carol"))) << "a failed save fails no read";
    EXPECT_EQ(store->get(slot), corrupted);
}

TEST_F(GroupApiLyingBridge, SECURITY_APinStoreWhoseKeyPinsDoNotOpenIsNotTaken) {
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    client("bob");
    clients["bob"]->connectionImpl->useKeyContinuity();
    const Envelope real = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("hi"), {});
    ASSERT_NO_THROW(client("bob").decrypt(groupId, NOWHERE, real, from("alice")));
    const std::string slot = store->keyWith("key-pins/", bridge.users.at("bob").getPublicKey().toBase58DER());
    std::string blob = store->get(slot);
    blob.back() = static_cast<char>(blob.back() ^ 1);
    store->put(slot, blob);

    // Continuity on first, the store set after it: the store is refused, not half-taken.
    auto connection = std::make_shared<core::ConnectionImpl>();
    connection->connectOver(new Gateway(bridge, "bob", bridge.users.at("bob")), bridge.users.at("bob"), bridgeIdentity);
    connection->useKeyContinuity();
    EXPECT_THROW(connection->setPinStore(store), core::LocalStateIntegrityException);
    EXPECT_EQ(connection->getPinStore(), nullptr);
}

TEST_F(GroupApiLyingBridge, SECURITY_KeyPinsMoveToTheNewIdentityWithItsPreviousKey) {
    // Bob pinned alice under his old identity key. After his key changes, a session that adopts the old key keeps
    // alice's key: a Bridge that now lists carol's key as alice's is refused.
    quiet = true;
    store = std::make_shared<MemoryPinStore>();
    const std::string groupId = createGroup({"alice", "bob"});
    client("bob");
    clients["bob"]->connectionImpl->useKeyContinuity();
    const Envelope real = client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("hi"), {});
    ASSERT_NO_THROW(client("bob").decrypt(groupId, NOWHERE, real, from("alice")));
    const std::string alicePub = bridge.users.at("alice").getPublicKey().toBase58DER();
    clients.erase("bob");

    const PrivateKey previous = bridge.users.at("bob");
    bridge.changeUserKey("bob", PrivateKey::generateRandom());
    bridge.listedKeys.emplace("alice", bridge.users.at("carol"));
    clientAdopting("bob", previous);
    clients["bob"]->connectionImpl->useKeyContinuity();

    const auto verifier = clients["bob"]->connectionImpl->getUserVerifier();
    const std::string carolPub = bridge.users.at("carol").getPublicKey().toBase58DER();
    EXPECT_THROW(verifier->assertKeysVerified(CONTEXT, {{.userId = "alice", .pubKey = carolPub}}), core::Exception);
    EXPECT_NO_THROW(verifier->assertKeysVerified(CONTEXT, {{.userId = "alice", .pubKey = alicePub}}));
    EXPECT_FALSE(store->keyWith("key-pins/", bridge.users.at("bob").getPublicKey().toBase58DER()).empty())
        << "saved under the new identity too";
}

TEST_F(GroupApiLyingBridge, SECURITY_TheEpochInTheHeaderIsTheEpochOfTheKey) {
    // What a keyless server gates writes on is the epoch in the plain header. A member who labels an envelope
    // with another epoch than its key's gets it past that gate; every reader has to refuse it.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const core::DecryptedEncKeyV2 key = GroupApiImplTestAccess::currentEncKey(client("carol"), groupId);
    const Envelope mislabelled = GroupEnvelopeEncryptor().packMemberEnvelope(
        groupId, key.id, core::Buffer::from("x"), bridge.users.at("carol"), key.key,
        EnvelopeSeal{.binding = {}, .keyVersion = 2, .encryptedAt = 1, .authorUserId = "carol"}
    );
    EXPECT_EQ(GroupApiImpl::peekEnvelope(mislabelled).keyVersion, 2);
    EXPECT_THROW(client("bob").decrypt(groupId, NOWHERE, mislabelled, ANY), InvalidEnvelopeFormatException);
}

TEST_F(GroupApiLyingBridge, SECURITY_ARemovedMembersWritingIsShownAsAFormerMembers) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Envelope before = client("carol").encrypt(groupId, message("m1"), core::Buffer::from("before"), {});
    const Envelope fromAlice = client("alice").encrypt(groupId, message("m2"), core::Buffer::from("old"), {});
    client("alice").removeGroupMembers(groupId, {"carol"});

    // Removing carol does not delete what she wrote: it opens, signed by her, with no role in the group now.
    const DecryptedEnvelope fromCarol = client("bob").decrypt(groupId, message("m1"), before, ANY);
    EXPECT_EQ(fromCarol.data.stdString(), "before");
    EXPECT_EQ(fromCarol.author.userId, "carol");
    EXPECT_EQ(fromCarol.author.role, "");
    // She kept epoch 1's key, so anything she seals now is epoch 1: refused as new content.
    EXPECT_THROW(
        client("bob").decrypt(
            groupId, message("m1"), before, DecryptOptions{.expectedAuthor = "carol", .currentEpochOnly = true}
        ),
        EnvelopeStaleEpochException
    );

    // Alice is still a member: her epoch 1 envelope is history, readable unless the caller wants current only.
    EXPECT_EQ(client("bob").decrypt(groupId, message("m2"), fromAlice, ANY).keyVersion, 1);
    EXPECT_THROW(
        client("bob").decrypt(
            groupId, message("m2"), fromAlice, DecryptOptions{.expectedAuthor = "alice", .currentEpochOnly = true}
        ),
        EnvelopeStaleEpochException
    );
    const Envelope fresh = client("alice").encrypt(groupId, message("m3"), core::Buffer::from("new"), {});
    const DecryptedEnvelope read = client("bob").decrypt(
        groupId, message("m3"), fresh, DecryptOptions{.expectedAuthor = "alice", .currentEpochOnly = true}
    );
    EXPECT_EQ(read.keyVersion, 2);
    EXPECT_EQ(GroupApiImpl::peekEnvelope(fresh).keyVersion, 2);
}

TEST_F(GroupApiLyingBridge, SECURITY_EachReadingCallTakesOneKindOfEnvelope) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    bridge.visibleToContext = true; // carol writes to it from outside
    const std::string groupPubKey = client("alice").getGroup(groupId).groupPubKey;
    const Envelope member = client("alice").encrypt(groupId, message("m1"), core::Buffer::from("x"), {});
    const Envelope outsider =
        client("carol").encryptAsOutsider(CONTEXT, groupId, message("m1"), core::Buffer::from("x"), {});
    const Envelope anonymous =
        client("carol").encryptAnonymously(groupId, groupPubKey, message("m1"), core::Buffer::from("x"));

    EXPECT_THROW(client("bob").decrypt(groupId, message("m1"), outsider, ANY), EnvelopeWrongKindException);
    EXPECT_THROW(client("bob").decrypt(groupId, message("m1"), anonymous, ANY), EnvelopeWrongKindException);
    EXPECT_THROW(client("bob").decryptFromOutsider(groupId, message("m1"), member, ANY), EnvelopeWrongKindException);
    EXPECT_THROW(client("bob").decryptFromOutsider(groupId, message("m1"), anonymous, ANY), EnvelopeWrongKindException);
    EXPECT_THROW(client("bob").decryptAnonymous(groupId, message("m1"), member), EnvelopeWrongKindException);
    EXPECT_THROW(client("bob").decryptAnonymous(groupId, message("m1"), outsider), EnvelopeWrongKindException);
    // None of the three is shared with anybody.
    EXPECT_THROW(client("bob").decryptShared(CONTEXT, message("m1"), member, ANY), EnvelopeWrongKindException);
    EXPECT_THROW(client("bob").decryptShared(CONTEXT, message("m1"), outsider, ANY), EnvelopeWrongKindException);
    EXPECT_THROW(client("bob").decryptShared(CONTEXT, message("m1"), anonymous, ANY), EnvelopeWrongKindException);

    EXPECT_EQ(client("bob").decryptAnonymous(groupId, message("m1"), anonymous).data.stdString(), "x");
    EXPECT_EQ(client("bob").decryptAnonymous(groupId, message("m1"), anonymous).keyVersion, 1);
}

TEST_F(GroupApiLyingBridge, SECURITY_OnlyAReadThatReturnsTheCreatorReplaysTheChainForIt) {
    // Sealing to a group's key (fetchGroupEpochs) does not use the creator: a fresh client reads the latest statement
    // only, no walk from genesis. A later read that returns the creator still holds it to the chain's genesis.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    bridge.visibleToContext = true; // carol reads and writes to it from outside
    selfUpdateBy("bob"); // seq 2: the creator is no longer the latest statement's committer
    client("carol").encryptAsOutsider(CONTEXT, groupId, message("m1"), core::Buffer::from("x"), {});
    EXPECT_EQ(count("carol", "context.groupGetTreeCommits"), 0u) << "no genesis walk for a seal";

    // A genuine genesis of the same id by bob (a group deleted and recreated), served below the real chain.
    CommitStatement foreign = TreeCommits::fromWire(bridge.tree.commits.front());
    foreign.committer = "bob";
    foreign.committerSeat = seatOf(bridge.tree.state, "bob").value();
    TreeCommits::sign(foreign, bridge.users.at("bob"));
    bridge.onCommits = [&](std::uint64_t from, std::uint64_t, server::GroupGetTreeCommitsResult& result) {
        if (from == 0 && !result.commits.empty()) {
            result.commits.front() = TreeCommits::toWire(foreign);
        }
    };
    bridge.onRead = [](const std::string&, server::GroupInfo& info) { info.creator = "bob"; };
    EXPECT_ANY_THROW(client("carol").getGroupPublicKey(CONTEXT, groupId));
    EXPECT_GT(count("carol", "context.groupGetTreeCommits"), 0u) << "the creator is checked off the chain";
}

TEST_F(GroupApiLyingBridge, SECURITY_AMembersKeyReadDoesNotReplayTheChainButGetGroupChecksTheCreator) {
    // A member's container-key read on a fresh client takes the latest statement on first contact, as before: no
    // walk from genesis for a creator it does not return. getGroup, which returns the creator, still holds it.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    selfUpdateBy("bob"); // seq 2
    client("carol").encrypt(groupId, message("m1"), core::Buffer::from("x"), {});
    EXPECT_EQ(count("carol", "context.groupGetTreeCommits"), 0u) << "no genesis walk for a key read";

    CommitStatement foreign = TreeCommits::fromWire(bridge.tree.commits.front());
    foreign.committer = "bob";
    foreign.committerSeat = seatOf(bridge.tree.state, "bob").value();
    TreeCommits::sign(foreign, bridge.users.at("bob"));
    bridge.onCommits = [&](std::uint64_t from, std::uint64_t, server::GroupGetTreeCommitsResult& result) {
        if (from == 0 && !result.commits.empty()) {
            result.commits.front() = TreeCommits::toWire(foreign);
        }
    };
    bridge.onRead = [](const std::string&, server::GroupInfo& info) { info.creator = "bob"; };
    EXPECT_ANY_THROW(client("carol").getGroup(groupId)) << "a pin without a creator does not pass for a checked one";
    EXPECT_GT(count("carol", "context.groupGetTreeCommits"), 0u);
}

TEST_F(GroupApiLyingBridge, SECURITY_NoCreatorFromAStateBelowThePin) {
    // carol, outside the group, pins seq 2 off a seal (no creator checked). The Bridge then serves seq 1 of a forked
    // chain, a genuine genesis by bob: getGroupPublicKey hands out no creator from it, and the honest state reads
    // again afterwards.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    bridge.visibleToContext = true; // carol reads its public key
    const Bridge atSeq1 = bridge;
    selfUpdateBy("bob");
    const Bridge honest = bridge;
    client("carol").encryptAsOutsider(CONTEXT, groupId, message("m1"), core::Buffer::from("x"), {});
    ASSERT_EQ(GroupApiImplTestAccess::pinnedSeq(client("carol"), groupId), 2u);
    rollBackTo(atSeq1);
    CommitStatement foreign = TreeCommits::fromWire(bridge.tree.commits.front());
    foreign.committer = "bob";
    foreign.committerSeat = seatOf(bridge.tree.state, "bob").value();
    TreeCommits::sign(foreign, bridge.users.at("bob"));
    bridge.tree.commits.front() = TreeCommits::toWire(foreign);
    bridge.rest.creator = "bob";
    try {
        EXPECT_NE(client("carol").getGroupPublicKey(CONTEXT, groupId).creator, "bob");
    } catch (const core::Exception&) {
    }
    rollBackTo(honest);
    EXPECT_EQ(client("carol").getGroupPublicKey(CONTEXT, groupId).creator, "alice");
    EXPECT_NO_THROW(client("alice").getGroup(groupId));
}

TEST_F(GroupApiLyingBridge, AnOutsiderWritesSignedAndCannotReadBack) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    bridge.visibleToContext = true; // carol writes to it from outside
    const Envelope sealed =
        client("carol").encryptAsOutsider(CONTEXT, groupId, message("lab1"), core::Buffer::from("result"), {});

    const DecryptedOutsiderEnvelope read = client("bob").decryptFromOutsider(groupId, message("lab1"), sealed, from("carol"));
    EXPECT_EQ(read.data.stdString(), "result");
    EXPECT_EQ(read.sender.userId, "carol");
    EXPECT_EQ(read.sender.pubKey, bridge.users.at("carol").getPublicKey().toBase58DER());
    EXPECT_EQ(read.keyVersion, 1);

    EXPECT_THROW(
        client("bob").decryptFromOutsider(groupId, message("lab1"), sealed, from("alice")), EnvelopeWrongAuthorException
    );
    EXPECT_THROW(
        client("bob").decryptFromOutsider(groupId, message("lab2"), sealed, ANY), EnvelopeWrongLocationException
    );
    // The writer holds no key of the group.
    EXPECT_ANY_THROW(client("carol").decryptFromOutsider(groupId, message("lab1"), sealed, ANY));

    const privmx::endpoint::group::EnvelopeHeader header = GroupApiImpl::peekEnvelope(sealed);
    EXPECT_TRUE(header.fromOutsider);
    EXPECT_TRUE(header.isSigned);
    EXPECT_TRUE(header.hasLocation);
    EXPECT_EQ(header.authorUserId, "carol");
}

TEST_F(GroupApiLyingBridge, AGroupTheCallerCannotSeeIsReportedAsTheBridgeRefusedIt) {
    quiet = true;
    // A members-only group carol is not in: the Bridge lists none and refuses the public read. That refusal is
    // what the caller is told, never "this group has no verifiable key".
    const std::string groupId = createGroup({"alice", "bob"});
    ASSERT_FALSE(bridge.visibleToContext);
    bridge.onPublicRead = [] { bridgeError<srv::GroupDoesNotExistException>(); };
    EXPECT_THROW(client("carol").getGroupPublicKey(CONTEXT, groupId), srv::GroupDoesNotExistException);
    EXPECT_THROW(
        client("carol").encryptAsOutsider(CONTEXT, groupId, message("lab1"), core::Buffer::from("result"), {}),
        srv::GroupDoesNotExistException
    );
    EXPECT_THROW(
        client("carol").beginFileEncryptionAsOutsider(CONTEXT, groupId, message("lab1"), {}),
        srv::GroupDoesNotExistException
    );
    // Whatever the Bridge answered is what travels: an ACL refusal stays one.
    bridge.onPublicRead = [] { bridgeError<srv::AccessDeniedException>(); };
    EXPECT_THROW(client("carol").getGroupPublicKey(CONTEXT, groupId), srv::AccessDeniedException);
    // And a group it does show still answers.
    bridge.visibleToContext = true;
    EXPECT_EQ(client("carol").getGroupPublicKey(CONTEXT, groupId).keyVersion, 1);
}

TEST_F(GroupApiLyingBridge, AnEnvelopeSharedWithAUserOpensForThatUserOnly) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    privmx::endpoint::group::EncryptOptions options;
    options.alsoFor.push_back({.groupId = "", .user = user("carol")});
    const Envelope sealed = client("alice").encrypt(groupId, message("d1"), core::Buffer::from("discharge"), options);

    // The home group reads it as a member's, and sees who else can.
    const DecryptedEnvelope home = client("bob").decrypt(groupId, message("d1"), sealed, from("alice"));
    EXPECT_EQ(home.data.stdString(), "discharge");
    EXPECT_EQ(home.sharedWith.users, std::vector<std::string>{"carol"});

    const DecryptedSharedEnvelope shared = client("carol").decryptShared(CONTEXT, message("d1"), sealed, from("alice"));
    EXPECT_EQ(shared.data.stdString(), "discharge");
    EXPECT_EQ(shared.sender.userId, "alice");
    EXPECT_EQ(shared.homeGroupId, groupId);
    EXPECT_EQ(shared.via, "user");
    // Carol cannot see the home group's roster: that alice wrote this from inside it is alice's word.
    EXPECT_EQ(shared.senderMembership, "unknown");
    EXPECT_EQ(shared.sharedWith.users, std::vector<std::string>{"carol"});

    EXPECT_THROW(client("carol").decryptShared(CONTEXT, message("d2"), sealed, ANY), EnvelopeWrongLocationException);
    EXPECT_THROW(client("carol").decryptShared(CONTEXT, message("d1"), sealed, from("bob")), EnvelopeWrongAuthorException);
    // Bob is in the home group, not among the further recipients.
    EXPECT_THROW(client("bob").decryptShared(CONTEXT, message("d1"), sealed, ANY), EnvelopeNotARecipientException);
    // A recipient holds no epoch of the home group: asking for the current one is refused, not ignored.
    DecryptOptions currentOnly = from("alice");
    currentOnly.currentEpochOnly = true;
    EXPECT_THROW(
        client("carol").decryptShared(CONTEXT, message("d1"), sealed, currentOnly), core::InvalidParamsException
    );

    const privmx::endpoint::group::EnvelopeHeader header = GroupApiImpl::peekEnvelope(sealed);
    EXPECT_FALSE(header.fromOutsider);
    EXPECT_EQ(header.alsoForUsers, std::vector<std::string>{"carol"});
}

TEST_F(GroupApiLyingBridge, SECURITY_AMemberClaimToARecipientIsReportedAsWhatItIs) {
    // Carol is in billing. She addresses an envelope to billing and writes another group in as its origin, sealing
    // the home wrap under a key she made up. Billing's members can open it; nothing must call it that group's.
    // (This bridge serves one group, so the origin is one the reader cannot see into: two real groups, and the
    // "member" and "notMember" answers, are in the end-to-end GroupTest.)
    quiet = true;
    const std::string billing = createGroup({"alice", "carol"});
    const std::string billingKey = client("alice").getGroup(billing).groupPubKey;
    const Envelope forged = GroupEnvelopeEncryptor().packMemberEnvelope(
        "care-team", "0123456789abcdef0123456789abcdef", core::Buffer::from("approved"), bridge.users.at("carol"),
        privmx::crypto::Crypto::randomBytes(32),
        EnvelopeSeal{.binding = {}, .keyVersion = 1, .encryptedAt = 1, .authorUserId = "carol"},
        {WireRecipient{.isGroup = true, .id = billing, .pubKey = billingKey, .keyVersion = 1}}
    );
    const DecryptedSharedEnvelope read = client("alice").decryptShared(CONTEXT, NOWHERE, forged, ANY);
    EXPECT_EQ(read.data.stdString(), "approved");
    EXPECT_EQ(read.via, billing);
    EXPECT_EQ(read.sender.userId, "carol");
    EXPECT_EQ(read.homeGroupId, "care-team");
    EXPECT_EQ(read.senderMembership, "unknown");
    EXPECT_EQ(read.sharedWith.groups, std::vector<std::string>{billing});

    // Bob is in neither.
    EXPECT_THROW(client("bob").decryptShared(CONTEXT, NOWHERE, forged, ANY), EnvelopeNotARecipientException);
}

TEST_F(GroupApiLyingBridge, SECURITY_ASharedEnvelopeReadOnAForkedHistoryIsRefusedAsAFork) {
    // The recipient group's history rolled back below the reader's pin: the answer is the fork, never "not a
    // recipient", which would hide it.
    quiet = true;
    const std::string billing = createGroup({"alice", "carol"});
    const std::string billingKey = client("alice").getGroup(billing).groupPubKey;
    const Envelope sealed = GroupEnvelopeEncryptor().packMemberEnvelope(
        "care-team", "0123456789abcdef0123456789abcdef", core::Buffer::from("approved"), bridge.users.at("carol"),
        privmx::crypto::Crypto::randomBytes(32),
        EnvelopeSeal{.binding = {}, .keyVersion = 1, .encryptedAt = 1, .authorUserId = "carol"},
        {WireRecipient{.isGroup = true, .id = billing, .pubKey = billingKey, .keyVersion = 1}}
    );
    const Bridge atSeq1 = bridge;
    selfUpdateBy("carol");
    client("alice").getGroup(billing); // pins seq 2
    clients.at("alice")->connectionImpl->getEventMiddleware()->emitDisconnectedEvent(); // drops the cached keys
    bridge.tree = atSeq1.tree;
    EXPECT_THROW(client("alice").decryptShared(CONTEXT, NOWHERE, sealed, ANY), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridge, APageOfEnvelopesReportsEachOnItsOwn) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob"});
    const std::string groupPubKey = client("alice").getGroup(groupId).groupPubKey;
    const Envelope good = client("alice").encrypt(groupId, message("m1"), core::Buffer::from("one"), {});
    const Envelope moved = client("alice").encrypt(groupId, message("m2"), core::Buffer::from("two"), {});
    const Envelope fromBob = client("bob").encrypt(groupId, message("m4"), core::Buffer::from("four"), {});
    const Envelope anonymous =
        client("carol").encryptAnonymously(groupId, groupPubKey, message("m5"), core::Buffer::from("five"));

    const std::vector<privmx::endpoint::group::DecryptResult> results = client("bob").decryptMany(
        groupId,
        {
            {.envelope = good, .location = message("m1"), .options = from("alice")},
            {.envelope = moved, .location = message("m3"), .options = from("alice")},
            {.envelope = fromBob, .location = message("m4"), .options = from("alice")},
            {.envelope = anonymous, .location = message("m5"), .options = ANY},
            {.envelope = core::Buffer::from("garbage"), .location = message("m6"), .options = ANY},
        }
    );
    ASSERT_EQ(results.size(), 5u);
    EXPECT_EQ(codeOf(results[0].error), 0);
    EXPECT_EQ(results[0].envelope.data.stdString(), "one");
    EXPECT_EQ(codeOf(results[1].error), static_cast<int64_t>(EnvelopeWrongLocationException::FULL_CODE));
    EXPECT_EQ(results[1].envelope.data.size(), 0u);
    EXPECT_EQ(codeOf(results[2].error), static_cast<int64_t>(EnvelopeWrongAuthorException::FULL_CODE));
    EXPECT_EQ(results[2].details.userId, "bob"); // who really signed
    EXPECT_EQ(codeOf(results[3].error), static_cast<int64_t>(EnvelopeWrongKindException::FULL_CODE));
    EXPECT_EQ(results[3].details.envelopeKind, "anonymous");
    EXPECT_NE(codeOf(results[4].error), 0);
}

TEST(GroupApiPaths, AnIdentifierIsSpelledOneWay) {
    const core::Buffer canonical = GroupApiImpl::idFromString("6f9619ff-8b86-d011-b42d-00c04fc964ff");
    EXPECT_EQ(canonical.size(), 17u); // a tag byte and the 16 bytes
    EXPECT_EQ(GroupApiImpl::idFromString("6F9619FF-8B86-D011-B42D-00C04FC964FF").stdString(), canonical.stdString());
    EXPECT_EQ(GroupApiImpl::idFromString("6f9619ff8b86d011b42d00c04fc964ff").stdString(), canonical.stdString());
    EXPECT_EQ(GroupApiImpl::idFromString("{6F9619FF-8B86-D011-B42D-00C04FC964FF}").stdString(), canonical.stdString());
    // Anything else is its own bytes: no guessing at what a case-insensitive identifier might be.
    EXPECT_EQ(GroupApiImpl::idFromString("Chat-42").stdString(), std::string(1, '\0') + "Chat-42");
    EXPECT_NE(GroupApiImpl::idFromString("chat-42").stdString(), GroupApiImpl::idFromString("Chat-42").stdString());
    // SECURITY: only the exact UUID forms are a UUID. Dashes or braces anywhere else leave the text as it is.
    EXPECT_NE(GroupApiImpl::idFromString("6f96-19ff8b86d011b42d00c04fc964ff").stdString(), canonical.stdString());
    EXPECT_NE(GroupApiImpl::idFromString("{6f9619ff8b86d011b42d00c04fc964ff").stdString(), canonical.stdString());
    EXPECT_NE(GroupApiImpl::idFromString("6f9619ff-8b86-d011-b42d-00c04fc964f").stdString(), canonical.stdString());
    // SECURITY: an identifier whose text is the 16 bytes of a UUID is not that UUID.
    EXPECT_NE(
        GroupApiImpl::idFromString(canonical.stdString().substr(1)).stdString(), canonical.stdString()
    );
    EXPECT_THROW(GroupApiImpl::idFromString(""), core::InvalidParamsException);
}

TEST(GroupApiPaths, NoLocationIsNoRealPath) {
    const Path none = GroupApiImpl::noLocation();
    ASSERT_EQ(none.size(), 1u);
    EXPECT_TRUE(none[0].isId);
    EXPECT_EQ(none[0].value.size(), 0u);
}

TEST_F(GroupApiLyingBridge, SECURITY_TheRosterAnAuthorIsCheckedAgainstIsNeverOlderThanTheCachedKeys) {
    // `getGroup` fills the key cache too. If it left the roster beside it alone, bob would go on checking authors
    // against the roster of his first read: carol, removed since, would still pass as a member.
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Envelope fromCarol = client("carol").encrypt(groupId, message("m1"), core::Buffer::from("x"), {});
    EXPECT_FALSE(client("bob").decrypt(groupId, message("m1"), fromCarol, ANY).author.role.empty()); // with carol
    client("alice").removeGroupMembers(groupId, {"carol"});
    client("bob").getGroup(groupId); // the read that refills bob's key cache
    EXPECT_EQ(client("bob").decrypt(groupId, message("m1"), fromCarol, ANY).author.role, "");
}

TEST(GroupApiPaths, AGroupIdFollowsFromItsContextAndItsSeed) {
    const core::Buffer seed = core::Buffer::from("contact/chat/42");
    const std::string id = GroupApiImpl::deriveGroupId(CONTEXT, seed);
    EXPECT_EQ(id.size(), 64u);
    EXPECT_EQ(id, GroupApiImpl::deriveGroupId(CONTEXT, seed));
    EXPECT_NE(id, GroupApiImpl::deriveGroupId(CONTEXT, core::Buffer::from("contact/chat/43")));
    EXPECT_NE(id, GroupApiImpl::deriveGroupId("another-context", seed));
    // The name a group is created under is a digest of the seed under a label of its own: what the Bridge takes
    // beside a uuid, and never the seed itself.
    const std::string resourceId = GroupApiImpl::resourceIdOfSeed(seed);
    EXPECT_EQ(resourceId.size(), 64u);
    EXPECT_EQ(resourceId.find_first_not_of("0123456789abcdef"), std::string::npos);
    EXPECT_NE(resourceId, privmx::utils::Hex::from(privmx::crypto::Crypto::sha256(seed.stdString())));
    EXPECT_EQ(id, privmx::endpoint::group::keytree::TreeCommits::deriveGroupId(CONTEXT, resourceId));
    EXPECT_THROW(GroupApiImpl::deriveGroupId(CONTEXT, core::Buffer()), core::InvalidParamsException);
}

TEST_F(GroupApiLyingBridge, AGroupCreatedFromASeedHasTheIdEveryClientComputes) {
    quiet = true;
    const core::Buffer seed = core::Buffer::from("contact/chat/42");
    const std::string groupId = client("alice").createGroup(
        CONTEXT, {user("bob")}, {user("alice")}, core::Buffer::from("public"), core::Buffer::from("private"), OPEN, seed
    );
    EXPECT_EQ(groupId, GroupApiImpl::deriveGroupId(CONTEXT, seed));
    // Bob finds it from the seed alone, and it verifies like any other group.
    const Group found = client("bob").getGroup(GroupApiImpl::deriveGroupId(CONTEXT, seed));
    EXPECT_EQ(codeOf(found.error), 0);
    EXPECT_EQ(found.creator, "alice");
    EXPECT_EQ(found.visibleTo, "members");
    EXPECT_THROW(
        client("alice").createGroup(
            CONTEXT, {}, {user("alice")}, core::Buffer(), core::Buffer(), OPEN, std::nullopt, "everybody"
        ),
        core::InvalidParamsException
    );
}

TEST_F(GroupApiLyingBridge, ARemovalAndARotationSayWhichEpochTheyMade) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    EXPECT_EQ(client("alice").removeGroupMembers(groupId, {"carol"}), 2);
    EXPECT_EQ(client("alice").rotateGroupKey(groupId), 3);
    EXPECT_EQ(
        GroupApiImpl::peekEnvelope(client("alice").encrypt(groupId, NOWHERE, core::Buffer::from("x"), {})).keyVersion, 3
    );
}

TEST_F(GroupApiLyingBridge, ASharedReadTellsMembershipOnlyByARosterOfTheContextNamed) {
    quiet = true;
    const std::string groupId = createGroup({"alice", "carol"});
    privmx::endpoint::group::EncryptOptions options;
    options.alsoFor.push_back({.groupId = "", .user = user("carol")});
    const Envelope sealed = client("alice").encrypt(groupId, message("d1"), core::Buffer::from("discharge"), options);
    EXPECT_EQ(client("carol").decryptShared(CONTEXT, message("d1"), sealed, from("alice")).senderMembership, "member");
    // The home group's roster is of another Context than the one the caller says the envelope was written in.
    EXPECT_EQ(
        client("carol").decryptShared("other-context", message("d1"), sealed, from("alice")).senderMembership,
        "unknown"
    );
}

// -- files: a signed chunk list, any size, four doors --------------------------------------------------------

class GroupFiles : public GroupApiLyingBridge {
protected:
    const Path scan = {name("scan"), id("scan-1")};
    const Path otherScan = {name("scan"), id("scan-2")};
    DecryptOptions by(const std::string& userId) { return {.expectedAuthor = userId, .anyAuthor = false, .currentEpochOnly = false}; }

    struct Written {
        std::vector<std::string> chunks; // the ciphertext, as each write call returned it
        Envelope envelope;
        std::string all() const {
            std::string out;
            for (const auto& chunk : chunks) out += chunk;
            return out;
        }
    };
    // Each element of `pieces` is one encryptFileChunk call.
    Written write(GroupApiImpl& api, const std::string& groupId, const Path& at, const std::vector<std::string>& pieces) {
        Written out;
        const FileHandle h = api.beginFileEncryption(groupId, at, {});
        for (const auto& piece : pieces) {
            out.chunks.push_back(api.encryptFileChunk(h, core::Buffer::from(piece)).stdString());
        }
        out.envelope = api.finishFileEncryption(h);
        return out;
    }
    // Reads `cipher` in blocks of `step` bytes: the reader is not told where the writer's chunks end.
    std::string read(GroupApiImpl& api, FileHandle h, const std::string& cipher, std::size_t step) {
        std::string plain;
        for (std::size_t at = 0; at < cipher.size(); at += step) {
            plain += api.decryptFileChunk(h, core::Buffer::from(cipher.substr(at, step))).stdString();
        }
        return plain;
    }
};

TEST_F(GroupFiles, SECURITY_ARemovedMembersFileAndBatchItemOpenWithNoRole) {
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const Written file = write(client("carol"), groupId, scan, {"carol's scan"});
    const Envelope note = client("carol").encrypt(groupId, otherScan, core::Buffer::from("note"), {});
    client("alice").removeGroupMembers(groupId, {"carol"});

    GroupApiImpl& bob = client("bob");
    const FileHandle h = bob.beginFileDecryption(groupId, scan, file.envelope, by("carol"));
    EXPECT_EQ(read(bob, h, file.all(), 4096), "carol's scan");
    const DecryptedFileInfo info = bob.finishFileDecryption(h);
    ASSERT_TRUE(info.author.has_value());
    EXPECT_EQ(info.author->userId, "carol");
    EXPECT_EQ(info.author->role, "");

    const auto results = bob.decryptMany(groupId, {{.envelope = note, .location = otherScan, .options = by("carol")}});
    ASSERT_EQ(results.size(), 1u);
    EXPECT_FALSE(results[0].error.has_value());
    EXPECT_EQ(results[0].envelope.data.stdString(), "note");
    EXPECT_EQ(results[0].envelope.author.role, "");
}

TEST_F(GroupFiles, AFileOfUnknownSizeRoundTripsAndNamesItsAuthor) {
    const std::string groupId = createGroup({"alice", "bob"});
    const std::string big(GroupEnvelopeEncryptor::CHUNK_SIZE + 77, 'b'); // one call, two chunks
    const Written file = write(client("alice"), groupId, scan, {"first ", "", big, "last"});

    GroupApiImpl& bob = client("bob");
    for (const std::size_t step : {std::size_t{1 << 20}, std::size_t{4096}, std::size_t{17}}) {
        const FileHandle h = bob.beginFileDecryption(groupId, scan, file.envelope, by("alice"));
        EXPECT_EQ(read(bob, h, file.all(), step), "first " + big + "last") << "step " << step;
        const DecryptedFileInfo info = bob.finishFileDecryption(h);
        EXPECT_TRUE(info.complete);
        EXPECT_EQ(info.size, static_cast<int64_t>(6 + big.size() + 4));
        ASSERT_TRUE(info.author.has_value());
        EXPECT_EQ(info.author->userId, "alice");
        EXPECT_EQ(info.author->role, "manager");
        EXPECT_FALSE(info.sender.has_value());
        EXPECT_EQ(info.keyVersion, 1);
    }
    EXPECT_TRUE(GroupApiImpl::peekEnvelope(file.envelope).isFile);

    // An empty file: an envelope, no ciphertext.
    const Written empty = write(client("alice"), groupId, scan, {});
    const FileHandle h = bob.beginFileDecryption(groupId, scan, empty.envelope, ANY);
    const DecryptedFileInfo info = bob.finishFileDecryption(h);
    EXPECT_TRUE(info.complete);
    EXPECT_EQ(info.size, 0);
}

TEST_F(GroupFiles, SECURITY_AFileEnvelopeIsCheckedLikeAMessage) {
    const std::string groupId = createGroup({"alice", "bob"});
    const Written file = write(client("alice"), groupId, scan, {"content"});
    GroupApiImpl& bob = client("bob");

    EXPECT_THROW(bob.beginFileDecryption(groupId, otherScan, file.envelope, ANY), EnvelopeWrongLocationException);
    EXPECT_THROW(bob.beginFileDecryption(groupId, NOWHERE, file.envelope, ANY), EnvelopeWrongLocationException);
    EXPECT_THROW(bob.beginFileDecryption(groupId, scan, file.envelope, by("bob")), EnvelopeWrongAuthorException);
    EXPECT_THROW(bob.beginFileDecryption(groupId, scan, file.envelope, DecryptOptions{}), EnvelopeAuthorNotStatedException);
    EXPECT_THROW(bob.beginFileDecryptionFromOutsider(groupId, scan, file.envelope, ANY), EnvelopeWrongKindException);
    EXPECT_THROW(bob.beginAnonymousFileDecryption(groupId, scan, file.envelope), EnvelopeWrongKindException);
    // Neither door opens the other's envelope: the manifest holds the file key, a message is not a manifest.
    EXPECT_THROW(bob.decrypt(groupId, scan, file.envelope, ANY), InvalidEnvelopeFormatException);
    const Envelope message = client("alice").encrypt(groupId, scan, core::Buffer::from(std::string(40, 'm')), {});
    EXPECT_THROW(bob.beginFileDecryption(groupId, scan, message, ANY), InvalidEnvelopeFormatException);
    // A location is asked for when the file is begun, not after the upload.
    EXPECT_THROW(client("alice").beginFileEncryption(groupId, Path{}, {}), core::InvalidParamsException);
}

TEST_F(GroupFiles, SECURITY_ASwappedChangedOrMovedChunkIsCaughtAtThatChunk) {
    const std::string groupId = createGroup({"alice", "bob"});
    const std::string a(1000, 'a'), b(1000, 'b'), c(1000, 'c');
    const Written file = write(client("alice"), groupId, scan, {a, b, c});
    GroupApiImpl& bob = client("bob");
    auto open = [&] { return bob.beginFileDecryption(groupId, scan, file.envelope, ANY); };
    auto give = [&](FileHandle h, const std::string& bytes) { return bob.decryptFileChunk(h, core::Buffer::from(bytes)).stdString(); };

    // Reordered: the second chunk where the first belongs.
    FileHandle h = open();
    EXPECT_THROW(give(h, file.chunks[1]), EnvelopeFileCorruptedException);

    // One bit changed in the middle chunk: the first still comes out, the changed one does not.
    h = open();
    EXPECT_EQ(give(h, file.chunks[0]), a);
    std::string changed = file.chunks[1];
    changed[changed.size() / 2] ^= 0x01;
    EXPECT_THROW(give(h, changed), EnvelopeFileCorruptedException);

    // A chunk of another file of the same author, group and size.
    const Written other = write(client("alice"), groupId, scan, {a, b, c});
    h = open();
    EXPECT_THROW(give(h, other.chunks[0]), EnvelopeFileCorruptedException);

    // What every member can do and only the author may: seal new content under the file's own key. Bob
    // re-encrypts chunk 0 through a file of his own and stores it in place of alice's; the digest is hers.
    const Written bobs = write(bob, groupId, scan, {a});
    h = open();
    EXPECT_THROW(give(h, bobs.chunks[0]), EnvelopeFileCorruptedException);
}

TEST_F(GroupFiles, SECURITY_ATruncatedOrExtendedFileIsRefused) {
    const std::string groupId = createGroup({"alice", "bob"});
    const Written file = write(client("alice"), groupId, scan, {std::string(500, 'a'), std::string(500, 'b')});
    GroupApiImpl& bob = client("bob");

    // The last chunk never arrived.
    FileHandle h = bob.beginFileDecryption(groupId, scan, file.envelope, ANY);
    EXPECT_EQ(read(bob, h, file.chunks[0], 4096), std::string(500, 'a'));
    EXPECT_THROW(bob.finishFileDecryption(h), EnvelopeTruncatedFileException);
    // Cut mid-chunk.
    h = bob.beginFileDecryption(groupId, scan, file.envelope, ANY);
    read(bob, h, file.all().substr(0, file.all().size() - 3), 4096);
    EXPECT_THROW(bob.finishFileDecryption(h), EnvelopeTruncatedFileException);
    // Bytes after the last chunk.
    h = bob.beginFileDecryption(groupId, scan, file.envelope, ANY);
    EXPECT_THROW(read(bob, h, file.all() + "tail", 1 << 20), InvalidEnvelopeFormatException);
    // The handle is gone after a finish, whatever the finish said.
    EXPECT_THROW(bob.finishFileDecryption(h), InvalidEnvelopeFormatException);
    EXPECT_THROW(bob.finishFileDecryption(h), core::InvalidParamsException);
}

TEST_F(GroupFiles, AFinishThatFailsKeepsTheUploadAndAnyHandleCanBeAbandoned) {
    const std::string groupId = createGroup({"alice", "bob"});
    GroupApiImpl& bob = client("bob");
    const FileHandle upload = bob.beginFileEncryption(groupId, scan, {});
    bob.encryptFileChunk(upload, core::Buffer::from(std::string("content")));
    // A seal that fails (a network error, say): the handle is still the writer's, to retry or give up.
    EXPECT_THROW(
        GroupApiImplTestAccess::files(bob).finishWrite(
            upload, [](const EnvelopeFileState&) -> Envelope { throw core::InvalidParamsException("offline"); }
        ),
        core::InvalidParamsException
    );
    EXPECT_NO_THROW(bob.encryptFileChunk(upload, core::Buffer::from(std::string("more"))));
    bob.abortFile(upload);
    EXPECT_THROW(bob.encryptFileChunk(upload, core::Buffer::from(std::string("x"))), core::InvalidParamsException);
    EXPECT_THROW(bob.abortFile(upload), core::InvalidParamsException);

    const Written file = write(client("alice"), groupId, scan, {"content"});
    const FileHandle reading = client("alice").beginFileDecryption(groupId, scan, file.envelope, ANY);
    client("alice").abortFile(reading);
    EXPECT_THROW(client("alice").finishFileDecryption(reading), core::InvalidParamsException);
}

TEST_F(GroupFiles, ARangeIsReadWithoutTheRest) {
    const std::string groupId = createGroup({"alice", "bob"});
    std::string plain;
    std::vector<std::string> pieces;
    for (int i = 0; i < 10; ++i) {
        pieces.push_back(std::string(100 + i, static_cast<char>('a' + i)));
        plain += pieces.back();
    }
    const Written file = write(client("alice"), groupId, scan, pieces);
    const std::string cipher = file.all();
    GroupApiImpl& bob = client("bob");
    const FileHandle h = bob.beginFileDecryption(groupId, scan, file.envelope, ANY);

    for (const auto& [from, to] : std::vector<std::pair<int64_t, int64_t>>{{0, 1}, {150, 420}, {99, 101}, {1000, 1045}, {0, 1045}}) {
        const CipherRange range = bob.getFileCipherRange(h, from, to);
        EXPECT_EQ(bob.seekInEncryptedFile(h, from), range.offset);
        const std::string got =
            bob.decryptFileChunk(h, core::Buffer::from(cipher.substr(range.offset, range.length))).stdString();
        // Whole chunks come out, from `from` on: the caller cuts the tail.
        ASSERT_GE(got.size(), static_cast<std::size_t>(to - from));
        EXPECT_EQ(got.substr(0, to - from), plain.substr(from, to - from)) << from << ".." << to;
    }
    EXPECT_EQ(bob.getFileCipherRange(h, 1045, 1045).length, 0);
    EXPECT_EQ(bob.getFileCipherRange(h, 1045, 1045).offset, static_cast<int64_t>(cipher.size()));
    EXPECT_THROW(bob.getFileCipherRange(h, 5, 4), core::InvalidParamsException);
    EXPECT_THROW(bob.getFileCipherRange(h, 0, 1046), core::InvalidParamsException);
    EXPECT_THROW(bob.seekInEncryptedFile(h, 1046), core::InvalidParamsException);
    // After a seek the reader chose what to read: no claim about the whole file.
    EXPECT_FALSE(bob.finishFileDecryption(h).complete);
}

TEST_F(GroupFiles, AnAnonymousFileHasNoSenderAndAnOutsidersHasOne) {
    const std::string groupId = createGroup({"alice", "bob"});
    bridge.visibleToContext = true; // carol writes to it from outside
    GroupApiImpl& dave = client("carol"); // a user of the context, not of the group
    GroupApiImpl& bob = client("bob");
    const std::string groupPubKey = bob.getGroupPublicKey(CONTEXT, groupId).pubKey;

    FileHandle w = dave.beginFileEncryptionAnonymously(groupId, groupPubKey, scan);
    std::string cipher = dave.encryptFileChunk(w, core::Buffer::from(std::string("referral"))).stdString();
    Envelope envelope = dave.finishFileEncryption(w);
    EXPECT_THROW(bob.beginFileDecryption(groupId, scan, envelope, ANY), EnvelopeWrongKindException);
    EXPECT_THROW(bob.beginAnonymousFileDecryption(groupId, otherScan, envelope), EnvelopeWrongLocationException);
    FileHandle r = bob.beginAnonymousFileDecryption(groupId, scan, envelope);
    EXPECT_EQ(read(bob, r, cipher, 4096), "referral");
    DecryptedFileInfo info = bob.finishFileDecryption(r);
    EXPECT_FALSE(info.author.has_value());
    EXPECT_FALSE(info.sender.has_value());
    EXPECT_TRUE(info.complete);

    w = dave.beginFileEncryptionAsOutsider(CONTEXT, groupId, scan, {});
    cipher = dave.encryptFileChunk(w, core::Buffer::from(std::string("signed referral"))).stdString();
    envelope = dave.finishFileEncryption(w);
    EXPECT_THROW(bob.beginAnonymousFileDecryption(groupId, scan, envelope), EnvelopeWrongKindException);
    EXPECT_THROW(bob.beginFileDecryptionFromOutsider(groupId, scan, envelope, by("alice")), EnvelopeWrongAuthorException);
    r = bob.beginFileDecryptionFromOutsider(groupId, scan, envelope, by("carol"));
    EXPECT_EQ(read(bob, r, cipher, 4096), "signed referral");
    info = bob.finishFileDecryption(r);
    EXPECT_FALSE(info.author.has_value());
    ASSERT_TRUE(info.sender.has_value());
    EXPECT_EQ(info.sender->userId, "carol");
}

// -- sequences ---------------------------------------------------------------------------------------------

class GroupSequences : public GroupFiles {
protected:
    const Path ops = {name("doc"), id("doc-1"), name("ops")};
    std::string groupId;
    SequenceHandle writer = 0;
    core::Buffer header;
    void SetUp() override {
        GroupFiles::SetUp();
        groupId = createGroup({"alice", "bob", "carol"});
        writer = client("alice").beginSequence(groupId, ops, 0);
        header = client("alice").getSequenceHeader(writer);
    }
    core::Buffer append(const std::string& data) {
        const SequenceAppendResult result = client("alice").appendToSequence(writer, core::Buffer::from(data));
        EXPECT_FALSE(result.mark.has_value());
        return result.item;
    }
    SequenceHandle open(const std::string& as = "bob", const std::optional<core::Buffer>& from = std::nullopt) {
        return client(as).openSequence(groupId, ops, header, by("alice"), from);
    }
};

TEST_F(GroupSequences, ItemsReadInOrderAndAMarkAttestsThem) {
    GroupApiImpl& alice = client("alice");
    GroupApiImpl& bob = client("bob");
    const core::Buffer e0 = append("e0"), e1 = append("e1");
    const core::Buffer checkpoint = alice.checkpointSequence(writer);
    const core::Buffer e2 = append("e2");
    const core::Buffer close = alice.finishSequence(writer);

    const EnvelopeHeader plain = GroupApiImpl::peekEnvelope(header);
    EXPECT_FALSE(plain.isFile);
    EXPECT_EQ(plain.sequenceId.size(), 32u);
    EXPECT_EQ(GroupApiImpl::peekSequenceItem(e1).sequenceId, plain.sequenceId);
    EXPECT_EQ(GroupApiImpl::peekSequenceItem(e1).index, 1);
    EXPECT_FALSE(GroupApiImpl::peekSequenceItem(e1).isMark);
    EXPECT_TRUE(GroupApiImpl::peekSequenceItem(close).isMark);
    EXPECT_EQ(GroupApiImpl::peekSequenceItem(close).index, 3);

    const SequenceHandle r = open();
    SequenceItem item = bob.readSequenceItem(r, e0);
    EXPECT_EQ(item.data.stdString(), "e0");
    EXPECT_EQ(item.index, 0);
    EXPECT_EQ(item.missing, 0);
    EXPECT_EQ(bob.readSequenceItem(r, e1).data.stdString(), "e1");
    SequenceMarkInfo mark = bob.verifySequenceMark(r, checkpoint);
    EXPECT_EQ(mark.attestedItems, 2);
    EXPECT_FALSE(mark.closed);
    EXPECT_EQ(bob.readSequenceItem(r, e2).index, 2);
    mark = bob.verifySequenceMark(r, close);
    EXPECT_EQ(mark.attestedItems, 3);
    EXPECT_TRUE(mark.closed);
    bob.closeSequence(r);
    EXPECT_THROW(bob.readSequenceItem(r, e0), core::InvalidParamsException);
    // The writer's handle went with the close.
    EXPECT_THROW(alice.appendToSequence(writer, core::Buffer::from(std::string("late"))), core::InvalidParamsException);
}

TEST_F(GroupSequences, ACheckpointIsMadeByItselfAndALateReaderStartsFromOne) {
    GroupApiImpl& alice = client("alice");
    const SequenceHandle w = alice.beginSequence(groupId, ops, 2);
    header = alice.getSequenceHeader(w);
    const SequenceAppendResult a = alice.appendToSequence(w, core::Buffer::from(std::string("a")));
    const SequenceAppendResult b = alice.appendToSequence(w, core::Buffer::from(std::string("b")));
    const SequenceAppendResult c = alice.appendToSequence(w, core::Buffer::from(std::string("c")));
    EXPECT_FALSE(a.mark.has_value());
    ASSERT_TRUE(b.mark.has_value());
    EXPECT_FALSE(c.mark.has_value());
    const core::Buffer close = alice.finishSequence(w);

    GroupApiImpl& carol = client("carol");
    const SequenceHandle r = open("carol", b.mark);
    EXPECT_THROW(carol.readSequenceItem(r, b.item), EnvelopeSequenceOrderException); // before the checkpoint
    const SequenceItem item = carol.readSequenceItem(r, c.item);
    EXPECT_EQ(item.data.stdString(), "c");
    EXPECT_EQ(item.missing, 0);
    EXPECT_EQ(carol.verifySequenceMark(r, close).attestedItems, 3);
    // Not a checkpoint, or one of another sequence.
    EXPECT_THROW(open("carol", c.item), core::InvalidParamsException);
    EXPECT_THROW(open("carol", client("alice").checkpointSequence(writer)), core::InvalidParamsException);
}

TEST_F(GroupSequences, SECURITY_TheHeaderIsCheckedLikeAMessage) {
    GroupApiImpl& bob = client("bob");
    EXPECT_THROW(bob.openSequence(groupId, {name("doc"), id("doc-2"), name("ops")}, header, ANY, std::nullopt), EnvelopeWrongLocationException);
    EXPECT_THROW(bob.openSequence(groupId, ops, header, by("carol"), std::nullopt), EnvelopeWrongAuthorException);
    EXPECT_THROW(bob.openSequence(groupId, ops, header, DecryptOptions{}, std::nullopt), EnvelopeAuthorNotStatedException);
    // The header's content is the sequence's key: it never comes out of decrypt().
    EXPECT_THROW(bob.decrypt(groupId, ops, header, ANY), InvalidEnvelopeFormatException);
    const Envelope message = client("alice").encrypt(groupId, ops, core::Buffer::from(std::string(32, 'k')), {});
    EXPECT_THROW(bob.openSequence(groupId, ops, message, ANY, std::nullopt), InvalidEnvelopeFormatException);
}

TEST_F(GroupSequences, SECURITY_AReaderSeesThatASequencesAuthorWasRemoved) {
    // A removed member keeps the sequence key and may go on appending: each checkpoint confirms their role again.
    GroupApiImpl& bob = client("bob");
    const SequenceHandle w = client("carol").beginSequence(groupId, ops, 0);
    const core::Buffer carolsHeader = client("carol").getSequenceHeader(w);
    const SequenceHandle r = bob.openSequence(groupId, ops, carolsHeader, by("carol"), std::nullopt);
    EXPECT_FALSE(bob.getSequenceAuthor(r).role.empty());

    const SequenceAppendResult a = client("carol").appendToSequence(w, core::Buffer::from(std::string("a")));
    bob.readSequenceItem(r, a.item);
    EXPECT_FALSE(bob.verifySequenceMark(r, client("carol").checkpointSequence(w)).closed);
    EXPECT_FALSE(bob.getSequenceAuthor(r).role.empty()); // still a member at that mark

    client("alice").removeGroupMembers(groupId, {"carol"});
    bob.getGroup(groupId); // past bob's cached roster, which still has carol
    EXPECT_FALSE(bob.getSequenceAuthor(r).role.empty()) << "unchanged until the next mark";
    const SequenceAppendResult b = client("carol").appendToSequence(w, core::Buffer::from(std::string("after")));
    EXPECT_EQ(bob.readSequenceItem(r, b.item).data.stdString(), "after");
    bob.verifySequenceMark(r, client("carol").checkpointSequence(w));
    const EnvelopeAuthor author = bob.getSequenceAuthor(r);
    EXPECT_EQ(author.userId, "carol");
    EXPECT_EQ(author.role, "");

    // A header opened after the removal: no role from the start.
    EXPECT_EQ(bob.getSequenceAuthor(bob.openSequence(groupId, ops, carolsHeader, by("carol"), std::nullopt)).role, "");
    // A writer's handle has no author to report.
    EXPECT_THROW(client("alice").getSequenceAuthor(writer), core::InvalidParamsException);
}

TEST_F(GroupSequences, SECURITY_ARepeatedEarlierOrMovedItemIsRefused) {
    GroupApiImpl& bob = client("bob");
    const core::Buffer e0 = append("e0"), e1 = append("e1"), e2 = append("e2");
    const SequenceHandle r = open();
    bob.readSequenceItem(r, e0);
    bob.readSequenceItem(r, e1);
    EXPECT_THROW(bob.readSequenceItem(r, e1), EnvelopeSequenceOrderException); // replayed
    EXPECT_THROW(bob.readSequenceItem(r, e0), EnvelopeSequenceOrderException); // rolled back
    // Relabelled as a later position: the position is in the key.
    std::string moved = e0.stdString();
    moved[2 + 16 + 7] = 9;
    EXPECT_ANY_THROW(bob.readSequenceItem(r, core::Buffer::from(moved)));
    // An item of another sequence of the same author at the same place.
    const SequenceHandle w2 = client("alice").beginSequence(groupId, ops, 0);
    client("alice").appendToSequence(w2, core::Buffer::from(std::string("x0")));
    client("alice").appendToSequence(w2, core::Buffer::from(std::string("x1")));
    const core::Buffer foreign = client("alice").appendToSequence(w2, core::Buffer::from(std::string("x2"))).item;
    EXPECT_THROW(bob.readSequenceItem(r, foreign), InvalidEnvelopeFormatException);
    // None of that moved the reader.
    EXPECT_EQ(bob.readSequenceItem(r, e2).data.stdString(), "e2");
    EXPECT_EQ(bob.verifySequenceMark(r, client("alice").checkpointSequence(writer)).attestedItems, 3);
}

TEST_F(GroupSequences, SECURITY_ADroppedItemIsCountedAndTheMarkRefusesToAttest) {
    GroupApiImpl& alice = client("alice");
    GroupApiImpl& bob = client("bob");
    const core::Buffer e0 = append("e0"), e1 = append("e1"), e2 = append("e2");
    const core::Buffer first = alice.checkpointSequence(writer);
    const core::Buffer e3 = append("e3");
    const core::Buffer second = alice.checkpointSequence(writer);

    const SequenceHandle r = open();
    bob.readSequenceItem(r, e0);
    const SequenceItem skipped = bob.readSequenceItem(r, e2); // e1 never arrived
    EXPECT_EQ(skipped.index, 2);
    EXPECT_EQ(skipped.missing, 1);
    EXPECT_THROW(bob.verifySequenceMark(r, first), EnvelopeSequenceOrderException);
    // The mark was the author's all the same: what follows it is attested again.
    EXPECT_EQ(bob.readSequenceItem(r, e3).missing, 0);
    const SequenceMarkInfo afterGap = bob.verifySequenceMark(r, second);
    EXPECT_EQ(afterGap.attestedItems, 4);
    EXPECT_EQ(afterGap.attestedFrom, 3) << "only what followed the mark that did not agree";

    // The tail dropped: the mark covers more than was read.
    const SequenceHandle r2 = open("carol");
    client("carol").readSequenceItem(r2, e0);
    EXPECT_THROW(client("carol").verifySequenceMark(r2, first), EnvelopeSequenceOrderException);
    // A mark from before the reader's position has nothing left to be checked against.
    const SequenceHandle r3 = open("carol");
    for (const core::Buffer& item : {e0, e1, e2, e3}) client("carol").readSequenceItem(r3, item);
    EXPECT_THROW(client("carol").verifySequenceMark(r3, first), EnvelopeSequenceOrderException);
    EXPECT_EQ(client("carol").verifySequenceMark(r3, second).attestedItems, 4);
}

TEST_F(GroupSequences, SECURITY_AMembersForgeryReadsButIsNeverAttested) {
    // Carol is a member: she opens the header, learns the sequence's key and can make an item in alice's
    // sequence. She does it the only way the API lets her - by sealing with the encryptor directly.
    GroupApiImpl& bob = client("bob");
    const core::Buffer e0 = append("e0");
    const core::Buffer e1 = append("e1");
    const core::Buffer mark = client("alice").checkpointSequence(writer);

    GroupEnvelopeEncryptor raw;
    const auto wire = GroupEnvelopeEncryptor::parseSequenceWire(e1);
    // The key, as carol gets it: out of the header envelope, with the group key she holds.
    const std::string groupKey = GroupApiImplTestAccess::currentEncKey(client("carol"), groupId).key;
    const std::string sequenceKey =
        raw.openMemberEnvelope(header, groupKey, EnvelopeBinding{
            .hasLocation = true,
            .locationDigest = GroupEnvelopeEncryptor::bindLocation(ops).locationDigest,
            .content = EnvelopeContent::Sequence,
        }).data.stdString();
    const core::Buffer forged = raw.packSequenceItem(wire.sequenceId, sequenceKey, 1, core::Buffer::from(std::string("carol's")));

    const SequenceHandle r = open();
    bob.readSequenceItem(r, e0);
    EXPECT_EQ(bob.readSequenceItem(r, forged).data.stdString(), "carol's"); // reads: a member made it
    EXPECT_THROW(bob.verifySequenceMark(r, mark), EnvelopeSequenceOrderException); // and alice never signed it
    // Nor can carol sign a mark of her own over it.
    const core::Buffer carolsMark = raw.packSequenceMark(
        wire.sequenceId, sequenceKey, {.count = 2, .closed = false, .transcript = std::string(32, 't')}, bridge.users.at("carol")
    );
    EXPECT_ANY_THROW(bob.verifySequenceMark(r, carolsMark));

    // The next good mark attests what followed the refused one, and nothing before it: the forged item stays out.
    const core::Buffer e2 = append("e2");
    const core::Buffer next = client("alice").checkpointSequence(writer);
    EXPECT_EQ(bob.readSequenceItem(r, e2).missing, 0);
    const SequenceMarkInfo attested = bob.verifySequenceMark(r, next);
    EXPECT_EQ(attested.attestedFrom, 2) << "the refused mark's count";
    EXPECT_EQ(attested.attestedItems, 3);
    // A reader with no break attests from the start.
    const SequenceHandle clean = open("carol");
    for (const core::Buffer& item : {e0, e1}) client("carol").readSequenceItem(clean, item);
    EXPECT_EQ(client("carol").verifySequenceMark(clean, mark).attestedFrom, 0);
    client("carol").readSequenceItem(clean, e2);
    EXPECT_EQ(client("carol").verifySequenceMark(clean, next).attestedFrom, 2);
}

TEST_F(GroupSequences, SECURITY_AMembersItemFarAheadDoesNotLockTheReaderOut) {
    // An item's position is plain, and carol holds the sequence key: she seals one far ahead of where alice is.
    // Without a way back, bob would refuse every real item after it as "earlier".
    GroupApiImpl& bob = client("bob");
    const core::Buffer e0 = append("e0");
    const core::Buffer early = client("alice").checkpointSequence(writer);
    const core::Buffer e1 = append("e1");
    const core::Buffer first = client("alice").checkpointSequence(writer);
    const core::Buffer e2 = append("e2");
    const core::Buffer second = client("alice").checkpointSequence(writer);

    GroupEnvelopeEncryptor raw;
    const std::string sequenceKey =
        raw.openMemberEnvelope(header, GroupApiImplTestAccess::currentEncKey(client("carol"), groupId).key, EnvelopeBinding{
            .hasLocation = true,
            .locationDigest = GroupEnvelopeEncryptor::bindLocation(ops).locationDigest,
            .content = EnvelopeContent::Sequence,
        }).data.stdString();
    const std::string sequenceId = GroupEnvelopeEncryptor::parseSequenceWire(e0).sequenceId;
    const auto forgedAt = [&](std::uint64_t index) {
        return raw.packSequenceItem(sequenceId, sequenceKey, index, core::Buffer::from(std::string("carol's")));
    };

    const SequenceHandle r = open();
    bob.readSequenceItem(r, e0);
    bob.readSequenceItem(r, e1);
    // A position no arithmetic holds is refused outright, and moves nothing.
    EXPECT_THROW(bob.readSequenceItem(r, forgedAt(std::numeric_limits<std::uint64_t>::max())), InvalidEnvelopeFormatException);
    EXPECT_THROW(
        bob.readSequenceItem(r, forgedAt(static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))),
        InvalidEnvelopeFormatException
    );
    // A large one reads, as a member's unattested item with a gap before it...
    EXPECT_EQ(bob.readSequenceItem(r, forgedAt(1'000'000)).missing, 999'998);
    EXPECT_THROW(bob.readSequenceItem(r, e2), EnvelopeSequenceOrderException);
    // A mark does not put bob back behind what he read in order: e1 would otherwise be read twice.
    EXPECT_THROW(bob.verifySequenceMark(r, early), EnvelopeSequenceOrderException);
    EXPECT_THROW(bob.readSequenceItem(r, e1), EnvelopeSequenceOrderException);
    EXPECT_THROW(bob.readSequenceItem(r, e2), EnvelopeSequenceOrderException);
    // Alice's mark at his own position does: it attests nothing around the gap, and reading goes on from it.
    EXPECT_THROW(bob.verifySequenceMark(r, first), EnvelopeSequenceOrderException);
    EXPECT_THROW(bob.readSequenceItem(r, e1), EnvelopeSequenceOrderException);
    EXPECT_EQ(bob.readSequenceItem(r, e2).missing, 0);
    EXPECT_EQ(bob.verifySequenceMark(r, second).attestedItems, 3);
    // A mark older than what is attested stays refused, and puts nobody back.
    EXPECT_THROW(bob.verifySequenceMark(r, first), EnvelopeSequenceOrderException);
    EXPECT_THROW(bob.readSequenceItem(r, e2), EnvelopeSequenceOrderException);
}

TEST_F(GroupSequences, SECURITY_ASequenceEndsWithItsEpoch) {
    GroupApiImpl& alice = client("alice");
    const core::Buffer e0 = append("e0");
    alice.removeGroupMembers(groupId, {"carol"});
    // Carol still knows this sequence's key: nothing more is written under it.
    EXPECT_THROW(alice.appendToSequence(writer, core::Buffer::from(std::string("e1"))), EnvelopeStaleEpochException);
    const core::Buffer close = alice.finishSequence(writer);

    // What was written stays readable, and attested; a reader who wants only the current epoch says so.
    GroupApiImpl& bob = client("bob");
    const SequenceHandle r = open();
    EXPECT_EQ(bob.readSequenceItem(r, e0).data.stdString(), "e0");
    EXPECT_TRUE(bob.verifySequenceMark(r, close).closed);
    EXPECT_THROW(
        bob.openSequence(groupId, ops, header, {.expectedAuthor = "alice", .anyAuthor = false, .currentEpochOnly = true}, std::nullopt),
        EnvelopeStaleEpochException
    );
    // A new sequence, in the new epoch.
    const SequenceHandle w2 = alice.beginSequence(groupId, ops, 0);
    EXPECT_NO_THROW(alice.appendToSequence(w2, core::Buffer::from(std::string("n0"))));
    EXPECT_EQ(GroupApiImpl::peekEnvelope(alice.getSequenceHeader(w2)).keyVersion, 2);
}

// -- a subject tied to a group, on the device -------------------------------------------------------------

TEST(SpaceGroupKeyRefresh, SECURITY_ARefreshIsHeldToWhatTheReaderCanVerifyOfTheGroup) {
    using Access = GroupApiImplTestAccess;
    const std::string real = privmx::crypto::PrivateKey::generateRandom().getPublicKey().toBase58DER();
    const std::string forged = privmx::crypto::PrivateKey::generateRandom().getPublicKey().toBase58DER();
    const std::string past = privmx::crypto::PrivateKey::generateRandom().getPublicKey().toBase58DER();
    const core::GroupEpochInfo current{.keyVersion = 4, .groupPubKey = real};
    // Whoever signed it - through G, a manager, or a user of the Space through another group: the signer is not
    // what the reader goes by.
    const auto refresh = [](std::uint64_t version, const std::string& key) {
        return Access::GroupKeyRefresh{.seq = 7, .groupId = "g", .groupKeyVersion = version, .groupPubKey = key};
    };
    // What the reader can verify, it does: G's verified current epoch...
    EXPECT_FALSE(Access::refusedRefresh(refresh(4, real), std::nullopt, current).has_value()) << "G's current key";
    EXPECT_TRUE(Access::refusedRefresh(refresh(4, forged), std::nullopt, current).has_value()) << "another key at G's epoch";
    EXPECT_TRUE(Access::refusedRefresh(refresh(5, forged), std::nullopt, current).has_value()) << "ahead of G";
    // ... a member's own epoch keys of G...
    EXPECT_TRUE(Access::refusedRefresh(refresh(3, forged), std::int64_t{2}, current).has_value()) << "another epoch's key";
    EXPECT_FALSE(Access::refusedRefresh(refresh(3, forged), std::int64_t{3}, current).has_value());
    // ... and, for an epoch G has left, the key G's verified chain opened it with.
    EXPECT_FALSE(Access::refusedRefresh(refresh(3, past), std::nullopt, current, past).has_value()) << "G's own epoch 3";
    EXPECT_TRUE(Access::refusedRefresh(refresh(3, forged), std::nullopt, current, past).has_value()) << "not G's epoch 3";
    // What it cannot verify (G hidden from it: no key, no epoch, no chain) it takes as signed, from any recipient.
    EXPECT_FALSE(Access::refusedRefresh(refresh(3, forged), std::nullopt, std::nullopt).has_value());
    EXPECT_FALSE(Access::refusedRefresh(refresh(3, past), std::nullopt, current).has_value()) << "a past epoch, no chain";
}


// ── Spaces against the fake Bridge ───────────────────────────────────────────────────────────────────────

class GroupApiLyingBridgeSpaces : public GroupApiLyingBridge {
protected:
    SpaceRecipient person(const std::string& id, const std::string& role) {
        return SpaceRecipient{.groupId = {}, .user = user(id), .role = role};
    }
    std::string makeSpace() {
        quiet = true;
        addUsers({"dave"});
        return client("alice").createSpace(
            CONTEXT, {person("alice", "manager"), person("bob", "user")}, core::Buffer::from("pub"),
            core::Buffer::from("priv"), std::nullopt
        );
    }
};

TEST_F(GroupApiLyingBridgeSpaces, RolesAndRulesAreTheBridgesStateAndNoStatement) {
    quiet = true;
    SpaceRules rules;
    rules.addUserRecipients = "members";
    rules.rotateKey = "managers";
    const std::string spaceId = client("alice").createSpace(
        CONTEXT, {person("alice", "manager"), person("bob", "user")}, core::Buffer::from("pub"), core::Buffer::from("priv"),
        std::nullopt, rules
    );
    ASSERT_TRUE(bridge.spaces.at(spaceId).info.rules.has_value());
    EXPECT_EQ(bridge.spaces.at(spaceId).info.rules->addUserRecipients, "members");
    EXPECT_EQ(bridge.spaces.at(spaceId).info.rules->addGroupRecipients, "managers");
    EXPECT_EQ(client("bob").getSpace(spaceId).rules.rotateKey, "managers");
    const std::size_t statements = bridge.spaces.at(spaceId).statements.size();

    client("alice").setSpaceRoles(spaceId, {SpaceRoleChange{.groupId = {}, .userId = "bob", .role = "manager"}});
    client("alice").updateSpaceRules(spaceId, SpaceRulesUpdate{.editPublicMeta = "members"});
    EXPECT_EQ(bridge.spaces.at(spaceId).statements.size(), statements) << "no statement, no new key";
    EXPECT_EQ(bridge.spaces.at(spaceId).info.keyVersion, 1);
    const SpaceState read = client("alice").getSpace(spaceId);
    EXPECT_EQ(read.rules.editPublicMeta, "members");
    EXPECT_EQ(read.rules.addUserRecipients, "members") << "a rule not named stays";
    EXPECT_EQ(read.rules.rotateKey, "managers") << "a rule not named stays";
    const auto sent = std::find_if(bridge.calls.rbegin(), bridge.calls.rend(), [](const auto& call) {
        return call.method == "context.spaceUpdateRules";
    });
    ASSERT_NE(sent, bridge.calls.rend());
    EXPECT_EQ(sent->params->getObject("rules")->size(), 1u) << "only the rule named is sent";
    for (const SpaceUserRecipient& user : read.users) {
        EXPECT_EQ(user.role, "manager") << user.userId;
    }
    // Checked for shape before anything is sent.
    EXPECT_THROW(client("alice").updateSpaceRules(spaceId, SpaceRulesUpdate{.rotateKey = "nobody"}), core::InvalidParamsException);
    EXPECT_THROW(client("alice").updateSpaceRules(spaceId, SpaceRulesUpdate{}), core::InvalidParamsException)
        << "an update that names no rule";
    EXPECT_THROW(client("alice").setSpaceRoles(spaceId, {}), core::InvalidParamsException);
    EXPECT_THROW(
        client("alice").setSpaceRoles(spaceId, {SpaceRoleChange{.groupId = {}, .userId = "bob", .role = "owner"}}),
        core::InvalidParamsException
    );
    EXPECT_EQ(count("alice", "context.spaceUpdateRules"), 1u);
    EXPECT_EQ(count("alice", "context.spaceSetRoles"), 1u);
}

TEST_F(GroupApiLyingBridgeSpaces, AGroupInheritsRolesAndAUserDoesNot) {
    quiet = true;
    const std::string sales = createGroup({"alice", "carol"});
    const auto group = [&](const std::string& role) {
        return SpaceRecipient{.groupId = sales, .user = std::nullopt, .role = role};
    };
    const std::string spaceId = client("alice").createSpace(
        CONTEXT, {person("alice", "manager"), group("inherit")}, core::Buffer::from("pub"), core::Buffer::from("priv"),
        std::nullopt
    );
    const SpaceState read = client("alice").getSpace(spaceId);
    ASSERT_EQ(read.groups.size(), 1u);
    EXPECT_EQ(read.groups[0].role, "inherit") << "served as set";
    client("alice").setSpaceRoles(spaceId, {SpaceRoleChange{.groupId = sales, .userId = {}, .role = "user"}});
    client("alice").setSpaceRoles(spaceId, {SpaceRoleChange{.groupId = sales, .userId = {}, .role = "inherit"}});
    EXPECT_EQ(client("alice").getSpace(spaceId).groups[0].role, "inherit");
    // Only a Group inherits: refused before anything is sent.
    const std::size_t sets = count("alice", "context.spaceSetRoles");
    EXPECT_THROW(
        client("alice").setSpaceRoles(spaceId, {SpaceRoleChange{.groupId = {}, .userId = "alice", .role = "inherit"}}),
        core::InvalidParamsException
    );
    EXPECT_EQ(count("alice", "context.spaceSetRoles"), sets);
    const std::size_t adds = count("alice", "context.spaceAddRecipients");
    EXPECT_THROW(
        client("alice").addSpaceRecipients(spaceId, {person("bob", "inherit")}), core::InvalidParamsException
    );
    EXPECT_EQ(count("alice", "context.spaceAddRecipients"), adds);
    // A role served is the Bridge's word, but only one there is: "inherit" for a user, or no role at all, is refused.
    bridge.spaces.at(spaceId).info.users[0].role = "inherit";
    EXPECT_THROW(client("carol").getSpace(spaceId), GroupDataIntegrityException);
    bridge.spaces.at(spaceId).info.users[0].role = "manager";
    bridge.spaces.at(spaceId).info.groups[0].role = "owner";
    EXPECT_THROW(client("carol").getSpace(spaceId), GroupDataIntegrityException);
}

TEST_F(GroupApiLyingBridgeSpaces, AddingAUserIsTheAddUserRecipientsRule) {
    quiet = true;
    addUsers({"dave", "erin"});
    SpaceRules rules;
    rules.addUserRecipients = "members";
    const std::string spaceId = client("alice").createSpace(
        CONTEXT, {person("alice", "manager"), person("bob", "user")}, core::Buffer::from("pub"), core::Buffer::from("priv"),
        std::nullopt, rules
    );
    EXPECT_NO_THROW(client("bob").addSpaceRecipients(spaceId, {person("dave", "user")})) << "any recipient adds a user";
    client("alice").updateSpaceRules(spaceId, SpaceRulesUpdate{.addUserRecipients = "nobody"});
    EXPECT_ANY_THROW(client("alice").addSpaceRecipients(spaceId, {person("erin", "user")})) << "nobody, a manager neither";
    EXPECT_EQ(client("alice").getSpace(spaceId).users.size(), 3u);
}

TEST_F(GroupApiLyingBridgeSpaces, CreateSpaceTakesItsRulesThroughTheVarInterface) {
    quiet = true;
    client("alice");
    GroupApiVarInterface var(clients.at("alice")->connection, core::VarSerializer({}));
    var.create(Poco::JSON::Array::Ptr(new Poco::JSON::Array()));
    const auto args = privmx::utils::Utils::parseJson(
        R"([")" + CONTEXT +
        R"(", [{"user": {"userId": "alice", "pubKey": ")" + user("alice").pubKey +
        R"("}, "role": "manager"}], "cHVi", "cHJpdg==", null, {"rotateKey": "managers"}])"
    );
    const std::string spaceId = var.createSpace(args).convert<std::string>();
    ASSERT_TRUE(bridge.spaces.at(spaceId).info.rules.has_value());
    EXPECT_EQ(bridge.spaces.at(spaceId).info.rules->rotateKey, "managers");
    EXPECT_EQ(bridge.spaces.at(spaceId).info.rules->addUserRecipients, "managers") << "a rule left out: the default";
    const auto misspelt = privmx::utils::Utils::parseJson(
        R"([")" + spaceId + R"(", [{"userId": "alice", "role": "user", "rol": "manager"}]])"
    );
    EXPECT_THROW(var.setSpaceRoles(misspelt), core::InvalidParamsException) << "a SpaceRoleChange names its fields only";
}

TEST_F(GroupApiLyingBridgeSpaces, ADeletionEventDropsTheCachedSpace) {
    const std::string spaceId = makeSpace();
    client("alice").encryptInSpace(spaceId, message("m"), core::Buffer::from("x"));
    const std::size_t reads = count("alice", "context.spaceGet");
    client("alice").encryptInSpace(spaceId, message("m"), core::Buffer::from("x"));
    ASSERT_EQ(count("alice", "context.spaceGet"), reads) << "a cached read";
    Client& alice = *clients.at("alice");
    alice.notify(
        "spaceDeleted", server::SpaceDeletedEventData{.spaceId = spaceId, .contextId = CONTEXT}.toJSON(),
        alice.subscribe(alice.api->buildSubscriptionQuery(EventType::SPACE_DELETE, EventSelectorType::SPACE_ID, spaceId))
    );
    const SpaceDeletedEvent deleted = Events::extractSpaceDeletedEvent(nextEvent("spaceDeleted"));
    EXPECT_EQ(deleted.data.spaceId, spaceId);
    client("alice").encryptInSpace(spaceId, message("m"), core::Buffer::from("x"));
    EXPECT_EQ(count("alice", "context.spaceGet"), reads + 1) << "read again after the event";
}

TEST_F(GroupApiLyingBridgeSpaces, TheServedRolesAreTakenButNotTheServedRecipients) {
    const std::string spaceId = makeSpace();
    // A role is the Bridge's word: taken as served.
    bridge.spaces.at(spaceId).info.users[0].role = "user";
    bridge.spaces.at(spaceId).info.users[1].role = "manager";
    const SpaceState read = client("bob").getSpace(spaceId);
    for (const SpaceUserRecipient& user : read.users) {
        EXPECT_EQ(user.role, user.userId == "bob" ? "manager" : "user");
    }
    // Who is a recipient is signed: one the statements name but the Bridge serves no role for is refused, and one it
    // serves that no statement names is not shown.
    bridge.spaces.at(spaceId).info.users.push_back(server::SpaceUser{.userId = "dave", .pubKey = user("dave").pubKey, .role = "manager"});
    const SpaceState padded = client("bob").getSpace(spaceId);
    EXPECT_EQ(padded.users.size(), 2u);
    bridge.spaces.at(spaceId).info.users.erase(bridge.spaces.at(spaceId).info.users.begin());
    EXPECT_THROW(client("bob").getSpace(spaceId), GroupDataIntegrityException);
}

TEST_F(GroupApiLyingBridgeSpaces, EveryEarlierVersionIsReadDownTheLadderFromTheCurrentKey) {
    const std::string spaceId = makeSpace();
    constexpr std::int64_t VERSIONS = 9;
    std::vector<core::Buffer> sealed;
    for (std::int64_t version = 1; version <= VERSIONS; ++version) {
        if (version > 1) {
            client("alice").rotateSpaceKey(spaceId);
        }
        sealed.push_back(client("alice").encryptInSpace(spaceId, message("m"), core::Buffer::from(std::to_string(version))));
    }
    ASSERT_EQ(bridge.spaces.at(spaceId).info.keyVersion, VERSIONS);
    EXPECT_EQ(bridge.spaces.at(spaceId).rungs.size(), LadderMath::totalRungsThrough(VERSIONS)) << "the canonical rungs";
    for (const auto& entry : bridge.spaces.at(spaceId).keys) {
        EXPECT_EQ(entry.keyVersion, VERSIONS) << "only the current version is wrapped to recipients";
    }
    // Version 1 first: only the rungs on its path are asked for, one version a request.
    EXPECT_EQ(client("bob").decryptInSpace(spaceId, message("m"), sealed[0], ANY).data.stdString(), "1");
    const std::size_t toOne = count("bob", "context.spaceGetKeyArchive");
    EXPECT_EQ(toOne, LadderMath::canonicalDescent(VERSIONS, 1, 1).size());
    for (std::int64_t version = VERSIONS; version >= 1; --version) {
        EXPECT_EQ(
            client("bob").decryptInSpace(spaceId, message("m"), sealed[version - 1], ANY).data.stdString(),
            std::to_string(version)
        );
    }
    const std::size_t all = count("bob", "context.spaceGetKeyArchive");
    for (std::int64_t version = 1; version <= VERSIONS; ++version) {
        client("bob").decryptInSpace(spaceId, message("m"), sealed[version - 1], ANY);
    }
    EXPECT_EQ(count("bob", "context.spaceGetKeyArchive"), all) << "each key derived once";
}

TEST_F(GroupApiLyingBridgeSpaces, SECURITY_AForgedRungIsRefusedByTheKeyCommit) {
    const std::string spaceId = makeSpace();
    const core::Buffer atOne = client("alice").encryptInSpace(spaceId, message("m1"), core::Buffer::from("v1"));
    const core::Buffer atTwo = [&] {
        client("alice").rotateSpaceKey(spaceId);
        return client("alice").encryptInSpace(spaceId, message("m2"), core::Buffer::from("v2"));
    }();
    client("alice").rotateSpaceKey(spaceId);
    // A recipient (or the Bridge with a recipient's help) sealing another key into rung 3->2: well-formed, under the
    // right key and span, and still not the key version 2's statement committed to.
    const std::string atThree = GroupApiImplTestAccess::spaceKey(client("alice"), spaceId, 3);
    bridge.onSpaceArchive = [&](server::SpaceGetKeyArchiveResult& result) {
        for (auto& rung : result.rungs) {
            if (rung.atKeyVersion == 3 && rung.targetKeyVersion == 2) {
                rung.data = privmx::utils::Base64::from(
                    SpaceLog::sealRung(spaceId, 3, 2, atThree, privmx::crypto::Crypto::randomBytes(32))
                );
            }
        }
    };
    EXPECT_THROW(client("bob").decryptInSpace(spaceId, message("m2"), atTwo, ANY), GroupDataIntegrityException);
    // The Bridge alone: bytes that open under no key.
    bridge.onSpaceArchive = [&](server::SpaceGetKeyArchiveResult& result) {
        for (auto& rung : result.rungs) {
            rung.data = privmx::utils::Base64::from(privmx::crypto::Crypto::randomBytes(60));
        }
    };
    EXPECT_THROW(client("carol").decryptInSpace(spaceId, message("m1"), atOne, ANY), std::exception);
    bridge.onSpaceArchive = [](server::SpaceGetKeyArchiveResult&) {};
    EXPECT_EQ(client("bob").decryptInSpace(spaceId, message("m1"), atOne, ANY).data.stdString(), "v1")
        << "nothing forged was kept";
}

TEST_F(GroupApiLyingBridgeSpaces, SECURITY_AForgedRungIsRoutedAroundThroughTheReadersOwnEarlierWrap) {
    // bob, no manager, rotates: the Bridge keeps version 1's wraps, since it cannot tell his rungs are sound.
    const std::string spaceId = makeSpace();
    const core::Buffer atOne = client("alice").encryptInSpace(spaceId, message("m1"), core::Buffer::from("v1"));
    client("bob").rotateSpaceKey(spaceId);
    client("bob").rotateSpaceKey(spaceId);
    const std::string atThree = GroupApiImplTestAccess::spaceKey(client("bob"), spaceId, 3);
    bridge.onSpaceArchive = [&](server::SpaceGetKeyArchiveResult& result) {
        for (auto& rung : result.rungs) {
            if (rung.atKeyVersion == 3) {
                rung.data = privmx::utils::Base64::from(SpaceLog::sealRung(
                    spaceId, 3, static_cast<std::uint64_t>(rung.targetKeyVersion), atThree,
                    privmx::crypto::Crypto::randomBytes(32)
                ));
            }
        }
    };
    // A session holding no earlier key yet.
    GroupApiImpl& alice = sibling("alice");
    EXPECT_EQ(alice.decryptInSpace(spaceId, message("m1"), atOne, ANY).data.stdString(), "v1")
        << "through alice's own wrap of version 1";

    // After a manager's rotation the older wraps are gone: nothing to route around a forged rung with.
    client("alice").rotateSpaceKey(spaceId);
    const std::string atFour = GroupApiImplTestAccess::spaceKey(client("alice"), spaceId, 4);
    bridge.onSpaceArchive = [&](server::SpaceGetKeyArchiveResult& result) {
        for (auto& rung : result.rungs) {
            if (rung.atKeyVersion == 4) {
                rung.data = privmx::utils::Base64::from(SpaceLog::sealRung(
                    spaceId, 4, static_cast<std::uint64_t>(rung.targetKeyVersion), atFour,
                    privmx::crypto::Crypto::randomBytes(32)
                ));
            }
        }
    };
    EXPECT_THROW(sibling("bob").decryptInSpace(spaceId, message("m1"), atOne, ANY), GroupDataIntegrityException);
}

TEST_F(GroupApiLyingBridgeSpaces, AnAdditionWrapsOnlyTheCurrentVersionAndTheNewcomerReadsTheFirst) {
    const std::string spaceId = makeSpace();
    const core::Buffer atOne = client("alice").encryptInSpace(spaceId, message("m1"), core::Buffer::from("v1"));
    for (int i = 0; i < 4; ++i) {
        client("alice").rotateSpaceKey(spaceId);
    }
    client("alice").addSpaceRecipients(spaceId, {person("carol", "user")});
    const auto& add = std::find_if(bridge.calls.rbegin(), bridge.calls.rend(), [](const auto& call) {
        return call.method == "context.spaceAddRecipients";
    });
    ASSERT_NE(add, bridge.calls.rend());
    const auto sent = server::SpaceAddRecipientsModel::fromJSON(add->params);
    ASSERT_EQ(sent.keys.size(), 1u) << "one wrap, of the current version, for the one newcomer";
    EXPECT_EQ(sent.keys[0].keyVersion, 5);
    EXPECT_EQ(client("carol").decryptInSpace(spaceId, message("m1"), atOne, ANY).data.stdString(), "v1")
        << "the newcomer reads what was there, down the ladder";
    EXPECT_EQ(count("carol", "context.spaceGetKeyArchive"), LadderMath::canonicalDescent(5, 1, 1).size());
}

TEST_F(GroupApiLyingBridgeSpaces, ANewSessionVerifiesOnlyTheStatementsSinceTheStoredState) {
    store = std::make_shared<MemoryPinStore>();
    const std::string spaceId = makeSpace();
    client("alice").rotateSpaceKey(spaceId);
    client("alice").rotateSpaceKey(spaceId);
    client("bob").getSpace(spaceId); // verifies statements 1..3 and stores the state
    client("alice").rotateSpaceKey(spaceId);
    const std::size_t before = bridge.calls.size();
    GroupApiImpl& next = sibling("bob");
    EXPECT_EQ(next.getSpace(spaceId).keyVersion, 4);
    std::vector<std::int64_t> asked;
    for (std::size_t i = before; i < bridge.calls.size(); ++i) {
        if (bridge.calls[i].caller == "bob" && bridge.calls[i].method == "context.spaceGetStatements") {
            asked.push_back(server::SpaceGetStatementsModel::fromJSON(bridge.calls[i].params).fromSeq);
        }
    }
    EXPECT_EQ(asked, std::vector<std::int64_t>{3}) << "statement 4 only";

    // A history rewritten at the stored state: the statement after it does not follow it.
    client("alice").rotateSpaceKey(spaceId);
    auto& statements = bridge.spaces.at(spaceId).statements;
    const std::string kept = statements[4].prevDigest;
    statements[4].prevDigest = privmx::utils::Hex::from(privmx::crypto::Crypto::randomBytes(32));
    EXPECT_THROW(sibling("bob").getSpace(spaceId), GroupHistoryForkException);
    statements[4].prevDigest = kept;
    // Served behind it.
    statements.pop_back();
    bridge.spaces.at(spaceId).info.seq = 4;
    bridge.spaces.at(spaceId).info.keyVersion = 4;
    bridge.spaces.at(spaceId).info.seq = 3;
    EXPECT_THROW(sibling("bob").getSpace(spaceId), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridgeSpaces, SECURITY_ARefreshWhoseGroupChainFailsToReadIsNotTakenAsUnverifiable) {
    // Sales (alice, carol), visible to the Context, is a recipient. Its key moves to epoch 2, the Space follows
    // (a refresh), and sales moves on to epoch 3: bob, outside sales, holds the refresh to epoch 2 against the
    // key sales' verified chain opened that epoch with.
    quiet = true;
    const std::string sales = createGroup({"alice", "carol"});
    bridge.visibleToContext = true;
    const std::string spaceId = client("alice").createSpace(
        CONTEXT,
        {person("alice", "manager"), person("bob", "user"),
         SpaceRecipient{.groupId = sales, .user = std::nullopt, .role = "user"}},
        core::Buffer::from("pub"), core::Buffer::from("priv"), std::nullopt
    );
    client("alice").rotateGroupKey(sales);
    client("alice").rotateSpaceKey(spaceId);
    ASSERT_EQ(bridge.spaces.at(spaceId).statements.back().refreshedGroups.size(), 1u);
    client("alice").rotateGroupKey(sales);
    EXPECT_EQ(sibling("bob").getSpace(spaceId).keyVersion, 2) << "the chain read, the refresh verified";
    // The same read with the chain failing: an error, never "nothing to verify" taken as signed.
    bridge.onCommits = [](std::uint64_t, std::uint64_t, server::GroupGetTreeCommitsResult&) {
        throw std::runtime_error("the Bridge is down");
    };
    EXPECT_ANY_THROW(sibling("bob").getSpace(spaceId));
}

TEST_F(GroupApiLyingBridgeSpaces, AStatementCarriesItsChangesNotTheRoster) {
    quiet = true;
    std::vector<SpaceRecipient> recipients{person("alice", "manager")};
    for (int i = 0; i < 30; ++i) {
        const std::string id = "member" + std::to_string(i);
        addUsers({id});
        recipients.push_back(person(id, "user"));
    }
    const std::string spaceId = client("alice").createSpace(
        CONTEXT, recipients, core::Buffer::from("pub"), core::Buffer::from("priv"), std::nullopt
    );
    client("alice").rotateSpaceKey(spaceId);
    client("alice").removeSpaceRecipients(spaceId, {SpaceRecipientRef{.groupId = {}, .userId = "member7"}});
    const auto& statements = bridge.spaces.at(spaceId).statements;
    ASSERT_EQ(statements.size(), 3u);
    const auto size = [](const server::SpaceStatement& s) { return privmx::utils::Utils::stringifyVar(s.toJSON()).size(); };
    EXPECT_EQ(statements[0].addedUsers.size(), 31u) << "a creation names everyone";
    EXPECT_TRUE(statements[1].addedUsers.empty() && statements[1].removedUsers.empty());
    EXPECT_EQ(statements[2].removedUsers, std::vector<std::string>{"member7"});
    EXPECT_LT(size(statements[1]), 1200u) << "a rotation of 31 recipients";
    EXPECT_LT(size(statements[2]), 1200u);
    EXPECT_GT(size(statements[0]), 3000u);
    // Read by a fresh session: the roster is what the deltas add up to.
    const SpaceState read = sibling("member3").getSpace(spaceId);
    EXPECT_EQ(read.users.size(), 30u);
}

TEST_F(GroupApiLyingBridgeSpaces, SECURITY_GarbageRungsFromAMemberAreRepairedAtTheNextManagerRotation) {
    const std::string spaceId = makeSpace();
    const core::Buffer atOne = client("alice").encryptInSpace(spaceId, message("m1"), core::Buffer::from("v1"));
    // bob, a user of the Space, rotates twice with rungs that open to nothing (the Bridge cannot tell).
    bridge.onSpaceRotate = [](const std::string& caller, server::SpaceRotateKeyModel& model) {
        if (caller == "bob") {
            for (auto& rung : model.rungs) {
                rung.data = privmx::utils::Base64::from(privmx::crypto::Crypto::randomBytes(60));
            }
        }
    };
    client("bob").rotateSpaceKey(spaceId);
    client("bob").rotateSpaceKey(spaceId);
    bridge.onSpaceRotate = [](const std::string&, server::SpaceRotateKeyModel&) {};
    EXPECT_EQ(bridge.spaces.at(spaceId).info.keysPrunedBelow, 0) << "no prune from a user's rotation";
    // A newcomer has no earlier wrap to go round them.
    client("alice").addSpaceRecipients(spaceId, {person("carol", "user")});
    EXPECT_THROW(sibling("carol").decryptInSpace(spaceId, message("m1"), atOne, ANY), GroupDataIntegrityException);

    // alice, a manager, rotates: she checks versions 1..3, repairs 2->1 and 3->2 (her own wraps still reach the keys),
    // and prunes.
    sibling("alice").rotateSpaceKey(spaceId);
    const auto rotation = std::find_if(bridge.calls.rbegin(), bridge.calls.rend(), [](const auto& call) {
        return call.method == "context.spaceRotateKey";
    });
    const auto sent = server::SpaceRotateKeyModel::fromJSON(rotation->params);
    ASSERT_TRUE(sent.repairRungs.has_value());
    std::set<std::pair<std::int64_t, std::int64_t>> repaired;
    for (const auto& rung : sent.repairRungs.value()) {
        repaired.insert({rung.atKeyVersion, rung.targetKeyVersion});
    }
    EXPECT_EQ(repaired, (std::set<std::pair<std::int64_t, std::int64_t>>{{2, 1}, {3, 2}}));
    EXPECT_EQ(sent.prune, std::optional<bool>(true));
    EXPECT_EQ(bridge.spaces.at(spaceId).info.keysPrunedBelow, 4);
    for (const auto& entry : bridge.spaces.at(spaceId).keys) {
        EXPECT_EQ(entry.keyVersion, 4) << "the earlier wraps went";
    }
    // The garbage rungs stay beside the repairs; a newcomer reads version 1 down the ladder.
    EXPECT_EQ(sibling("carol").decryptInSpace(spaceId, message("m1"), atOne, ANY).data.stdString(), "v1");
    // The next manager rotation has nothing left to repair.
    sibling("alice").rotateSpaceKey(spaceId);
    const auto next = std::find_if(bridge.calls.rbegin(), bridge.calls.rend(), [](const auto& call) {
        return call.method == "context.spaceRotateKey";
    });
    EXPECT_FALSE(server::SpaceRotateKeyModel::fromJSON(next->params).repairRungs.has_value());
}

TEST_F(GroupApiLyingBridgeSpaces, SECURITY_AManagerChecksEveryVersionSinceTheLastPruneInFewRequests) {
    const std::string spaceId = makeSpace();
    const core::Buffer atOne = client("alice").encryptInSpace(spaceId, message("m1"), core::Buffer::from("v1"));
    // 301 rotations by bob, a user (no prune); the one that makes version 8, an aligned version with skip rungs to
    // 6 and 4, has garbage rungs.
    bridge.onSpaceRotate = [](const std::string& caller, server::SpaceRotateKeyModel& model) {
        if (caller == "bob" && model.statement.keyVersion == 8) {
            for (auto& rung : model.rungs) {
                rung.data = privmx::utils::Base64::from(privmx::crypto::Crypto::randomBytes(60));
            }
        }
    };
    for (int i = 0; i < 301; ++i) {
        client("bob").rotateSpaceKey(spaceId);
    }
    bridge.onSpaceRotate = [](const std::string&, server::SpaceRotateKeyModel&) {};
    ASSERT_EQ(bridge.spaces.at(spaceId).info.keyVersion, 302);
    // One manager rotation, in a fresh session: every version 1..302 checked, version 8 repaired, pruned.
    const std::size_t before = count("alice", "context.spaceGetKeyArchive");
    sibling("alice").rotateSpaceKey(spaceId);
    const std::size_t asked = count("alice", "context.spaceGetKeyArchive") - before;
    EXPECT_LT(asked, 12u) << "pages of the range and a few hops, not one request a version";
    const auto rotation = std::find_if(bridge.calls.rbegin(), bridge.calls.rend(), [](const auto& call) {
        return call.method == "context.spaceRotateKey";
    });
    const auto sent = server::SpaceRotateKeyModel::fromJSON(rotation->params);
    std::set<std::pair<std::int64_t, std::int64_t>> repaired;
    for (const auto& rung : sent.repairRungs.value_or(std::vector<server::SpaceRung>{})) {
        repaired.insert({rung.atKeyVersion, rung.targetKeyVersion});
    }
    EXPECT_EQ(repaired, (std::set<std::pair<std::int64_t, std::int64_t>>{{8, 7}, {8, 6}, {8, 4}}));
    EXPECT_EQ(sent.prune, std::optional<bool>(true));
    EXPECT_EQ(bridge.spaces.at(spaceId).info.keysPrunedBelow, 303);
    client("alice").addSpaceRecipients(spaceId, {person("carol", "user")});
    EXPECT_EQ(sibling("carol").decryptInSpace(spaceId, message("m1"), atOne, ANY).data.stdString(), "v1");
}

TEST_F(GroupApiLyingBridgeSpaces, SECURITY_AFullSpanBlocksThePruneNotTheRotation) {
    const std::string spaceId = makeSpace();
    bridge.onSpaceRotate = [](const std::string& caller, server::SpaceRotateKeyModel& model) {
        if (caller == "bob") {
            for (auto& rung : model.rungs) {
                rung.data = privmx::utils::Base64::from(privmx::crypto::Crypto::randomBytes(60));
            }
        }
    };
    client("bob").rotateSpaceKey(spaceId);
    bridge.onSpaceRotate = [](const std::string&, server::SpaceRotateKeyModel&) {};
    // Span 2->1 holds four rungs, none good: the Bridge takes no fifth.
    auto& rungs = bridge.spaces.at(spaceId).rungs;
    for (int i = 0; i < 3; ++i) {
        rungs.push_back(server::SpaceRung{
            .atKeyVersion = 2,
            .targetKeyVersion = 1,
            .data = privmx::utils::Base64::from(privmx::crypto::Crypto::randomBytes(60)),
        });
    }
    EXPECT_EQ(sibling("alice").rotateSpaceKey(spaceId), 3);
    const auto rotation = std::find_if(bridge.calls.rbegin(), bridge.calls.rend(), [](const auto& call) {
        return call.method == "context.spaceRotateKey";
    });
    const auto sent = server::SpaceRotateKeyModel::fromJSON(rotation->params);
    EXPECT_FALSE(sent.prune.value_or(false));
    EXPECT_FALSE(sent.repairRungs.has_value());
    EXPECT_EQ(bridge.spaces.at(spaceId).info.keysPrunedBelow, 0);
}

TEST_F(GroupApiLyingBridgeSpaces, AnArchiveThatDoesNotReadLeavesTheRotationWithoutAPrune) {
    const std::string spaceId = makeSpace();
    client("bob").rotateSpaceKey(spaceId); // version 2, unpruned
    bridge.onSpaceArchive = [](server::SpaceGetKeyArchiveResult&) -> void {
        bridgeError<srv::AccessDeniedException>(); // an ACL with spaceRotateKey but not spaceGetKeyArchive
    };
    EXPECT_EQ(sibling("alice").rotateSpaceKey(spaceId), 3);
    const auto rotation = std::find_if(bridge.calls.rbegin(), bridge.calls.rend(), [](const auto& call) {
        return call.method == "context.spaceRotateKey";
    });
    EXPECT_FALSE(server::SpaceRotateKeyModel::fromJSON(rotation->params).prune.value_or(false));
    EXPECT_EQ(bridge.spaces.at(spaceId).info.keysPrunedBelow, 0);
}

TEST_F(GroupApiLyingBridgeSpaces, SECURITY_AManagerDoesNotPruneWhatSheCannotCheck) {
    const std::string spaceId = makeSpace();
    bridge.onSpaceRotate = [](const std::string& caller, server::SpaceRotateKeyModel& model) {
        if (caller == "bob") {
            for (auto& rung : model.rungs) {
                rung.data = privmx::utils::Base64::from(privmx::crypto::Crypto::randomBytes(60));
            }
        }
    };
    client("bob").rotateSpaceKey(spaceId);
    bridge.onSpaceRotate = [](const std::string&, server::SpaceRotateKeyModel&) {};
    // alice's earlier wraps are not served to her: version 1 is out of her reach.
    bridge.onSpaceArchive = [](server::SpaceGetKeyArchiveResult& result) { result.keys.clear(); };
    sibling("alice").rotateSpaceKey(spaceId);
    const auto rotation = std::find_if(bridge.calls.rbegin(), bridge.calls.rend(), [](const auto& call) {
        return call.method == "context.spaceRotateKey";
    });
    const auto sent = server::SpaceRotateKeyModel::fromJSON(rotation->params);
    EXPECT_FALSE(sent.prune.value_or(false));
    EXPECT_FALSE(sent.repairRungs.has_value()) << "nothing she could seal";
    EXPECT_EQ(bridge.spaces.at(spaceId).info.keysPrunedBelow, 0);
    EXPECT_TRUE(std::any_of(bridge.spaces.at(spaceId).keys.begin(), bridge.spaces.at(spaceId).keys.end(), [](const auto& e) {
        return e.keyVersion == 1;
    })) << "version 1's wraps are kept";
}

TEST_F(GroupApiLyingBridgeSpaces, SECURITY_AnotherStatementAtTheStoredPositionIsAFork) {
    store = std::make_shared<MemoryPinStore>();
    const std::string spaceId = makeSpace();
    client("alice").rotateSpaceKey(spaceId);
    client("bob").getSpace(spaceId); // stores seq 2
    clients.erase("bob");
    // The Bridge serves seq 2 again, but another statement there.
    auto& last = bridge.spaces.at(spaceId).statements.back();
    last.signature = privmx::utils::Base64::from(privmx::crypto::Crypto::randomBytes(65));
    EXPECT_THROW(client("bob").getSpace(spaceId), GroupHistoryForkException);
}

TEST_F(GroupApiLyingBridgeSpaces, AStoredStateOfTheEarlierBlobVersionIsAFirstContact) {
    store = std::make_shared<MemoryPinStore>();
    const std::string spaceId = makeSpace();
    client("alice").rotateSpaceKey(spaceId);
    client("bob").getSpace(spaceId); // the slot exists
    clients.erase("bob");
    const std::string slot = store->keyWith("space-pins/", "/" + bridge.users.at("bob").getPublicKey().toBase58DER());
    ASSERT_FALSE(slot.empty());
    const auto storedAs = [&](std::uint8_t version, const std::string& body) {
        store->save(
            slot, core::Buffer::from(core::LocalSeal(bridge.users.at("bob"), "privmx/space/pins", version, slot).seal(body)),
            core::Buffer::from(store->get(slot))
        );
    };
    // Version 1: "<id> <seq> <digest>" lines, here claiming a position far ahead of the Bridge.
    storedAs(1, spaceId + " 99 " + std::string(64, '0') + "\n");
    EXPECT_EQ(client("bob").getSpace(spaceId).keyVersion, 2) << "not read as pins: no fork";
    // Version 2: whole states, as a build before statements were deltas kept them; one far ahead, too.
    clients.erase("bob");
    keytree::SpaceLogState ahead;
    ahead.spaceId = spaceId;
    ahead.contextId = CONTEXT;
    ahead.creator = "alice";
    ahead.seq = 99;
    ahead.digest = std::string(32, 'x');
    ahead.keyVersion = 1;
    ahead.keyCommits[1] = std::string(32, 'y');
    storedAs(2, SpaceLog::encodeStates({{spaceId, ahead}}));
    EXPECT_EQ(client("bob").getSpace(spaceId).keyVersion, 2) << "a version 2 blob is a first contact as well";
    // Version 3: the states with roles (statements v2); the bytes differ, the version says so first.
    clients.erase("bob");
    storedAs(3, SpaceLog::encodeStates({{spaceId, ahead}}));
    EXPECT_EQ(client("bob").getSpace(spaceId).keyVersion, 2) << "a version 3 blob is a first contact as well";
    const auto body = core::LocalSeal(bridge.users.at("bob"), "privmx/space/pins", 4, slot).open(store->get(slot));
    ASSERT_TRUE(body.has_value()) << "rewritten in the current version";
    const auto states = SpaceLog::decodeStates(body.value());
    ASSERT_TRUE(states.has_value());
    EXPECT_EQ(states->at(spaceId).seq, 2u);
    EXPECT_EQ(states->at(spaceId).keyCommits.size(), 2u);
}

TEST_F(GroupApiLyingBridgeSpaces, AnAdditionIsCheckedAgainstTheVerifiedHistoryBeforeSigning) {
    const std::string spaceId = makeSpace();
    const auto adds = [&] { return count("alice", "context.spaceAddRecipients"); };
    EXPECT_THROW(client("alice").addSpaceRecipients(spaceId, {}), core::InvalidParamsException);
    EXPECT_NO_THROW(client("alice").addSpaceRecipients(spaceId, {person("bob", "user")}))
        << "already there as asked: a retry after a lost answer is done";
    EXPECT_THROW(
        client("alice").addSpaceRecipients(spaceId, {person("bob", "manager")}), core::InvalidParamsException
    ) << "there in another role";
    EXPECT_THROW(
        client("alice").addSpaceRecipients(spaceId, {person("carol", "user"), person("bob", "user")}),
        core::InvalidParamsException
    ) << "some already there";
    EXPECT_THROW(
        client("alice").addSpaceRecipients(spaceId, {person("carol", "user"), person("carol", "user")}),
        core::InvalidParamsException
    ) << "named twice";
    EXPECT_EQ(adds(), 0u) << "nothing was signed or sent";
}

TEST_F(GroupApiLyingBridgeSpaces, ARemovalIsCheckedAgainstTheVerifiedHistoryBeforeSigning) {
    const std::string spaceId = makeSpace();
    const auto rotations = [&] { return count("alice", "context.spaceRotateKey"); };
    EXPECT_THROW(client("alice").removeSpaceRecipients(spaceId, {}), core::InvalidParamsException);
    EXPECT_EQ(client("alice").removeSpaceRecipients(spaceId, {SpaceRecipientRef{.groupId = {}, .userId = "dave"}}), 1)
        << "not there: a retry after a lost answer is done";
    EXPECT_THROW(
        client("alice").removeSpaceRecipients(
            spaceId, {SpaceRecipientRef{.groupId = {}, .userId = "bob"}, SpaceRecipientRef{.groupId = {}, .userId = "dave"}}
        ),
        core::InvalidParamsException
    ) << "some not there";
    EXPECT_THROW(
        client("alice").removeSpaceRecipients(spaceId, {SpaceRecipientRef{.groupId = {}, .userId = "alice"}}),
        core::InvalidParamsException
    ) << "no manager left";
    EXPECT_EQ(rotations(), 0u) << "nothing was signed or sent";
    EXPECT_EQ(client("alice").removeSpaceRecipients(spaceId, {SpaceRecipientRef{.groupId = {}, .userId = "bob"}}), 2);
}

TEST_F(GroupApiLyingBridge, ASharedEnvelopeLooksUpAFewUnknownRecipientGroupsAtMost) {
    // The recipient groups come off the unsigned header: the ones this client holds first, then at most 8 others.
    quiet = true;
    const std::string billing = createGroup({"alice", "carol"});
    const std::string billingKey = client("alice").getGroup(billing).groupPubKey;
    std::vector<WireRecipient> strangers;
    for (int i = 0; i < 12; ++i) {
        strangers.push_back(WireRecipient{
            .isGroup = true,
            .id = privmx::utils::Hex::from(privmx::crypto::Crypto::randomBytes(32)),
            .pubKey = PrivateKey::generateRandom().getPublicKey().toBase58DER(),
            .keyVersion = 1
        });
    }
    const auto seal = [&](std::vector<WireRecipient> recipients) {
        return GroupEnvelopeEncryptor().packMemberEnvelope(
            "care-team", "0123456789abcdef0123456789abcdef", core::Buffer::from("approved"), bridge.users.at("carol"),
            privmx::crypto::Crypto::randomBytes(32),
            EnvelopeSeal{.binding = {}, .keyVersion = 1, .encryptedAt = 1, .authorUserId = "carol"}, recipients
        );
    };
    std::vector<WireRecipient> withBilling = strangers;
    withBilling.push_back(WireRecipient{.isGroup = true, .id = billing, .pubKey = billingKey, .keyVersion = 1});
    const std::size_t before = count("alice", "context.groupGetEpochKeys");
    EXPECT_EQ(client("alice").decryptShared(CONTEXT, NOWHERE, seal(withBilling), ANY).via, billing)
        << "a group this client holds is tried first, wherever it is listed";
    EXPECT_EQ(count("alice", "context.groupGetEpochKeys") - before, 1u) << "only the held group was looked up";
    const std::size_t afterFirst = count("alice", "context.groupGetEpochKeys");
    EXPECT_THROW(client("alice").decryptShared(CONTEXT, NOWHERE, seal(strangers), ANY), EnvelopeNotARecipientException);
    EXPECT_EQ(count("alice", "context.groupGetEpochKeys") - afterFirst, 8u) << "12 strangers, 8 looked up";
}

namespace {
struct SignatureCost {
    std::uint64_t signs;
    std::uint64_t verifies;
};

SignatureCost measure(const std::function<void()>& op) {
    using privmx::crypto::SignatureCounters;
    const std::uint64_t signs = SignatureCounters::signs.load();
    const std::uint64_t verifies = SignatureCounters::verifies.load();
    op();
    return {SignatureCounters::signs.load() - signs, SignatureCounters::verifies.load() - verifies};
}
} // namespace

// A data plane (roster, public meta, private meta) is signed once, through its DIO, and no field carries its own.
// So a write costs the planes it touches, not the fields in them nor the bytes in a field.
TEST_F(GroupApiLyingBridge, AWriteCostsOneSignaturePerDataPlane) {
    quiet = true; // background work would sign under the measurement
    const std::string groupId = createGroup({"alice", "bob", "carol"});
    const SignatureCost publicMeta =
        measure([&] { client("alice").updateGroupPublicMeta(groupId, core::Buffer::from("p2"), 1); });
    ASSERT_GT(publicMeta.signs, 0u) << "the crypto library counts no signatures: built without PRIVMX_SIGNATURE_COUNTERS";
    const SignatureCost privateMeta =
        measure([&] { client("alice").updateGroupPrivateMeta(groupId, core::Buffer::from("q2"), 1); });
    const SignatureCost bulkier = measure([&] {
        client("alice").updateGroupPublicMeta(groupId, core::Buffer::from(std::string(64 * 1024, 'p')), 2);
    });
    EXPECT_EQ(publicMeta.signs, 1u) << "the plane's DIO, and nothing besides it";
    EXPECT_EQ(privateMeta.signs, publicMeta.signs) << "every plane is signed the same way";
    EXPECT_EQ(bulkier.signs, publicMeta.signs) << "the cost is the plane, not what it carries";
}

// Signatures follow the planes an operation writes and the commits it makes, never the members it re-encrypts the
// keys to. A comparison of two rosters rather than a budget, so it survives a change to the encryption.
TEST_F(GroupApiLyingBridge, SignaturesDoNotGrowWithTheRoster) {
    quiet = true; // background work would sign under the measurement
    const std::vector<std::string> few = {"alice", "bob", "carol"};
    std::vector<std::string> many = few;
    for (int i = 0; many.size() < 12; ++i) {
        many.push_back("member" + std::to_string(i));
    }
    addUsers({many.begin() + 3, many.end()});
    struct Round {
        SignatureCost create;
        SignatureCost read;
        SignatureCost rotation;
    };
    // The bridge serves one group at a time, so each roster gets a round of its own, on clients built before the
    // measurements start: the client's own setup is not the operation's, and bob reads holding nothing of the group.
    const auto round = [&](const std::vector<std::string>& members) {
        clients.clear();
        client("alice");
        Round cost{};
        std::string groupId;
        cost.create = measure([&] { groupId = createGroup(members); });
        client("bob");
        cost.read = measure([&] { client("bob").getGroup(groupId); });
        cost.rotation = measure([&] { client("alice").rotateGroupKey(groupId); });
        return cost;
    };
    const Round small = round(few);
    ASSERT_GT(small.create.signs, 0u) << "the crypto library counts no signatures: built without PRIVMX_SIGNATURE_COUNTERS";
    const Round large = round(many);
    EXPECT_EQ(large.create.signs, small.create.signs) << "a group is created by signing its planes and its first commit";
    EXPECT_EQ(large.read.verifies, small.read.verifies) << "a read verifies the commit and one DIO per plane";
    EXPECT_EQ(large.rotation.signs, small.rotation.signs) << "a rotation re-encrypts per member but signs per plane";
}
