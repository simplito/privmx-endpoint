/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

// Spaces: one symmetric key, in versions, each later one sealing the earlier ones it skips to (the key ladder,
// `spaceRungsFor`). Everything a reader relies on is checked here, not taken from the Bridge.

#include <algorithm>
#include <cctype>
#include <set>
#include <sstream>

#include <privmx/crypto/Crypto.hpp>
#include <privmx/endpoint/core/ConvertedExceptions.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/EndpointUtils.hpp>
#include <privmx/endpoint/core/LocalSeal.hpp>
#include <privmx/utils/Utils.hpp>

#include "privmx/endpoint/core/ListQueryMapper.hpp"
#include "privmx/endpoint/core/Validator.hpp"
#include "privmx/endpoint/group/GroupApiImpl.hpp"
#include "privmx/endpoint/group/GroupException.hpp"
#include "privmx/endpoint/group/keytree/LadderMath.hpp"
#include "privmx/endpoint/group/keytree/SpaceLog.hpp"
#include "privmx/endpoint/group/keytree/TreeCommits.hpp"
#include "privmx/utils/Logger.hpp"

using namespace privmx::endpoint;
using namespace privmx::endpoint::group;

namespace {

// A Space's private metadata is an envelope of the Space with a content kind of its own, bound to its version: the
// pair (metadata, version) is served together or not at all, never one metadata under another's version.
EnvelopeBinding metaBinding(std::int64_t privateMetaVersion) {
    return EnvelopeBinding{
        .hasLocation = true,
        .locationDigest = privmx::crypto::Crypto::sha256(
            "privmx/space/privateMetaVersion:" + std::to_string(privateMetaVersion)
        ),
        .content = EnvelopeContent::SpaceMeta,
    };
}

Poco::Dynamic::Var toWire(const core::Buffer& bytes) {
    return Poco::Dynamic::Var(privmx::utils::Base64::from(bytes.stdString()));
}

core::Buffer fromWire(const Poco::Dynamic::Var& value) {
    if (value.isEmpty() || !value.isString()) {
        return core::Buffer();
    }
    return core::Buffer::from(privmx::utils::Base64::toString(value.convert<std::string>()));
}

void requireRole(const std::string& role) {
    if (role != "user" && role != "manager") {
        throw core::InvalidParamsException("a Space recipient's role is \"user\" or \"manager\"");
    }
}

// One key per recipient, whichever kind: a group and a user of the same id are two recipients.
std::string recipientKey(bool isGroup, const std::string& id) {
    return (isGroup ? "g:" : "u:") + id;
}

// Each recipient the Bridge serves, by `recipientKey`, with the role it gives it (the Bridge's word, not signed).
std::map<std::string, std::string> servedRoles(const privmx::endpoint::group::server::SpaceInfo& space) {
    std::map<std::string, std::string> roles;
    for (const auto& group : space.groups) {
        roles[recipientKey(true, group.groupId)] = group.role;
    }
    for (const auto& user : space.users) {
        roles[recipientKey(false, user.userId)] = user.role;
    }
    return roles;
}

} // namespace

std::string GroupApiImpl::deriveSpaceId(const std::string& contextId, const core::Buffer& idSeed) {
    return keytree::TreeCommits::deriveSpaceId(contextId, resourceIdOfSeed(idSeed));
}

// -- reading the Space and its key -----------------------------------------------------------------------

group::server::SpaceInfo GroupApiImpl::spaceInfo(const std::string& spaceId, bool fresh, keytree::SpaceLogState* log) {
    const std::int64_t now = privmx::utils::Utils::getNowTimestamp();
    const std::uint64_t generation = spaceGeneration(spaceId);
    if (!fresh) {
        const auto cached = _spaces.get(spaceId);
        if (cached.has_value() && now - cached->readAt < SPACE_CACHE_MS && cached->generation == generation) {
            if (log != nullptr) {
                *log = cached->log;
            }
            return cached->info;
        }
    }
    group::server::SpaceIdModel model;
    model.id = spaceId;
    const auto before = spaceLogOf(spaceId);
    group::server::SpaceInfo info = _serverApi.spaceGet(model).space;
    core::EndpointUtils::assertServedId(spaceId, info.id);
    if (spaceOvertaken(info, before.has_value() ? before->seq : 0)) {
        return spaceInfo(spaceId, true, log);
    }
    const keytree::SpaceLogState verified = verifySpace(info);
    if (spaceGeneration(spaceId) != generation) {
        return spaceInfo(spaceId, true, log); // sent before this process deleted or created the Space: not kept
    }
    _spaces.set(spaceId, CachedSpace{.info = info, .readAt = now, .generation = generation, .log = verified});
    if (log != nullptr) {
        *log = verified;
    }
    return info;
}

// -- the Space's signed history --------------------------------------------------------------------------

// What the Bridge serves about a Space is not taken from the Bridge: it is what the Space's signed statements add
// up to, each checked by `SpaceLog::apply` and its signer by the UserVerifier.

std::vector<keytree::SpaceStatement> GroupApiImpl::spaceStatements(
    const std::string& spaceId,
    std::int64_t fromSeq,
    std::int64_t upToSeq
) {
    // As many as the head calls for and no more: how long this runs is not the Bridge's to decide.
    std::vector<keytree::SpaceStatement> statements;
    while (fromSeq + static_cast<std::int64_t>(statements.size()) < upToSeq) {
        group::server::SpaceGetStatementsModel model;
        model.id = spaceId;
        model.fromSeq = fromSeq + static_cast<std::int64_t>(statements.size());
        model.limit = std::min<std::int64_t>(100, upToSeq - model.fromSeq);
        const auto page = _serverApi.spaceGetStatements(model).statements;
        if (page.empty() || static_cast<std::int64_t>(page.size()) > model.limit) {
            throw GroupDataIntegrityException("Space " + spaceId + ": its statements do not reach the state served");
        }
        for (const auto& wire : page) {
            statements.push_back(keytree::SpaceLog::fromWire(wire));
        }
    }
    return statements;
}

// The device's memory of each Space: the whole state it last verified, so a new session verifies only the
// statements since. Blob version 4 (no roles: statements v3); a blob of an earlier version opens as nothing: first
// contact again.

// ponytail: one blob for every Space, rewritten whole on each save. Thousands of Spaces with long histories make
// each save megabytes; a slot per Space if that bites.
static constexpr std::uint8_t SPACE_PINS_VERSION = 4;

std::map<std::string, keytree::SpaceLogState> GroupApiImpl::storedSpacePins() {
    if (!_pinStore) {
        return {};
    }
    const std::string slot = _connection.getImpl()->localStateSlot("space-pins", _userPrivKey.getPublicKey());
    const core::LocalSeal seal(_userPrivKey, "privmx/space/pins", SPACE_PINS_VERSION, slot);
    try {
        const std::string blob = _pinStore->load(slot).stdString();
        const auto body = blob.empty() ? std::nullopt : seal.open(blob);
        if (body.has_value()) {
            if (auto states = keytree::SpaceLog::decodeStates(body.value()); states.has_value()) {
                return std::move(states.value());
            }
            LOG_WARN("[space pins] the stored pins do not decode")
        }
    } catch (const std::exception& e) { LOG_WARN("[space pins] the stored pins do not load: ", e.what()) }
    return {};
}

void GroupApiImpl::storeSpacePin(const keytree::SpaceLogState& state) {
    if (!_pinStore) {
        return;
    }
    const std::string slot = _connection.getImpl()->localStateSlot("space-pins", _userPrivKey.getPublicKey());
    const core::LocalSeal seal(_userPrivKey, "privmx/space/pins", SPACE_PINS_VERSION, slot);
    const bool saved = seal.update(*_pinStore, [&](const std::optional<std::string>& body) {
        // Every Space this process verified is merged into every save, so a save that failed earlier is made up by
        // the next one. The states loaded at first use are not: the store may have moved on since.
        std::map<std::string, keytree::SpaceLogState> states;
        if (body.has_value()) {
            states = keytree::SpaceLog::decodeStates(body.value()).value_or(states);
        }
        const auto keep = [&](const keytree::SpaceLogState& next) {
            const auto found = states.find(next.spaceId);
            if (found == states.end() || next.seq >= found->second.seq) {
                states[next.spaceId] = next;
            }
        };
        std::lock_guard lock(_spaceLogsMutex);
        if (!body.has_value()) {
            for (const auto& [id, pinned] : _spacePins) {
                keep(pinned);
            }
        }
        for (const auto& [id, log] : _spaceLogs) {
            keep(log);
        }
        keep(state);
        return keytree::SpaceLog::encodeStates(states);
    });
    if (!saved) {
        LOG_WARN("[space pins] the store kept changing under the save of Space ", state.spaceId, "; not saved")
    }
}

// An answer behind the history this process holds now, but not behind what it held when the request was sent: a read
// in flight while this process changed the Space itself. No rollback, and nothing to keep or write under: asked again.
bool GroupApiImpl::spaceOvertaken(const group::server::SpaceInfo& space, std::uint64_t seqWhenSent) {
    const auto now = spaceLogOf(space.id);
    const auto served = static_cast<std::uint64_t>(std::max<std::int64_t>(space.seq, 0));
    return now.has_value() && served < now->seq && served >= seqWhenSent;
}

std::optional<keytree::SpaceLogState> GroupApiImpl::spaceLogOf(const std::string& spaceId) {
    std::lock_guard lock(_spaceLogsMutex);
    const auto found = _spaceLogs.find(spaceId);
    return found == _spaceLogs.end() ? std::nullopt : std::optional<keytree::SpaceLogState>(found->second);
}

// Only forward, under one lock: two reads racing must not leave the earlier state as the mark.
void GroupApiImpl::rememberSpaceLog(const keytree::SpaceLogState& state) {
    {
        std::lock_guard lock(_spaceLogsMutex);
        const auto found = _spaceLogs.find(state.spaceId);
        if (found != _spaceLogs.end() && found->second.seq >= state.seq) {
            return;
        }
        _spaceLogs[state.spaceId] = state;
    }
    // The Bridge has taken the change, or the read is done: a store that fails is logged, never the caller's error.
    // The next save carries this Space again.
    try {
        storeSpacePin(state);
    } catch (const std::exception& e) { LOG_WARN("[space pins] save dropped: ", e.what()) } catch (...) {
        LOG_WARN("[space pins] save dropped")
    }
}

keytree::SpaceLogState GroupApiImpl::verifySpace(group::server::SpaceInfo& space) {
    // The id goes into the pin store's line format and into every cache key. A Space's id is a hash in hex: anything
    // else the Bridge serves (a space, a line break) is refused here, before it reaches either.
    if (space.id.empty() ||
        !std::all_of(space.id.begin(), space.id.end(), [](unsigned char c) { return std::isalnum(c) != 0; })) {
        throw GroupDataIntegrityException("a Space id is letters and digits only");
    }
    const auto fork = [&](const std::string& what) {
        return GroupHistoryForkException("Space " + space.id + ": " + what);
    };
    std::optional<keytree::SpaceLogState> state = spaceLogOf(space.id);
    std::optional<std::uint64_t> deviceSeq; // where the state taken from the device's store stops
    if (!state.has_value()) {
        // The state this device verified before, if any: the replay goes on from it, and its digest is what the next
        // statement must follow (`SpaceLog::apply`).
        {
            std::lock_guard lock(_spaceLogsMutex);
            if (!_spacePinsLoaded) {
                _spacePins = storedSpacePins();
                _spacePinsLoaded = true;
            }
            if (const auto pin = _spacePins.find(space.id); pin != _spacePins.end()) {
                state = pin->second;
                deviceSeq = state->seq;
            }
        }
        if (state.has_value() && static_cast<std::uint64_t>(space.seq) < state->seq) {
            throw fork("served behind the history this device has verified");
        }
        // Served at the very statement this device stopped at: no later one shows the chain, so that one is read.
        if (state.has_value() && static_cast<std::uint64_t>(space.seq) == state->seq) {
            const auto at = spaceStatements(space.id, space.seq - 1, space.seq);
            if (at.size() != 1 || keytree::SpaceLog::digest(at.front()) != state->digest) {
                throw fork("another statement where this device verified one");
            }
        }
    } else if (static_cast<std::uint64_t>(space.seq) < state->seq) {
        throw fork("served behind the history this process has verified");
    }
    if (state.has_value() && state->contextId != space.contextId) {
        throw GroupDataIntegrityException("Space " + space.id + ": served in another Context than it was verified in");
    }
    if (!state.has_value() || state->seq < static_cast<std::uint64_t>(space.seq)) {
        std::vector<core::UserWithPubKey> signers;
        std::vector<GroupKeyRefresh> refreshes;
        for (const keytree::SpaceStatement& statement :
             spaceStatements(space.id, state.has_value() ? static_cast<std::int64_t>(state->seq) : 0, space.seq)) {
            if (statement.spaceId != space.id || statement.contextId != space.contextId) {
                throw GroupDataIntegrityException("space statement: of another Space");
            }
            if (deviceSeq.has_value() &&
                statement.seq == deviceSeq.value() + 1 &&
                statement.prevDigest != state->digest) {
                throw fork("another statement where this device verified one");
            }
            state = keytree::SpaceLog::apply(state, statement);
            signers.push_back(core::UserWithPubKey{.userId = statement.signer, .pubKey = statement.signerPubKey});
            for (const keytree::SpaceLogGroup& group : statement.refreshedGroups) {
                refreshes.push_back(
                    GroupKeyRefresh{
                        .seq = statement.seq,
                        .groupId = group.groupId,
                        .groupKeyVersion = group.groupKeyVersion,
                        .groupPubKey = group.groupPubKey,
                    }
                );
            }
        }
        // The statements name their signers' keys; whether those users hold them is the application's to say. Asked
        // once for the replay.
        try {
            assertUserKeysVerified(space.contextId, core::EndpointUtils::uniqueListUserWithPubKey(signers, {}));
        } catch (const core::Exception& e) { throw GroupUnauthorizedSignerException("space statement signer", e); }
        requireGroupKeyRefreshesHold(space.contextId, refreshes);
    }
    if (!state.has_value() || state->seq != static_cast<std::uint64_t>(space.seq)) {
        throw GroupDataIntegrityException("Space " + space.id + ": its statements do not reach the state served");
    }
    rememberSpaceLog(state.value());

    // From here on the Space is what its statements say. The Bridge's own recipients and creator are replaced, not
    // compared: a caller of this never sees a recipient or a creator that nobody signed. Each recipient's role is the
    // Bridge's word (roles are not signed); a signed recipient it gives none is refused.
    const std::map<std::string, std::string> roles = servedRoles(space);
    const auto roleOf = [&](const std::string& key) {
        const auto found = roles.find(key);
        if (found == roles.end() || (found->second != "user" && found->second != "manager")) {
            throw GroupDataIntegrityException("Space " + space.id + ": a recipient the Bridge serves no role for");
        }
        return found->second;
    };
    space.creator = state->creator;
    space.keyVersion = static_cast<std::int64_t>(state->keyVersion);
    space.groups.clear();
    for (const keytree::SpaceLogGroup& group : state->groups) {
        group::server::SpaceGroup entry;
        entry.groupId = group.groupId;
        entry.role = roleOf(recipientKey(true, group.groupId));
        entry.groupKeyVersion = static_cast<std::int64_t>(group.groupKeyVersion);
        entry.groupPubKey = group.groupPubKey;
        space.groups.push_back(std::move(entry));
    }
    space.users.clear();
    for (const keytree::SpaceLogUser& user : state->users) {
        group::server::SpaceUser entry;
        entry.userId = user.userId;
        entry.pubKey = user.pubKey;
        entry.role = roleOf(recipientKey(false, user.userId));
        space.users.push_back(std::move(entry));
    }
    return state.value();
}

// SECURITY: a group's pinned key in a Space's log is what "signed via that group" is checked against from then on,
// so a refresh of it is held to the group's own verified history. One nothing here can verify is taken as signed.
void GroupApiImpl::requireGroupKeyRefreshesHold(
    const std::string& contextId,
    const std::vector<GroupKeyRefresh>& refreshes
) {
    if (refreshes.empty()) {
        return;
    }
    std::vector<std::string> groupIds;
    for (const GroupKeyRefresh& refresh : refreshes) {
        if (std::find(groupIds.begin(), groupIds.end(), refresh.groupId) == groupIds.end()) {
            groupIds.push_back(refresh.groupId);
        }
    }
    // Verified and pinned here, chain caught up included; a group refused for a fork or a pin it is behind gets no
    // key, and every refresh of it is then refused.
    const auto epochs = fetchGroupEpochs(contextId, groupIds);
    // Each group's grant key per past epoch, off its verified chain (`epochOpeners`). A chain that fails to read
    // throws: a failed read is never "nothing to verify", which would take the refresh as signed.
    std::map<std::string, std::map<std::uint64_t, std::string>> chainKeys;
    const auto chainKeyAt = [&](const std::string& groupId, std::uint64_t epoch) -> std::optional<std::string> {
        auto chain = chainKeys.find(groupId);
        if (chain == chainKeys.end()) {
            std::map<std::uint64_t, std::string> keys;
            for (const auto& [at, opener] : _treeVerifier.epochOpeners(
                     groupId, contextId, VerifiedGroup::treeEnvironment(_serverApi, _connection, groupId)
                 )) {
                keys[at] = opener.groupPubKey;
            }
            chain = chainKeys.emplace(groupId, std::move(keys)).first;
        }
        const auto key = chain->second.find(epoch);
        return key == chain->second.end() ? std::nullopt : std::optional<std::string>(key->second);
    };
    // Whether the group shows this caller nothing: the Bridge says outright that it may not see it (a members-only
    // group it is not in) or that there is none. Any other failure is thrown, for the same reason as above.
    const auto hiddenFromCaller = [&](const std::string& groupId) {
        try {
            _reader.readPublicKey(groupId);
        } catch (const core::Exception& e) {
            if (e.getCode() == privmx::endpoint::server::GroupDoesNotExistException().getCode() ||
                e.getCode() == privmx::endpoint::server::AccessDeniedException().getCode()) {
                return true;
            }
            throw;
        }
        return false;
    };
    for (const GroupKeyRefresh& refresh : refreshes) {
        // The epoch the caller's own view of the group gives that key: only a member has one.
        std::optional<std::int64_t> memberEpoch;
        try {
            core::Validator::validateId(refresh.groupId, "field:space.groups.groupId ");
            std::int64_t epoch = 0;
            _keys.grantKeyForPubKey(refresh.groupId, refresh.groupPubKey, &epoch);
            memberEpoch = epoch;
        } catch (const GroupHistoryForkException&) {
            throw; // a history that does not hold is the answer, never "not a key of it"
        } catch (const GroupDataIntegrityException&) { throw; } catch (const std::exception&) {
        } // not a group of the caller's, or not a key of it
        const auto epoch = epochs.find(refresh.groupId);
        const std::optional<core::GroupEpochInfo> current = epoch == epochs.end() ?
            std::nullopt :
            std::optional<core::GroupEpochInfo>(epoch->second);
        const bool member = memberEpoch.has_value() && memberEpoch.value() > 0;
        // No verified epoch of a group the caller can see: its history did not verify, so the key cannot be checked
        // although it should be. Only a group that shows the caller nothing at all is "cannot verify".
        if (!member && !current.has_value() && !hiddenFromCaller(refresh.groupId)) {
            throw GroupUnauthorizedSignerException(
                "space statement " +
                std::to_string(refresh.seq) +
                ": group " +
                refresh.groupId +
                " is visible to this caller but its key could not be verified"
            );
        }
        // A past epoch, below the group's verified current one, with no key of the caller's own to compare.
        const bool past = !(memberEpoch.has_value() && memberEpoch.value() > 0) &&
            current.has_value() &&
            refresh.groupKeyVersion < static_cast<std::uint64_t>(current->keyVersion);
        if (const auto why = refusedRefresh(
                refresh, memberEpoch, current,
                past ? chainKeyAt(refresh.groupId, refresh.groupKeyVersion) : std::nullopt
            )) {
            throw GroupUnauthorizedSignerException(
                "space statement " + std::to_string(refresh.seq) + ": group " + refresh.groupId + " " + why.value()
            );
        }
    }
}

std::optional<std::string> GroupApiImpl::refusedRefresh(
    const GroupKeyRefresh& refresh,
    std::optional<std::int64_t> memberEpoch,
    const std::optional<core::GroupEpochInfo>& current,
    const std::optional<std::string>& chainKey
) {
    if (memberEpoch.has_value() && memberEpoch.value() > 0) {
        return memberEpoch.value() == static_cast<std::int64_t>(refresh.groupKeyVersion) ?
            std::nullopt :
            std::optional<std::string>("had that key at another epoch");
    }
    const auto canonical = [](const std::string& key) {
        try {
            return privmx::crypto::PublicKey::fromBase58DER(key).toBase58DER();
        } catch (...) { return std::string(); }
    };
    if (current.has_value() && refresh.groupKeyVersion == static_cast<std::uint64_t>(current->keyVersion)) {
        return canonical(current->groupPubKey) == canonical(refresh.groupPubKey) &&
                !canonical(refresh.groupPubKey).empty() ?
            std::nullopt :
            std::optional<std::string>("has another key at that epoch");
    }
    if (current.has_value() && refresh.groupKeyVersion > static_cast<std::uint64_t>(current->keyVersion)) {
        return "is not at that epoch yet";
    }
    // A past epoch: the key the group's verified chain opened it with. Never "any key below the current epoch": a
    // removed member could then sign in a key of their own for an epoch the group has left.
    if (current.has_value() && chainKey.has_value()) {
        return canonical(chainKey.value()) == canonical(refresh.groupPubKey) &&
                !canonical(refresh.groupPubKey).empty() ?
            std::nullopt :
            std::optional<std::string>("had another key at that epoch");
    }
    // Nothing to hold it to: taken from whichever recipient signed it. Owner decision 2026-11-27, a known gap: a
    // lying Bridge and a member can give a reader who cannot see the group a made-up key (about CVSS 4.2).
    return std::nullopt;
}

std::set<std::string> GroupApiImpl::spaceManagers(const group::server::SpaceInfo& space) {
    std::set<std::string> managers;
    for (const auto& [key, role] : servedRoles(space)) {
        if (role == "manager") {
            managers.insert(key);
        }
    }
    return managers;
}

// A statement by the caller, in whichever standing they have: as a recipient themselves, or through a recipient
// group they are in. A manager's standing first, when the caller has one (by the Bridge's roles). Whether the role
// allows the change is the Bridge's to check.
keytree::SpaceStatement GroupApiImpl::signSpaceStatement(
    keytree::SpaceStatement statement,
    const std::optional<keytree::SpaceLogState>& prior,
    const std::set<std::string>& managers
) {
    statement.seq = prior.has_value() ? prior->seq + 1 : 1;
    statement.prevDigest = prior.has_value() ? prior->digest : std::string();
    statement.date = static_cast<std::uint64_t>(privmx::utils::Utils::getNowTimestamp());
    statement.signer = _connection.getImpl()->getMyUserId(statement.contextId);
    const std::string ownPubKey = _userPrivKey.getPublicKey().toBase58DER();
    const auto& users = prior.has_value() ? prior->users : statement.addedUsers;
    const auto& groups = prior.has_value() ? prior->groups : statement.addedGroups;
    for (const bool asManager : {true, false}) {
        for (const keytree::SpaceLogUser& user : users) {
            if (user.userId == statement.signer &&
                user.pubKey == ownPubKey &&
                (managers.count(recipientKey(false, user.userId)) != 0) == asManager) {
                statement.via.clear();
                keytree::SpaceLog::sign(statement, _userPrivKey, std::nullopt);
                return statement;
            }
        }
        for (const keytree::SpaceLogGroup& group : groups) {
            if ((managers.count(recipientKey(true, group.groupId)) != 0) != asManager) {
                continue;
            }
            std::optional<privmx::crypto::PrivateKey> groupKey;
            try {
                core::Validator::validateId(group.groupId, "field:space.groups.groupId ");
                groupKey = _keys.grantKeyForPubKey(group.groupId, group.groupPubKey);
            } catch (const core::Exception&) {
                continue; // not a group of the caller's
            }
            statement.via = group.groupId;
            keytree::SpaceLog::sign(statement, _userPrivKey, groupKey);
            return statement;
        }
    }
    throw GroupUnauthorizedSignerException("the caller is no recipient of the Space");
}

core::PagingList<SpaceLogEntry> GroupApiImpl::getSpaceLog(
    const std::string& spaceId,
    const core::PagingQuery& pagingQuery
) {
    if (pagingQuery.skip < 0 ||
        pagingQuery.limit < 1 ||
        (pagingQuery.sortOrder != "asc" && pagingQuery.sortOrder != "desc")) {
        throw core::InvalidParamsException("skip >= 0, limit >= 1 and sortOrder \"asc\" or \"desc\" are required");
    }
    // The latest state first, verified: the history below is replayed up to exactly that statement.
    keytree::SpaceLogState verified;
    const group::server::SpaceInfo current = spaceInfo(spaceId, true, &verified);
    const std::uint64_t head = static_cast<std::uint64_t>(current.seq);
    // A role is not in the history (the Bridge's, not signed): a refreshed group's is the one it has now, if any.
    const auto roleNow = [&](const std::string& groupId) {
        for (const group::server::SpaceGroup& group : current.groups) {
            if (group.groupId == groupId) {
                return group.role;
            }
        }
        return std::string();
    };
    std::vector<SpaceLogEntry> entries;
    std::optional<keytree::SpaceLogState> state;
    for (const keytree::SpaceStatement& statement : spaceStatements(spaceId, 0, static_cast<std::int64_t>(head))) {
        const keytree::SpaceLogState next = keytree::SpaceLog::apply(state, statement);
        SpaceLogEntry entry{
            .seq = static_cast<int64_t>(statement.seq),
            .kind = keytree::SpaceLog::opName(statement.op),
            .author = statement.signer,
            .authorPubKey = statement.signerPubKey,
            .via = statement.via.empty() ? "user" : statement.via,
            .date = static_cast<int64_t>(statement.date),
            .keyVersion = static_cast<int64_t>(statement.keyVersion),
            .addedGroups = {},
            .addedUsers = {},
            .removedGroups = {},
            .removedUsers = {},
            .refreshedGroups = {},
        };
        for (const auto& group : statement.addedGroups) {
            entry.addedGroups.push_back(group.groupId);
        }
        for (const auto& user : statement.addedUsers) {
            entry.addedUsers.push_back(user.userId);
        }
        entry.removedGroups = statement.removedGroups;
        entry.removedUsers = statement.removedUsers;
        for (const auto& group : statement.refreshedGroups) {
            entry.refreshedGroups.push_back(
                SpaceGroupRecipient{
                    .groupId = group.groupId,
                    .role = roleNow(group.groupId),
                    .keyVersion = static_cast<int64_t>(group.groupKeyVersion),
                }
            );
        }
        entries.push_back(std::move(entry));
        state = next;
    }
    if (!state.has_value() || state->seq != verified.seq || state->digest != verified.digest) {
        throw GroupHistoryForkException("Space " + spaceId + ": its history changed while it was read");
    }
    if (pagingQuery.sortOrder == "desc") {
        std::reverse(entries.begin(), entries.end());
    }
    core::PagingList<SpaceLogEntry> result{.totalAvailable = static_cast<int64_t>(entries.size()), .readItems = {}};
    for (std::size_t i = static_cast<std::size_t>(pagingQuery.skip);
         i < entries.size() && result.readItems.size() < static_cast<std::size_t>(pagingQuery.limit); ++i) {
        result.readItems.push_back(entries[i]);
    }
    return result;
}

void GroupApiImpl::forgetSpace(const std::string& spaceId) {
    _spaces.erase(spaceId);
}

std::uint64_t GroupApiImpl::spaceGeneration(const std::string& spaceId) {
    std::lock_guard lock(_spaceLogsMutex);
    const auto generation = _spaceGenerations.find(spaceId);
    return generation == _spaceGenerations.end() ? 0 : generation->second;
}

// A new generation: an answer to a request sent before the delete is not kept. The verified history stays:
// the Bridge never serves another Space under this id, so anything served under it is held to that history.
void GroupApiImpl::dropSpace(const std::string& spaceId) {
    {
        std::lock_guard lock(_spaceLogsMutex);
        ++_spaceGenerations[spaceId];
    }
    forgetSpace(spaceId);
    std::vector<std::string> keys;
    _spaceKeys.forAll([&](const std::string& key, const SpaceKeyUse&) {
        if (key.rfind(spaceId + ":", 0) == 0) {
            keys.push_back(key);
        }
    });
    for (const std::string& key : keys) {
        _spaceKeys.erase(key);
    }
}

// The key of a version: the one the statement that made it committed to, or the Bridge has served another.
static bool spaceKeyCommitted(
    const std::optional<keytree::SpaceLogState>& log,
    const std::string& spaceId,
    std::int64_t keyVersion,
    const std::string& key
) {
    const auto commit = log.has_value() ? log->keyCommits.find(static_cast<std::uint64_t>(keyVersion)) :
                                          std::map<std::uint64_t, std::string>::const_iterator{};
    return log.has_value() &&
        commit != log->keyCommits.end() &&
        commit->second == keytree::SpaceLog::keyCommit(spaceId, static_cast<std::uint64_t>(keyVersion), key);
}

GroupApiImpl::SpaceKeyUse GroupApiImpl::spaceKeyAt(const group::server::SpaceInfo& space, std::int64_t keyVersion) {
    if (keyVersion < 1 || keyVersion > space.keyVersion) {
        throw EnvelopeNotARecipientException("no key of the Space at version " + std::to_string(keyVersion));
    }
    if (space.keyVersion > static_cast<std::int64_t>(UINT32_MAX)) {
        throw GroupDataIntegrityException("Space " + space.id + ": a key version past the ladder's range");
    }
    // A delete moves the generation: nothing opened before it is used after (`dropSpace`).
    const std::string prefix = space.id + ":" + std::to_string(spaceGeneration(space.id)) + ":";
    const std::string cacheKey = prefix + std::to_string(keyVersion);
    if (keyVersion < space.keyVersion) {
        if (const auto cached = _spaceKeys.get(cacheKey); cached.has_value()) {
            return cached.value(); // an earlier version, opened once already
        }
        // Down the ladder from the current key, starting from the deepest version already held on the canonical
        // path. A rung is a symmetric seal, unsigned, so each key it gives is held to the version's keyCommit.
        const auto path = keytree::LadderMath::canonicalDescent(
            static_cast<std::uint32_t>(space.keyVersion), static_cast<std::uint32_t>(keyVersion), 1
        );
        std::uint32_t from = static_cast<std::uint32_t>(space.keyVersion);
        std::string key;
        for (std::size_t i = path.size(); i-- > 0 && key.empty();) {
            if (const auto cached = _spaceKeys.get(prefix + std::to_string(path[i].target)); cached.has_value()) {
                from = path[i].target;
                key = cached->key;
            }
        }
        if (key.empty()) {
            key = spaceKeyAt(space, space.keyVersion).key;
        }
        struct Rung {
            keytree::RungSpan span;
            std::string data; // base64, as served
        };
        const std::uint32_t goal = static_cast<std::uint32_t>(keyVersion);
        // What `spaceGetKeyArchive` served: each version's rungs (a version fetched is one key here, even with none),
        // and the caller's own wraps of earlier versions that still have them.
        std::map<std::uint32_t, std::vector<Rung>> served;
        std::vector<group::server::SpaceKeyEntry> ownWraps;
        const auto fetch = [&](std::uint32_t low, std::uint32_t high) {
            while (low <= high) {
                group::server::SpaceGetKeyArchiveModel model;
                model.id = space.id;
                model.fromKeyVersion = low;
                model.toKeyVersion = high;
                const auto page = _serverApi.spaceGetKeyArchive(model);
                const std::uint32_t pageEnd = page.nextKeyVersion.has_value() &&
                        page.nextKeyVersion.value() > low &&
                        page.nextKeyVersion.value() <= static_cast<std::int64_t>(high) ?
                    static_cast<std::uint32_t>(page.nextKeyVersion.value() - 1) :
                    high;
                for (std::uint32_t version = low; version <= pageEnd; ++version) {
                    served[version].clear();
                }
                for (const group::server::SpaceRung& rung : page.rungs) {
                    if (rung.targetKeyVersion > 0 &&
                        rung.targetKeyVersion < rung.atKeyVersion &&
                        rung.atKeyVersion >= low &&
                        rung.atKeyVersion <= pageEnd) {
                        served[static_cast<std::uint32_t>(rung.atKeyVersion)].push_back(
                            Rung{
                                .span =
                                    {static_cast<std::uint32_t>(rung.atKeyVersion),
                                     static_cast<std::uint32_t>(rung.targetKeyVersion)},
                                .data = rung.data,
                            }
                        );
                    }
                }
                ownWraps.insert(ownWraps.end(), page.keys.begin(), page.keys.end());
                if (pageEnd >= high) {
                    break;
                }
                low = pageEnd + 1;
            }
        };
        const auto log = spaceLogOf(space.id);
        const auto descend = [&](std::uint32_t start, const std::string& startKey) {
            return keytree::LadderMath::walkDown(
                start, goal, startKey, UINT32_MAX,
                [&](std::uint32_t at) -> const std::vector<Rung>& {
                    // Only this version's rungs: a descent of n versions asks about 2*log2(n) times, never the range.
                    if (served.count(at) == 0) {
                        fetch(at, at);
                    }
                    return served[at];
                },
                [&](const Rung& rung, const std::string& atKey) -> std::optional<std::string> {
                    try {
                        return keytree::SpaceLog::openRung(
                            space.id, rung.span.at, rung.span.target, atKey, privmx::utils::Base64::toString(rung.data)
                        );
                    } catch (...) { return std::nullopt; }
                },
                [&](std::uint32_t target, const std::string& targetKey) {
                    return spaceKeyCommitted(log, space.id, target, targetKey);
                },
                [&](const Rung& rung, bool opened) {
                    LOG_WARN(
                        "[spaceKeyAt] space ", space.id, " rung ", rung.span.at, "->", rung.span.target,
                        opened ? " opened to a key its version did not commit to" : " did not open"
                    )
                },
                [&](const Rung& rung, const std::string& targetKey) {
                    _spaceKeys.set(
                        prefix + std::to_string(rung.span.target), SpaceKeyUse{.key = targetKey, .via = {}, .wrap = {}}
                    );
                }
            );
        };
        const auto walk = descend(from, key);
        if (walk.end == keytree::LadderWalkEnd::Reached) {
            return SpaceKeyUse{.key = walk.key, .via = {}, .wrap = {}};
        }
        // A rung that does not lead on: any recipient may rotate, and the Bridge cannot check a symmetric rung. The
        // caller's own wrap of `keyVersion`, or of a version on the way, is the way round.
        fetch(goal, walk.reached - 1);
        for (std::uint32_t version = goal; version < walk.reached; ++version) {
            const auto atVersion = [&](const group::server::SpaceKeyEntry& entry) {
                return entry.keyVersion == version;
            };
            if (std::none_of(ownWraps.begin(), ownWraps.end(), atVersion)) {
                continue;
            }
            std::optional<SpaceKeyUse> use;
            try {
                use = unwrapOwnSpaceKey(space, version, ownWraps);
            } catch (const std::exception&) {
                continue; // logged; perhaps another version's opens
            }
            _spaceKeys.set(prefix + std::to_string(version), use.value());
            if (version == goal) {
                return use.value();
            }
            if (const auto again = descend(version, use->key); again.end == keytree::LadderWalkEnd::Reached) {
                return SpaceKeyUse{.key = again.key, .via = {}, .wrap = {}};
            }
        }
        throw GroupDataIntegrityException(
            "Space " +
            space.id +
            ": the key ladder does not lead from version " +
            std::to_string(walk.reached) +
            " to " +
            std::to_string(keyVersion) +
            ", and the caller has no wrap of a version on the way"
        );
    }
    if (const auto cached = _spaceKeys.get(cacheKey); cached.has_value() &&
        std::any_of(space.keys.begin(), space.keys.end(), [&](const group::server::SpaceKeyEntry& entry) {
                                                          return entry.keyVersion == keyVersion &&
                                                              entry.data == cached->wrap;
                                                      })) {
        return cached.value(); // still the entry the read serves
    }
    const SpaceKeyUse use = unwrapOwnSpaceKey(space, keyVersion, space.keys);
    _spaceKeys.set(cacheKey, use);
    return use;
}

GroupApiImpl::SpaceKeyUse GroupApiImpl::unwrapOwnSpaceKey(
    const group::server::SpaceInfo& space,
    std::int64_t keyVersion,
    const std::vector<group::server::SpaceKeyEntry>& entries
) {
    const std::string ownUserId = _connection.getImpl()->getMyUserId(space.contextId);
    const std::string ownPubKey = _userPrivKey.getPublicKey().toBase58DER();
    std::exception_ptr lastFailure;
    // The caller's own entry first (no request), then the entries of the groups it is in.
    for (const bool wantGroup : {false, true}) {
        for (const group::server::SpaceKeyEntry& entry : entries) {
            const bool isGroup = entry.recipient.groupId.has_value();
            if (entry.keyVersion != keyVersion || isGroup != wantGroup) {
                continue;
            }
            if (!isGroup && entry.recipient.userId.value_or("") != ownUserId) {
                continue;
            }
            try {
                const GroupEnvelopeEncryptor::SpaceKeyWrap wrap{
                    .data = privmx::utils::Base64::toString(entry.data),
                    .signature = privmx::utils::Base64::toString(entry.signature),
                };
                const GroupEnvelopeEncryptor::SpaceKeySlot slot{
                    .spaceId = space.id,
                    .keyVersion = keyVersion,
                    .isGroup = isGroup,
                    .recipientId = isGroup ? entry.recipient.groupId.value() : ownUserId,
                    .groupKeyVersion = entry.recipient.groupKeyVersion.value_or(0),
                };
                const auto header = GroupEnvelopeEncryptor::peekSpaceKeyWrap(wrap.data);
                if (isGroup) {
                    core::Validator::validateId(slot.recipientId, "field:space.keys.groupId ");
                } else if (privmx::crypto::PublicKey::fromBase58DER(header.recipientPubKey).toBase58DER() !=
                           ownPubKey) {
                    continue; // wrapped to a key the caller had before, or never had
                }
                const std::string key = _envelopeEncryptor.unwrapSpaceKey(
                    wrap, slot,
                    isGroup ? _keys.grantKeyForPubKey(slot.recipientId, header.recipientPubKey) : _userPrivKey
                );
                // The wrap is signed by whoever made this version of the key. That has to be a user of the Context
                // the application knows, or the Bridge could have made the key itself.
                assertUserKeysVerified(
                    space.contextId,
                    {core::UserWithPubKey{.userId = header.signerUserId, .pubKey = header.signerPubKey}}
                );
                // The key itself: the one the statement that made this version committed to, or the Bridge has
                // stored a wrap of another.
                if (!spaceKeyCommitted(spaceLogOf(space.id), space.id, keyVersion, key)) {
                    throw GroupDataIntegrityException("not the key the Space's statements name for this version");
                }
                return SpaceKeyUse{.key = key, .via = isGroup ? slot.recipientId : std::string(), .wrap = entry.data};
            } catch (const std::exception& e) {
                LOG_WARN(
                    "[spaceKeyAt] space ", space.id, " version ", keyVersion, ": an entry did not open: ", e.what()
                )
                lastFailure = std::current_exception();
            }
        }
    }
    if (lastFailure) {
        std::rethrow_exception(lastFailure);
    }
    throw EnvelopeNotARecipientException("no entry of the Space's key, version " + std::to_string(keyVersion));
}

std::pair<std::vector<group::server::SpaceRung>, bool> GroupApiImpl::spaceLadderRepairs(
    const group::server::SpaceInfo& space,
    std::size_t room
) {
    // ponytail: every version since the last prune is checked, so after a very long run of member-only rotations
    // one manager rotation pages the whole unpruned range once; a prune resets it.
    static constexpr std::size_t MAX_RUNGS_PER_SPAN = 4; // the Bridge refuses a fifth
    const std::int64_t high = space.keyVersion;          // the new version's own rungs are written with it
    const std::int64_t low = std::clamp<std::int64_t>(space.keysPrunedBelow.value_or(0), 0, high) + 1;
    // Every rung served for the versions in range, by span: one that opens to the committed key is enough. The
    // check is optional: if the archive cannot be read, the rotation goes ahead with no repairs and no prune.
    std::map<std::pair<std::int64_t, std::int64_t>, std::vector<std::string>> served;
    try {
        for (std::int64_t from = low; from <= high;) {
            group::server::SpaceGetKeyArchiveModel model;
            model.id = space.id;
            model.fromKeyVersion = from;
            model.toKeyVersion = high;
            const auto page = _serverApi.spaceGetKeyArchive(model);
            for (const group::server::SpaceRung& rung : page.rungs) {
                served[{rung.atKeyVersion, rung.targetKeyVersion}].push_back(rung.data);
            }
            if (!page.nextKeyVersion.has_value() || page.nextKeyVersion.value() <= from) {
                break;
            }
            from = page.nextKeyVersion.value();
        }
    } catch (const std::exception& e) {
        LOG_WARN("[space ladder] space ", space.id, ": the archive did not read, nothing pruned: ", e.what())
        return {{}, false};
    }
    const auto log = spaceLogOf(space.id);
    const std::string prefix = space.id + ":" + std::to_string(spaceGeneration(space.id)) + ":";
    // The key a candidate rung of (at -> target) gives, if it is the committed one.
    const auto opened = [&](std::int64_t at, std::int64_t target,
                            const std::string& atKey) -> std::optional<std::string> {
        for (const std::string& data : served[{at, target}]) {
            try {
                std::string key = keytree::SpaceLog::openRung(
                    space.id, static_cast<std::uint64_t>(at), static_cast<std::uint64_t>(target), atKey,
                    privmx::utils::Base64::toString(data)
                );
                if (spaceKeyCommitted(log, space.id, target, key)) {
                    return key;
                }
            } catch (...) {}
        }
        return std::nullopt;
    };
    // The keys top-down off the unit rungs already fetched, each verified and kept for later reads; spaceKeyAt (more
    // requests: descent, own wraps) only where none opens, and for a skip target below the range.
    std::map<std::int64_t, std::optional<std::string>> keys; // nullopt: out of reach, tried once
    const auto keyAt = [&](std::int64_t version) -> std::optional<std::string> {
        if (const auto known = keys.find(version); known != keys.end()) {
            return known->second;
        }
        try {
            return keys[version] = spaceKeyAt(space, version).key;
        } catch (const std::exception& e) {
            LOG_WARN("[space ladder] space ", space.id, " version ", version, " is out of reach: ", e.what())
            return keys[version] = std::nullopt;
        }
    };
    if (!keyAt(high).has_value()) {
        return {{}, false};
    }
    for (std::int64_t version = high - 1; version >= std::max<std::int64_t>(low - 1, 1); --version) {
        const auto above = keys.find(version + 1);
        if (above == keys.end() || !above->second.has_value()) {
            keyAt(version);
            continue;
        }
        if (const auto key = opened(version + 1, version, above->second.value()); key.has_value()) {
            keys[version] = key.value();
            _spaceKeys.set(prefix + std::to_string(version), SpaceKeyUse{.key = key.value(), .via = {}, .wrap = {}});
        } else {
            keyAt(version);
        }
    }

    bool prune = true;
    std::vector<group::server::SpaceRung> repairs;
    for (std::int64_t at = std::max<std::int64_t>(low, 2); at <= high; ++at) {
        const auto atKey = keyAt(at);
        if (!atKey.has_value()) {
            prune = false;
            continue;
        }
        for (const keytree::RungSpan& span : keytree::LadderMath::rungSpansFor(static_cast<std::uint32_t>(at), 1)) {
            if (opened(span.at, span.target, atKey.value()).has_value()) {
                continue;
            }
            const auto targetKey = keyAt(span.target);
            // Not repaired: a key out of reach, a span already full (the Bridge would refuse the whole request), or no
            // room left in this request. The rotation goes ahead without a prune.
            if (!targetKey.has_value() ||
                served[{span.at, span.target}].size() >= MAX_RUNGS_PER_SPAN ||
                repairs.size() >= room) {
                prune = false;
                continue;
            }
            group::server::SpaceRung rung;
            rung.atKeyVersion = span.at;
            rung.targetKeyVersion = span.target;
            rung.data = privmx::utils::Base64::from(
                keytree::SpaceLog::sealRung(space.id, span.at, span.target, atKey.value(), targetKey.value())
            );
            repairs.push_back(std::move(rung));
        }
    }
    return {std::move(repairs), prune};
}

std::vector<group::server::SpaceRung> GroupApiImpl::spaceRungsFor(
    const group::server::SpaceInfo& space,
    std::int64_t next,
    const std::string& nextKey
) {
    // The canonical set (LadderMath::buildRungSet, as a group's epochs), each a symmetric seal of an earlier key.
    return keytree::LadderMath::buildRungSet(
        static_cast<std::uint32_t>(next), 1, true, [&](const keytree::RungSpan& span) {
            group::server::SpaceRung rung;
            rung.atKeyVersion = span.at;
            rung.targetKeyVersion = span.target;
            rung.data = privmx::utils::Base64::from(
                keytree::SpaceLog::sealRung(space.id, span.at, span.target, nextKey, spaceKeyAt(space, span.target).key)
            );
            return rung;
        }
    );
}

// -- wrapping the key --------------------------------------------------------------------------------------

std::vector<GroupApiImpl::SpaceTarget> GroupApiImpl::spaceTargets(
    const std::string& contextId,
    const std::vector<std::string>& groupIds,
    const std::vector<core::UserWithPubKey>& users
) {
    std::vector<SpaceTarget> targets;
    if (!groupIds.empty()) {
        // Each group's key is its current one, read and verified now: one from before a removal cannot be used.
        const auto epochs = fetchGroupEpochs(contextId, groupIds);
        for (const std::string& groupId : groupIds) {
            const auto epoch = epochs.find(groupId);
            if (epoch == epochs.end()) {
                throw SpaceRecipientUnavailableException(groupId);
            }
            targets.push_back(
                SpaceTarget{
                    .isGroup = true,
                    .id = groupId,
                    .pubKey = privmx::crypto::PublicKey::fromBase58DER(epoch->second.groupPubKey).toBase58DER(),
                    .groupKeyVersion = epoch->second.keyVersion,
                }
            );
        }
    }
    if (!users.empty()) {
        assertUserKeysVerified(contextId, users);
        for (const core::UserWithPubKey& user : users) {
            targets.push_back(
                SpaceTarget{
                    .isGroup = false,
                    .id = user.userId,
                    .pubKey = privmx::crypto::PublicKey::fromBase58DER(user.pubKey).toBase58DER(),
                    .groupKeyVersion = 0,
                }
            );
        }
    }
    return targets;
}

std::vector<group::server::SpaceKeyEntry> GroupApiImpl::wrapSpaceKeyFor(
    const std::string& spaceId,
    const std::string& contextId,
    std::int64_t keyVersion,
    const std::string& spaceKey,
    const std::vector<SpaceTarget>& targets
) {
    const std::string ownUserId = _connection.getImpl()->getMyUserId(contextId);
    std::vector<group::server::SpaceKeyEntry> entries;
    entries.reserve(targets.size());
    for (const SpaceTarget& target : targets) {
        const auto wrap = _envelopeEncryptor.wrapSpaceKey(
            spaceKey,
            GroupEnvelopeEncryptor::SpaceKeySlot{
                .spaceId = spaceId,
                .keyVersion = keyVersion,
                .isGroup = target.isGroup,
                .recipientId = target.id,
                .groupKeyVersion = target.groupKeyVersion,
            },
            privmx::crypto::PublicKey::fromBase58DER(target.pubKey), ownUserId, _userPrivKey
        );
        group::server::SpaceKeyEntry entry;
        entry.keyVersion = keyVersion;
        if (target.isGroup) {
            entry.recipient.groupId = target.id;
            entry.recipient.groupKeyVersion = target.groupKeyVersion;
        } else {
            entry.recipient.userId = target.id;
        }
        entry.data = privmx::utils::Base64::from(wrap.data);
        entry.signature = privmx::utils::Base64::from(wrap.signature);
        entries.push_back(std::move(entry));
    }
    return entries;
}

// -- the Space itself ------------------------------------------------------------------------------------

// The recipients a statement adds: who the caller named, each group at the epoch and key its wrap was made for.
void GroupApiImpl::appendRecipients(
    keytree::SpaceStatement& statement,
    const std::vector<SpaceRecipient>& recipients,
    const std::vector<SpaceTarget>& targets
) {
    for (const SpaceRecipient& recipient : recipients) {
        if (recipient.user.has_value()) {
            statement.addedUsers.push_back(
                keytree::SpaceLogUser{.userId = recipient.user->userId, .pubKey = recipient.user->pubKey}
            );
            continue;
        }
        const auto target = std::find_if(targets.begin(), targets.end(), [&](const SpaceTarget& t) {
            return t.isGroup && t.id == recipient.groupId;
        });
        statement.addedGroups.push_back(
            keytree::SpaceLogGroup{
                .groupId = recipient.groupId,
                .groupKeyVersion = static_cast<std::uint64_t>(target->groupKeyVersion),
                .groupPubKey = target->pubKey,
            }
        );
    }
}

std::string GroupApiImpl::createSpace(
    const std::string& contextId,
    const std::vector<SpaceRecipient>& recipients,
    const core::Buffer& publicMeta,
    const core::Buffer& privateMeta,
    const std::optional<core::Buffer>& idSeed,
    const std::optional<SpaceRules>& rules
) {
    std::vector<std::string> groupIds;
    std::vector<core::UserWithPubKey> users;
    group::server::SpaceCreateModel model;
    for (const SpaceRecipient& recipient : recipients) {
        if (recipient.groupId.empty() == !recipient.user.has_value()) {
            throw core::InvalidParamsException("a Space recipient is one group, by its ID, or one user");
        }
        requireRole(recipient.role);
        group::server::SpaceRecipient wire;
        wire.role = recipient.role;
        if (recipient.user.has_value()) {
            users.push_back(recipient.user.value());
            wire.userId = recipient.user->userId;
            wire.pubKey = recipient.user->pubKey;
        } else {
            core::Validator::validateId(recipient.groupId, "field:recipients.groupId ");
            groupIds.push_back(recipient.groupId);
            wire.groupId = recipient.groupId;
        }
        model.recipients.push_back(std::move(wire));
    }
    const std::string resourceId = idSeed.has_value() ? resourceIdOfSeed(idSeed.value()) :
                                                        core::EndpointUtils::generateId();
    // Known before the request: every wrap is signed for this Space and no other.
    const std::string spaceId = keytree::TreeCommits::deriveSpaceId(contextId, resourceId);
    const std::string spaceKey = privmx::crypto::Crypto::randomBytes(32);

    model.contextId = contextId;
    model.resourceId = resourceId;
    if (rules.has_value()) {
        model.rules = spaceRulesToWire(rules.value());
    }
    model.keyId = privmx::utils::Hex::from(privmx::crypto::Crypto::randomBytes(16));
    const std::vector<SpaceTarget> targets = spaceTargets(contextId, groupIds, users);
    model.keys = wrapSpaceKeyFor(spaceId, contextId, 1, spaceKey, targets);
    keytree::SpaceStatement statement;
    statement.spaceId = spaceId;
    statement.contextId = contextId;
    statement.op = keytree::SpaceOp::Create;
    statement.keyVersion = 1;
    statement.keyCommit = keytree::SpaceLog::keyCommit(spaceId, 1, spaceKey);
    appendRecipients(statement, recipients, targets);
    statement.rosterHash = keytree::SpaceLog::rosterHash(statement.addedGroups, statement.addedUsers);
    std::set<std::string> managers;
    for (const SpaceRecipient& recipient : recipients) {
        if (recipient.role == "manager") {
            managers.insert(
                recipient.user.has_value() ? recipientKey(false, recipient.user->userId) :
                                             recipientKey(true, recipient.groupId)
            );
        }
    }
    statement = signSpaceStatement(std::move(statement), std::nullopt, managers);
    const keytree::SpaceLogState created = keytree::SpaceLog::apply(std::nullopt, statement);
    model.statement = keytree::SpaceLog::toWire(statement);
    model.publicMeta = toWire(publicMeta);
    model.privateMeta = toWire(_envelopeEncryptor.packSpaceEnvelope(
        spaceId, std::string(), privateMeta, _userPrivKey, spaceKey,
        EnvelopeSeal{
            .binding = metaBinding(1),
            .keyVersion = 1,
            .encryptedAt = privmx::utils::Utils::getNowTimestamp(),
            .authorUserId = _connection.getImpl()->getMyUserId(contextId),
        }
    ));
    // A new id: the Bridge never hands out a deleted Space's id again, so nothing of an earlier Space is held under it.
    core::EndpointUtils::assertServedId(spaceId, _serverApi.spaceCreate(model).spaceId);
    rememberSpaceLog(created);
    return spaceId;
}

SpaceState GroupApiImpl::toSpaceState(const group::server::SpaceInfo& space) {
    SpaceState state{
        .spaceId = space.id,
        .contextId = space.contextId,
        .createdBy = space.creator,
        .groups = {},
        .users = {},
        .keyVersion = space.keyVersion,
        .keyIsStale = space.keyIsStale,
        .publicMeta = fromWire(space.publicMeta),
        .privateMeta = core::Buffer(),
        .publicMetaVersion = space.publicMetaVersion,
        .privateMetaVersion = space.privateMetaVersion,
        // The Bridge's word, as served: rules are not signed.
        .rules = space.rules.has_value() ?
            SpaceRules{
                .addGroupRecipients = space.rules->addGroupRecipients,
                .addUserRecipients = space.rules->addUserRecipients,
                .removeRecipients = space.rules->removeRecipients,
                .changeRoles = space.rules->changeRoles,
                .changeRules = space.rules->changeRules,
                .rotateKey = space.rules->rotateKey,
                .editPublicMeta = space.rules->editPublicMeta,
                .editPrivateMeta = space.rules->editPrivateMeta,
            } :
            SpaceRules{"", "", "", "", "", "", "", ""},
    };
    for (const group::server::SpaceGroup& group : space.groups) {
        state.groups.push_back(
            SpaceGroupRecipient{.groupId = group.groupId, .role = group.role, .keyVersion = group.groupKeyVersion}
        );
    }
    for (const group::server::SpaceUser& user : space.users) {
        state.users.push_back(SpaceUserRecipient{.userId = user.userId, .pubKey = user.pubKey, .role = user.role});
    }
    // The private metadata is an envelope of the Space, at a place of its own. Its version of the key may be an
    // earlier one: a rotation does not rewrite it.
    const core::Buffer sealed = fromWire(space.privateMeta);
    const EnvelopeRouting routing = _envelopeEncryptor.peek(sealed, EnvelopeContent::SpaceMeta);
    if (routing.spaceId != space.id) {
        throw EnvelopeWrongGroupException("private metadata of another Space");
    }
    const OpenedEnvelope opened = _envelopeEncryptor.openSpaceEnvelope(
        sealed, spaceKeyAt(space, routing.keyVersion).key, metaBinding(space.privateMetaVersion)
    );
    requireVerifiedWriter(
        space.contextId, opened, DecryptOptions{.expectedAuthor = {}, .anyAuthor = true, .currentEpochOnly = false}
    );
    state.privateMeta = opened.data;
    return state;
}

SpaceState GroupApiImpl::getSpace(const std::string& spaceId) {
    return toSpaceState(spaceInfo(spaceId, true));
}

core::PagingList<SpaceState> GroupApiImpl::listSpaces(
    const std::string& contextId,
    const core::PagingQuery& pagingQuery
) {
    group::server::SpaceListModel model;
    model.contextId = contextId;
    core::ListQueryMapper::map(model, pagingQuery);
    std::map<std::string, std::uint64_t> seqsWhenSent;
    std::map<std::string, std::uint64_t> generationsWhenSent;
    {
        std::lock_guard lock(_spaceLogsMutex);
        for (const auto& [id, log] : _spaceLogs) {
            seqsWhenSent[id] = log.seq;
        }
        generationsWhenSent = _spaceGenerations;
    }
    const group::server::SpaceListResult result = _serverApi.spaceList(model);
    std::vector<SpaceState> spaces;
    spaces.reserve(result.spaces.size());
    for (const group::server::SpaceInfo& space : result.spaces) {
        // Overtaken by a change, a delete or a create of this process while the listing was in flight: left out.
        if (spaceOvertaken(space, seqsWhenSent[space.id])) {
            continue;
        }
        group::server::SpaceInfo verified = space;
        verifySpace(verified);
        if (spaceGeneration(space.id) != generationsWhenSent[space.id]) {
            continue;
        }
        spaces.push_back(toSpaceState(verified));
    }
    return core::PagingList<SpaceState>({.totalAvailable = result.count, .readItems = spaces});
}

namespace {

std::string ruleValue(const std::string& value, const char* field, bool nobodyToo) {
    if (value != "managers" && value != "members" && (!nobodyToo || value != "nobody")) {
        throw core::InvalidParamsException(
            std::string("field:rules.") + field + " is \"managers\", \"members\"" + (nobodyToo ? " or \"nobody\"" : "")
        );
    }
    return value;
}

} // namespace

group::server::SpaceRulesUpdate GroupApiImpl::spaceRulesUpdateToWire(const SpaceRulesUpdate& rules) {
    bool named = false;
    const auto who = [&](const std::optional<std::string>& value, const char* field, bool nobodyToo) {
        named = named || value.has_value();
        return value.has_value() ? std::optional<std::string>(ruleValue(value.value(), field, nobodyToo)) :
                                   std::nullopt;
    };
    group::server::SpaceRulesUpdate wire{
        .addGroupRecipients = who(rules.addGroupRecipients, "addGroupRecipients", true),
        .addUserRecipients = who(rules.addUserRecipients, "addUserRecipients", true),
        .removeRecipients = who(rules.removeRecipients, "removeRecipients", true),
        .changeRoles = who(rules.changeRoles, "changeRoles", true),
        .changeRules = who(rules.changeRules, "changeRules", true),
        .rotateKey = who(rules.rotateKey, "rotateKey", false),
        .editPublicMeta = who(rules.editPublicMeta, "editPublicMeta", true),
        .editPrivateMeta = who(rules.editPrivateMeta, "editPrivateMeta", true),
    };
    if (!named) {
        throw core::InvalidParamsException("field:rules names no rule to change");
    }
    return wire;
}

group::server::SpaceRules GroupApiImpl::spaceRulesToWire(const SpaceRules& rules) {
    const auto who = ruleValue;
    return group::server::SpaceRules{
        .addGroupRecipients = who(rules.addGroupRecipients, "addGroupRecipients", true),
        .addUserRecipients = who(rules.addUserRecipients, "addUserRecipients", true),
        .removeRecipients = who(rules.removeRecipients, "removeRecipients", true),
        .changeRoles = who(rules.changeRoles, "changeRoles", true),
        .changeRules = who(rules.changeRules, "changeRules", true),
        .rotateKey = who(rules.rotateKey, "rotateKey", false),
        .editPublicMeta = who(rules.editPublicMeta, "editPublicMeta", true),
        .editPrivateMeta = who(rules.editPrivateMeta, "editPrivateMeta", true),
    };
}

// Roles and rules are the Bridge's state, not statements: sent as they are, checked only for shape here. The
// cached read is dropped so the next one shows them.
void GroupApiImpl::setSpaceRoles(const std::string& spaceId, const std::vector<SpaceRoleChange>& changes) {
    if (changes.empty()) {
        throw core::InvalidParamsException("field:changes cannot be empty");
    }
    group::server::SpaceSetRolesModel model{.id = spaceId, .changes = {}};
    std::set<std::string> named;
    for (const SpaceRoleChange& change : changes) {
        if (change.groupId.empty() == change.userId.empty()) {
            throw core::InvalidParamsException("a Space recipient is one group, by its ID, or one user, by its ID");
        }
        requireRole(change.role);
        const bool isGroup = !change.groupId.empty();
        if (!named.insert(recipientKey(isGroup, isGroup ? change.groupId : change.userId)).second) {
            throw core::InvalidParamsException("a recipient is named twice");
        }
        model.changes.push_back(
            group::server::SpaceRoleChange{
                .groupId = isGroup ? std::optional<std::string>(change.groupId) : std::nullopt,
                .userId = isGroup ? std::nullopt : std::optional<std::string>(change.userId),
                .role = change.role,
            }
        );
    }
    _serverApi.spaceSetRoles(model);
    forgetSpace(spaceId);
}

void GroupApiImpl::updateSpaceRules(const std::string& spaceId, const SpaceRulesUpdate& rules) {
    _serverApi.spaceUpdateRules(
        group::server::SpaceUpdateRulesModel{.id = spaceId, .rules = spaceRulesUpdateToWire(rules)}
    );
    forgetSpace(spaceId);
}

void GroupApiImpl::deleteSpace(const std::string& spaceId) {
    group::server::SpaceIdModel model;
    model.id = spaceId;
    _serverApi.spaceDelete(model);
    dropSpace(spaceId);
}

void GroupApiImpl::addSpaceRecipients(const std::string& spaceId, const std::vector<SpaceRecipient>& recipients) {
    if (recipients.empty()) {
        throw core::InvalidParamsException("field:recipients cannot be empty");
    }
    keytree::SpaceLogState verified;
    const group::server::SpaceInfo space = spaceInfo(spaceId, true, &verified);
    // Checked against the verified history before anything is signed: a mistake is the caller's, never the Bridge's.
    // Every one already there as asked (a retry after a lost answer) is the addition done; some is a mistake.
    std::set<std::string> named;
    std::size_t present = 0;
    for (const SpaceRecipient& recipient : recipients) {
        const bool isUser = recipient.user.has_value();
        const std::string id = isUser ? recipient.user->userId : recipient.groupId;
        if (!named.insert(recipientKey(!isUser, id)).second) {
            throw core::InvalidParamsException("recipient " + id + " is named twice");
        }
        // Present by the verified history; in which role by the Bridge's word.
        if (isUser ? verified.user(id) == nullptr : verified.group(id) == nullptr) {
            continue;
        }
        std::string role;
        for (const group::server::SpaceGroup& g : space.groups) {
            role = !isUser && g.groupId == id ? g.role : role;
        }
        for (const group::server::SpaceUser& u : space.users) {
            role = isUser && u.userId == id ? u.role : role;
        }
        const bool asAsked = role == recipient.role && (!isUser || verified.user(id)->pubKey == recipient.user->pubKey);
        if (!asAsked) {
            throw core::InvalidParamsException("recipient " + id + " is already in the Space, in another role or key");
        }
        ++present;
    }
    if (present == recipients.size()) {
        return; // already done
    }
    if (present != 0) {
        throw core::InvalidParamsException("some of the recipients are already in the Space");
    }
    std::vector<std::string> groupIds;
    std::vector<core::UserWithPubKey> users;
    group::server::SpaceAddRecipientsModel model;
    model.id = spaceId;
    for (const SpaceRecipient& recipient : recipients) {
        if (recipient.groupId.empty() == !recipient.user.has_value()) {
            throw core::InvalidParamsException("a Space recipient is one group, by its ID, or one user");
        }
        requireRole(recipient.role);
        group::server::SpaceRecipient wire;
        wire.role = recipient.role;
        if (recipient.user.has_value()) {
            users.push_back(recipient.user.value());
            wire.userId = recipient.user->userId;
            wire.pubKey = recipient.user->pubKey;
        } else {
            core::Validator::validateId(recipient.groupId, "field:recipients.groupId ");
            groupIds.push_back(recipient.groupId);
            wire.groupId = recipient.groupId;
        }
        model.recipients.push_back(std::move(wire));
    }
    // The current version only: an earlier one is read down the key ladder from it, so they read what is already
    // there without a wrap per version.
    const std::vector<SpaceTarget> targets = spaceTargets(space.contextId, groupIds, users);
    model.keys = wrapSpaceKeyFor(
        spaceId, space.contextId, space.keyVersion, spaceKeyAt(space, space.keyVersion).key, targets
    );
    // The state of the same read the key above came from: a later one could commit to a newer key.
    const std::optional<keytree::SpaceLogState> prior = verified;
    keytree::SpaceStatement statement;
    statement.spaceId = spaceId;
    statement.contextId = space.contextId;
    statement.op = keytree::SpaceOp::Add;
    statement.keyVersion = prior.value().keyVersion;
    statement.keyCommit = prior->keyCommits.at(prior->keyVersion);
    appendRecipients(statement, recipients, targets);
    std::vector<keytree::SpaceLogGroup> rosterGroups = prior->groups;
    std::vector<keytree::SpaceLogUser> rosterUsers = prior->users;
    rosterGroups.insert(rosterGroups.end(), statement.addedGroups.begin(), statement.addedGroups.end());
    rosterUsers.insert(rosterUsers.end(), statement.addedUsers.begin(), statement.addedUsers.end());
    statement.rosterHash = keytree::SpaceLog::rosterHash(rosterGroups, rosterUsers);
    statement = signSpaceStatement(std::move(statement), prior, spaceManagers(space));
    const keytree::SpaceLogState added = keytree::SpaceLog::apply(prior, statement);
    model.statement = keytree::SpaceLog::toWire(statement);
    _serverApi.spaceAddRecipients(model);
    forgetSpace(spaceId);
    rememberSpaceLog(added);
}

std::int64_t GroupApiImpl::replaceSpaceKey(
    const std::string& spaceId,
    const std::vector<std::string>& withoutGroups,
    const std::vector<std::string>& withoutUsers,
    bool forStaleWrite
) {
    keytree::SpaceLogState verified;
    const group::server::SpaceInfo space = spaceInfo(spaceId, true, &verified);
    const auto dropped = [](const std::vector<std::string>& list, const std::string& id) {
        return std::find(list.begin(), list.end(), id) != list.end();
    };
    if (!withoutGroups.empty() || !withoutUsers.empty()) {
        // A removal, checked against the verified history before anything is signed: none of them still there (a
        // retry after a lost answer) is the removal done; some is the caller's mistake, and so is no manager left.
        std::size_t absent = 0;
        for (const std::string& id : withoutGroups) {
            absent += verified.group(id) == nullptr ? 1 : 0;
        }
        for (const std::string& id : withoutUsers) {
            absent += verified.user(id) == nullptr ? 1 : 0;
        }
        if (absent == withoutGroups.size() + withoutUsers.size()) {
            return static_cast<std::int64_t>(verified.keyVersion); // already done
        }
        if (absent != 0) {
            throw core::InvalidParamsException("some of the recipients to remove are not in the Space");
        }
        // By the Bridge's roles, which it checks again (SpaceLastManagerException).
        const bool managerLeft = std::any_of(
                                     space.groups.begin(), space.groups.end(),
                                     [&](const group::server::SpaceGroup& g) {
                                         return g.role == "manager" && !dropped(withoutGroups, g.groupId);
                                     }
                                 ) ||
            std::any_of(space.users.begin(), space.users.end(), [&](const group::server::SpaceUser& u) {
                                     return u.role == "manager" && !dropped(withoutUsers, u.userId);
                                 });
        if (!managerLeft) {
            throw core::InvalidParamsException("a Space keeps at least one manager");
        }
    }
    std::vector<std::string> groupIds;
    for (const group::server::SpaceGroup& group : space.groups) {
        if (!dropped(withoutGroups, group.groupId)) {
            groupIds.push_back(group.groupId);
        }
    }
    std::vector<core::UserWithPubKey> users;
    for (const group::server::SpaceUser& user : space.users) {
        if (!dropped(withoutUsers, user.userId)) {
            users.push_back(core::UserWithPubKey{.userId = user.userId, .pubKey = user.pubKey});
        }
    }
    const std::set<std::string> managers = spaceManagers(space);
    const std::int64_t next = space.keyVersion + 1;
    const std::string spaceKey = privmx::crypto::Crypto::randomBytes(32);
    const std::vector<SpaceTarget> targets = spaceTargets(space.contextId, groupIds, users);
    group::server::SpaceRotateKeyModel model;
    model.id = spaceId;
    model.keyId = privmx::utils::Hex::from(privmx::crypto::Crypto::randomBytes(16));
    model.keys = wrapSpaceKeyFor(spaceId, space.contextId, next, spaceKey, targets);
    // The new version's rungs: what every earlier version is read through from now on.
    model.rungs = spaceRungsFor(space, next, spaceKey);
    model.expectedKeyVersion = space.keyVersion;
    // Who stays, as the statements of the same read have them; each group at the epoch and key it was just wrapped
    // for.
    const std::optional<keytree::SpaceLogState> prior = verified;
    keytree::SpaceStatement statement;
    statement.spaceId = spaceId;
    statement.contextId = space.contextId;
    statement.op = withoutGroups.empty() && withoutUsers.empty() ? keytree::SpaceOp::Rotate : keytree::SpaceOp::Remove;
    statement.keyVersion = static_cast<std::uint64_t>(next);
    statement.keyCommit = keytree::SpaceLog::keyCommit(spaceId, static_cast<std::uint64_t>(next), spaceKey);
    std::vector<keytree::SpaceLogGroup> staying;
    for (const keytree::SpaceLogGroup& group : prior.value().groups) {
        const auto target = std::find_if(targets.begin(), targets.end(), [&](const SpaceTarget& t) {
            return t.isGroup && t.id == group.groupId;
        });
        if (target != targets.end()) {
            staying.push_back(
                keytree::SpaceLogGroup{
                    .groupId = group.groupId,
                    .groupKeyVersion = static_cast<std::uint64_t>(target->groupKeyVersion),
                    .groupPubKey = target->pubKey,
                }
            );
        }
    }
    std::vector<keytree::SpaceLogUser> stayingUsers;
    for (const keytree::SpaceLogUser& user : prior->users) {
        if (!dropped(withoutUsers, user.userId)) {
            stayingUsers.push_back(user);
        }
    }
    // As deltas on the verified state: the removed, and each staying group whose epoch moved since.
    keytree::SpaceLog::setRoster(statement, prior, staying, stayingUsers);
    try {
        statement = signSpaceStatement(std::move(statement), prior, managers);
    } catch (const GroupUnauthorizedSignerException& e) {
        if (!forStaleWrite) {
            throw;
        }
        // Not this caller's to sign (no standing in the verified state).
        // Nothing is written under a key a removed member holds; whoever may, replaces it first.
        throw EnvelopeStaleEpochException("the Space's key is stale and the caller may not replace it", e);
    }
    const keytree::SpaceLogState replaced = keytree::SpaceLog::apply(prior, statement);
    model.statement = keytree::SpaceLog::toWire(statement);
    // A manager's rotation checks the ladder since the last prune, repairs what does not hold, and prunes the
    // earlier wraps only when all of it does: a recipient's garbage rungs never cost anyone the history. A manager by
    // the Bridge's roles, which it checks again: the standing signed in, a manager's when the caller has one.
    if (managers.count(
            statement.via.empty() ? recipientKey(false, statement.signer) : recipientKey(true, statement.via)
        ) != 0) {
        auto [repairs, prune] = spaceLadderRepairs(space, MAX_SPACE_RUNGS_PER_REQUEST - model.rungs.size());
        if (!repairs.empty()) {
            model.repairRungs = std::move(repairs);
        }
        if (prune) {
            model.prune = true;
        }
    }
    if (!withoutGroups.empty() || !withoutUsers.empty()) {
        model.groups = withoutGroups;
        model.users = withoutUsers;
    }
    const std::int64_t made = _serverApi.spaceRotateKey(model).keyVersion;
    if (made != next) {
        forgetSpace(spaceId);
        throw GroupHistoryForkException("Space " + spaceId + " rotated to another key version than was sent");
    }
    rememberSpaceLog(replaced);
    forgetSpace(spaceId);
    return made;
}

std::int64_t GroupApiImpl::removeSpaceRecipients(
    const std::string& spaceId,
    const std::vector<SpaceRecipientRef>& recipients
) {
    std::vector<std::string> groups;
    std::vector<std::string> users;
    for (const SpaceRecipientRef& recipient : recipients) {
        if (recipient.groupId.empty() == recipient.userId.empty()) {
            throw core::InvalidParamsException("a recipient to remove is one group or one user");
        }
        (recipient.groupId.empty() ? users : groups)
            .push_back(recipient.groupId.empty() ? recipient.userId : recipient.groupId);
    }
    if (recipients.empty()) {
        throw core::InvalidParamsException("field:recipients cannot be empty");
    }
    return replaceSpaceKey(spaceId, groups, users);
}

std::int64_t GroupApiImpl::rotateSpaceKey(const std::string& spaceId) {
    return replaceSpaceKey(spaceId, {}, {});
}

void GroupApiImpl::updateSpacePublicMeta(const std::string& spaceId, const core::Buffer& meta, int64_t version) {
    group::server::SpaceUpdateMetaModel model;
    model.id = spaceId;
    model.meta = toWire(meta);
    model.version = version;
    _serverApi.spaceUpdatePublicMeta(model);
    forgetSpace(spaceId);
}

void GroupApiImpl::updateSpacePrivateMeta(const std::string& spaceId, const core::Buffer& meta, int64_t version) {
    group::server::SpaceUpdateMetaModel model;
    model.id = spaceId;
    model.meta = toWire(sealInSpace(spaceId, metaBinding(version + 1), meta)); // the version it is stored at
    model.version = version;
    _serverApi.spaceUpdatePrivateMeta(model);
    forgetSpace(spaceId);
}

// -- values ------------------------------------------------------------------------------------------------

core::Buffer GroupApiImpl::sealInSpace(
    const std::string& spaceId,
    const EnvelopeBinding& binding,
    const core::Buffer& content
) {
    group::server::SpaceInfo space = spaceInfo(spaceId);
    if (const auto log = spaceLogOf(spaceId); log.has_value() && static_cast<std::uint64_t>(space.seq) < log->seq) {
        space = spaceInfo(spaceId, true); // a cached read from before a change this process has verified since
    }
    if (spaceKeyIsStale(space)) {
        // Someone removed from a recipient group still holds this key: nothing more is written under it.
        try {
            replaceSpaceKey(spaceId, {}, {}, true);
        } catch (const SpaceRecipientUnavailableException&) { throw; } catch (const EnvelopeStaleEpochException&) {
            throw; // the caller may not sign the replacement
        } catch (const GroupHistoryForkException&) {
            throw; // a history that does not hold is the answer, never a lost race
        } catch (const GroupUnauthorizedSignerException&) {
            throw; // a statement served that does not verify: what verifySpace found, not a lost race
        } catch (const core::Exception&) {
            // Lost to another writer doing the same: fine if the key is fresh now.
            if (spaceKeyIsStale(spaceInfo(spaceId, true))) {
                throw;
            }
        }
        space = spaceInfo(spaceId, true);
    }
    const SpaceKeyUse use = spaceKeyAt(space, space.keyVersion);
    return _envelopeEncryptor.packSpaceEnvelope(
        spaceId, use.via, content, _userPrivKey, use.key,
        EnvelopeSeal{
            .binding = binding,
            .keyVersion = space.keyVersion,
            .encryptedAt = privmx::utils::Utils::getNowTimestamp(),
            .authorUserId = _connection.getImpl()->getMyUserId(space.contextId),
        }
    );
}

bool GroupApiImpl::spaceKeyIsStale(const group::server::SpaceInfo& space) {
    if (space.keyIsStale) {
        return true;
    }
    if (space.groups.empty()) {
        return false;
    }
    // The Bridge's "fresh" is only its word: each recipient group's epoch, as this client verifies it now, is held
    // against the one the group's entry was wrapped to. Checked once per cached read of the Space.
    if (const auto cached = _spaces.get(space.id);
        cached.has_value() && cached->groupsFresh && cached->info.keyVersion == space.keyVersion) {
        return false;
    }
    std::vector<std::string> groupIds;
    for (const group::server::SpaceGroup& group : space.groups) {
        groupIds.push_back(group.groupId);
    }
    const auto epochs = fetchGroupEpochs(space.contextId, groupIds);
    for (const group::server::SpaceGroup& group : space.groups) {
        const auto epoch = epochs.find(group.groupId);
        if (epoch == epochs.end() || epoch->second.keyVersion > group.groupKeyVersion) {
            return true; // a group with no verifiable epoch is refused as a target by the rotation, loudly
        }
    }
    _spaces.updateValueIfExist(space.id, [&](const CachedSpace& cached) {
        CachedSpace checked = cached;
        checked.groupsFresh = cached.info.keyVersion == space.keyVersion;
        return checked;
    });
    return false;
}

core::Buffer GroupApiImpl::encryptInSpace(const std::string& spaceId, const Path& location, const core::Buffer& data) {
    return sealInSpace(spaceId, bindingOf(location), data);
}

DecryptedSpaceEnvelope GroupApiImpl::decryptInSpace(
    const std::string& spaceId,
    const Path& location,
    const core::Buffer& envelope,
    const DecryptOptions& options,
    EnvelopeContent content
) {
    requireAuthorStated(options);
    const EnvelopeBinding binding = bindingOf(location, content);
    const EnvelopeRouting routing = _envelopeEncryptor.peek(envelope, content);
    if (routing.spaceId.empty()) {
        throw EnvelopeWrongKindException(kindOf(routing));
    }
    // Before any key is looked up: the caller names the Space, so an envelope cannot steer the read to another.
    if (routing.spaceId != spaceId) {
        throw EnvelopeWrongGroupException("envelope of another Space");
    }
    group::server::SpaceInfo space = spaceInfo(spaceId);
    if (routing.keyVersion > space.keyVersion) {
        space = spaceInfo(spaceId, true);
    }
    // The version in the header is signed, and the key used is the one at that version: a wrong claim does not open.
    const OpenedEnvelope opened = _envelopeEncryptor.openSpaceEnvelope(
        envelope, spaceKeyAt(space, routing.keyVersion).key, binding
    );
    if (options.currentEpochOnly && opened.keyVersion != space.keyVersion) {
        throw EnvelopeStaleEpochException();
    }
    requireVerifiedWriter(space.contextId, opened, options);

    // The key says the author held it once. Whether they are a recipient is read off the Space and the group.
    std::string access = "no";
    if (opened.groupId.empty()) {
        if (std::any_of(space.users.begin(), space.users.end(), [&](const group::server::SpaceUser& user) {
                return user.userId == opened.authorUserId;
            })) {
            access = "yes";
        }
    } else if (std::any_of(space.groups.begin(), space.groups.end(), [&](const group::server::SpaceGroup& group) {
                   return group.groupId == opened.groupId;
               })) {
        try {
            core::Validator::validateId(opened.groupId, "field:envelope.via ");
            access = rosterOf(opened.groupId).roleOf(opened.authorUserId).empty() ? "no" : "yes";
        } catch (const core::Exception& e) {
            if (isForgedHistory(e)) {
                throw; // the group's history does not verify: the answer, not "a group the caller is not in"
            }
            // A recipient group the caller is not in: its roster shows only when it is visible to the Context.
            const auto roster = publicRosterOf(space.contextId, opened.groupId);
            access = !roster.has_value() ? "unknown" : roster->roleOf(opened.authorUserId).empty() ? "no" : "yes";
        }
    }
    return DecryptedSpaceEnvelope{
        .data = opened.data,
        .origin =
            SpaceOrigin{
                .author = EnvelopeSender{.userId = opened.authorUserId, .pubKey = opened.authorPubKey},
                .via = opened.groupId.empty() ? "user" : opened.groupId,
                .authorAccess = access,
                .keyVersion = opened.keyVersion,
            },
        .encryptedAt = opened.encryptedAt,
    };
}

std::vector<SpaceDecryptResult> GroupApiImpl::decryptManyInSpace(
    const std::string& spaceId,
    const std::vector<DecryptItem>& items
) {
    std::vector<SpaceDecryptResult> results;
    results.reserve(items.size());
    for (const DecryptItem& item : items) {
        SpaceDecryptResult result{};
        try {
            result.envelope = decryptInSpace(spaceId, item.location, item.envelope, item.options);
        } catch (const core::Exception& e) {
            result.error = core::toPublicError(e);
            try {
                const EnvelopeRouting routing = GroupEnvelopeEncryptor::peekAny(item.envelope);
                if (e.getCode() == EnvelopeWrongKindException::FULL_CODE) {
                    result.details.envelopeKind = kindOf(routing);
                } else if (e.getCode() == EnvelopeWrongAuthorException::FULL_CODE ||
                           e.getCode() == EnvelopeUnverifiedAuthorException::FULL_CODE) {
                    result.details.userId = routing.authorUserId;
                    result.details.pubKey = routing.authorPubKey;
                }
            } catch (...) {}
        } catch (...) { result.error = core::toPublicError(*core::unknownError("decrypting an envelope in a space")); }
        results.push_back(std::move(result));
    }
    return results;
}

// -- files and sequences ---------------------------------------------------------------------------------

// The Space is read up front, so a caller who is no recipient learns it before the upload and not after.
FileHandle GroupApiImpl::beginFileEncryptionInSpace(const std::string& spaceId, const Path& location) {
    const EnvelopeBinding binding = bindingOf(location, EnvelopeContent::File);
    const group::server::SpaceInfo space = spaceInfo(spaceId);
    spaceKeyAt(space, space.keyVersion);
    return beginFileWrite([this, spaceId, binding](const core::Buffer& manifest) {
        return sealInSpace(spaceId, binding, manifest);
    });
}

FileHandle GroupApiImpl::beginFileDecryptionInSpace(
    const std::string& spaceId,
    const Path& location,
    const core::Buffer& envelope,
    const DecryptOptions& options
) {
    const DecryptedSpaceEnvelope opened = decryptInSpace(spaceId, location, envelope, options, EnvelopeContent::File);
    return beginFileRead(
        opened.data,
        DecryptedFileInfo{
            .author = std::nullopt,
            .sender = opened.origin.author,
            .homeGroupId = {},
            .senderMembership = opened.origin.authorAccess,
            .via = opened.origin.via,
            .sharedWith = {},
            .keyVersion = opened.origin.keyVersion,
            .size = 0,
            .complete = false,
        }
    );
}

SequenceHandle GroupApiImpl::beginSequenceInSpace(
    const std::string& spaceId,
    const Path& location,
    int64_t checkpointEvery
) {
    const EnvelopeBinding binding = bindingOf(location, EnvelopeContent::Sequence);
    return beginSequenceOver(
        [&](const core::Buffer& key) { return sealInSpace(spaceId, binding, key); },
        // A sequence belongs to one version of the Space's key, and ends when that one is replaced or goes stale.
        [&](const core::Buffer& header) -> std::function<void()> {
            return [this, spaceId, keyVersion = GroupEnvelopeEncryptor::peekAny(header).keyVersion]() {
                const group::server::SpaceInfo space = spaceInfo(spaceId);
                if (space.keyVersion != keyVersion || spaceKeyIsStale(space)) {
                    throw EnvelopeStaleEpochException();
                }
            };
        },
        checkpointEvery
    );
}

SequenceHandle GroupApiImpl::openSequenceInSpace(
    const std::string& spaceId,
    const Path& location,
    const core::Buffer& header,
    const DecryptOptions& options,
    const std::optional<core::Buffer>& resumeFrom
) {
    const DecryptedSpaceEnvelope opened = decryptInSpace(spaceId, location, header, options, EnvelopeContent::Sequence);
    return openSequenceOver(header, opened.data, opened.origin.author.pubKey, resumeFrom, opened.origin);
}

SpaceOrigin GroupApiImpl::getSpaceSequenceOrigin(SequenceHandle handle) {
    const auto sequence = sequenceOf(handle, true);
    if (!sequence->spaceOrigin.has_value()) {
        throw core::InvalidParamsException("field:sequence was not opened with openSequenceInSpace");
    }
    return sequence->spaceOrigin.value();
}

// -- subjects ----------------------------------------------------------------------------------------------

core::Buffer GroupApiImpl::encodePath(const Path& path) {
    if (path.empty()) {
        throw core::InvalidParamsException("a subject needs at least one segment");
    }
    for (const PathSegment& segment : path) {
        if (segment.value.size() == 0) {
            throw core::InvalidParamsException("a path segment cannot be empty");
        }
    }
    return core::Buffer::from(GroupEnvelopeEncryptor::canonicalPath(path));
}
