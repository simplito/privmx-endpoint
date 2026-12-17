/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_GROUP_KEYTREE_TREEVERIFIER_HPP_
#define _PRIVMXLIB_ENDPOINT_GROUP_KEYTREE_TREEVERIFIER_HPP_

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <Poco/LRUCache.h>

#include <privmx/endpoint/core/UserVerifierInterface.hpp>

#include "privmx/endpoint/group/ServerTypes.hpp"
#include "privmx/endpoint/group/keytree/TreeCommits.hpp"

namespace privmx {
namespace endpoint {
namespace group {
namespace keytree {

// Checks a served tree against the commit statements members signed, before any key from it is used: the latest
// statement must be genuine and describe exactly the served members, grant key and tree (by hash); every filled
// node must be vouched for by a genuine statement whose committer is still a member; and the history since the
// last state this client verified must be an unbroken chain of statements by members.
// What it cannot close, by design:
//   - First contact (no pin for the group) trusts the latest validly signed state: trust on first use.
//   - The bridge may withhold or delay commits.
//   - Roles and rules are not signed (GroupApi's trust model): only who is a member is verified.
// The served `creator` must be the committer of the seq-1 statement; the pin keeps it.
// Failures throw GroupDataIntegrityException, rollbacks GroupHistoryForkException.
class TreeVerifier {
public:
    // The bridge chooses how many distinct statements and groups it serves, so nothing it feeds a cache may grow
    // without bound.
    template<typename V>
    using Bounded = Poco::LRUCache<std::string, V>;

    // How much of the tree the response carries: one seat's path ("path", the default `groupGet`), or every
    // record ("plan"/"full").
    enum class Scope {
        Path,
        Plan
    };

    // What a verification needs from outside the served group.
    struct Environment {
        // The connection's UserVerifier; it vouches for each statement's committer and `committerPubKey`.
        std::function<std::vector<bool>(const std::vector<core::VerificationRequest>&)> verifyUsers;
        // One page of the statements with `fromSeq < seq <= toSeq`, ascending from `fromSeq + 1`; it may stop short of
        // `toSeq`, and the verifier asks again from where it stopped. From seq 0, with the genesis roster beside it.
        std::function<server::GroupGetTreeCommitsResult(std::uint64_t fromSeq, std::uint64_t toSeq)> commitsBetween;
    };

    // `checkCreator`: as for `verifyListed`.
    void verify(const server::GroupInfo& group, Scope scope, const Environment& environment, bool checkCreator);

    // Every statement of a pinned group, seq 1 to the pin, replayed from genesis as `followChain` checks them.
    // Throws GroupDataIntegrityException for a group this verifier holds no pin of: read it first.
    std::vector<CommitStatement> history(
        const std::string& groupId,
        const std::string& contextId,
        const Environment& environment
    );

    // A `groupGet` answer for a reader or writer that may hold no seat: its latest statement is genuine and describes
    // the served grant key, counters and members. No tree is checked. Throws GroupDataIntegrityException.
    // `checkCreator`: the served creator is held to the genesis committer (`assertCreator`, a chain replay on first
    // contact). Only for a read that returns the creator; without it, a pin it stores gets no creator, which a later
    // check fills in.
    void verifyListed(const server::GroupInfo& summary, const Environment& environment, bool checkCreator);

    // The latest statements of several `groupGet` answers, put to the UserVerifier in one call, so that
    // `verifyListed` on each finds its statement checked already. Refuses nothing itself.
    void preverifyListed(const std::vector<server::GroupInfo>& summaries, const Environment& environment);

    // Whether `keyVersion`/`groupPubKey` are exactly the epoch and grant key of the state pinned for the group, in
    // `contextId` — the only way a listing's `groupPubKey`, which no statement comes with, is taken.
    bool pinnedAt(
        const std::string& groupId,
        const std::string& contextId,
        std::int64_t keyVersion,
        const std::string& groupPubKey
    ) const;

    // A grant key handed in from outside (a caller's `GroupGrantWithKey`): unpinned groups are the caller's word,
    // a pinned one only exactly at its pin — an older epoch is one a removed member may still hold.
    bool agreesWithPin(
        const std::string& groupId,
        const std::string& contextId,
        std::int64_t keyVersion,
        const std::string& groupPubKey
    ) const;

    // A commit of this client's own that the bridge accepted, pinned as if read back, so the next read cannot be the
    // state the commit replaced. Throws GroupHistoryForkException when a different statement is pinned at the same seq.
    void pinCommitted(
        const std::string& groupId,
        const std::string& contextId,
        const CommitStatement& statement,
        const std::vector<std::string>& members
    );

    // P2: the members seated in the tree must be exactly the attested roster, or the next commit wraps to whoever
    // the bridge seated. Throws GroupDataIntegrityException.
    static void assertSeatsMatchRoster(
        const server::GroupInfo& group,
        const std::vector<std::string>& users,
        const std::vector<std::string>& managers
    );

    // `seq` and `keyVersion` of the last state verified for the group, 0 if none. Pins are never dropped: an
    // unauthenticated `groupDeleted` must not turn the next read into a first contact.
    std::uint64_t pinnedSeq(const std::string& groupId) const;
    // `TreeCommits::digest` of the pinned statement, empty if none.
    std::string pinnedDigest(const std::string& groupId) const;
    std::uint64_t pinnedKeyVersion(const std::string& groupId) const;
    // For tests: the entries held by each cache the bridge can feed (openers, verified statements, "now" answers).
    std::array<std::size_t, 3> cacheSizes();

    // The statement that opened each epoch (the first at its `keyVersion`), off the whole chain up to the pin, each
    // checked as `followChain` checks it. Throws GroupDataIntegrityException, also when the group has no pin.
    std::map<std::uint64_t, CommitStatement> epochOpeners(
        const std::string& groupId,
        const std::string& contextId,
        const Environment& environment
    );

    // Whether the statement with `digest` is the one at `seq` on the chain to the pin: the statements served above it
    // hash-link it to the pinned one. Fetches the statements between; false for anything that does not link.
    bool chainedToPin(
        const std::string& groupId,
        std::uint64_t seq,
        const std::string& digest,
        const Environment& environment
    ) const;

    // The bridge refused this client's statement at `seq` as a lost race. It may have applied it all the same,
    // so no second statement is signed at that seq (`assertMaySignAt`) until a read shows the seq taken.
    void refusedAsLostRace(const std::string& groupId, std::uint64_t seq);

    // Throws GroupDataIntegrityException when a statement at `seq` or later was refused as a lost race: the bridge
    // then serves a chain that does not reach the seq it claimed a concurrent commit took.
    void assertMaySignAt(const std::string& groupId, std::uint64_t seq);
    // The same as a question: false where `assertMaySignAt` throws.
    bool maySignAt(const std::string& groupId, std::uint64_t seq) const;

    // The highest seq refused as a lost race so far, 0 where none was.
    //
    // Sampled by a read (`VerifiedGroup::refusedSeqAtRead`) so a plan can tell *when* a refusal was recorded, which
    // is what separates a lying bridge from this client's own concurrency: a refusal older than the read means the
    // answer is fresh and still serves nothing at that seq, while one newer than the read means another call of ours
    // took the seq out from under a plan that was made before anybody knew. See `CommitEngine::chainTo`.
    std::uint64_t refusedSeqOf(const std::string& groupId) const;

    // Public for the unit tests of `step` (a walk that skips statements passes `adjacent = false`).
    // The members as the statements replay them, with the hash the last of them signed.
    struct Roster {
        std::set<std::string> members;
        std::string hash;
    };

    // Where a chain of statements has been followed to: the last statement's seq, digest, date, counters and tree hash,
    // and the members replayed up to it.
    struct Head {
        std::uint64_t seq = 0;
        std::string digest;
        std::uint64_t date = 0;
        Roster roster;
        std::uint64_t keyVersion = 0;
        std::string groupPubKey;
        std::uint64_t rosterVersion = 0;
        std::string treeHash;
        // The committer of the seq-1 statement; empty until the chain from genesis, or its seq-1 statement, is read.
        std::string creator;
    };

    // What a verified state leaves behind for the next read of the same group: the head at its latest statement.
    struct Pin : Head {
        std::string contextId; // authenticated by the group's id
        // Highest generation seen per node index. A blank keeps its generation, so blanking never lowers it.
        std::map<std::uint32_t, std::uint32_t> generations;
        std::uint64_t refusedSeq = 0; // `refusedAsLostRace`
        // Persisted. A pin loaded without its roster (a compact record) replays it from genesis before it is
        // extended (`chainFromGenesis`); `seenAt` orders which rosters the blob keeps.
        bool hasRoster = true;
        std::uint64_t seenAt = 0;
    };

    // A previous identity's record adopted by `mergeStored(..., true)`: seq, digest, context and tree hash only, no
    // grant key. Never exported, never wins a `PinBlob::higher`; the next read that reaches its seq checks it.
    static bool isHint(const Pin& pin) { return pin.seq > 0 && pin.groupPubKey.empty(); }

    // A pin's `generations[node]` raised to `generation` if that is higher; whether it rose.
    static bool raiseGeneration(
        std::map<std::uint32_t, std::uint32_t>& generations,
        std::uint32_t node,
        std::uint32_t generation
    );

    // One spelling per key (the same point base58'd uncompressed is another string but the same grant key): what
    // grant keys are compared by. Throws GroupDataIntegrityException on one that does not parse.
    static std::string canonicalKey(const std::string& base58);

    // Pins and version-pin counters as the PinBlob holds them.
    struct PinSet {
        std::map<std::string, Pin> tree;
        std::map<std::string, std::array<std::int64_t, 3>>
            planes; // rosterVersion, publicMetaVersion, privateMetaVersion
    };

    // Copies of the pins for a save: moved since the last export (or all, with `all`) whole, the rest compact (no
    // roster, no generations). Clears the moved set.
    std::map<std::string, Pin> exportPins(bool all);
    // Records this device verified merged into memory by `PinBlob::higher`: per group the higher seq wins, a tie
    // keeps the pin in memory. `onlyUnpinned`: only groups with no pin yet, and only as a hint (`isHint`).
    void mergeStored(const std::map<std::string, Pin>& stored, bool onlyUnpinned = false);
    // Set once, before use: called after `_mutex` is released whenever something persistent moved. `major`: the
    // context, epoch or members changed, or `refusedSeq` rose; tree-only moves (self-updates) are minor.
    void onPinsMoved(std::function<void(bool major)> callback);

    // One statement on top of `head`: the op-effect table, the grant key per epoch and the members (`extend`). Throws
    // GroupDataIntegrityException. The only place that advances `head`.
    static void step(
        Head& head,
        const CommitStatement& statement,
        const std::string& digest,
        std::set<std::string>& grantKeys,
        bool checkHash,
        bool adjacent
    );

private:
    // How long a "still accepted now" answer is reused: long enough for one listing's `preverifyListed` and its
    // `verifyListed`s. A key revoked within that minute can still move a pin; shorten it if that matters.
    static constexpr std::uint64_t NOW_ANSWER_REUSE_MS = 60 * 1000;

    static std::uint64_t nowMs();

    static std::set<std::string> asSet(const std::vector<std::string>& values);

    // Throws GroupDataIntegrityException on a statement that does not decode.
    static CommitStatement parse(const server::GroupTreeCommit& wire);

    // The latest statement, refused when it is read ahead of this clock: that bounds how far a member and a
    // misbehaving bridge can push the dates the UserVerifier is asked at. Twice the bridge's own tolerance.
    static CommitStatement parseLatest(const server::GroupTreeCommit& wire);

    // The group's creator: the pinned one, else the committer of the seq-1 statement of the chain verified from
    // genesis to `latest` (never a genesis served on its own). Throws GroupDataIntegrityException when `served` is
    // someone else.
    std::string assertCreator(
        const std::string& groupId,
        const std::string& contextId,
        const std::string& served,
        const CommitStatement& latest,
        const Environment& environment
    );

    // The latest statement describes exactly what is served: grant key, counters and members.
    static bool describes(const CommitStatement& latest, const server::GroupInfo& group);

    // The id is `TreeCommits::deriveGroupId(contextId, resourceId)`: the only thing that authenticates the served context,
    // which the UserVerifier, the pins and every later check run in.
    static bool inItsContext(const server::GroupInfo& group);

    // What `_verifiedStatements` is keyed by: one statement as one group's, in one context.
    static std::string verifiedKey(
        const std::string& contextId,
        const std::string& groupId,
        const CommitStatement& statement
    );

    static bool seatedAt(const TreeGroupState& state, std::uint32_t seat, const std::string& userId);

    // The pin without what a compact record drops: roster members and generations.
    static Pin compactOf(Pin pin);

    // Signature by `committerPubKey`, that key accepted by the UserVerifier at the statement's date, and naming this
    // group and tree version. With `firstStillValid` the first statement's key must be accepted now as well.
    void verifyStatements(
        const std::string& groupId,
        const std::string& contextId,
        const std::vector<CommitStatement>& statements,
        const Environment& environment,
        bool firstStillValid = false
    );

    // One statement as some group's, for `checkStatements`.
    struct Claim {
        const std::string* groupId;
        const std::string* contextId;
        const CommitStatement* statement;
        // The committer's key must also be accepted at the current time — a key revoked now cannot move a pin.
        // Only the latest statement's: an intermediate one is checked at its own date.
        bool now = false;
    };

    // `verifyStatements` over claims for any groups, in one UserVerifier call: caches each that passes and says
    // whether all did.
    bool checkStatements(const std::vector<Claim>& claims, const Environment& environment);

    // `head` moved along the statements up to `toSeq`, fetched page by page and each page checked before the next is
    // fetched. `each` sees every statement.
    void followChain(
        const std::string& groupId,
        const std::string& contextId,
        Head& head,
        std::set<std::string>& grantKeys,
        std::uint64_t toSeq,
        const Environment& environment,
        const std::function<void(const CommitStatement&)>& each
    );

    // The chain from the pin to `toSeq` (`followChain`), ending exactly at the statement with `toDigest`. A new
    // epoch's grant key is compared with the pinned one only; `epochOpeners` holds every earlier epoch's.
    void verifyChain(
        const std::string& groupId,
        const std::string& contextId,
        const Pin& pin,
        std::uint64_t toSeq,
        const std::string& toDigest,
        const Environment& environment
    );

    // The pin for the group, or an empty one (seq 0) if none.
    Pin pinOf(const std::string& groupId) const;
    // `pin` as the next check runs against it. A hint at or below `latestSeq` is replayed from genesis (`openersAt`):
    // on the chain it becomes the pin there, off it GroupHistoryForkException. Returns the pin as it now stands.
    Pin checkedHint(
        const std::string& groupId,
        const std::string& contextId,
        const Pin& pin,
        std::uint64_t latestSeq,
        const Environment& environment
    );
    // One field of the group's pin, empty if none.
    template<typename T>
    T pinned(const std::string& groupId, T Head::* field) const {
        std::lock_guard lock(_mutex);
        const auto it = _pins.find(groupId);
        return it == _pins.end() ? T{} : it->second.*field;
    }

    // `statement` applied to `roster`: signed by somebody on it, and with `checkHash` leaving exactly the roster it
    // signs. An unchanged roster is compared by hash, not hashed again (F1).
    static bool extend(Roster& roster, const CommitStatement& statement, bool checkHash);

    // Whether `latest` would move an existing pin: what needs the committer's key valid now. Not a first contact,
    // which takes the latest genuine statement on trust.
    bool movesPin(const std::string& groupId, const CommitStatement& latest) const;
    // The latest statement's committer key accepted now as well, unless `checkedNow` says that was done: for a latest
    // statement that moves a pin found only after `movesPin` looked. Sets `checkedNow`.
    void assertValidNow(
        const std::string& groupId,
        const std::string& contextId,
        const CommitStatement& latest,
        const Environment& environment,
        bool& checkedNow
    );

    // `latest` stored as the group's pin, with `nodes`' generations, if the pin is still `seen`; otherwise `seen` is
    // refreshed to the pin as it now stands and nothing is stored.
    bool storeIfPinned(
        const std::string& groupId,
        Pin& seen,
        const std::string& contextId,
        const CommitStatement& latest,
        const std::vector<std::string>& members,
        const std::string& creator,
        const std::vector<TreeNodeState>& nodes
    );
    // What `movedLocked` compares: a pin's persisted scalars, without its roster (a 16k roster is not copied per read).
    struct Snapshot {
        std::string contextId;
        std::uint64_t seq = 0;
        std::string digest;
        std::uint64_t keyVersion = 0;
        std::string rosterHash;
        std::string creator;
        std::uint64_t refusedSeq = 0;
        bool hasRoster = true;
    };
    static Snapshot snapshotOf(const Pin& pin);
    // Whether `after` differs from `before` in what is persisted: nullopt if not, else whether the move is major.
    // Marks the group moved. Under `_mutex`.
    std::optional<bool> movedLocked(
        const std::string& groupId,
        const Snapshot& before,
        const Pin& after,
        bool generationsRaised
    );
    // Never under `_mutex`.
    void notifyPinsMoved(std::optional<bool> major);

    // A creator checked for the pin `seen` is, kept in it so a later session does not replay for it again.
    void rememberCreator(const std::string& groupId, const Pin& seen, const std::string& creator);
    // `stored` moved to `latest` and the members it signed, and `creator` when not empty; under `_mutex`. Throws
    // GroupDataIntegrityException for a creator other than the pinned one. Generations are the caller's.
    static void storeLocked(
        Pin& stored,
        const std::string& contextId,
        const CommitStatement& latest,
        const std::vector<std::string>& members,
        const std::string& creator
    );

    // `epochOpeners`' last answer per group, extended by the statements since rather than fetched again from seq 1.
    struct Openers {
        Head head;
        std::set<std::string> grantKeys; // every epoch's so far
        std::map<std::uint64_t, CommitStatement> byEpoch;
    };

    // `known` (empty or a memo ending at or below the pin) continued to the pin from genesis, every statement checked
    // as `followChain` checks it. Throws GroupDataIntegrityException otherwise. `known.head` becomes the pin's head.
    void chainFromGenesis(
        const std::string& groupId,
        const std::string& contextId,
        Openers& known,
        std::uint64_t pinSeq,
        const std::string& pinDigest,
        const Environment& environment
    );
    // The memo for the pinned statement, or `chainFromGenesis` from the best memo below it, memoized.
    Openers openersAt(
        const std::string& groupId,
        const std::string& contextId,
        std::uint64_t pinSeq,
        const std::string& pinDigest,
        const Environment& environment
    );

    mutable std::mutex _mutex;
    // Never evicted: a dropped pin turns the next read into a first contact the bridge may answer with any old state.
    std::map<std::string, Pin> _pins;
    std::set<std::string> _dirty; // groups moved since the last `exportPins`
    std::function<void(bool)> _onPinsMoved;
    // Limit: 16 groups' rosters (a 16k roster is ~2 MB); an evicted group refetches from seq 1.
    Bounded<Openers> _openers{16};
    Bounded<bool> _verifiedStatements{4096};
    // `contextId \0 userId \0 pubKey` -> when the UserVerifier last accepted that key "now", reused for
    // `NOW_ANSWER_REUSE_MS` so a listing's `preverifyListed` and `verifyListed` share one call (M4).
    Bounded<std::uint64_t> _acceptedNow{1024};
};

} // namespace keytree
} // namespace group
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_GROUP_KEYTREE_TREEVERIFIER_HPP_
