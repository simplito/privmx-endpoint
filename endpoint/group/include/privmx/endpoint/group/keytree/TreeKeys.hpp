/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_GROUP_KEYTREE_TREEKEYS_HPP_
#define _PRIVMXLIB_ENDPOINT_GROUP_KEYTREE_TREEKEYS_HPP_

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "privmx/endpoint/group/keytree/TreeKeyCache.hpp"
#include "privmx/endpoint/group/keytree/TreeTypes.hpp"

namespace privmx {
namespace endpoint {
namespace group {
namespace keytree {

// Builds and traverses the hidden key tree; every wrap is an ECIES encryption of a private key, verified on
// unwrap.
//
// The invariant everything here preserves: a member knows a node's current key only if that node is in its
// knowledge closure — its own path, every node it set (`setBy`), and every ancestor of those. Keys are always fresh
// random, never derived from the key they replace, or a removed member would compute the next one. The creator
// fills every keyed node and an adder the newcomers' paths below its own, so commits stay cheap from the start; a
// removal blanks the leavers' closures and re-keys the remover's path, which leaves nothing a leaver can open.
// Members heal nodes set from outside their subtree by self-updating over them, which shrinks those closures.
class TreeKeys {
public:
    explicit TreeKeys(TreeKeyCache& cache);

    // ── Traversal ───────────────────────────────────────────────────────────

    // Climbs from the caller's leaf to the grant private key, verifying every recovered key against `state.nodes`
    // and the grant key against `state.grantPublicKey`; recovered node keys are cached per node and generation.
    // useCache=false when the node keys on the way are the point.
    ClimbResult climbToGrantKey(
        const TreeGroupState& state,
        const std::string& ownUserId,
        const privmx::crypto::PrivateKey& ownUserKey,
        bool useCache = true
    );

    // The resolution of a node, ascending: itself when keyed and filled, a seated leaf as itself, otherwise the
    // resolution of its children — the set an edge-holder above it has to wrap to. Leaves come back as their node
    // index (`2 * position`).
    static std::vector<std::uint32_t> resolution(const TreeGroupState& state, std::uint32_t nodeIndex);

    // ── Commit shapes: who sits where afterwards, what gets blanked, whose path is refreshed ───────────────

    // Members are seated in the order given; the creator mints every keyed node.
    static CommitShape shapeCreate(const std::vector<std::string>& memberIds, const std::string& creatorId);

    // `positions` are index-aligned with `newMemberIds`: blanks a removal left, or appended contiguously. The adder
    // mints the newcomers' paths below its own.
    static CommitShape shapeAddition(
        const TreeGroupState& state,
        const std::vector<std::string>& newMemberIds,
        const std::vector<std::uint32_t>& positions,
        const std::string& adderId
    );

    // Refuses a remover who is among the leaving: the remover mints the next grant key. Blanks the leavers'
    // knowledge closure, which needs `state.setters` for every filled node (std::invalid_argument otherwise).
    // `keepSeated` is a reseat: the same blanks, the subjects left in their seats, so the remover's path wraps to the
    // long-term keys they have now.
    static CommitShape shapeRemoval(
        const TreeGroupState& state,
        const std::vector<std::string>& leavingUserIds,
        const std::string& removerId,
        bool keepSeated = false
    );

    static CommitShape shapeSelfUpdate(const TreeGroupState& state, const std::string& memberId);

    // The members a commit of this shape wraps to directly — whose long-term public keys it needs. Ascending.
    static std::vector<std::string> recipients(const TreeGroupState& state, const CommitShape& shape);

    // ── Planning: one commit each. Member keys come from `setMemberKeyStrings` (newcomers' from the arguments). ──

    // Epoch 1, a fresh grant key.
    CommitPlan planCreate(
        const std::vector<TreeMember>& members,
        const std::string& creatorId,
        const privmx::crypto::PrivateKey& signer
    );

    // Same epoch and grant key, which must already be in the cache (climb first).
    CommitPlan planAddition(
        const TreeGroupState& state,
        const std::vector<TreeMember>& newMembers,
        const std::vector<std::uint32_t>& positions,
        const std::string& adderId,
        const privmx::crypto::PrivateKey& signer
    );

    // Next epoch, a fresh grant key.
    CommitPlan planRemoval(
        const TreeGroupState& state,
        const std::vector<std::string>& leavingUserIds,
        const std::string& removerId,
        const privmx::crypto::PrivateKey& signer,
        bool keepSeated = false
    );

    // Next epoch, a fresh grant key, no node touched: the one grant edge, wrapped to the root's published key, or
    // in a one-leaf tree (whose root is the sole member's leaf) to the rotator's own key, `signer`. `state` must
    // carry every record (the "plan" view): the statement signs its tree hash, which a rotation leaves as it is.
    CommitPlan planRotation(
        const TreeGroupState& state,
        const std::string& rotatorId,
        const privmx::crypto::PrivateKey& signer
    );

    // Same epoch and grant key, which must already be in the cache (climb first).
    CommitPlan planSelfUpdate(
        const TreeGroupState& state,
        const std::string& memberId,
        const privmx::crypto::PrivateKey& signer
    );

    // Supplies the members' long-term public keys, which are not part of the tree state, as base58 strings parsed
    // only when a wrap needs one. Replaces any keys supplied before.
    void setMemberKeyStrings(std::map<std::string, std::string> membersByUserId);

    static std::optional<std::uint32_t> positionOf(const TreeGroupState& state, const std::string& userId);

    // ── Primitives, exposed for tests and for the ladder module ─────────────

    // `label` is sealed in front of the key; `unwrapKey` refuses a blob that does not start with it.
    static std::string wrapKey(
        const privmx::crypto::PrivateKey& keyToWrap,
        const privmx::crypto::PublicKey& to,
        const privmx::crypto::PrivateKey& signer,
        const std::string& label = ""
    );

    static std::optional<privmx::crypto::PrivateKey> unwrapKey(
        const std::string& blob,
        const privmx::crypto::PrivateKey& with,
        const std::string& label = ""
    );

private:
    // `resolution` into `out`: the node itself when it is occupied or keyed, else its children resolved in turn.
    static void resolveInto(const TreeGroupState& state, std::uint32_t nodeIndex, std::vector<std::uint32_t>& out);

    // `node` if keyed, and every keyed ancestor of it up to the root: what a holder of `node`'s key can climb to.
    static void climbInto(std::uint32_t node, std::uint32_t numLeaves, std::set<std::uint32_t>& out);

    // The edge that carries an ancestor's key down to the node we stand on, as the current state describes it: from a
    // filled node still on our path above us, at that node's current generation. A leftover edge of an older state
    // fails one of those and is passed over rather than followed into a key that no longer verifies.
    template<typename AddressedToUs>
    static const TreeEdge* findClimbingEdge(
        const TreeGroupState& state,
        const AddressedToUs& addressedToUs,
        const std::vector<std::uint32_t>& above
    ) {
        for (const TreeEdge& edge : state.edges) {
            if (edge.isGrantEdge || !addressedToUs(edge)) {
                continue;
            }
            if (std::find(above.begin(), above.end(), edge.parentIndex) == above.end()) {
                continue;
            }
            const TreeNodeState* parent = state.findRecord(edge.parentIndex);
            if (parent != nullptr && parent->publicKey.has_value() && parent->generation == edge.parentGeneration) {
                return &edge;
            }
        }
        return nullptr;
    }

    // The single planner behind every operation (§6): blank `shape.blanked`, mint fresh keys for
    // `shape.filledOffPath` and the committer's keyed path, and wrap each of them to the resolution of its children
    // on the resulting state.
    CommitPlan commit(
        const TreeGroupState& state,
        CommitShape shape,
        std::uint32_t epoch,
        const privmx::crypto::PrivateKey& grantKey,
        const privmx::crypto::PrivateKey& signer
    );

    // The records a commit of this shape starts from: blanked nodes lose their key, keep their generation.
    static TreeGroupState postState(const TreeGroupState& state, const CommitShape& shape);

    privmx::crypto::PrivateKey currentGrantKey(const TreeGroupState& state) const;

    // Parsed on first use.
    std::optional<privmx::crypto::PublicKey> memberKey(const std::string& userId);

    TreeKeyCache& _cache;
    // Parsed keys: newcomers' from planning, or filled in on demand from the strings below.
    std::map<std::string, privmx::crypto::PublicKey> _memberKeys;
    // Unparsed roster from `setMemberKeyStrings`, base58-DER per user id.
    std::map<std::string, std::string> _memberKeyStrings;
};

} // namespace keytree
} // namespace group
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_GROUP_KEYTREE_TREEKEYS_HPP_
