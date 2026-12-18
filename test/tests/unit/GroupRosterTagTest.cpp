/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

/**
 * The three attestations a group carries, one per plane.
 *
 * `rosterTag` is `HMAC(content key of the epoch, epoch | members)`, committed by whoever changed the membership; the
 * members' roles are the bridge's, not in it.
 * `publicMetaTag` and `privateMetaTag` are `HMAC(content key of its epoch, "publicMeta" or "privateMeta" |
 * epoch | metaVersion)`, each committed by whoever last wrote that plane.
 *
 * The split is the point. The roster tag deliberately does **not** commit either metadata counter: those are
 * guarded by their own CAS on the bridge, not by anything a tree operation holds, so committing them left a
 * membership change stranded at a version it never landed at whenever an update interleaved. And the two
 * metadata planes do not commit each other's, which is what lets them be written independently. What each plane
 * commits is exactly what its own preconditions guard.
 *
 * The domain prefixes matter because both metadata planes carry the same block shape: without them an entry
 * could be served in the other plane's position at the same (epoch, version).
 *
 * What they give: a bridge cannot invent a member or forge metadata, because it never holds the key. Who made the
 * change is checked against the attested roster separately; whether they were a manager rather than an ordinary
 * member is not — the bridge's policy says that, and nothing signs it.
 *
 * These tests exist because each verification is one HMAC. Cheap is only good if it still refuses everything it
 * ought to, and each case below is a lie a malicious bridge would tell.
 */

#include <gtest/gtest.h>

#include <algorithm>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <privmx/utils/Utils.hpp>

#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/crypto/CryptoSuite.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/KeyProvider.hpp>
#include <privmx/endpoint/core/UserVerifier.hpp>
#include <privmx/endpoint/group/Events.hpp>
#include <privmx/endpoint/group/GroupException.hpp>
#include <privmx/endpoint/group/VarDeserializer.hpp>
#include <privmx/endpoint/group/VarSerializer.hpp>
#include <privmx/endpoint/group/encryptors/group/GroupDataEncryptorV5.hpp>
#include <privmx/endpoint/group/encryptors/group/GroupDataSchemaMapper.hpp>
#include <Poco/JSON/Object.h>
#include <privmx/endpoint/group/keytree/TreeCommits.hpp>

#include "AcceptAllVerifier.hpp"
#include "TestHelpers.hpp"

using privmx::endpoint::core::PrivateKey;

// The group's grant key as served: a real point, since the membership block's copy is compared as one.
const std::string PUB0 = PrivateKey::generateRandom().getPublicKey().toBase58DER();

// The suite every tag here is computed under. A tag is only ever compared against another computed with
// the same key entry, so one value throughout is what a real group looks like; which value it is does not
// matter to these tests, only that both ends use it.
const privmx::endpoint::core::CryptoSuite TAG_SUITE = privmx::endpoint::core::CryptoSuite::defaultForWrite();
using namespace privmx::endpoint;
using namespace privmx::endpoint::group;

class GroupRosterTag : public testing::Test {
protected:
    PrivateKey author = PrivateKey::generateRandom();
    std::string encKey = core::CryptoSuite::randomBytes(32);
    // What `serve` puts in each metadata plane.
    std::string publicMetaContent = "pub";
    std::string privateMetaContent = "priv";

    // The epoch's key as its entry opened: wrapped by `wrappedBy`, who opened the epoch.
    core::DecryptedEncKeyV2 key(const std::string& material, const std::string& wrappedBy = "alice") {
        core::DecryptedEncKeyV2 k;
        k.key = material;
        k.dio.creatorUserId = wrappedBy;
        return k;
    }

    // Each entry is its own signed object, so each carries its own `randomId` — sharing one would make a
    // reader's replay check see the group's two entries as one entry served twice.
    core::DataIntegrityObject dioFor(
        const server::GroupInfo& group,
        const std::string& authorId,
        const std::string& randomId
    ) {
        core::DataIntegrityObject dio;
        dio.creatorUserId = authorId;
        dio.creatorPubKey = author.getPublicKey().toBase58DER();
        dio.contextId = group.contextId;
        dio.resourceId = group.resourceId.value_or("");
        dio.timestamp = 1000;
        dio.randomId = randomId;
        dio.bridgeIdentity =
            core::BridgeIdentity{.url = "https://bridge.test", .pubKey = std::nullopt, .instanceId = std::nullopt};
        return dio;
    }

    // A group as the bridge would serve it, all three entries through the real encrypt path. Each plane's key
    // epoch defaults to the group's; a lower one is normal after a rotation no write to *that* plane followed.
    server::GroupInfo serve(
        const std::vector<std::string>& users,
        const std::vector<std::string>& managers,
        int64_t rosterVersion,
        int64_t keyVersion,
        const std::string& tagKey,
        int64_t publicMetaVersion = 1,
        std::optional<int64_t> publicMetaKeyVersion = std::nullopt,
        int64_t privateMetaVersion = 1,
        std::optional<int64_t> privateMetaKeyVersion = std::nullopt
    ) {
        GroupDataSchemaMapper authorMapper(author, core::Connection());
        server::GroupInfo group;
        group.id = keytree::TreeCommits::deriveGroupId("ctx1", "res1");
        group.contextId = "ctx1";
        group.resourceId = "res1";
        group.groupPubKey = PUB0;
        group.users = users;
        group.managers = managers;
        group.rosterVersion = rosterVersion;
        group.publicMetaVersion = publicMetaVersion;
        group.privateMetaVersion = privateMetaVersion;
        group.keyVersion = keyVersion;
        group.policy = policyOf({}); // every rule the managers'
        const int64_t publicMetaEpoch = publicMetaKeyVersion.value_or(keyVersion);
        const int64_t privateMetaEpoch = privateMetaKeyVersion.value_or(keyVersion);

        GroupRosterToEncryptV5 rosterToEncrypt{
            .internalMeta =
                core::ModuleInternalMetaV5{.secret = "s", .resourceId = "res1", .randomId = "rnd"},
            .dio = dioFor(group, "alice", "rnd"),
            .membership =
                dynamic::MembershipBlock{
                    .rosterTag =
                        GroupDataSchemaMapper::rosterTag(
                            TAG_SUITE, tagKey, keyVersion, rosterVersion, users, managers
                        ),
                    .groupPubKey = PUB0,
                    .keyId = "key1",
                    .keyVersion = keyVersion,
                    .rosterVersion = rosterVersion
                }
        };
        server::GroupDataEntry entry;
        entry.keyId = "key1";
        entry.data = authorMapper.encryptRoster(
            rosterToEncrypt, core::EncKey{.id = "key1", .key = core::CryptoSuite::randomBytes(32)}
        );
        group.data.push_back(entry);

        GroupPublicMetaToEncryptV5 publicMetaToEncrypt{
            .publicMeta = core::Buffer::from(publicMetaContent),
            .dio = dioFor(group, "alice", "rnd2"),
            .meta =
                dynamic::MetaBlock{
                    .metaTag =
                        GroupDataSchemaMapper::publicMetaTag(TAG_SUITE, tagKey, publicMetaEpoch, publicMetaVersion),
                    .keyId = "metaKey1",
                    .keyVersion = publicMetaEpoch,
                    .metaVersion = publicMetaVersion
                },
            // The public plane carries no key, so it is told the suite outright — here the one a
            // container of this build would write with, which is what the other planes use too.
            .suite = core::CryptoSuite::defaultForWrite()
        };
        group.publicMeta = server::GroupMetaEntry{
            .version = publicMetaVersion,
            .keyId = "metaKey1",
            .keyVersion = publicMetaEpoch,
            .data = authorMapper.encryptPublicMeta(publicMetaToEncrypt),
            .created = 1000,
            .author = "alice"
        };

        GroupPrivateMetaToEncryptV5 privateMetaToEncrypt{
            .privateMeta = core::Buffer::from(privateMetaContent),
            .dio = dioFor(group, "alice", "rnd3"),
            .meta =
                dynamic::MetaBlock{
                    .metaTag =
                        GroupDataSchemaMapper::privateMetaTag(TAG_SUITE, tagKey, privateMetaEpoch, privateMetaVersion),
                    .keyId = "metaKey1",
                    .keyVersion = privateMetaEpoch,
                    .metaVersion = privateMetaVersion
                }
        };
        group.privateMeta = server::GroupMetaEntry{
            .version = privateMetaVersion,
            .keyId = "metaKey1",
            .keyVersion = privateMetaEpoch,
            .data = authorMapper.encryptPrivateMeta(
                privateMetaToEncrypt, core::EncKey{.id = "metaKey1", .key = core::CryptoSuite::randomBytes(32)}
            ),
            .created = 1000,
            .author = "alice"
        };

        server::GroupHistoryEntryInfo hist;
        hist.keyId = "key1";
        hist.groupPubKey = PUB0;
        hist.created = 1000;
        hist.author = "alice";
        group.history.push_back(hist);
        return group;
    }
};

// -- the roster plane --

TEST_F(GroupRosterTag, AnHonestRosterVerifies) {
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_NO_THROW(verifier.assertDataIntegrity(group));
    EXPECT_NO_THROW(verifier.assertRosterIsAttested(group, key(encKey)));
}

TEST_F(GroupRosterTag, SECURITY_AGroupServedInAContextItsIdDoesNotFollowFromIsRefused) {
    // A group's id is `H(contextId, resourceId)`: the context its entries were signed in counts only through it.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    group.id = keytree::TreeCommits::deriveGroupId("ctx2", "res1");
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertDataIntegrity(group), GroupDataIntegrityException);
}

TEST_F(GroupRosterTag, ARosterServedUnderAnotherVersionIsRefused) {
    // Within an epoch the roster only grows, so every earlier roster still carries a valid tag. Pairing the
    // current `rosterVersion` with an earlier roster would hide whoever was added between, unseen by the pin.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    group.rosterVersion = 5;
    EXPECT_THROW(verifier.assertRosterIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, RosterOrderDoesNotMatter) {
    // The tag sorts before hashing, or two honest clients listing the same members differently would disagree.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    std::swap(group.users[0], group.users[1]);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_NO_THROW(verifier.assertRosterIsAttested(group, key(encKey)));
}

TEST_F(GroupRosterTag, SECURITY_AnInventedMemberIsRejected) {
    // The whole point: a bridge that adds a name nobody attested to.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    group.users.push_back("mallory");
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertRosterIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, APromotionToManagerKeepsTheTag) {
    // Roles are the bridge's and move without a roster entry: the tag binds the members, not which list they are on.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    group.users = {"carol"};
    group.managers = {"alice", "bob"};
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_NO_THROW(verifier.assertRosterIsAttested(group, key(encKey)));
    group.managers.push_back("mallory");
    EXPECT_THROW(verifier.assertRosterIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, SECURITY_ADroppedMemberIsRejected) {
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    group.users = {"bob"};
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertRosterIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, SECURITY_ATagFromAnotherGroupIsRejected) {
    // No group id inside the payload — the key is what binds a tag to its group, so this is what proves it does.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(
        verifier.assertRosterIsAttested(group, key(core::CryptoSuite::randomBytes(32))),
        GroupMembershipMismatchException
    );
}

TEST_F(GroupRosterTag, SECURITY_AHeadKeyWrappedBySomebodyOffTheRosterIsRejected) {
    // A removed member is still a context user: the UserVerifier vouches that the entry is theirs, and they can tag
    // the real roster under a key of their own choosing. Only the roster says they no longer open epochs.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertRosterIsAttested(group, key(encKey, "mallory")), GroupMembershipMismatchException);
    EXPECT_NO_THROW(verifier.assertRosterIsAttested(group, key(encKey, "bob")));
}

TEST_F(GroupRosterTag, SECURITY_AnEpochEchoedBackDifferentlyIsRejected) {
    // The epoch is what the roster tag commits now that the version is gone, so it carries the weight.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    group.keyVersion = 3;
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertRosterIsAttested(group, key(encKey)), GroupDataIntegrityException);
}

TEST_F(GroupRosterTag, AMetadataVersionEchoedBackDifferentlyLeavesTheRosterTagAlone) {
    // The roster plane commits neither metadata counter, so moving them cannot invalidate a membership change —
    // which is what used to brick a group when a metadata write interleaved with a removal's read and write.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    group.publicMetaVersion = 99;
    group.privateMetaVersion = 99;
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_NO_THROW(verifier.assertRosterIsAttested(group, key(encKey)));
}

TEST_F(GroupRosterTag, SECURITY_AnOlderCorrectlyTaggedRosterIsRejected) {
    // A tag stays valid forever, so replaying a genuine past state is the one lie it cannot catch on its own.
    // The roster version pin is what refuses it.
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    auto current = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    ASSERT_NO_THROW(verifier.assertDataIntegrity(current));
    verifier.storeVersionPins(current); // only a read that passed everything moves the pins

    auto rolledBack = serve({"bob", "carol", "mallory"}, {"alice"}, 3, 2, encKey);
    EXPECT_THROW(verifier.assertDataIntegrity(rolledBack), GroupHistoryForkException);
}

// Counter 5 served beside a validly signed version-4 entry. The roster check refuses
// it — and must refuse it without having moved the pin to 5 first, or the honest version-4 response that follows
// reads as a rollback and the group is bricked for the session.
TEST_F(GroupRosterTag, SECURITY_ARejectedResponseDoesNotMoveThePin) {
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    // The roster read of `validateAndGetAttestedRoster`, past the key resolution.
    const auto read = [&](const server::GroupInfo& group) {
        verifier.assertDataIntegrity(group);
        verifier.assertRosterIsAttested(group, key(encKey));
        verifier.storeVersionPins(group);
    };
    auto lying = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    lying.rosterVersion = 5;
    EXPECT_THROW(read(lying), GroupMembershipMismatchException);

    const auto honest = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    EXPECT_NO_THROW(read(honest))
        << "the refused response moved the pin";

    // The pin did move for the response that passed: an older one is now a rollback.
    const auto older = serve({"bob"}, {"alice"}, 3, 2, encKey);
    EXPECT_THROW(read(older), GroupHistoryForkException);
}

TEST_F(GroupRosterTag, SECURITY_AnOlderPublicMetaVersionIsRejectedIndependently) {
    // Three pins, because the counters move independently: neither an unmoved roster nor an unmoved private
    // plane may excuse a public-metadata entry that went backwards.
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    auto current = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 9, std::nullopt, 3);
    ASSERT_NO_THROW(verifier.assertDataIntegrity(current));
    verifier.storeVersionPins(current); // only a read that passed everything moves the pins

    auto rolledBack = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 8, std::nullopt, 3);
    EXPECT_THROW(verifier.assertDataIntegrity(rolledBack), GroupHistoryForkException);
}

TEST_F(GroupRosterTag, SECURITY_AnOlderPrivateMetaVersionIsRejectedIndependently) {
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    auto current = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 3, std::nullopt, 9);
    ASSERT_NO_THROW(verifier.assertDataIntegrity(current));
    verifier.storeVersionPins(current); // only a read that passed everything moves the pins

    auto rolledBack = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 3, std::nullopt, 8);
    EXPECT_THROW(verifier.assertDataIntegrity(rolledBack), GroupHistoryForkException);
}

TEST_F(GroupRosterTag, AMovedPrivateMetaVersionLeavesThePublicPlaneAlone) {
    // The metadata split, stated as a test: the two planes commit their own counters and nothing else, so a
    // write to one cannot invalidate the other's entry. This is what lets the two race and both win.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 11);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_NO_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)));
    EXPECT_NO_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)));
}

TEST_F(GroupRosterTag, SECURITY_AMissingRosterKeyIsAFailureNotAPass) {
    // It used to return quietly, reading a missing key as "not a member, nothing to check". Since the split that
    // is wrong: a member removed at epoch N still holds that epoch's metadata key but cannot reach the roster one.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    group.users.push_back("mallory");
    core::DecryptedEncKeyV2 noKey;
    noKey.error = core::asError(core::UnknownEncryptionKeyVersionException());
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertRosterIsAttested(group, noKey), GroupMembershipMismatchException);
}

// -- the metadata plane --

TEST_F(GroupRosterTag, PublicAndPrivateMetaTagsAreDomainSeparated) {
    // Two lines, and the whole reason the prefixes exist: both planes carry the same `MetaBlock` shape, so at
    // the same (epoch, version) an undomained tag would verify in either position.
    EXPECT_NE(
        GroupDataSchemaMapper::publicMetaTag(TAG_SUITE, encKey, 2, 7),
        GroupDataSchemaMapper::privateMetaTag(TAG_SUITE, encKey, 2, 7)
    );
}

TEST_F(GroupRosterTag, AnHonestMetadataEntryVerifies) {
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_NO_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)));
    EXPECT_NO_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)));
}

// A Group created with no metadata: the public plane's field is then an empty string, which its DIO checksums.
TEST_F(GroupRosterTag, EmptyMetadataVerifies) {
    publicMetaContent = "";
    privateMetaContent = "";
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_NO_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)));
    EXPECT_NO_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)));
    const auto opened = GroupDataEncryptorV5().extractPublicMeta(
        dynamic::EncryptedGroupPublicMetaV5::fromJSON(group.publicMeta.data)
    );
    EXPECT_EQ(opened.error, nullptr);
    EXPECT_EQ(opened.publicMeta.size(), 0);
}

TEST_F(GroupRosterTag, AMetadataEntryAtAnOlderEpochVerifies) {
    // The normal state after a removal: the entry stays at the epoch it was written under, and the reader
    // descends the Epoch Ladder to its key rather than having every removal rewrite it.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 5, encKey, 7, 2, 7, 2);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_NO_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)));
    EXPECT_NO_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)));
}

TEST_F(GroupRosterTag, PlanesAtDifferentEpochsBothVerify) {
    // Unreachable before the split, routine after: each plane stays at the epoch it was written under, and only
    // a write to that same plane brings it forward.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 3, encKey, 7, 1, 7, 3);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_NO_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)));
    EXPECT_NO_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)));
}

TEST_F(GroupRosterTag, SECURITY_AMetadataEntryFromAnEpochThatDoesNotExistYetIsRejected) {
    // Lagging the group's epoch is legitimate; leading it names a key nobody could have held.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, 9, 7, 9);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, SECURITY_AMetaVersionEchoedBackDifferentlyIsRejected) {
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    group.publicMetaVersion = 8;
    group.publicMeta.version = 8;
    group.privateMetaVersion = 8;
    group.privateMeta.version = 8;
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, SECURITY_AStaleMetadataEntryUnderARisingCounterIsRejected) {
    // The attack the tag exists to stop: serve version 7's entry while claiming the plane is at version 9. A
    // monotone pin cannot see it — the counter it checks is going up — so the commitment has to be in the entry.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    group.publicMetaVersion = 9;
    group.privateMetaVersion = 9;
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, SECURITY_AMetadataEntryNamingAnotherKeyIsRejected) {
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    group.publicMeta.keyId = "someoneElsesKey";
    group.privateMeta.keyId = "someoneElsesKey";
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, SECURITY_AReauthoredMetadataEnvelopeIsRejected) {
    // Why the tag is key-bound rather than merely signed: the public plane is not encrypted, so a bridge with
    // its own keypair could re-author the envelope, DIO included. Only the content key it never holds refuses.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    const std::string bridgeKey = core::CryptoSuite::randomBytes(32);
    auto forged = serve({"bob", "carol"}, {"alice"}, 4, 2, bridgeKey, 7, std::nullopt, 7);
    group.publicMeta = forged.publicMeta;
    group.privateMeta = forged.privateMeta;
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, SECURITY_APublicMetaEnvelopeServedAsThePrivateOneIsRejected) {
    // The substitution the domain prefixes exist to refuse, caught twice: deserialisation rejects it first, on
    // the missing `privateMeta` field, which is why the parse is wrapped — unwrapped it escapes as a JSON error.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    group.privateMeta = group.publicMeta;
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, SECURITY_APrivateMetaEnvelopeServedAsThePublicOneIsRejected) {
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    group.publicMeta = group.privateMeta;
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, SECURITY_AMissingMetadataKeyIsAFailureNotAPass) {
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    core::DecryptedEncKeyV2 noKey;
    noKey.error = core::asError(core::UnknownEncryptionKeyVersionException());
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, noKey), GroupMembershipMismatchException);
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, noKey), GroupMembershipMismatchException);
}

TEST_F(GroupRosterTag, SECURITY_AMetadataEntryWrittenOffTheRosterIsRefused) {
    // Anybody in the context can wrap a key of their own to the group's public grant key and tag a plane
    // under it. A former member's entry is accepted only by the remover's carry-forward, and only as it was read
    // before the removal, under the role the author held then.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    group.publicMeta.author = "dave";
    group.privateMeta.author = "dave";
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    PriorRole prior{
        .rules = keytree::TreeCommits::parseRules(policyOf({})),
        .users = {"bob", "carol"},
        .managers = {"alice", "dave"},
        .publicMeta = group.publicMeta,
        .privateMeta = group.privateMeta
    };
    EXPECT_NO_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey), prior));
    EXPECT_NO_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey), prior));
    PriorRole plainUser = prior;
    plainUser.users.push_back("dave");
    plainUser.managers = {"alice"};
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey), plainUser), GroupMembershipMismatchException)
        << "dave held no editPublicMeta then";
    PriorRole otherEntry = prior;
    otherEntry.publicMeta.version += 1;
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey), otherEntry), GroupMembershipMismatchException)
        << "not the entry read before";
}

TEST_F(GroupRosterTag, SECURITY_AMetadataPlaneWrittenWithoutItsRuleIsRefused) {
    // The role half: bob is on the roster but the group's rules, as the bridge serves them, give both planes to
    // managers only.
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    group.creator = "alice";
    group.publicMeta.author = "bob";
    group.privateMeta.author = "bob";
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    // Each plane under its own rule.
    group.policy = policyOf({{"editPublicMeta", "members"}});
    EXPECT_NO_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)));
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    group.policy = policyOf({{"editPrivateMeta", "members"}});
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    EXPECT_NO_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)));
    // A served rules object that does not parse is refused, not read as the defaults.
    group.policy = Poco::Dynamic::Var();
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
    // The key's wrapper needs no role: any member may rotate, and so author the epoch's key entry.
    group.policy = policyOf({});
    group.publicMeta.author = "alice";
    EXPECT_NO_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey, "bob")));
}

TEST_F(GroupRosterTag, SECURITY_AMetadataKeyWrappedOffTheRosterIsRefused) {
    auto group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey, 7, std::nullopt, 7);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey, "mallory")), GroupMembershipMismatchException);
    EXPECT_THROW(verifier.assertPrivateMetaIsAttested(group, key(encKey, "mallory")), GroupMembershipMismatchException);
}

// -- key separation --

TEST_F(GroupRosterTag, SECURITY_EachTagPurposeGetsItsOwnKey) {
    // The content key is also the AES key for the metadata fields and the HMAC key behind the tags. Disjoint
    // preimages are a convention someone must keep re-deriving; the subkeys make the separation structural.
    const std::string k = core::CryptoSuite::randomBytes(32);
    const std::string roster = GroupDataSchemaMapper::tagSubkey(TAG_SUITE, k, "roster-tag");
    const std::string publicMeta = GroupDataSchemaMapper::tagSubkey(TAG_SUITE, k, "publicMeta-tag");
    const std::string privateMeta = GroupDataSchemaMapper::tagSubkey(TAG_SUITE, k, "privateMeta-tag");
    EXPECT_EQ(roster.size(), 32u);
    EXPECT_NE(roster, k);
    EXPECT_NE(publicMeta, k);
    EXPECT_NE(privateMeta, k);
    EXPECT_NE(roster, publicMeta);
    EXPECT_NE(roster, privateMeta);
    EXPECT_NE(publicMeta, privateMeta);
}

TEST_F(GroupRosterTag, SECURITY_ARosterTagCannotBeReplayedAsAMetadataTag) {
    // Three tags over the same numbers under one content key. Even if a preimage change made the payloads
    // coincide, the subkeys keep them apart — the two metadata planes included, identical in shape otherwise.
    const std::string k = core::CryptoSuite::randomBytes(32);
    EXPECT_NE(
        GroupDataSchemaMapper::rosterTag(TAG_SUITE, k, 2, 7, {}, {}),
        GroupDataSchemaMapper::publicMetaTag(TAG_SUITE, k, 2, 7)
    );
    EXPECT_NE(
        GroupDataSchemaMapper::rosterTag(TAG_SUITE, k, 2, 7, {}, {}),
        GroupDataSchemaMapper::privateMetaTag(TAG_SUITE, k, 2, 7)
    );
    EXPECT_NE(
        GroupDataSchemaMapper::publicMetaTag(TAG_SUITE, k, 2, 7),
        GroupDataSchemaMapper::privateMetaTag(TAG_SUITE, k, 2, 7)
    );
}

TEST_F(GroupRosterTag, TheInternalMetaViewReadsTheRosterPlane) {
    // `prepareContainerUpdate` reads the container's `secret` from the roster head, now the only plane carrying
    // `internalMeta`. Reading it under the metadata shape threw, and the empty secret failed every roster write.
    GroupDataSchemaMapper mapper(author, core::Connection());
    server::GroupInfo group;
    group.contextId = "ctx1";
    group.resourceId = "res1";
    const core::ModuleInternalMetaV5 internalMeta{.secret = "s3cr3t", .resourceId = "res1", .randomId = "rnd"};

    const Poco::Dynamic::Var roster = mapper.encryptRoster(
        GroupRosterToEncryptV5{
            .internalMeta = internalMeta,
            .dio = dioFor(group, "alice", "rnd"),
            .membership =
                dynamic::MembershipBlock{
                    .rosterTag = "tag",
                    .groupPubKey = PUB0,
                    .keyId = "key1",
                    .keyVersion = 1,
                    .rosterVersion = 1
                }
        },
        core::EncKey{.id = "key1", .key = encKey}
    );
    EXPECT_EQ(mapper.decryptInternalMeta(roster, key(encKey)).secret, "s3cr3t");

    // And a metadata envelope yields nothing, because it carries no `internalMeta` to yield: the view's parse
    // finds the field absent rather than reading some other plane's identity.
    const Poco::Dynamic::Var publicMeta = mapper.encryptPublicMeta(
        GroupPublicMetaToEncryptV5{
            .publicMeta = core::Buffer::from(std::string("pub")),
            .dio = dioFor(group, "alice", "rnd2"),
            .meta = dynamic::MetaBlock{.metaTag = "tag", .keyId = "key1", .keyVersion = 1, .metaVersion = 1},
            .suite = core::CryptoSuite::defaultForWrite()
        }
    );
    EXPECT_EQ(mapper.decryptInternalMeta(publicMeta, key(encKey)).secret, "");
}

// -- one signature per plane: the DIO --
//
// No field of a plane carries a signature of its own. Each is authentic only through the DIO's checksum over it,
// and the DIO only if signed by the very key the envelope names as its author. Each case is one of those links cut.

class GroupPlaneSignatures : public GroupRosterTag {
protected:
    PrivateKey other = PrivateKey::generateRandom();
    GroupDataEncryptorV5 encryptor;
    server::GroupInfo group = serve({"bob", "carol"}, {"alice"}, 4, 2, encKey);

    // The plane as `signer` writes it, its DIO naming `signer` as the creator (`DIOEncryptorV1` signs no other; see
    // `resignedDio`). Deterministic but for the encrypted fields' IVs, so another signer's envelope over the same
    // input carries the same checksums.
    Poco::Dynamic::Var publicPlane(const PrivateKey& signer) {
        auto dio = dioFor(group, "alice", "rnd2");
        dio.creatorPubKey = signer.getPublicKey().toBase58DER();
        return encryptor
            .encryptPublicMeta(
                GroupPublicMetaToEncryptV5{
                    .publicMeta = core::Buffer::from(std::string("pub")),
                    .dio = dio,
                    .meta = metaBlock(),
                    .suite = core::CryptoSuite::defaultForWrite()
                },
                signer
            )
            .toJSON();
    }
    Poco::Dynamic::Var privatePlane(const PrivateKey& signer) {
        auto dio = dioFor(group, "alice", "rnd3");
        dio.creatorPubKey = signer.getPublicKey().toBase58DER();
        return encryptor
            .encryptPrivateMeta(
                GroupPrivateMetaToEncryptV5{
                    .privateMeta = core::Buffer::from(std::string("priv")), .dio = dio, .meta = metaBlock()
                },
                signer, key(encKey)
            )
            .toJSON();
    }
    Poco::Dynamic::Var rosterPlane(const PrivateKey& signer) {
        auto dio = dioFor(group, "alice", "rnd");
        dio.creatorPubKey = signer.getPublicKey().toBase58DER();
        return encryptor
            .encryptRoster(
                GroupRosterToEncryptV5{
                    .internalMeta = core::ModuleInternalMetaV5{.secret = "s", .resourceId = "res1", .randomId = "rnd"},
                    .dio = dio,
                    .membership = dynamic::MembershipBlock{
                        .rosterTag = "tag", .groupPubKey = PUB0, .keyId = "key1", .keyVersion = 2, .rosterVersion = 4
                    }
                },
                signer, key(encKey)
            )
            .toJSON();
    }
    static dynamic::MetaBlock metaBlock() {
        return dynamic::MetaBlock{.metaTag = "tag", .keyId = "metaKey1", .keyVersion = 2, .metaVersion = 1};
    }

    // `envelope` with `fields` taken from `donor`, everything else left as it was.
    static Poco::Dynamic::Var with(
        const Poco::Dynamic::Var& envelope,
        const Poco::Dynamic::Var& donor,
        const std::vector<std::string>& fields
    ) {
        auto result = privmx::utils::Utils::parseJsonObject(privmx::utils::Utils::stringifyVar(envelope));
        auto from = privmx::utils::Utils::parseJsonObject(privmx::utils::Utils::stringifyVar(donor));
        for (const auto& field : fields) {
            result->set(field, from->get(field));
        }
        return result;
    }
    static Poco::Dynamic::Var withValue(
        const Poco::Dynamic::Var& envelope,
        const std::string& field,
        const std::string& value
    ) {
        auto result = privmx::utils::Utils::parseJsonObject(privmx::utils::Utils::stringifyVar(envelope));
        result->set(field, value);
        return result;
    }
    static std::string encoded(const std::string& plain) { return privmx::utils::Base64::from(plain); }

    // `envelope`'s DIO, unchanged, but its signature made by `signer`: `DIOEncryptorV1` itself refuses to sign a
    // DIO naming somebody else's key, so a forger's is assembled by hand (`1 | length | signature | DIO`).
    static Poco::Dynamic::Var resignedDio(const Poco::Dynamic::Var& envelope, const PrivateKey& signer) {
        auto result = privmx::utils::Utils::parseJsonObject(privmx::utils::Utils::stringifyVar(envelope));
        const std::string packed = privmx::utils::Base64::toString(result->getValue<std::string>("dio"));
        const std::string dio = packed.substr(2 + static_cast<uint8_t>(packed[1]));
        const std::string signature = signer.signToCompactSignatureWithHash(dio);
        result->set(
            "dio",
            encoded(std::string(1, '\x01') + std::string(1, static_cast<char>(signature.size())) + signature + dio)
        );
        return result;
    }

    DecryptedGroupPublicMetaV5 openPublic(const Poco::Dynamic::Var& envelope) {
        return encryptor.extractPublicMeta(dynamic::EncryptedGroupPublicMetaV5::fromJSON(envelope));
    }
    DecryptedGroupPrivateMetaV5 openPrivate(const Poco::Dynamic::Var& envelope) {
        return encryptor.decryptPrivateMeta(dynamic::EncryptedGroupPrivateMetaV5::fromJSON(envelope), encKey);
    }
    DecryptedGroupRosterV5 openRoster(const Poco::Dynamic::Var& envelope) {
        return encryptor.decryptRoster(dynamic::EncryptedGroupRosterV5::fromJSON(envelope), encKey);
    }
};

TEST_F(GroupPlaneSignatures, HonestPlanesOpenAndCarryNoFieldSignature) {
    const auto publicMeta = openPublic(publicPlane(author));
    ASSERT_FALSE(publicMeta.error != nullptr);
    EXPECT_EQ(publicMeta.publicMeta.stdString(), "pub");
    ASSERT_TRUE(publicMeta.meta.has_value());
    EXPECT_EQ(publicMeta.meta->metaTag, "tag");
    const auto privateMeta = openPrivate(privatePlane(author));
    ASSERT_FALSE(privateMeta.error != nullptr);
    EXPECT_EQ(privateMeta.privateMeta.stdString(), "priv");
    const auto roster = openRoster(rosterPlane(author));
    ASSERT_FALSE(roster.error != nullptr);
    EXPECT_EQ(roster.internalMeta.secret, "s");
    EXPECT_EQ(roster.membership.rosterVersion, 4);
    // The unencrypted fields are the bare encoding of their content: no signature prefix in front of it.
    auto envelope = privmx::utils::Utils::parseJsonObject(privmx::utils::Utils::stringifyVar(publicPlane(author)));
    EXPECT_EQ(envelope->getValue<std::string>("publicMeta"), encoded("pub"));
}

TEST_F(GroupPlaneSignatures, SECURITY_APublicMetaFieldSwappedUnderTheSameDioIsRejected) {
    const auto honest = publicPlane(author);
    for (const std::string field : {"publicMeta", "meta"}) {
        const auto opened = openPublic(withValue(honest, field, encoded(field == "meta" ? "{}" : "forged")));
        EXPECT_TRUE(opened.error != nullptr) << field;
        EXPECT_FALSE(opened.meta.has_value()) << field;
    }
    // And through the attestation, which reads only the meta block the DIO covered.
    group.publicMeta.data = withValue(
        honest, "meta",
        encoded(privmx::utils::Utils::stringifyVar(
            dynamic::MetaBlock{.metaTag = "forged", .keyId = "metaKey1", .keyVersion = 2, .metaVersion = 1}.toJSON()
        ))
    );
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertPublicMetaIsAttested(group, key(encKey)), GroupMembershipMismatchException);
}

TEST_F(GroupPlaneSignatures, SECURITY_APrivateMetaFieldSwappedUnderTheSameDioIsRejected) {
    const auto honest = privatePlane(author);
    // Another ciphertext of the same plaintext under the same key: decrypts fine, but is not what the DIO covers.
    const auto reencrypted = privatePlane(author);
    EXPECT_TRUE(openPrivate(with(honest, reencrypted, {"privateMeta"})).error != nullptr);
    const auto forgedMeta = openPrivate(withValue(honest, "meta", encoded("{}")));
    EXPECT_TRUE(forgedMeta.error != nullptr);
    EXPECT_FALSE(forgedMeta.meta.has_value());
}

TEST_F(GroupPlaneSignatures, SECURITY_ARosterFieldSwappedUnderTheSameDioIsRejected) {
    const auto honest = rosterPlane(author);
    const auto reencrypted = rosterPlane(author);
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    const auto refused = [&](const Poco::Dynamic::Var& envelope) {
        server::GroupInfo served = group;
        served.data.back().data = envelope;
        EXPECT_THROW(verifier.assertDataIntegrity(served), GroupDataIntegrityException);
        EXPECT_TRUE(openRoster(envelope).error != nullptr);
    };
    refused(with(honest, reencrypted, {"internalMeta"}));
    // The internal-meta view yields the `secret` only out of the very ciphertext the DIO covers.
    EXPECT_EQ(verifier.decryptInternalMeta(with(honest, reencrypted, {"internalMeta"}), key(encKey)).secret, "");
    refused(withValue(honest, "membership", encoded("{}")));
    // The honest envelope does open, so each refusal above is the swap's doing.
    server::GroupInfo served = group;
    served.data.back().data = honest;
    EXPECT_NO_THROW(verifier.assertDataIntegrity(served));
    EXPECT_EQ(verifier.decryptInternalMeta(honest, key(encKey)).secret, "s");
}

TEST_F(GroupPlaneSignatures, SECURITY_ASwappedDioIsRejected) {
    // A DIO the author really signed, but over another entry of the same plane: its checksums do not match.
    const auto publicMeta = publicPlane(author);
    const auto otherPublicMeta = withValue(publicMeta, "publicMeta", encoded("other"));
    auto otherDio = encryptor.encryptPublicMeta(
        GroupPublicMetaToEncryptV5{
            .publicMeta = core::Buffer::from(std::string("other")),
            .dio = dioFor(group, "alice", "x"),
            .meta = metaBlock(),
            .suite = core::CryptoSuite::defaultForWrite()
        },
        author
    );
    EXPECT_FALSE(openPublic(with(otherPublicMeta, otherDio.toJSON(), {"dio"})).error != nullptr) << "control";
    EXPECT_TRUE(openPublic(with(publicMeta, otherDio.toJSON(), {"dio"})).error != nullptr);
    EXPECT_TRUE(openPrivate(with(privatePlane(author), privatePlane(author), {"dio"})).error != nullptr);
    const auto roster = rosterPlane(author);
    EXPECT_TRUE(openRoster(with(roster, rosterPlane(author), {"dio"})).error != nullptr);
    EXPECT_EQ(
        GroupDataSchemaMapper(author, core::Connection())
            .decryptInternalMeta(with(roster, rosterPlane(author), {"dio"}), key(encKey))
            .secret,
        ""
    );
    // A DIO that does not decode as one.
    EXPECT_TRUE(openPublic(withValue(publicMeta, "dio", encoded("not a dio"))).error != nullptr);
}

TEST_F(GroupPlaneSignatures, SECURITY_ADioSignedByAnotherKeyThanTheAuthorsIsRejected) {
    // Signed by `other` while naming the author's key: the signature does not verify under the key it names.
    EXPECT_FALSE(openPublic(resignedDio(publicPlane(author), author)).error != nullptr) << "control";
    EXPECT_TRUE(openPublic(resignedDio(publicPlane(author), other)).error != nullptr);
    EXPECT_TRUE(openPrivate(resignedDio(privatePlane(author), other)).error != nullptr);
    EXPECT_TRUE(openRoster(resignedDio(rosterPlane(author), other)).error != nullptr);
    // Signed by `other` and naming `other`, in the author's envelope: the DIO verifies, under the wrong identity.
    // The checksums match (same content, same IVs taken along), so only the creator check refuses it.
    const auto publicMeta = publicPlane(author);
    const auto byOther = publicPlane(other);
    EXPECT_FALSE(openPublic(byOther).error != nullptr) << "control: other's own envelope opens";
    EXPECT_TRUE(openPublic(with(publicMeta, byOther, {"dio"})).error != nullptr);
    const auto privateByOther = privatePlane(other);
    EXPECT_TRUE(openPrivate(with(privatePlane(author), privateByOther, {"dio", "privateMeta"})).error != nullptr
    );
    const auto rosterByOther = rosterPlane(other);
    const auto roster = with(rosterPlane(author), rosterByOther, {"dio", "internalMeta"});
    EXPECT_TRUE(openRoster(roster).error != nullptr);
    server::GroupInfo served = group;
    served.data.back().data = roster;
    GroupDataSchemaMapper verifier(PrivateKey::generateRandom(), core::Connection());
    EXPECT_THROW(verifier.assertDataIntegrity(served), GroupDataIntegrityException);
    EXPECT_EQ(verifier.decryptInternalMeta(roster, key(encKey)).secret, "");
}

TEST_F(GroupPlaneSignatures, SECURITY_AnEncryptedFieldUnderAnotherKeyIsRejected) {
    // The encrypted fields are authenticated (HMAC-SHA256) under the epoch's key, not merely encrypted.
    const auto opened = encryptor.decryptPrivateMeta(
        dynamic::EncryptedGroupPrivateMetaV5::fromJSON(privatePlane(author)),
        core::CryptoSuite::randomBytes(32)
    );
    EXPECT_TRUE(opened.error != nullptr);
    EXPECT_TRUE(opened.meta.has_value()) << "the DIO and the meta block verified; only the content key differs";
    EXPECT_EQ(
        GroupDataSchemaMapper(author, core::Connection())
            .decryptInternalMeta(rosterPlane(author), key(core::CryptoSuite::randomBytes(32)))
            .secret,
        ""
    );
}

// A read opens the head and the two metadata keys, never the other epochs': each one costs a grant-key resolution
// (a read and a ladder descent), which made a cold read of a group at epoch 100 take seconds.
TEST(GroupReadKeys, ResolvesOnlyTheHeadAndMetadataEpochsWhateverTheGroupsAge) {
    server::GroupInfo group;
    group.id = "grp";
    group.contextId = "ctx1";
    group.resourceId = "res1";
    std::vector<core::server::GroupKeyEntry> perEpoch;
    for (int64_t epoch = 1; epoch <= 100; ++epoch) {
        perEpoch.push_back({.keyId = "key" + std::to_string(epoch), .data = Poco::Dynamic::Var(), .groupEpoch = epoch});
    }
    group.groupKeys = std::vector<core::server::GroupKeysEntry>{{.group = "grp", .keys = perEpoch}};
    server::GroupDataEntry head;
    head.keyId = "key100";
    group.data = {head};
    group.publicMeta.keyId = "key97";
    group.privateMeta.keyId = "key100";

    core::KeyDecryptionAndVerificationRequest request;
    GroupDataSchemaMapper::addReadKeys(
        request, group, core::EncKeyLocation{.contextId = group.contextId, .resourceId = group.resourceId.value_or("")}
    );
    core::KeyProvider provider(PrivateKey::generateRandom(), [] {
        return std::make_shared<core::UserVerifier>(std::make_shared<AcceptAllVerifier>());
    });
    std::vector<int64_t> resolved;
    provider.getKeysAndVerify(request, [&](const std::string&, int64_t epoch) {
        resolved.push_back(epoch);
        return std::optional<PrivateKey>();
    });
    std::sort(resolved.begin(), resolved.end());
    EXPECT_EQ(resolved, (std::vector<int64_t>{97, 100}));
}

TEST(GroupListing, ASummaryCarriesNoRoster) {
    // What `groupList` now serves: constant-size fields only. It must parse without a roster or a statement, and
    // what `listGroups` hands on (also through the var interface) must not carry one either.
    const server::GroupSummary summary = server::GroupSummary::deserialize(
        R"({"id":"g","groupPubKey":"k","contextId":"c","createDate":1,"creator":"u","lastModificationDate":2,)"
        R"("lastModifier":"u","publicMetaVersion":1,"privateMetaVersion":1,"rosterVersion":3,"keyVersion":2,"policy":{}})"
    );
    const auto served = core::VarSerializer({})
                            .serialize(GroupDataSchemaMapper::toLibGroupSummary(summary))
                            .extract<Poco::JSON::Object::Ptr>();
    EXPECT_EQ(served->getValue<std::int64_t>("keyVersion"), 2);
    for (const char* growing : {"users", "managers", "treeCommit", "leafAssignment"}) {
        EXPECT_FALSE(served->has(growing)) << growing;
    }
}

TEST(SpaceEvents, OnePathOneEventType) {
    // spaceCreated, spaceUpdated and spaceDeleted each arrive as an event type of their own, as the Group's do.
    auto created = std::make_shared<SpaceCreatedEvent>();
    auto updated = std::make_shared<SpaceUpdatedEvent>();
    auto deleted = std::make_shared<SpaceDeletedEvent>();
    updated->data.changeKind = "rolesChanged";
    deleted->data = SpaceDeletedEventData{.spaceId = "s", .contextId = "c"};
    const core::EventHolder createdHolder(created), updatedHolder(updated), deletedHolder(deleted);
    EXPECT_TRUE(Events::isSpaceCreatedEvent(createdHolder));
    EXPECT_FALSE(Events::isSpaceUpdatedEvent(createdHolder));
    EXPECT_TRUE(Events::isSpaceUpdatedEvent(updatedHolder));
    EXPECT_EQ(Events::extractSpaceUpdatedEvent(updatedHolder).data.changeKind, "rolesChanged");
    EXPECT_TRUE(Events::isSpaceDeletedEvent(deletedHolder));
    EXPECT_EQ(Events::extractSpaceDeletedEvent(deletedHolder).data.spaceId, "s");
    EXPECT_THROW(Events::extractSpaceDeletedEvent(createdHolder), CannotExtractSpaceDeletedEventException);
    const auto serialized = core::VarSerializer({}).serialize(*deleted).extract<Poco::JSON::Object::Ptr>();
    EXPECT_EQ(serialized->getValue<std::string>("type"), "spaceDeleted");
    EXPECT_FALSE(serialized->getObject("data")->has("changeKind")) << "a deletion carries the ids only";
}

TEST(SpaceRulesVar, ARuleLeftOutTakesItsDefaultAndEveryRuleSurvives) {
    const auto json = privmx::utils::Utils::parseJsonObject(
        R"({"addGroupRecipients": "members", "addUserRecipients": "nobody", "rotateKey": "managers"})"
    );
    const SpaceRules rules = core::VarDeserializer().deserialize<SpaceRules>(json, "rules");
    EXPECT_EQ(rules.addGroupRecipients, "members");
    EXPECT_EQ(rules.addUserRecipients, "nobody");
    EXPECT_EQ(rules.rotateKey, "managers");
    EXPECT_EQ(rules.removeRecipients, "managers");
    const auto back = core::VarSerializer({}).serialize(rules).extract<Poco::JSON::Object::Ptr>();
    EXPECT_EQ(back->size(), 8u);
    EXPECT_EQ(back->getValue<std::string>("addGroupRecipients"), "members");
    EXPECT_EQ(back->getValue<std::string>("addUserRecipients"), "nobody");
    EXPECT_FALSE(back->has("addRecipients"));
}

TEST(SpaceRulesVar, AnUnknownRuleIsRefused) {
    core::VarDeserializer deserializer;
    const auto misspelt = privmx::utils::Utils::parseJsonObject(R"({"addRecipients": "members"})");
    EXPECT_THROW(deserializer.deserialize<SpaceRules>(misspelt, "rules"), core::InvalidParamsException);
    EXPECT_THROW(deserializer.deserialize<SpaceRulesUpdate>(misspelt, "rules"), core::InvalidParamsException);
    EXPECT_THROW(
        deserializer.deserialize<GroupRulesUpdate>(privmx::utils::Utils::parseJsonObject(R"({"manage": "x"})"), "rules"),
        core::InvalidParamsException
    );
}

TEST(SpaceRulesVar, AnUpdateKeepsOnlyTheRulesItNames) {
    const auto json = privmx::utils::Utils::parseJsonObject(R"({"changeRules": "nobody", "rotateKey": "members"})");
    const SpaceRulesUpdate update = core::VarDeserializer().deserialize<SpaceRulesUpdate>(json, "rules");
    EXPECT_EQ(update.changeRules, std::optional<std::string>("nobody"));
    EXPECT_EQ(update.rotateKey, std::optional<std::string>("members"));
    EXPECT_FALSE(update.addGroupRecipients.has_value()) << "no default for a rule left out";
    EXPECT_FALSE(update.editPrivateMeta.has_value());
}
