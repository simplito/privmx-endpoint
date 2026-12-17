/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include <map>
#include <optional>
#include <string>

#include <gtest/gtest.h>

#include <privmx/crypto/ecc/ECC.hpp>
#include <privmx/crypto/ecc/PrivateKey.hpp>
#include <privmx/crypto/ecc/PublicKey.hpp>
#include <privmx/utils/Base58.hpp>

#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/crypto/FormatHash.hpp>
#include <privmx/endpoint/core/crypto/KeyFormats.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/crypto/PublicKey.hpp>
#include <privmx/endpoint/core/crypto/PublicKeyCache.hpp>

using namespace privmx::endpoint::core;

namespace legacy = privmx::crypto;

namespace {

// One secret in the two encodings that still exist, so the two stacks can be compared on it.
//
// `IDENTITY` is what `core::PrivateKey` reads and writes: `Base58Check(tag || secret)`, the only
// private-key encoding since 3.0.0. `LEGACY_WIF` is the same 32 bytes as a WIF, which only
// `privmx::crypto` still accepts — it holds bare curve scalars for the transport, where an algorithm
// tag would mean nothing.
//
// The WIF is a vector from pmx-crypto's own test set (ProviderTest_FromWifAndToWif); the tagged form
// is that vector's secret under tag 0x84.
const std::string LEGACY_WIF{"L1YwTwAr8dQCBzfmXBzh6ggBkYbLuu15Tc7s4bajrRNDbsogs9a5"};
const std::string IDENTITY{"5SaBbLrGNMQWFHhkDM4urUesEtHyvbgeQeXDkpa75P4e6X4hnCY"};
const std::string MESSAGE{"A message to be signed"};

} // namespace

namespace {

/**
 * The cases below describe secp256k1: they compare against the old implementation, which has no
 * other curve, or they reason about compressed and uncompressed points.
 *
 * Under `PRIVMX_DEFAULT_KEY_ALGORITHM=ed25519` the endpoint correctly builds a different kind of
 * key, so these comparisons have nothing to say rather than something false. They skip, which keeps
 * the suite honest about which build it is describing.
 */
bool isSecp256k1Build() {
    return defaultKeyAlgorithm() == privmx::cryptoservice::AsymAlg::secp256k1;
}

} // namespace

#define SKIP_UNLESS_SECP256K1()                                                                                        \
    if (!isSecp256k1Build())                                                                                           \
    GTEST_SKIP() << "describes secp256k1; this build generates other keys"

// ---------------------------------------------------------------------------------------------
// Compatibility with the old implementation. This is the precondition for migrating 76 files: if
// any of these tests failed, swapping the modules would change the data on the wire, not just the
// types in the code.
// ---------------------------------------------------------------------------------------------

/**
 * There is one private-key encoding, and a WIF is not it.
 *
 * A WIF holds a bare elliptic curve scalar and names no algorithm. That was enough while an identity
 * *was* such a scalar; it is not now. Every identity is a signing key plus an X25519 key, and a
 * post-quantum one has no curve scalar at all — pmx-crypto's own `KeyFormat::Wif` is EC-only for the
 * same reason. So `Base58Check(tag || secret)` is the only form the endpoint reads or writes, and a
 * WIF is refused rather than accepted as a second spelling of the same key.
 *
 * The legacy `privmx::crypto` key still is that bare scalar, because the transport needs one. It is
 * not an identity and does not try to be.
 */
TEST(Keys, TheTaggedEncodingIsTheOnlyPrivateKeyFormat) {
    const PrivateKey identity = PrivateKey::fromBase58(IDENTITY);

    EXPECT_EQ(IDENTITY, identity.toBase58()) << "the tagged form round-trips to itself";
    EXPECT_EQ(
        identity.getPublicKey().toBase58DER(),
        PrivateKey::fromBase58(identity.toBase58()).getPublicKey().toBase58DER()
    );

    // The WIF naming the very same secret is refused, not read as this key.
    EXPECT_THROW(PrivateKey::fromBase58(LEGACY_WIF), Exception);
    // While the legacy stack still reads it, and still answers with a WIF.
    EXPECT_EQ(LEGACY_WIF, legacy::PrivateKey::fromWIF(LEGACY_WIF).toWIF());
    // Both name one secret, which is what makes them two spellings of the same thing.
    EXPECT_EQ(legacy::PrivateKey::fromWIF(LEGACY_WIF).getPrivateEncKey(), identity.getPrivateEncKey());
}

/// What the tagged encoding carries, now that an identity is two keys.
///
/// It used to be `tag || the legacy implementation's DER`, byte for byte, because an identity *was*
/// a bare secp256k1 point. It is now `tag || compressed point (33) || x25519 (32)`, and the legacy
/// stack has no say in it — that stack holds transport keys, not identities.
TEST(Keys, TaggedEncodingCarriesBothHalves) {
    SKIP_UNLESS_SECP256K1();
    const auto priv = PrivateKey::fromBase58(IDENTITY);
    constexpr std::size_t COMPRESSED_POINT = 33;
    constexpr std::size_t X25519 = 32;

    const std::string der = priv.getPublicKey().toDER();
    ASSERT_EQ(COMPRESSED_POINT + X25519, der.size());
    EXPECT_TRUE(der.front() == '\x02' || der.front() == '\x03') << "the signing half is a compressed point";

    const std::string tagged = priv.getPublicKey().toBase58DER();
    const auto decoded = decodeTaggedPublicKey(tagged);
    EXPECT_EQ(der.substr(0, COMPRESSED_POINT), decoded.rawKey);
    EXPECT_EQ(der.substr(COMPRESSED_POINT), decoded.rawAgreementKey);
    EXPECT_EQ(priv.algorithm(), decoded.algorithm);
    // And it round-trips as one identity.
    EXPECT_EQ(tagged, PublicKey::fromBase58DER(tagged).toBase58DER());
}

TEST(Keys, RawPrivatePartMatchesLegacy) {
    EXPECT_EQ(legacy::PrivateKey::fromWIF(LEGACY_WIF).getPrivateEncKey(), PrivateKey::fromBase58(IDENTITY).getPrivateEncKey());
}

/// `fromRaw` builds an identity from a secret, and does so deterministically.
///
/// It no longer agrees with `legacy::ECC::fromPrivateKey` on the same bytes, and cannot: the legacy
/// key *is* that scalar, while an identity derives its signing half from it and gains an X25519 half
/// besides. What has to hold is that the same secret always yields the same identity, since that is
/// what makes a WIF or a tagged secret worth storing.
TEST(Keys, FromRawIsDeterministicInTheSecret) {
    SKIP_UNLESS_SECP256K1();
    const std::string raw = legacy::PrivateKey::fromWIF(LEGACY_WIF).getPrivateEncKey();

    EXPECT_EQ(PrivateKey::fromRaw(raw).toBase58(), PrivateKey::fromRaw(raw).toBase58());
    EXPECT_EQ(
        PrivateKey::fromRaw(raw).getPublicKey().toBase58DER(),
        PrivateKey::fromRaw(raw).getPublicKey().toBase58DER()
    );
    // And a WIF names the same secret, so it names the same identity.
    EXPECT_EQ(PrivateKey::fromRaw(raw).toBase58(), PrivateKey::fromBase58(IDENTITY).toBase58());
    EXPECT_NE(legacy::PrivateKey(legacy::ECC::fromPrivateKey(raw)).toWIF(), PrivateKey::fromRaw(raw).toBase58());
}

/// An identity cannot agree a shared secret with a bare elliptic curve key, and says so.
///
/// This used to assert the opposite — that `derive` matched the legacy stack byte for byte — and it
/// held while an identity *was* its secp256k1 scalar. Since every identity became composed, the two
/// agree over different things: the legacy key does Diffie-Hellman on secp256k1, the identity on its
/// X25519 half. There is no shared secret to compare.
///
/// What matters is the shape of the refusal. A bare key reaches `derive` with no agreement half, and
/// substituting the signing half for it handed an elliptic curve key to an X25519 agreement — which
/// OpenSSL answers by aborting the process. It has to be an exception the caller can catch.
TEST(Keys, DeriveRefusesAPeerWithNoAgreementHalf) {
    SKIP_UNLESS_SECP256K1();
    const auto legacyPeer = legacy::PrivateKey::generateRandom();
    const auto priv = PrivateKey::fromBase58(IDENTITY);
    const auto bare = PublicKey::fromDER(legacyPeer.getPublicKey().toDER());

    EXPECT_THROW(priv.derive(bare), MalformedEncryptionKeyException);
    // Two identities, on the other hand, agree normally.
    const auto peer = PrivateKey::generateRandom();
    EXPECT_EQ(priv.derive(peer.getPublicKey()), peer.derive(priv.getPublicKey()));
}

/**
 * The most important compatibility test: a signature made by the new implementation has to pass
 * verification by the old one, and the other way round. It guards against the Compact /
 * CompactWithHash mix-up.
 *
 * Deliberately **not** skipped on a build that generates other keys, unlike its neighbours. A WIF
 * names secp256k1 by being one, so both sides here are secp256k1 keys whatever
 * `PRIVMX_DEFAULT_KEY_ALGORITHM` says, and the old stack knows no other curve anyway. Skipping it
 * once hid a double SHA-256 in the old wrapper for as long as only Ed25519 builds were run: those
 * never reach it, because a split identity signs through the new implementation instead — so the
 * suite was green while every secp256k1 login was refused by the bridge.
 */
TEST(Keys, SignaturesVerifyAcrossImplementations) {
    const auto priv = PrivateKey::fromBase58(IDENTITY);
    const std::string sig = priv.signToCompactSignatureWithHash(MESSAGE);
    EXPECT_EQ(65u, sig.size());

    // The two stacks can no longer be handed the same key: a `core::PrivateKey` is an identity and
    // derives its signing half from the secret, while a `legacy::PrivateKey` is the secret's own
    // scalar. So the comparison is made the other way round — the identity's signing half is handed
    // to the old verifier as a bare point, which is exactly what `toDER`'s first 33 bytes are.
    //
    // That still catches what this test exists for. The old wrapper once hid a double SHA-256, and
    // the two implementations agreeing on a signature is what pins `Compact` against
    // `CompactWithHash`. Only the key plumbing changed; the property did not.
    constexpr std::size_t COMPRESSED_POINT = 33;
    const std::string signingPoint = priv.getPublicKey().toDER().substr(0, COMPRESSED_POINT);
    EXPECT_TRUE(legacy::PublicKey::fromDER(signingPoint).verifyCompactSignatureWithHash(MESSAGE, sig))
        << "the old verification does not accept a new signature";

    // And the new verifier agrees with itself over the whole identity, not just the point.
    EXPECT_TRUE(priv.getPublicKey().verifyCompactSignatureWithHash(MESSAGE, sig));
}

TEST(Keys, SignatureIsRejectedForOtherMessageAndKey) {
    const auto priv = PrivateKey::fromBase58(IDENTITY);
    const std::string sig = priv.signToCompactSignatureWithHash(MESSAGE);

    EXPECT_FALSE(priv.getPublicKey().verifyCompactSignatureWithHash(MESSAGE + "!", sig));
    EXPECT_FALSE(PrivateKey::generateRandom().getPublicKey().verifyCompactSignatureWithHash(MESSAGE, sig));
}

// ---------------------------------------------------------------------------------------------
// A key carries its own algorithm.
//
// Users' keys may be of any algorithm, so signing and verification have to follow what the **key**
// carries, not a compile-time constant. With a single algorithm the difference is invisible — these
// tests pin the mechanism, so that adding a second one (Ed25519 is planned) does not require
// sweeping through every place that signs.
// ---------------------------------------------------------------------------------------------

TEST(KeyAlgorithm, ImportedKeysRememberWhatTheyWereParsedAs) {
    // A WIF *is* a secp256k1 private key by construction, so it reads as one on every build —
    // `defaultKeyAlgorithm()` has no say here. See `AWifReadsAsSecp256k1OnEveryBuild` below.
    const PrivateKey priv = PrivateKey::fromBase58(IDENTITY);

    EXPECT_EQ(privmx::cryptoservice::AsymAlg::secp256k1, priv.algorithm());
    // The public key inherits the private half's algorithm — otherwise a signature made with one
    // would be verified under the other's scheme.
    EXPECT_EQ(priv.algorithm(), priv.getPublicKey().algorithm());
    EXPECT_EQ(priv.algorithm(), PublicKey::fromBase58DER(priv.getPublicKey().toBase58DER()).algorithm());

    // Generation is the one place the build option applies — it says what *new* keys are made of.
    EXPECT_EQ(defaultKeyAlgorithm(), PrivateKey::generateRandom().algorithm());
}

// ---------------------------------------------------------------------------------------------
// A private key names its own algorithm too.
//
// A build option sets a default for keys we *make*; it must not decide which existing keys work. If
// reading a private key consulted the build, the same string would be a different identity — or none
// — depending on how the library happened to be configured, and a user with an Ed25519 key could not
// log in through a client someone built with the secp256k1 default.
// ---------------------------------------------------------------------------------------------

TEST(KeyAlgorithm, AWifReadsAsSecp256k1OnEveryBuild) {
    const PrivateKey priv = PrivateKey::fromBase58(IDENTITY);

    EXPECT_EQ(privmx::cryptoservice::AsymAlg::secp256k1, priv.algorithm());
    // It goes back out tagged, not as the string it came from — see `AWifIsReadForItsSecretAndComesBackTagged`.
    EXPECT_EQ(priv.algorithm(), PrivateKey::fromBase58(priv.toBase58()).algorithm());
}

TEST(KeyAlgorithm, ATaggedPrivateKeyRoundTripsThroughItsOwnAlgorithm) {
    for (const auto algorithm :
         {privmx::cryptoservice::AsymAlg::secp256k1, privmx::cryptoservice::AsymAlg::ED25519}) {
        const std::string secret = PrivateKey::fromBase58(IDENTITY).getPrivateEncKey();
        ASSERT_EQ(32u, secret.size());

        const std::string encoded = encodePrivateKey(secret, algorithm);
        const TaggedPrivateKey decoded = decodePrivateKey(encoded);

        EXPECT_EQ(algorithm, decoded.algorithm) << "the tag did not survive the encoding";
        EXPECT_EQ(secret, decoded.secret);
        // Independent of the build: the same string gives the same identity wherever it is read.
        EXPECT_EQ(algorithm, PrivateKey::fromBase58(encoded).algorithm());
    }
}

/// The point of the whole exercise: a key generated by an Ed25519 build is usable by a secp256k1
/// build and the other way round, because the key says which it is.
TEST(KeyAlgorithm, AnEd25519IdentityLoadsOnAnyBuild) {
    const std::string secret = PrivateKey::fromBase58(IDENTITY).getPrivateEncKey();
    const PrivateKey priv = PrivateKey::fromBase58(encodePrivateKey(secret, privmx::cryptoservice::AsymAlg::ED25519));

    EXPECT_EQ(privmx::cryptoservice::AsymAlg::ED25519, priv.algorithm());
    // Both halves of the composed identity are there, so it can sign *and* agree container keys —
    // being able to parse the key would be worth nothing without that.
    const std::string signature = priv.signToCompactSignatureWithHash(MESSAGE);
    EXPECT_EQ(64u, signature.size());
    EXPECT_TRUE(priv.getPublicKey().verifyCompactSignatureWithHash(MESSAGE, signature));
    EXPECT_FALSE(
        priv.derive(
                PrivateKey::fromBase58(encodePrivateKey(std::string(32, '\x07'), privmx::cryptoservice::AsymAlg::ED25519))
                    .getPublicKey()
        )
            .empty()
    );

    // The identity survives an export/import cycle whole — `toBase58` has to emit the tagged form here,
    // since pmx-crypto's WIF is EC-only and could not carry it.
    EXPECT_EQ(priv.getPublicKey().toBase58DER(), PrivateKey::fromBase58(priv.toBase58()).getPublicKey().toBase58DER());
}

/**
 * Raw bytes name no algorithm, so `fromRaw` and `generateRandom` must take one when the key has to
 * match something that already exists.
 *
 * This is what a container key being reused as a keypair depends on — an inbox derives its entry
 * keypair from the container key, and a reader on a differently configured build would otherwise
 * derive a different keypair from the very same bytes and open nothing.
 */
TEST(KeyAlgorithm, DerivedAndGeneratedKeysHonourTheAlgorithmTheyAreGiven) {
    const std::string secret = PrivateKey::fromBase58(IDENTITY).getPrivateEncKey();

    // Every algorithm an identity can be, the post-quantum one included: a build defaulting to one of
    // them must still be able to mint the others, or a client could not join a context unlike itself.
    for (const auto algorithm :
         {privmx::cryptoservice::AsymAlg::secp256k1, privmx::cryptoservice::AsymAlg::ED25519,
          privmx::cryptoservice::AsymAlg::X25519MLKEM768}) {
        EXPECT_EQ(algorithm, PrivateKey::fromRaw(secret, algorithm).algorithm());
        EXPECT_EQ(algorithm, PrivateKey::generateRandom(algorithm).algorithm());
        // Deterministic, so two readers of the same container key reach the same keypair.
        EXPECT_EQ(
            PrivateKey::fromRaw(secret, algorithm).getPublicKey().toBase58DER(),
            PrivateKey::fromRaw(secret, algorithm).getPublicKey().toBase58DER()
        );
    }

    // The same bytes under two algorithms are two different keys — which is exactly why the
    // algorithm cannot be left to the build.
    EXPECT_NE(
        PrivateKey::fromRaw(secret, privmx::cryptoservice::AsymAlg::secp256k1).getPublicKey().toBase58DER(),
        PrivateKey::fromRaw(secret, privmx::cryptoservice::AsymAlg::ED25519).getPublicKey().toBase58DER()
    );
}

/**
 * Minting an identity that has to live beside others takes its algorithm from one of them.
 *
 * This is the gap that made a client built for one algorithm unusable against a context made of
 * another: `generateRandom()` can only answer with what the build was configured with, and what a new
 * identity has to be is a property of where it is going, which the build cannot know.
 */
TEST(KeyAlgorithm, AKeyMintedLikeAnotherSharesItsAlgorithmAndCanAgreeWithIt) {
    for (const auto algorithm :
         {privmx::cryptoservice::AsymAlg::secp256k1, privmx::cryptoservice::AsymAlg::ED25519,
          privmx::cryptoservice::AsymAlg::X25519MLKEM768}) {
        const PrivateKey seated = PrivateKey::generateRandom(algorithm);
        const PrivateKey newcomer = PrivateKey::generateRandomLike(seated.getPublicKey());

        EXPECT_EQ(algorithm, newcomer.algorithm());
        EXPECT_NE(seated.getPublicKey().toBase58DER(), newcomer.getPublicKey().toBase58DER()) << "not fresh";
        // The point of matching: a container key can be wrapped between the two. Diffie-Hellman across
        // two algorithms has no meaning, so this is what `generateRandom()` would have broken.
        EXPECT_FALSE(newcomer.derive(seated.getPublicKey()).empty());
        EXPECT_EQ(newcomer.derive(seated.getPublicKey()), seated.derive(newcomer.getPublicKey()));
    }
}

TEST(KeyAlgorithm, APrivateKeyThatNamesNothingWeCanReadIsRefused) {
    // Right length, tag of no algorithm in the registry.
    const std::string unknownTag = privmx::utils::Base58::encodeWithChecksum(
        std::string(1, '\x7F') + std::string(32, '\x01'), FormatHash::sha256
    );
    EXPECT_THROW(decodePrivateKey(unknownTag), MalformedEncryptionKeyException);
    // Known tag, wrong length — a truncated key must not quietly become a valid identity.
    const std::string shortSecret = privmx::utils::Base58::encodeWithChecksum(
        std::string(1, '\x82') + std::string(16, '\x01'), FormatHash::sha256
    );
    EXPECT_THROW(decodePrivateKey(shortSecret), MalformedEncryptionKeyException);
    EXPECT_THROW(encodePrivateKey(std::string(16, '\x01'), defaultKeyAlgorithm()), MalformedEncryptionKeyException);
}

/// As `pmx-crypto` sees it, the uncompressed form is a different algorithm (same curve, different
/// data format). The key should remember the one it was read with, not the default.
TEST(KeyAlgorithm, AnUncompressedImportRemembersItsOwnFormat) {
    SKIP_UNLESS_SECP256K1();
    const PrivateKey priv = PrivateKey::fromBase58(IDENTITY);
    const std::string uncompressed = legacy::PrivateKey::fromWIF(LEGACY_WIF).getPublicKey().getEcc().getPublicKey(false);
    ASSERT_EQ(65u, uncompressed.size());

    const PublicKey imported = PublicKey::fromDER(uncompressed);

    EXPECT_EQ(privmx::cryptoservice::AsymAlg::secp256k1, imported.algorithm());
    // A different algorithm in the registry, yet the same key — the export returns to the compressed form.
    EXPECT_EQ(priv.getPublicKey().toBase58DER(), imported.toBase58DER());
}

/// A signature made with a key verifies under that key's own scheme — including when the public key
/// arrived in a different format from the private one.
TEST(KeyAlgorithm, SigningAndVerifyingFollowTheKey) {
    SKIP_UNLESS_SECP256K1();
    const PrivateKey priv = PrivateKey::fromBase58(IDENTITY);
    const std::string signature = priv.signToCompactSignatureWithHash(MESSAGE);

    EXPECT_TRUE(priv.getPublicKey().verifyCompactSignatureWithHash(MESSAGE, signature));

    const std::string uncompressed = legacy::PrivateKey::fromWIF(LEGACY_WIF).getPublicKey().getEcc().getPublicKey(false);
    EXPECT_TRUE(PublicKey::fromDER(uncompressed).verifyCompactSignatureWithHash(MESSAGE, signature));
}

TEST(KeyAlgorithm, TheRegistryKnowsExactlyWhatItCanUse) {
    EXPECT_TRUE(isSupportedKeyAlgorithm(defaultKeyAlgorithm()));
    EXPECT_TRUE(isSupportedKeyAlgorithm(privmx::cryptoservice::AsymAlg::secp256k1));
    EXPECT_TRUE(isSupportedKeyAlgorithm(privmx::cryptoservice::AsymAlg::ED25519));
    // Still a refusal under its own name for anything the registry does not cover, rather than a
    // signature under some guessed scheme.
    EXPECT_FALSE(isSupportedKeyAlgorithm(privmx::cryptoservice::AsymAlg::MLDSA65));
    EXPECT_THROW(signatureSchemeFor(privmx::cryptoservice::AsymAlg::MLDSA65), UnsupportedKeyAlgorithmException);
}

// ---------------------------------------------------------------------------------------------
// Value semantics — the reason the wrapper exists at all.
// ---------------------------------------------------------------------------------------------

TEST(Keys, DefaultConstructedIsEmpty) {
    EXPECT_TRUE(PublicKey().empty());
    EXPECT_TRUE(PrivateKey().empty());
    EXPECT_THROW(PublicKey().toBase58DER(), MalformedEncryptionKeyException);
    EXPECT_THROW(PrivateKey().toBase58(), MalformedEncryptionKeyException);
}

TEST(Keys, PublicKeyComparesByValueNotByHandle) {
    const auto base58 = PrivateKey::fromBase58(IDENTITY).getPublicKey().toBase58DER();

    // Two independent parses of the same data have to compare equal.
    EXPECT_EQ(PublicKey::fromBase58DER(base58), PublicKey::fromBase58DER(base58));
    EXPECT_NE(PublicKey::fromBase58DER(base58), PrivateKey::generateRandom().getPublicKey());
    EXPECT_EQ(PublicKey(), PublicKey());
    EXPECT_NE(PublicKey(), PublicKey::fromBase58DER(base58));
}

TEST(Keys, WorksInsideStandardContainers) {
    // Exactly the uses group/keytree relies on.
    std::map<std::string, PublicKey> byUser;
    byUser.emplace("alice", PrivateKey::generateRandom().getPublicKey());
    std::optional<PrivateKey> maybeKey;
    EXPECT_FALSE(maybeKey.has_value());
    maybeKey = PrivateKey::fromBase58(IDENTITY);

    ASSERT_TRUE(maybeKey.has_value());
    EXPECT_EQ(PrivateKey::fromBase58(IDENTITY).toBase58(), maybeKey->toBase58());
    EXPECT_EQ(1u, byUser.count("alice"));

    const PublicKey copy = byUser.at("alice");
    EXPECT_EQ(copy, byUser.at("alice"));
}

/// The old implementation accepted a public key in both forms, and external data (a key extracted
/// from a PGP block) arrives uncompressed. The wrapper's first version handled only 33 B and broke
/// `convertPGPAsn1KeyToBase58DERKey`.
TEST(Keys, FromDerAcceptsCompressedAndUncompressed) {
    SKIP_UNLESS_SECP256K1();
    const auto legacyPub = legacy::PrivateKey::fromWIF(LEGACY_WIF).getPublicKey();
    const std::string compressed = legacyPub.toDER();
    const std::string uncompressed = legacyPub.getEcc().getPublicKey(false);

    ASSERT_EQ(33u, compressed.size());
    ASSERT_EQ(65u, uncompressed.size());

    // Both forms describe the same key, so they have to give the same canonical form — under the one
    // secp256k1 tag, even though the uncompressed import is a different `AsymAlg` internally. A second
    // spelling would make a key stop comparing equal to itself.
    EXPECT_EQ(PublicKey::fromDER(compressed), PublicKey::fromDER(uncompressed));
    EXPECT_EQ(PublicKey::fromDER(compressed).toBase58DER(), PublicKey::fromDER(uncompressed).toBase58DER());
    EXPECT_EQ(compressed, decodeTaggedPublicKey(PublicKey::fromDER(uncompressed).toBase58DER()).rawKey);
}

TEST(Keys, MalformedInputIsRejected) {
    EXPECT_ANY_THROW(PublicKey::fromBase58DER("this-is-not-a-key"));
    EXPECT_ANY_THROW(PrivateKey::fromBase58("this-is-not-a-wif"));
}

/// The cut: a key in the pre-3.0.0 encoding is refused by name, not read as secp256k1 by assumption.
TEST(Keys, AnUntaggedKeyIsRefused) {
    SKIP_UNLESS_SECP256K1();
    const auto legacyPub = legacy::PrivateKey::fromWIF(LEGACY_WIF).getPublicKey();

    EXPECT_ANY_THROW(PublicKey::fromBase58DER(legacyPub.toBase58DER()));
    EXPECT_NO_THROW(PublicKey::fromBase58DER(PublicKey::fromDER(legacyPub.toDER()).toBase58DER()));
}

// ---------------------------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------------------------

TEST(PublicKeyCacheTest, ReturnsSameKeyAndCountsEntries) {
    auto cache = PublicKeyCache::getInstance();
    cache->clear();
    const auto base58 = PrivateKey::fromBase58(IDENTITY).getPublicKey().toBase58DER();

    const PublicKey first = cache->fromBase58DER(base58);
    const PublicKey second = cache->fromBase58DER(base58);

    EXPECT_EQ(first, second);
    EXPECT_EQ(base58, first.toBase58DER());
    EXPECT_EQ(1u, cache->size());
    cache->clear();
    EXPECT_EQ(0u, cache->size());
}

TEST(PublicKeyCacheTest, DoesNotCacheUnparsableKey) {
    auto cache = PublicKeyCache::getInstance();
    cache->clear();

    EXPECT_ANY_THROW(cache->fromBase58DER("this-is-not-a-key"));
    EXPECT_EQ(0u, cache->size());
}
