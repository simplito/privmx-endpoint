/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

/**
 * What an Ed25519 key can and cannot be used for here.
 *
 * These tests exist because "use Ed25519 instead of secp256k1" sounds like a swap and is not one.
 * secp256k1 does two jobs in this platform, and Ed25519 can only do the first:
 *
 *   - signing — DIO, author keys, roster tags, the login challenge;
 *   - **key agreement** — every container key is wrapped to each member's public key by ECIES,
 *     which is ECDH plus a symmetric layer (`EncKeyEncryptorV2`).
 *
 * Ed25519 is a signature scheme; its Diffie-Hellman counterpart is X25519, a different key. So a
 * user whose only key is Ed25519 registers and logs in, then fails the moment anything is wrapped
 * to them. These tests pin that boundary so the limit is measured rather than argued about, and so
 * that the day a two-key model lands, whatever stops failing here says exactly what changed.
 */

#include <memory>
#include <string>

#include <gtest/gtest.h>

#include <privmx/crypto/CryptoException.hpp>
#include <privmx/endpoint/core/ConvertedExceptions.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/crypto/Ecies.hpp>
#include <privmx/endpoint/core/crypto/FormatHash.hpp>
#include <privmx/endpoint/core/crypto/KeyFormats.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/crypto/ProviderAccess.hpp>
#include <privmx/endpoint/core/crypto/PublicKey.hpp>

using namespace privmx::endpoint::core;
namespace cs = privmx::cryptoservice;
// privmx::crypto, not privmx::endpoint::crypto: the exception scope moved into the crypto library.
namespace epcrypto = privmx::crypto;

namespace {

/// An Ed25519 pair built straight from the provider: `PrivateKey::generateRandom` would give the
/// default algorithm, and the point here is a key the registry does not yet cover.
std::pair<PrivateKey, PublicKey> ed25519Pair() {
    auto priv = cryptoProvider().generatePrivateKey(cs::AsymAlg::ED25519);
    auto pub = priv->publicKey();
    return {PrivateKey(priv, cs::AsymAlg::ED25519), PublicKey(pub, cs::AsymAlg::ED25519)};
}

std::pair<PrivateKey, PublicKey> secp256k1Pair() {
    const PrivateKey priv = PrivateKey::generateRandom();
    return {priv, priv.getPublicKey()};
}

} // namespace

// ---------------------------------------------------------------------------------------------
// The half that works: signatures.
// ---------------------------------------------------------------------------------------------

/// Ed25519 signs and verifies through the provider today. Nothing in the primitive is missing — what
/// is missing is the registry entry that would let the rest of the endpoint reach it.
TEST(Ed25519Capabilities, SigningAndVerifyingWork) {
    const auto [priv, pub] = ed25519Pair();
    const std::string message = "ecdhexlogin abc 1700000000";

    const auto signature = priv.impl()->sign(keyBytes(message), cs::SigScheme::Default);
    EXPECT_EQ(64u, signature.size());

    EXPECT_TRUE(pub.impl()->verify(keyBytes(message), signature, cs::SigScheme::Default));
    EXPECT_FALSE(pub.impl()->verify(keyBytes("other"), signature, cs::SigScheme::Default));
}

/// The registry now covers Ed25519, and covers it as an identity that needs a second key to agree
/// with — which is the only way it can be one here.
TEST(Ed25519Capabilities, TheRegistryCoversItAsAComposedIdentity) {
    EXPECT_TRUE(isSupportedKeyAlgorithm(cs::AsymAlg::ED25519));
    EXPECT_EQ(cs::SigScheme::Default, signatureSchemeFor(cs::AsymAlg::ED25519));

    EXPECT_TRUE(keyAlgorithmNeedsAgreementKey(cs::AsymAlg::ED25519));
    EXPECT_EQ(cs::AsymAlg::X25519, agreementAlgorithmFor(cs::AsymAlg::ED25519));

    // secp256k1 is composed too, and for the same reason: the wrap encapsulates, and OpenSSL will
    // not encapsulate to secp256k1 any more than Ed25519 can agree a key. One shape for everything.
    EXPECT_TRUE(keyAlgorithmNeedsAgreementKey(cs::AsymAlg::secp256k1));
    EXPECT_EQ(cs::AsymAlg::X25519, agreementAlgorithmFor(cs::AsymAlg::secp256k1));
    // The halves differ in what signs, not in what agrees.
    EXPECT_EQ(cs::AsymAlg::secp256k1, signingAlgorithmFor(cs::AsymAlg::secp256k1));
    EXPECT_EQ(cs::AsymAlg::ED25519, signingAlgorithmFor(cs::AsymAlg::ED25519));
}

// ---------------------------------------------------------------------------------------------
// The half that does not: key agreement. This is the blocker.
// ---------------------------------------------------------------------------------------------

/// `PrivateKey::derive` is ECDH. Ed25519 has no ECDH — pmx-crypto refuses it by key type rather than
/// producing something unusable.
TEST(Ed25519Capabilities, DerivingASharedSecretIsRefused) {
    const auto [edPriv, edPub] = ed25519Pair();

    EXPECT_ANY_THROW(edPriv.derive(edPub));

    // ...while the same call on secp256k1 is exactly what the platform relies on.
    const auto [ecPriv, ecPub] = secp256k1Pair();
    const auto [ecPriv2, ecPub2] = secp256k1Pair();
    EXPECT_NO_THROW(ecPriv.derive(ecPub2));
    EXPECT_EQ(ecPriv.derive(ecPub2), ecPriv2.derive(ecPub));
}

/// The one that decides the question: this is how a container key reaches a member
/// (`EncKeyEncryptorV2` → `Ecies::encryptObjectToBase64`). An Ed25519 recipient cannot be wrapped to,
/// so such a user would register and log in and then fail at the first container.
TEST(Ed25519Capabilities, WrappingAContainerKeyToAnEd25519RecipientIsRefused) {
    const auto [edPriv, edPub] = ed25519Pair();
    const auto [ecPriv, ecPub] = secp256k1Pair();
    const std::string containerKey(32, 'k');

    EXPECT_ANY_THROW(Ecies::encrypt(edPub, containerKey, edPriv));
    // Not a sender-side problem: a secp256k1 sender cannot wrap to an Ed25519 recipient either.
    EXPECT_ANY_THROW(Ecies::encrypt(edPub, containerKey, ecPriv));

    // The same wrap between two secp256k1 keys round-trips, which is what makes this a limit of the
    // algorithm rather than of the test.
    const std::string wrapped = Ecies::encrypt(ecPub, containerKey, ecPriv);
    EXPECT_EQ(containerKey, Ecies::decrypt(ecPriv, wrapped));
}

/// X25519 is Ed25519's key-agreement counterpart and the provider already knows it. This is the
/// evidence that a two-key model is buildable: one key signs, the other agrees.
TEST(Ed25519Capabilities, X25519CanDoTheKeyAgreementEd25519Cannot) {
    auto alicePriv = cryptoProvider().generatePrivateKey(cs::AsymAlg::X25519);
    auto bobPriv = cryptoProvider().generatePrivateKey(cs::AsymAlg::X25519);

    const auto aliceSees = alicePriv->deriveSharedSecret(bobPriv->publicKey());
    const auto bobSees = bobPriv->deriveSharedSecret(alicePriv->publicKey());

    EXPECT_FALSE(aliceSees.empty());
    EXPECT_EQ(std::string(aliceSees.begin(), aliceSees.end()), std::string(bobSees.begin(), bobSees.end()));
}

// ---------------------------------------------------------------------------------------------
// The shape a fix would take, checked before building it.
// ---------------------------------------------------------------------------------------------

namespace {

/// One secret, two keys, each of a different algorithm — the shape the composed identity needed.
/// The split is pmx-crypto's: `IExtKey` derives a separate sub-seed per usage, so the signing and
/// the agreement key never come from the same bytes. Both algorithms are named, because an ext key
/// validates each half against the scheme it serves and will not infer one from the other.
std::shared_ptr<cs::IPrivateKey> fromSeed(
    const std::string& seed,
    cs::KeyUsageScheme usage,
    cs::AsymAlg signAlg,
    cs::AsymAlg derEncAlg
) {
    return cryptoProvider().extKeyFromSeed(keyBytes(seed), signAlg, derEncAlg)->privateKey(usage);
}

} // namespace

/// Two keys generated outright do everything the composite design needs: one signs, the other
/// agrees, and the public halves are 32 bytes each — so a composite public key is 64 bytes behind a
/// single tag, and `UserWithPubKey.pubKey` stays one field.
TEST(Ed25519Capabilities, AComposedIdentityCanBothSignAndBeWrappedTo) {
    auto aliceSigning = cryptoProvider().generatePrivateKey(cs::AsymAlg::ED25519);
    auto aliceAgreement = cryptoProvider().generatePrivateKey(cs::AsymAlg::X25519);
    auto bobAgreement = cryptoProvider().generatePrivateKey(cs::AsymAlg::X25519);

    const std::string message = "something to sign";
    const auto signature = aliceSigning->sign(keyBytes(message), cs::SigScheme::Default);
    EXPECT_TRUE(aliceSigning->publicKey()->verify(keyBytes(message), signature, cs::SigScheme::Default));

    EXPECT_EQ(
        keyString(aliceAgreement->deriveSharedSecret(bobAgreement->publicKey())),
        keyString(bobAgreement->deriveSharedSecret(aliceAgreement->publicKey()))
    );

    EXPECT_EQ(32u, keyString(aliceSigning->publicKey()->export_(cs::KeyFormat::Raw)).size());
    EXPECT_EQ(32u, keyString(aliceAgreement->publicKey()->export_(cs::KeyFormat::Raw)).size());
}

/// A seed now rebuilds a usable key for each usage — `extKeyFromSeed` in pmx-crypto. This is what
/// lets an identity stay a single private value while being two keys.
TEST(Ed25519Capabilities, AKeyCanBeRebuiltFromASeedAlone) {
    const std::string seed(32, 'a');

    auto signing = fromSeed(seed, cs::KeyUsageScheme::Sign, cs::AsymAlg::ED25519, cs::AsymAlg::X25519);
    ASSERT_NE(nullptr, signing);
    EXPECT_NO_THROW(signing->sign(keyBytes("data"), cs::SigScheme::Default));
    EXPECT_EQ(
        keyString(signing->publicKey()->export_(cs::KeyFormat::Raw)),
        keyString(
            fromSeed(seed, cs::KeyUsageScheme::Sign, cs::AsymAlg::ED25519, cs::AsymAlg::X25519)->publicKey()->export_(cs::KeyFormat::Raw)
        )
    ) << "the same seed gave two different signing keys";

    // The pairing is named here: an ext key checks each half against the scheme it serves, so Ed25519
    // alone is refused as the derivation half rather than silently standing in for X25519.
    auto agreement = fromSeed(seed, cs::KeyUsageScheme::DerEnc, cs::AsymAlg::ED25519, cs::AsymAlg::X25519);
    auto peer = cryptoProvider().generatePrivateKey(cs::AsymAlg::X25519);
    EXPECT_NO_THROW(agreement->deriveSharedSecret(peer->publicKey()));

    // The two halves must never be the same bytes: Ed25519 hashes its seed into a scalar and X25519
    // clamps its one, so sharing a seed would give two keys whose scalars are related in a way
    // nobody has analysed.
    EXPECT_NE(
        keyString(signing->publicKey()->export_(cs::KeyFormat::Raw)),
        keyString(agreement->publicKey()->export_(cs::KeyFormat::Raw))
    );
}

// ---------------------------------------------------------------------------------------------
// The composed identity as the endpoint now builds it.
// ---------------------------------------------------------------------------------------------

namespace {

/// An Ed25519 identity regardless of what this build's default algorithm is, so these tests describe
/// the composed key itself rather than the build setting.
///
/// Built through the same call the endpoint uses, not assembled by hand: a helper that derived the
/// two halves its own way would keep passing while the real identity changed underneath it, and
/// these tests are the only thing that says the composed key works at all.
PrivateKey composedIdentity(const std::string& secret) {
    return PrivateKey::fromRaw(secret, cs::AsymAlg::ED25519);
}

} // namespace

/// Both jobs through the endpoint's own types — the thing an Ed25519-only identity could not do.
TEST(Ed25519Composed, SignsAndIsWrappedToThroughOneIdentity) {
    const PrivateKey alice = composedIdentity(std::string(32, 'a'));
    const PrivateKey bob = composedIdentity(std::string(32, 'b'));
    const std::string containerKey(32, 'k');

    const std::string wrapped = Ecies::encrypt(bob.getPublicKey(), containerKey, alice);
    EXPECT_EQ(containerKey, Ecies::decrypt(bob, wrapped));

    EXPECT_EQ(alice.derive(bob.getPublicKey()), bob.derive(alice.getPublicKey()));
}

/**
 * Naming an expected sender means the same on a composed identity as on a plain one.
 *
 * The wrap's header carries the sender's agreement key and the wrapping key is derived from it, so a
 * frame naming a sender whose private half the writer does not hold simply fails to open. That alone
 * proves "somebody who holds a key made this" — not "the one the caller named made this". Mallory is
 * a perfectly good key holder, so without comparing the header against `pubOfSignature` her wrap is
 * accepted as Alice's.
 *
 * This went unnoticed because the composed branch validated the argument and then dropped it: the
 * classical branch got the check from `IPrivateKey::open`, and `scripts/build.sh` pins the composed
 * one, so the default build was the build where it did nothing.
 */
TEST(Ed25519Composed, AWrapFromSomeoneElseIsRefusedWhenASenderIsNamed) {
    const PrivateKey alice = composedIdentity(std::string(32, 'a'));
    const PrivateKey bob = composedIdentity(std::string(32, 'b'));
    const PrivateKey mallory = composedIdentity(std::string(32, 'm'));
    const std::string containerKey(32, 'k');

    const std::string fromMallory = Ecies::encrypt(bob.getPublicKey(), containerKey, mallory);

    // It opens — Mallory holds a key, and the frame is hers to make.
    EXPECT_EQ(containerKey, Ecies::decrypt(bob, fromMallory));
    // It must not open as Alice's.
    EXPECT_THROW(
        Ecies::decrypt(bob, fromMallory, alice.getPublicKey()),
        epcrypto::AsymmetricKeyFailureException
    );
    // Named correctly, it still opens, so the check refuses only what it should.
    EXPECT_EQ(containerKey, Ecies::decrypt(bob, fromMallory, mallory.getPublicKey()));
}

/// The same on a post-quantum identity, whose frame carries an encapsulation between the header and
/// the payload — the header the check reads is in the same place.
TEST(Ed25519Composed, APostQuantumWrapFromSomeoneElseIsAlsoRefused) {
    const PrivateKey alice = PrivateKey::fromRaw(std::string(32, 'a'), cs::AsymAlg::X25519MLKEM768);
    const PrivateKey bob = PrivateKey::fromRaw(std::string(32, 'b'), cs::AsymAlg::X25519MLKEM768);
    const PrivateKey mallory = PrivateKey::fromRaw(std::string(32, 'm'), cs::AsymAlg::X25519MLKEM768);
    const std::string containerKey(32, 'k');

    const std::string fromMallory = Ecies::encrypt(bob.getPublicKey(), containerKey, mallory);

    EXPECT_THROW(
        Ecies::decrypt(bob, fromMallory, alice.getPublicKey()),
        epcrypto::AsymmetricKeyFailureException
    );
    EXPECT_EQ(containerKey, Ecies::decrypt(bob, fromMallory, mallory.getPublicKey()));
}

/**
 * Mixing algorithms across one shared secret is refused by name, in both directions.
 *
 * It used to be impossible — Diffie-Hellman needs both ends on one curve, and the two identities
 * were on different ones. That is no longer so: **every identity agrees on X25519**, whatever it
 * signs with, so a wrap across algorithms is cryptographically fine and `Ecies` performs it.
 *
 * The refusal belongs one level up and is still there: a *group* requires one algorithm of all its
 * members, checked by equality in `TreeKeys` (`keyAlgorithmsAreTheSame`, not `keyAlgorithmsCanAgree`
 * — see the comment at its call site) and by the bridge. This test now pins that split, because
 * putting the check back into `Ecies` would forbid a pairing that works.
 */
TEST(Ed25519Composed, WrappingAcrossAlgorithmsWorksBecauseEveryIdentityAgreesOnX25519) {
    const PrivateKey composed = composedIdentity(std::string(32, 'a'));
    const PrivateKey plain = PrivateKey::generateRandom(cs::AsymAlg::secp256k1);
    const std::string containerKey(32, 'k');

    EXPECT_TRUE(keyAlgorithmsCanAgree(composed.algorithm(), plain.algorithm()));
    EXPECT_FALSE(keyAlgorithmsAreTheSame(composed.algorithm(), plain.algorithm()));

    const std::string across = Ecies::encryptToBase64(composed.getPublicKey(), containerKey, plain);
    EXPECT_EQ(containerKey, Ecies::decryptFromBase64(composed, across, plain.getPublicKey()));
    const std::string back = Ecies::encryptToBase64(plain.getPublicKey(), containerKey, composed);
    EXPECT_EQ(containerKey, Ecies::decryptFromBase64(plain, back, composed.getPublicKey()));

    // And the signature really is the signer's, across algorithms.
    EXPECT_TRUE(Ecies::sealedBy(across, plain.getPublicKey().toBase58DER()));
    EXPECT_FALSE(Ecies::sealedBy(across, composed.getPublicKey().toBase58DER()));

    // Matching ends still work, unchanged.
    const std::string same = Ecies::encryptToBase64(plain.getPublicKey(), containerKey, plain);
    EXPECT_EQ(containerKey, Ecies::decryptFromBase64(plain, same, plain.getPublicKey()));
}

// ---------------------------------------------------------------------------------------------
// The post-quantum identity (tag 0x83): Ed25519 signing, key agreement over X25519 **and**
// ML-KEM-768.
//
// The point of these tests is to tell a real hybrid from one that only looks like it. pmx-crypto
// offers `X25519MLKEM768` as a single algorithm whose `deriveSharedSecret` happily returns 32
// bytes — and those 32 bytes are the bare X25519 ECDH, with the ML-KEM half contributing nothing.
// Using it would have compiled, passed every other test, and shipped a library that is
// post-quantum in name only. So what is checked here is that the ML-KEM half actually *changes
// the answer*.
// ---------------------------------------------------------------------------------------------

namespace {

PrivateKey pqIdentity(const std::string& secret) {
    return PrivateKey::fromRaw(secret, cs::AsymAlg::X25519MLKEM768);
}

} // namespace

TEST(PostQuantumIdentity, CarriesThreeHalvesUnderOneTag) {
    const PrivateKey alice = pqIdentity(std::string(32, 'a'));

    EXPECT_EQ(cs::AsymAlg::X25519MLKEM768, alice.algorithm());
    EXPECT_NE(nullptr, alice.kemImpl()) << "no encapsulation half";

    const TaggedPublicKey decoded = decodeTaggedPublicKey(alice.getPublicKey().toBase58DER());
    EXPECT_EQ(cs::AsymAlg::X25519MLKEM768, decoded.algorithm);
    EXPECT_EQ(32u, decoded.rawKey.size()) << "Ed25519 signing half";
    EXPECT_EQ(32u, decoded.rawAgreementKey.size()) << "X25519 agreement half";
    EXPECT_EQ(1184u, decoded.rawKemKey.size()) << "ML-KEM-768 encapsulation half";

    // Still one string, so `UserWithPubKey.pubKey` stays a single field.
    const PublicKey reparsed = PublicKey::fromBase58DER(alice.getPublicKey().toBase58DER());
    EXPECT_EQ(alice.getPublicKey(), reparsed);
}

TEST(PostQuantumIdentity, SignsAndIsWrappedToThroughOneIdentity) {
    const PrivateKey alice = pqIdentity(std::string(32, 'a'));
    const PrivateKey bob = pqIdentity(std::string(32, 'b'));
    const std::string containerKey(32, 'k');

    const std::string signature = alice.signToCompactSignatureWithHash("a message");
    EXPECT_TRUE(alice.getPublicKey().verifyCompactSignatureWithHash("a message", signature));

    const std::string wrapped = Ecies::encrypt(bob.getPublicKey(), containerKey, alice);
    EXPECT_EQ(containerKey, Ecies::decrypt(bob, wrapped));
}

/**
 * The test that would have caught a hybrid in name only.
 *
 * The wrap carries an ML-KEM ciphertext, and the secret behind it is chosen fresh on every call —
 * so two wraps of the same key to the same recipient differ, and the frame is longer than the
 * classical one by exactly one ciphertext. A wrap that quietly dropped the ML-KEM half would be
 * the same length as tag 0x82's and would still decrypt.
 */
TEST(PostQuantumIdentity, TheEncapsulationHalfReallyEntersTheWrap) {
    const PrivateKey alice = pqIdentity(std::string(32, 'a'));
    const PrivateKey bob = pqIdentity(std::string(32, 'b'));
    const PrivateKey classicalBob = composedIdentity(std::string(32, 'b'));
    const std::string containerKey(32, 'k');

    const std::string pq = Ecies::encrypt(bob.getPublicKey(), containerKey, alice);
    const std::string classical = Ecies::encrypt(
        classicalBob.getPublicKey(), containerKey, composedIdentity(std::string(32, 'a'))
    );

    constexpr std::size_t ML_KEM_768_CIPHERTEXT = 1088;
    EXPECT_EQ(classical.size() + ML_KEM_768_CIPHERTEXT, pq.size())
        << "the wrap carries no ML-KEM ciphertext, so the post-quantum half cannot be in the secret";

    // Encapsulation draws fresh randomness, so the same key wrapped twice is two different frames —
    // while a Diffie-Hellman between the same two keys would repeat.
    EXPECT_NE(pq, Ecies::encrypt(bob.getPublicKey(), containerKey, alice));
}

/// Damaging only the ML-KEM ciphertext must break the unwrap. If it did not, the ML-KEM secret
/// would not be reaching the key derivation and the identity would be classical with extra bytes.
TEST(PostQuantumIdentity, CorruptingTheKemCiphertextBreaksTheUnwrap) {
    const PrivateKey alice = pqIdentity(std::string(32, 'a'));
    const PrivateKey bob = pqIdentity(std::string(32, 'b'));
    const std::string containerKey(32, 'k');

    std::string wrapped = Ecies::encrypt(bob.getPublicKey(), containerKey, alice);
    ASSERT_EQ(containerKey, Ecies::decrypt(bob, wrapped));

    // One byte inside the ciphertext, past the 32-byte sender key and well before the frame.
    wrapped[100] = static_cast<char>(wrapped[100] ^ 0xFF);
    EXPECT_ANY_THROW(Ecies::decrypt(bob, wrapped));
}

/// A post-quantum identity and a classical one are different identities, and wrapping across them
/// is refused rather than silently falling back to the classical half they share.
TEST(PostQuantumIdentity, DoesNotMixWithTheClassicalIdentity) {
    const std::string secret(32, 'a');
    const PrivateKey pq = pqIdentity(secret);
    const PrivateKey classical = composedIdentity(secret);

    EXPECT_NE(pq.getPublicKey().toBase58DER(), classical.getPublicKey().toBase58DER());
    EXPECT_ANY_THROW(Ecies::decrypt(classical, Ecies::encrypt(pq.getPublicKey(), "key", pq)));
}

/// One tagged string carries both halves, so `UserWithPubKey.pubKey` stays a single field and a key
/// still compares equal to itself after a round trip through the wire format.
TEST(Ed25519Composed, RoundTripsThroughTheTaggedEncoding) {
    const PrivateKey alice = composedIdentity(std::string(32, 'a'));
    const std::string encoded = alice.getPublicKey().toBase58DER();

    const TaggedPublicKey decoded = decodeTaggedPublicKey(encoded);
    EXPECT_EQ(cs::AsymAlg::ED25519, decoded.algorithm);
    EXPECT_EQ(32u, decoded.rawKey.size());
    EXPECT_EQ(32u, decoded.rawAgreementKey.size());

    const PublicKey reparsed = PublicKey::fromBase58DER(encoded);
    EXPECT_EQ(alice.getPublicKey(), reparsed);
    EXPECT_EQ(encoded, reparsed.toBase58DER());

    // ...and the reparsed key is usable for the job it is wrapped to with.
    const std::string containerKey(32, 'k');
    EXPECT_EQ(containerKey, Ecies::decrypt(alice, Ecies::encrypt(reparsed, containerKey, alice)));
}

/// One secret rebuilds the whole identity, which is what keeps a WIF enough to be a user.
TEST(Ed25519Composed, IsDeterministicInItsSecret) {
    const std::string secret(32, 'a');

    EXPECT_EQ(
        composedIdentity(secret).getPublicKey().toBase58DER(), composedIdentity(secret).getPublicKey().toBase58DER()
    );
    EXPECT_NE(
        composedIdentity(secret).getPublicKey().toBase58DER(),
        composedIdentity(std::string(32, 'b')).getPublicKey().toBase58DER()
    );
}

/// The halves are independent keys, not one scalar wearing two hats.
TEST(Ed25519Composed, TheTwoHalvesAreDifferentKeys) {
    const PrivateKey alice = composedIdentity(std::string(32, 'a'));
    const TaggedPublicKey decoded = decodeTaggedPublicKey(alice.getPublicKey().toBase58DER());

    EXPECT_NE(decoded.rawKey, decoded.rawAgreementKey);
}
