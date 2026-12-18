/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_CORE_CRYPTO_KEYFORMATS_HPP_
#define _PRIVMXLIB_ENDPOINT_CORE_CRYPTO_KEYFORMATS_HPP_

#include <cstdint>
#include <string>

#include <privmx/cryptoservice/base/CoreTypes.hpp>

namespace privmx {
namespace endpoint {
namespace core {

/**
 * @brief The algorithm **new** identity keys are generated with.
 *
 * Generation only. A key that already exists carries its own algorithm (`PublicKey::algorithm()`,
 * `PrivateKey::algorithm()`) and operations on it follow **that**, not this constant — because
 * users' keys may be of any algorithm, not only the one we happen to generate with.
 *
 * secp256k1 here is the standard `AsymAlg::secp256k1`. pmx-crypto also carries a `PrivmxSecp256k1`
 * flavour of the same curve, differing only in what `KeyFormat::Raw` means — a bare 32 B scalar and
 * a 33 B compressed point there, 97 B and 65 B here. Addressed as `KeyFormat::Seed` and
 * `KeyFormat::Der` the two are byte-identical, so the endpoint names the formats explicitly and uses
 * the standard algorithm. Nothing here should mention the flavour again.
 *
 * Chosen at build configuration time by `PRIVMX_DEFAULT_KEY_ALGORITHM`, expressed as the algorithm's
 * wire tag so that the build option and the encoding cannot drift apart. It affects **generation
 * only** — the registry stays complete whatever this is, or clients built differently could not read
 * each other's keys.
 */
/**
 * A function, not a macro-driven constant: `PRIVMX_DEFAULT_KEY_ALGORITHM_TAG` is defined for the
 * library's own translation units only. A constant in this header would read the fallback in every
 * consumer — including the tests — and quietly describe a different build from the one linked in.
 * `CryptoSuite::defaultForWrite()` is a function for the same reason.
 */
privmx::cryptoservice::AsymAlg defaultKeyAlgorithm();

/**
 * @brief The signature scheme matching a key's algorithm.
 *
 * Derived from the key rather than taken from a constant: adding another algorithm (Ed25519 is
 * planned) should be one more row here, not a sweep through every place that signs and verifies.
 *
 * For ECDSA curves this is **`Compact`**, not `CompactWithHash`. `Compact` gives ECDSA over
 * `sha256(m)`; `CompactWithHash` computes a further `sha256`, i.e. ECDSA over `sha256(sha256(m))`.
 * The name suggests the opposite — switching to `CompactWithHash` produces signatures that verify
 * only among themselves, with no compile-time or run-time error. Measured against both the previous
 * implementation and the bridge, which verifies over the single digest.
 *
 * @throws UnsupportedKeyAlgorithmException when the algorithm has no scheme assigned here
 */
privmx::cryptoservice::SigScheme signatureSchemeFor(privmx::cryptoservice::AsymAlg algorithm);

/// @brief Whether the endpoint can work with keys of this algorithm.
bool isSupportedKeyAlgorithm(privmx::cryptoservice::AsymAlg algorithm);

/**
 * @brief The bytes to hand the key, so that every algorithm signs the message's SHA-256 digest.
 *
 * `signToCompactSignatureWithHash` promises a signature over that digest. secp256k1's `Compact`
 * scheme computes it inside the provider; Ed25519's `Default` signs whatever it is given. Without
 * this the two would sign different things and a bridge verifying over the digest — as it does —
 * would reject every Ed25519 signature.
 *
 * @throws UnsupportedKeyAlgorithmException when the algorithm is not in the registry
 */
std::string messageToSignFor(privmx::cryptoservice::AsymAlg algorithm, const std::string& message);

/// @brief A private key as it travels: the algorithm the encoding named, and the secret itself.
///
/// There is one encoding and it always carries a tag, so there is nothing else to report. The
/// `wasWif` flag that used to be here went with WIF support — see `decodePrivateKey`.
struct TaggedPrivateKey {
    privmx::cryptoservice::AsymAlg algorithm;
    /// The 32 secret bytes the identity is built from.
    std::string secret;
};

/**
 * @brief Encodes a private key as `Base58Check(tag || secret)`.
 *
 * A private key has to name its algorithm for the same reason a public one does: otherwise the same
 * string means different identities on differently configured builds, and a build option stops being
 * a default and starts deciding which keys work at all.
 *
 * The tag is the algorithm's, the same byte its public key carries — a public and a private key are
 * never read by the same function, and their lengths differ anyway (a secret is 32 bytes, a public
 * key 33 or 64).
 *
 * @throws UnsupportedKeyAlgorithmException when the algorithm has no encoding of its own
 * @throws MalformedEncryptionKeyException when the secret is not 32 bytes
 */
std::string encodePrivateKey(const std::string& secret, privmx::cryptoservice::AsymAlg algorithm);

/**
 * @brief Reads a private key, taking the algorithm from the key rather than from this build.
 *
 * Accepts the tagged encoding and nothing else. A WIF was accepted until 3.0.0 and no longer is: it
 * holds a bare elliptic curve scalar, which names no algorithm and cannot spell a composed identity.
 *
 * @throws MalformedEncryptionKeyException when the encoding names no algorithm this build can read
 */
TaggedPrivateKey decodePrivateKey(const std::string& base58);

/// @brief A public key as it travels: the algorithm its tag named, and the bytes behind the tag.
struct TaggedPublicKey {
    privmx::cryptoservice::AsymAlg algorithm;
    /// The signing half, or the whole key when the algorithm does both jobs.
    std::string rawKey;
    /// The key-agreement half, empty unless the algorithm needs a separate one.
    std::string rawAgreementKey;
    /// The key-encapsulation half, empty unless the algorithm has a post-quantum one.
    std::string rawKemKey;
};

/**
 * @brief Whether an identity of this algorithm needs a second key to agree container keys with.
 *
 * True for Ed25519, which signs but has no Diffie-Hellman. See `KeyAlgorithmSpec::agreementAlgorithm`.
 */
bool keyAlgorithmNeedsAgreementKey(privmx::cryptoservice::AsymAlg algorithm);

/**
 * @brief The algorithm of the agreement half.
 * @throws UnsupportedKeyAlgorithmException when the algorithm needs no separate agreement key
 */
privmx::cryptoservice::AsymAlg agreementAlgorithmFor(privmx::cryptoservice::AsymAlg algorithm);

/**
 * @brief Whether an identity of this algorithm carries a key-encapsulation half.
 *
 * True for the post-quantum identity, whose wrapped keys are protected by a secret drawn from both
 * X25519 and ML-KEM-768. A KEM is not interchangeable with Diffie-Hellman: the sender encapsulates
 * against the recipient's public key and must ship the resulting ciphertext, so the wrap carries
 * one more field. See `KeyAlgorithmSpec::kemAlgorithm`.
 */
bool keyAlgorithmNeedsKemKey(privmx::cryptoservice::AsymAlg algorithm);

/**
 * @brief The algorithm of the half that signs, which is not always what the identity is called.
 *
 * A composed identity is several keys under one name, and that name may be a construction the
 * provider has no single key for. Anything that hands the signing half to pmx-crypto — importing it,
 * deriving it from a seed — must use this rather than the identity's own algorithm.
 *
 * @throws UnsupportedKeyAlgorithmException when the algorithm is not in the registry
 */
privmx::cryptoservice::AsymAlg signingAlgorithmFor(privmx::cryptoservice::AsymAlg algorithm);

/**
 * @brief The `KeyFormat` an identity's signing half is written and read in.
 *
 * Not a constant: `Raw` means different things per algorithm. Ed25519's is its 32-byte key, while
 * secp256k1's is the 65-byte uncompressed SEC1 point and `Der` is the 33-byte compressed one. The
 * tagged encoding carries the compressed point, so every import and export of a signing half must
 * ask here rather than assume.
 *
 * @throws UnsupportedKeyAlgorithmException when the algorithm is not in the registry
 */
privmx::cryptoservice::KeyFormat signingKeyFormatFor(privmx::cryptoservice::AsymAlg algorithm);

/**
 * @brief The algorithm of the key-encapsulation half.
 * @throws UnsupportedKeyAlgorithmException when the algorithm has no such half
 */
privmx::cryptoservice::AsymAlg kemAlgorithmFor(privmx::cryptoservice::AsymAlg algorithm);

/**
 * @brief The curve a key of this algorithm actually agrees secrets on.
 *
 * A composed identity agrees on its second half; everything else agrees on itself.
 */
privmx::cryptoservice::AsymAlg agreementCurveOf(privmx::cryptoservice::AsymAlg algorithm);

/**
 * @brief Whether a key of one algorithm can agree a shared secret with a key of another.
 *
 * Diffie-Hellman needs both ends on one curve, so this decides whether a key may be wrapped to a given
 * identity at all. Callers that know the pairing before they reach the wrap should check here and
 * refuse with an error of their own: `Ecies` can only throw `MalformedEncryptionKeyException`, which
 * names a broken key where the real problem is a pairing that was never possible.
 *
 * **Agreeing is weaker than matching.** Two identities that share a curve may still differ in what
 * else they carry — `ed25519` and `ed25519x25519mlkem768` both agree on X25519 — and a wrap between
 * them succeeds while protecting only as well as the *weaker* of the two. Where that matters, ask
 * `keyAlgorithmsAreTheSame` instead.
 */
bool keyAlgorithmsCanAgree(privmx::cryptoservice::AsymAlg a, privmx::cryptoservice::AsymAlg b);

/**
 * @brief Whether two keys are of one and the same identity algorithm.
 *
 * Stricter than `keyAlgorithmsCanAgree`, and the right question wherever an algorithm's *guarantees*
 * have to hold rather than merely its arithmetic. `Ecies` decides whether to encapsulate from the
 * recipient's algorithm alone, so wrapping to an `ed25519` member produces a classical, X25519-only
 * wrap with no error raised — which, for a key that is meant to be post-quantum, silently removes the
 * property it exists for. A group is exactly such a place: one node key serves a whole subtree, so a
 * single member of the weaker algorithm downgrades every wrap of that key.
 *
 * One `AsymAlg` per identity algorithm, so this is equality and nothing more.
 *
 * This is also what the bridge enforces — `GroupService.assertMembersMatchTheGroupsAlgorithm`
 * compares tags for equality — so matching here keeps the client from planning a commit the server
 * will refuse, and, more to the point, keeps the guarantee client-side where it belongs.
 */
bool keyAlgorithmsAreTheSame(privmx::cryptoservice::AsymAlg a, privmx::cryptoservice::AsymAlg b);

/**
 * @brief Encodes a public key as `Base58Check(tag || rawKey || rawAgreementKey || rawKemKey)`.
 *
 * This is the only encoding a key travels in. It exists because a key has to say which algorithm it
 * is — contract point 2 — and because the bridge now refuses anything untagged. The tags are shared
 * wire format with the bridge (`src/utils/crypto/VerifyKey.ts`) and must not drift from it.
 *
 * Both halves live behind one tag so that an identity stays **one string**: `UserWithPubKey.pubKey`
 * and the bridge's `contextUser.userPubKey` are single fields, and a key compares equal to itself.
 *
 * @param rawAgreementKey empty unless `keyAlgorithmNeedsAgreementKey(algorithm)`
 * @param rawKemKey empty unless `keyAlgorithmNeedsKemKey(algorithm)`
 * @throws UnsupportedKeyAlgorithmException when the algorithm has no encoding of its own
 * @throws MalformedEncryptionKeyException when any half is not the length the algorithm requires
 */
std::string encodeTaggedPublicKey(
    const std::string& rawKey,
    privmx::cryptoservice::AsymAlg algorithm,
    const std::string& rawAgreementKey = "",
    const std::string& rawKemKey = ""
);

/**
 * @brief Spells a bare secp256k1 point the way the bridge spells a **session** key: tag 0x81.
 *
 * Not an identity, and deliberately not in `KEY_ALGORITHMS`: 0x81 is retired as a user identity
 * because a bare point cannot be wrapped to (see the table's comment). It is alive as a session key
 * on both sides — the bridge's `secp256k1ToBase58`, used for the transport key of the ecdhex
 * handshake (`PrivmxConnectionServer`, `KeyLoginService`, `SessionLoginService`) — and the login
 * signature covers that string, so the endpoint has to produce the same bytes or the two sides sign
 * different messages. The one caller is `ConnectionImpl`'s `SplitIdentity`.
 *
 * @param der the 33-byte compressed point
 * @throws MalformedEncryptionKeyException when `der` is not 33 bytes
 */
std::string encodeSessionPublicKey(const std::string& der);

/**
 * @brief Reads a tagged public key, taking the algorithm from the tag rather than assuming one.
 *
 * @throws MalformedEncryptionKeyException when the encoding, the tag or the length is wrong
 */
TaggedPublicKey decodeTaggedPublicKey(const std::string& base58);

/**
 * @brief Whether a string is a well-formed tagged key, **without building the curve point**.
 *
 * For `Validator::validatePubKeyFormat`, which screens a wholesale list of keys where the operation
 * uses only a handful; the expensive subgroup check happens when a key is actually turned into a point.
 */
bool isTaggedPublicKeyFormat(const std::string& base58);

inline privmx::cryptoservice::BytesView keyBytes(const std::string& data) {
    return privmx::cryptoservice::BytesView(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

inline std::string keyString(const privmx::cryptoservice::Bytes& data) {
    return std::string(reinterpret_cast<const char*>(data.data()), data.size());
}

} // namespace core
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_CORE_CRYPTO_KEYFORMATS_HPP_
