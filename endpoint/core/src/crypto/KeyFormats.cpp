/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include <privmx/utils/Base58.hpp>

#include <privmx/crypto/CryptoException.hpp>
#include <privmx/endpoint/core/ConvertedExceptions.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/crypto/FormatHash.hpp>
#include <privmx/endpoint/core/crypto/KeyFormats.hpp>

using namespace privmx::endpoint::core;

namespace cs = privmx::cryptoservice;

namespace {

struct KeyAlgorithmSpec {
    /**
     * What the identity is called — the value `PublicKey::algorithm()` reports and the tag decodes to.
     *
     * Not always the algorithm of any one of its keys: a composed identity is several keys, and this
     * names the whole. Use `signingAlgorithm` or `agreementAlgorithm` when a half has to be handed
     * to the provider.
     */
    cs::AsymAlg algorithm;
    /**
     * The algorithm of the half that signs.
     *
     * Equal to `algorithm` for a one-key identity. For a composed one it is the only value the
     * provider will accept for the signing key, so importing or deriving that half must use this and
     * never `algorithm` — which may name a construction the provider has no usable key for.
     */
    cs::AsymAlg signingAlgorithm;
    cs::SigScheme signatureScheme;
    /**
     * The algorithm's byte in the tagged public-key encoding, or `UNTAGGED` when the algorithm has no
     * encoding of its own.
     *
     * Every row carries a tag today. `UNTAGGED` is kept for an algorithm the endpoint can read keys of
     * but has no encoding for — and as the value `findSpecByTag` refuses, so a zero first byte can
     * never match a row by accident.
     */
    std::uint8_t keyTag;
    /**
     * The `KeyFormat` the signing half is written and read in, and the one `publicKeyLength` counts.
     *
     * Not a constant, because the two algorithms disagree about what `Raw` means. For Ed25519 it is
     * the 32-byte key. For secp256k1 it is the 65-byte uncompressed SEC1 point, while `Der` is the
     * 33-byte compressed one — and the compressed point is what belongs in an encoding every member
     * of every group carries.
     */
    cs::KeyFormat signingKeyFormat;
    /** Length of the signing key behind the tag, in `signingKeyFormat`, in bytes. */
    std::size_t publicKeyLength;
    /**
     * The algorithm the identity agrees keys with.
     *
     * **Every identity has one, and it is always X25519.** A container key reaches a member by being
     * wrapped to their public key, and that wrap is `seal(SealParams, ...)`, which encapsulates. Of
     * the curves here only X25519 can: Ed25519 has no Diffie-Hellman at all, and OpenSSL's
     * `EVP_PKEY_encapsulate` refuses secp256k1 outright (DHKEM is P-256/P-384/P-521/X25519/X448).
     * So an identity is a signing key plus an X25519 key, and its tagged encoding carries both —
     * signing half first, agreement half second.
     *
     * `NoAlg` is still accepted by the accessors, for an algorithm that could one day sign and
     * encapsulate with one key, but no row uses it.
     */
    cs::AsymAlg agreementAlgorithm;
    /** Length of the raw agreement key, or 0 when there is none. */
    std::size_t agreementKeyLength;
    /**
     * A key-encapsulation algorithm whose secret is mixed into every wrap beside the Diffie-Hellman one.
     *
     * This is what makes an identity post-quantum for **confidentiality**. A KEM is not a
     * Diffie-Hellman: the sender encapsulates against the recipient's public key, getting a secret
     * and a ciphertext it must send along, so the two cannot be interchanged — hence a field of its
     * own rather than another `agreementAlgorithm`.
     *
     * Both secrets go through one KDF, so breaking the wrap means breaking X25519 **and**
     * ML-KEM-768. `NoAlg` means the identity has no post-quantum half and the wrap is the classical
     * one, byte for byte.
     */
    cs::AsymAlg kemAlgorithm;
    /** Length of the raw KEM public key, or 0 when there is none. */
    std::size_t kemKeyLength;
    /**
     * Whether `signatureScheme` already digests the message before signing it.
     *
     * `SigScheme::Compact` is ECDSA over `sha256(m)` — the provider does that hash. Ed25519's
     * `Default` signs the message as given, hashing only inside its own construction. Both have to
     * end up signing the same bytes, because the bridge verifies over a SHA-256 digest either way,
     * so an algorithm that does not digest gets one applied before the key ever sees the message.
     */
    bool schemeDigestsTheMessage;
};

constexpr std::uint8_t UNTAGGED = 0x00;

/// The network byte of a Bitcoin-style WIF. A WIF is a secp256k1 private key by construction, which
/// is why reading one needs no tag and never consults the build's default. Declared up here because
/// the tag space has to be checked against it — see `noAlgorithmClaimsTheWifByte`.
constexpr std::uint8_t WIF_NETWORK_BYTE = 0x80;
constexpr std::size_t IDENTITY_SECRET_LENGTH = 32;

/**
 * The identity-key algorithms the endpoint works with.
 *
 * Users' keys may be of any algorithm, so this is a registry of **support**, not of choice: an entry
 * here means "we can sign and verify with such a key". Adding Ed25519 will be one more row.
 *
 * secp256k1 is the plain `AsymAlg::secp256k1`, never pmx-crypto's `PrivmxSecp256k1`. Those two are one
 * curve differing only in how pmx-crypto serialises a key in `KeyFormat::Raw` — the PrivMX flavour as a
 * bare 32 B scalar and a 33 B compressed point, the standard one as 97 B and 65 B. Addressed through
 * `KeyFormat::Seed` (32 B) and `KeyFormat::Der` (33 B) the two are **byte-identical**: same public key,
 * same seed, same WIF, signatures cross-verify and ECDH agrees. So the flavour buys nothing and the
 * standard algorithm is what the endpoint uses.
 *
 * **Every identity here is composed**: a signing key plus an X25519 key. See `agreementAlgorithm` for
 * why there is no other shape — the wrap encapsulates, and X25519 is the only curve in this table that
 * can. That uniformity is the point: one wrap construction, `seal(SealParams, ...)`, for every member
 * of every group, signed and therefore attributable.
 *
 * The tags are shared wire format with the bridge (`src/utils/crypto/VerifyKey.ts`) and must not drift.
 * They sit at 0x81 and above, where a SEC1 point prefix cannot be (0x02/0x03 compressed, 0x04/0x06/0x07
 * uncompressed), so a key in the old untagged encoding fails as an unknown tag instead of being misread.
 * 0x80 is excluded deliberately — it is the WIF network byte; see `noAlgorithmClaimsTheWifByte`.
 *
 * **0x81 is retired and must not be reissued.** It named a bare secp256k1 key, which is the one shape
 * that cannot be wrapped to with `seal(SealParams, ...)`. Such an identity now carries an X25519 half
 * and a tag of its own, 0x84; a key under the old tag is refused as unknown rather than read as the
 * new thing, for the same reason the retired `cipherType`s are (see `store::FileCipher`).
 */
constexpr std::array<KeyAlgorithmSpec, 3> KEY_ALGORITHMS{{
    // secp256k1 signs, X25519 agrees. The signing half is the 33-byte compressed point, hence `Der`.
    {cs::AsymAlg::secp256k1, cs::AsymAlg::secp256k1, cs::SigScheme::Compact, 0x84, cs::KeyFormat::Der, 33,
     cs::AsymAlg::X25519, 32, cs::AsymAlg::NoAlg, 0, true},
    {cs::AsymAlg::ED25519, cs::AsymAlg::ED25519, cs::SigScheme::Default, 0x82, cs::KeyFormat::Raw, 32,
     cs::AsymAlg::X25519, 32, cs::AsymAlg::NoAlg, 0, false},
    // The same identity as 0x82 with an ML-KEM-768 half added, so container keys reach it through a
    // secret that an adversary must break both X25519 and ML-KEM-768 to recover.
    //
    // Signing stays Ed25519 on purpose. The urgent quantum risk here is harvest-now-decrypt-later:
    // a wrapped container key recorded today can be opened by a machine that does not exist yet,
    // while a signature only has to hold while it is being checked. Confidentiality is what needs
    // the post-quantum half first; an ML-DSA signing half is a separate row, and is blocked anyway
    // until pmx-crypto can derive a hybrid signature key from a seed.
    //
    // Named by `X25519MLKEM768` because that is what the key agreement is, and because that is the
    // pmx-crypto key the wrap is addressed to: `Ecies::sealTarget` concatenates the two halves back
    // into one key of that algorithm, whose `seal` encapsulates to both (`PublicKey::encapsulate`
    // runs the classical and the ML-KEM half and combines the secrets).
    //
    // The halves are nevertheless *stored* apart, and derived apart — see `identityFromSecret`.
    // That is not redundancy: an identity has to expose its signing half on its own (X25519 cannot
    // sign), the tagged encoding carries three fixed-length pieces, and the agreement half has to
    // stay usable alone when the peer is a plain 0x82 identity with no ML-KEM half to meet.
    {cs::AsymAlg::X25519MLKEM768, cs::AsymAlg::ED25519, cs::SigScheme::Default, 0x83, cs::KeyFormat::Raw, 32,
     cs::AsymAlg::X25519, 32,
     cs::AsymAlg::MLKEM768, 1184, false},
}};

/**
 * No algorithm may claim the WIF network byte.
 *
 * `decodePrivateKey` reads a leading 0x80 over a 32-byte payload as a WIF and returns a secp256k1
 * scalar without ever consulting the tag table. A row tagged 0x80 would therefore have every one of
 * its private keys silently decoded as a secp256k1 key — a wrong identity, not an error. The tag
 * space starts at 0x81 for this reason, and this keeps it that way.
 */
constexpr bool noAlgorithmClaimsTheWifByte() {
    for (const auto& spec : KEY_ALGORITHMS) {
        if (spec.keyTag == WIF_NETWORK_BYTE) {
            return false;
        }
    }
    return true;
}
static_assert(
    noAlgorithmClaimsTheWifByte(),
    "a key algorithm claims tag 0x80, which decodePrivateKey reads as a WIF network byte"
);

/// Two hex digits, because a tag is only ever written in hex. `std::to_string` prints decimal, which
/// under an `0x` prefix turns tag 0x82 into "0x130" in the one message someone reads to find out what
/// the unrecognised key was.
std::string hexByte(std::uint8_t value) {
    constexpr char DIGITS[] = "0123456789abcdef";
    return std::string{DIGITS[value >> 4], DIGITS[value & 0x0F]};
}

const KeyAlgorithmSpec* findSpecByTag(std::uint8_t tag) {
    if (tag == UNTAGGED) {
        return nullptr;
    }
    for (const auto& spec : KEY_ALGORITHMS) {
        if (spec.keyTag == tag) {
            return &spec;
        }
    }
    return nullptr;
}

const KeyAlgorithmSpec* findSpec(cs::AsymAlg algorithm) {
    for (const auto& spec : KEY_ALGORITHMS) {
        if (spec.algorithm == algorithm) {
            return &spec;
        }
    }
    return nullptr;
}


/**
 * The algorithm new identity keys are generated with (level 1 of the choice).
 *
 * Set at build configuration time by `PRIVMX_DEFAULT_KEY_ALGORITHM`, expressed as the algorithm's
 * wire tag so the option and the encoding cannot name different things. It affects **generation
 * only** — `KEY_ALGORITHMS` stays complete whatever this is, because a key says which algorithm it
 * is, and a client built one way must still read keys made the other way.
 */
#ifndef PRIVMX_DEFAULT_KEY_ALGORITHM_TAG
#define PRIVMX_DEFAULT_KEY_ALGORITHM_TAG 0x81
#endif

constexpr cs::AsymAlg algorithmForDefaultTag() {
    for (const auto& spec : KEY_ALGORITHMS) {
        if (spec.keyTag == PRIVMX_DEFAULT_KEY_ALGORITHM_TAG) {
            return spec.algorithm;
        }
    }
    return cs::AsymAlg::NoAlg;
}

/// A build error rather than an exception on the first key generated, if the tag names nothing.
constexpr cs::AsymAlg DEFAULT_ALGORITHM = algorithmForDefaultTag();
static_assert(
    DEFAULT_ALGORITHM != cs::AsymAlg::NoAlg,
    "PRIVMX_DEFAULT_KEY_ALGORITHM_TAG matches no entry in KEY_ALGORITHMS"
);

} // namespace

namespace privmx {
namespace endpoint {
namespace core {

cs::AsymAlg defaultKeyAlgorithm() {
    return DEFAULT_ALGORITHM;
}

bool isSupportedKeyAlgorithm(cs::AsymAlg algorithm) {
    return findSpec(algorithm) != nullptr;
}

cs::SigScheme signatureSchemeFor(cs::AsymAlg algorithm) {
    const KeyAlgorithmSpec* spec = findSpec(algorithm);
    if (spec == nullptr) {
        throw UnsupportedKeyAlgorithmException("asymmetric algorithm: " + std::to_string(static_cast<int>(algorithm)));
    }
    return spec->signatureScheme;
}

std::string messageToSignFor(cs::AsymAlg algorithm, const std::string& message) {
    const KeyAlgorithmSpec* spec = findSpec(algorithm);
    if (spec == nullptr) {
        throw UnsupportedKeyAlgorithmException("asymmetric algorithm: " + std::to_string(static_cast<int>(algorithm)));
    }
    return spec->schemeDigestsTheMessage ? message : FormatHash::sha256(message);
}

bool keyAlgorithmNeedsAgreementKey(cs::AsymAlg algorithm) {
    const KeyAlgorithmSpec* spec = findSpec(algorithm);
    return spec != nullptr && spec->agreementAlgorithm != cs::AsymAlg::NoAlg;
}

cs::AsymAlg agreementAlgorithmFor(cs::AsymAlg algorithm) {
    const KeyAlgorithmSpec* spec = findSpec(algorithm);
    if (spec == nullptr || spec->agreementAlgorithm == cs::AsymAlg::NoAlg) {
        throw UnsupportedKeyAlgorithmException(
            "algorithm has no separate agreement key: " + std::to_string(static_cast<int>(algorithm))
        );
    }
    return spec->agreementAlgorithm;
}

cs::AsymAlg signingAlgorithmFor(cs::AsymAlg algorithm) {
    const KeyAlgorithmSpec* spec = findSpec(algorithm);
    if (spec == nullptr) {
        throw UnsupportedKeyAlgorithmException("asymmetric algorithm: " + std::to_string(static_cast<int>(algorithm)));
    }
    return spec->signingAlgorithm;
}

cs::KeyFormat signingKeyFormatFor(cs::AsymAlg algorithm) {
    const KeyAlgorithmSpec* spec = findSpec(algorithm);
    if (spec == nullptr) {
        throw UnsupportedKeyAlgorithmException("asymmetric algorithm: " + std::to_string(static_cast<int>(algorithm)));
    }
    return spec->signingKeyFormat;
}

bool keyAlgorithmNeedsKemKey(cs::AsymAlg algorithm) {
    const KeyAlgorithmSpec* spec = findSpec(algorithm);
    return spec != nullptr && spec->kemAlgorithm != cs::AsymAlg::NoAlg;
}

cs::AsymAlg kemAlgorithmFor(cs::AsymAlg algorithm) {
    const KeyAlgorithmSpec* spec = findSpec(algorithm);
    if (spec == nullptr || spec->kemAlgorithm == cs::AsymAlg::NoAlg) {
        throw UnsupportedKeyAlgorithmException(
            "algorithm has no key-encapsulation half: " + std::to_string(static_cast<int>(algorithm))
        );
    }
    return spec->kemAlgorithm;
}

cs::AsymAlg agreementCurveOf(cs::AsymAlg algorithm) {
    if (keyAlgorithmNeedsAgreementKey(algorithm)) {
        return agreementAlgorithmFor(algorithm);
    }
    return algorithm;
}

bool keyAlgorithmsCanAgree(cs::AsymAlg a, cs::AsymAlg b) {
    return agreementCurveOf(a) == agreementCurveOf(b);
}

// One `AsymAlg` per identity algorithm now that `PrivmxSecp256k1` is gone, so this is plain equality.
// It stays a named function because the callers are asking a question about *identity*, not about an
// enum, and because an algorithm that needs canonicalising could appear again.
bool keyAlgorithmsAreTheSame(cs::AsymAlg a, cs::AsymAlg b) {
    return a == b;
}

std::string encodeTaggedPublicKey(
    const std::string& rawKey,
    cs::AsymAlg algorithm,
    const std::string& rawAgreementKey,
    const std::string& rawKemKey
) {
    const KeyAlgorithmSpec* spec = findSpec(algorithm);
    if (spec == nullptr || spec->keyTag == UNTAGGED) {
        throw UnsupportedKeyAlgorithmException(
            "no tagged encoding for asymmetric algorithm: " + std::to_string(static_cast<int>(algorithm))
        );
    }
    if (rawKey.size() != spec->publicKeyLength) {
        throw MalformedEncryptionKeyException(
            "public key of " +
            std::to_string(rawKey.size()) +
            " bytes, expected " +
            std::to_string(spec->publicKeyLength)
        );
    }
    if (rawAgreementKey.size() != spec->agreementKeyLength) {
        throw MalformedEncryptionKeyException(
            "agreement key of " +
            std::to_string(rawAgreementKey.size()) +
            " bytes, expected " +
            std::to_string(spec->agreementKeyLength)
        );
    }
    if (rawKemKey.size() != spec->kemKeyLength) {
        throw MalformedEncryptionKeyException(
            "KEM key of " + std::to_string(rawKemKey.size()) + " bytes, expected " + std::to_string(spec->kemKeyLength)
        );
    }
    // Fixed-length halves in a fixed order, so the split on the way back is by length alone and the
    // encoding needs no separators to get wrong.
    return privmx::utils::Base58::encodeWithChecksum(
        std::string(1, static_cast<char>(spec->keyTag)) + rawKey + rawAgreementKey + rawKemKey, FormatHash::sha256
    );
}

std::string encodeSessionPublicKey(const std::string& der) {
    constexpr std::uint8_t SESSION_KEY_TAG = 0x81;
    constexpr std::size_t COMPRESSED_POINT_LENGTH = 33;
    if (der.size() != COMPRESSED_POINT_LENGTH) {
        throw MalformedEncryptionKeyException(
            "session key of " + std::to_string(der.size()) + " bytes, expected " +
            std::to_string(COMPRESSED_POINT_LENGTH)
        );
    }
    return privmx::utils::Base58::encodeWithChecksum(
        std::string(1, static_cast<char>(SESSION_KEY_TAG)) + der, FormatHash::sha256
    );
}

std::string encodePrivateKey(const std::string& secret, cs::AsymAlg algorithm) {
    const KeyAlgorithmSpec* spec = findSpec(algorithm);
    if (spec == nullptr || spec->keyTag == UNTAGGED) {
        throw UnsupportedKeyAlgorithmException(
            "no private key encoding for asymmetric algorithm: " + std::to_string(static_cast<int>(algorithm))
        );
    }
    if (secret.size() != IDENTITY_SECRET_LENGTH) {
        throw MalformedEncryptionKeyException(
            "identity secret of " +
            std::to_string(secret.size()) +
            " bytes, expected " +
            std::to_string(IDENTITY_SECRET_LENGTH)
        );
    }
    return privmx::utils::Base58::encodeWithChecksum(
        std::string(1, static_cast<char>(spec->keyTag)) + secret, FormatHash::sha256
    );
}

TaggedPrivateKey decodePrivateKey(const std::string& base58) {
    std::string payload;
    try {
        payload = privmx::utils::Base58::decodeWithChecksum(base58, FormatHash::sha256);
    } catch (...) {
        // Its own code, not the generic malformed-key one: a failed checksum means the key was
        // mistyped or truncated in transit, which is a different thing for a caller to report than a
        // key that decodes cleanly but is of an algorithm or length we cannot use.
        throw privmx::crypto::InvalidChecksumException("private key is not valid Base58Check");
    }
    if (payload.empty()) {
        throw MalformedEncryptionKeyException("private key is empty");
    }
    const auto first = static_cast<std::uint8_t>(payload[0]);
    // A WIF used to be accepted here — network byte 0x80, the secret, an optional compression flag —
    // and is not any more. It can only ever have named a bare elliptic curve scalar, which is no
    // longer what a private key is: every identity is composed, and a post-quantum one has no curve
    // scalar at all. One tagged encoding covers all three, so there is nothing a WIF could say that
    // this cannot, and accepting both would mean two spellings of one key. 0x80 stays reserved
    // rather than reused, so an old WIF fails as an unknown algorithm instead of being misread.
    const KeyAlgorithmSpec* spec = findSpecByTag(first);
    if (spec == nullptr || payload.size() != 1 + IDENTITY_SECRET_LENGTH) {
        throw MalformedEncryptionKeyException("private key carries no algorithm this build can read");
    }
    return TaggedPrivateKey{.algorithm = spec->algorithm, .secret = payload.substr(1)};
}

TaggedPublicKey decodeTaggedPublicKey(const std::string& base58) {
    std::string payload;
    try {
        payload = privmx::utils::Base58::decodeWithChecksum(base58, FormatHash::sha256);
    } catch (...) { throw MalformedEncryptionKeyException("public key is not valid Base58Check"); }
    if (payload.empty()) {
        throw MalformedEncryptionKeyException("public key is empty");
    }
    const KeyAlgorithmSpec* spec = findSpecByTag(static_cast<std::uint8_t>(payload[0]));
    if (spec == nullptr) {
        // Deliberately not a fallback to "assume secp256k1": the old untagged encoding is no longer
        // accepted, so a key from before the cut fails here by name instead of being guessed at.
        throw MalformedEncryptionKeyException(
            "unknown public key tag: 0x" + hexByte(static_cast<std::uint8_t>(payload[0]))
        );
    }
    const std::size_t expected = spec->publicKeyLength + spec->agreementKeyLength + spec->kemKeyLength;
    if (payload.size() != 1 + expected) {
        throw MalformedEncryptionKeyException(
            "tagged public key of " +
            std::to_string(payload.size() - 1) +
            " bytes, expected " +
            std::to_string(expected)
        );
    }
    return TaggedPublicKey{
        .algorithm = spec->algorithm,
        .rawKey = payload.substr(1, spec->publicKeyLength),
        .rawAgreementKey = payload.substr(1 + spec->publicKeyLength, spec->agreementKeyLength),
        .rawKemKey = payload.substr(1 + spec->publicKeyLength + spec->agreementKeyLength),
    };
}

bool isTaggedPublicKeyFormat(const std::string& base58) {
    std::string payload;
    try {
        payload = privmx::utils::Base58::decodeWithChecksum(base58, FormatHash::sha256);
    } catch (...) { return false; }
    if (payload.empty()) {
        return false;
    }
    const KeyAlgorithmSpec* spec = findSpecByTag(static_cast<std::uint8_t>(payload[0]));
    return spec != nullptr &&
        payload.size() == 1 + spec->publicKeyLength + spec->agreementKeyLength + spec->kemKeyLength;
}

} // namespace core
} // namespace endpoint
} // namespace privmx
