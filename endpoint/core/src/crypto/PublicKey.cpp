/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include <privmx/crypto/ecc/PrivateKey.hpp>   // SignatureCounters
#include <privmx/cryptoservice/base/CoreTypes.hpp>

#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/crypto/CryptoErrors.hpp>
#include <privmx/endpoint/core/crypto/KeyFormats.hpp>
#include <privmx/endpoint/core/crypto/ProviderAccess.hpp>
#include <privmx/endpoint/core/crypto/PublicKey.hpp>

using namespace privmx::endpoint::core;

namespace cs = privmx::cryptoservice;

PublicKey PublicKey::fromBase58DER(const std::string& base58DER) {
    return mapCryptoErrors("PublicKey::fromBase58DER", [&] {
        // The algorithm comes from the key's own tag, never from a default. An untagged key — the
        // encoding used before the 3.0.0 cut — is refused by `decodeTaggedPublicKey` rather than
        // guessed at, which is also what the bridge does with one.
        const TaggedPublicKey tagged = decodeTaggedPublicKey(base58DER);
        if (!keyAlgorithmNeedsAgreementKey(tagged.algorithm)) {
            // No row takes this branch today — every identity is composed. It stays for an algorithm
            // that could sign and encapsulate with one key, which is what `agreementAlgorithm`'s
            // `NoAlg` means.
            return PublicKey(
                cryptoProvider().importPublicKey(
                    keyBytes(tagged.rawKey), signingKeyFormatFor(tagged.algorithm), tagged.algorithm
                ),
                tagged.algorithm
            );
        }
        // Halves behind one tag, in the order the encoding fixes: the one that verifies signatures,
        // the one keys are agreed with, and — for a post-quantum identity — the one they are
        // encapsulated to. Each goes in under *its own* algorithm; the tag's algorithm names the
        // whole identity and may be a construction the provider has no single key for.
        std::shared_ptr<cs::IPublicKey> kemKey;
        if (keyAlgorithmNeedsKemKey(tagged.algorithm)) {
            kemKey = cryptoProvider().importPublicKey(
                keyBytes(tagged.rawKemKey), cs::KeyFormat::Raw, kemAlgorithmFor(tagged.algorithm)
            );
        }
        return PublicKey(
            cryptoProvider().importPublicKey(
                keyBytes(tagged.rawKey), signingKeyFormatFor(tagged.algorithm), signingAlgorithmFor(tagged.algorithm)
            ),
            tagged.algorithm,
            cryptoProvider().importPublicKey(
                keyBytes(tagged.rawAgreementKey), cs::KeyFormat::Raw, agreementAlgorithmFor(tagged.algorithm)
            ),
            kemKey
        );
    });
}

PublicKey PublicKey::fromDER(const std::string& der) {
    // The untagged binary form, read back by length — and, at one length, by the SEC1 prefix:
    //
    //    33 B          — a bare compressed secp256k1 point. A signing key on its own, with no
    //                    agreement half, so it can verify but cannot be wrapped to.
    //    65 B, 0x04…   — a bare uncompressed secp256k1 point. Same thing in the other encoding;
    //                    external data (a key out of a PGP block) arrives this way.
    //    65 B, 0x02/03 — a **composed** secp256k1 identity: `secp256k1(33) || x25519(32)`.
    //    64 B          — a composed Ed25519 identity, `ed25519(32) || x25519(32)`.
    //  1248 B          — the same with an ML-KEM-768 half after it.
    //
    // The two 65-byte cases are told apart by the first byte, which is why that check is not
    // cosmetic: 0x04 introduces an uncompressed point and 0x02/0x03 a compressed one, so a composed
    // secp256k1 identity can never be mistaken for a bare uncompressed key or the reverse. Without
    // it `GroupEnvelopeEncryptor`, which round-trips an author key through `toDER`/`fromDER`, would
    // read every composed secp256k1 author back as a different identity.
    constexpr std::size_t COMPRESSED_LENGTH = 33;
    constexpr std::size_t UNCOMPRESSED_LENGTH = 65;
    constexpr std::size_t COMPOSED_EC_LENGTH = 65;
    constexpr std::size_t COMPOSED_LENGTH = 64;
    constexpr std::size_t POST_QUANTUM_LENGTH = 1248;
    constexpr std::size_t HALF = 32;
    constexpr char UNCOMPRESSED_POINT_PREFIX = '\x04';
    return mapCryptoErrors("PublicKey::fromDER", [&] {
        if (der.size() == COMPOSED_LENGTH || der.size() == POST_QUANTUM_LENGTH) {
            const bool postQuantum = der.size() == POST_QUANTUM_LENGTH;
            return PublicKey(
                cryptoProvider().importPublicKey(
                    keyBytes(der.substr(0, HALF)), cs::KeyFormat::Raw, cs::AsymAlg::ED25519
                ),
                postQuantum ? cs::AsymAlg::X25519MLKEM768 : cs::AsymAlg::ED25519,
                cryptoProvider().importPublicKey(
                    keyBytes(der.substr(HALF, HALF)), cs::KeyFormat::Raw, cs::AsymAlg::X25519
                ),
                postQuantum ? cryptoProvider().importPublicKey(
                                  keyBytes(der.substr(2 * HALF)), cs::KeyFormat::Raw, cs::AsymAlg::MLKEM768
                              ) :
                              nullptr
            );
        }
        if (der.size() == COMPOSED_EC_LENGTH && der.front() != UNCOMPRESSED_POINT_PREFIX) {
            return PublicKey(
                cryptoProvider().importPublicKey(
                    keyBytes(der.substr(0, COMPRESSED_LENGTH)), cs::KeyFormat::Der, cs::AsymAlg::secp256k1
                ),
                cs::AsymAlg::secp256k1,
                cryptoProvider().importPublicKey(
                    keyBytes(der.substr(COMPRESSED_LENGTH)), cs::KeyFormat::Raw, cs::AsymAlg::X25519
                )
            );
        }
        if (der.size() == UNCOMPRESSED_LENGTH) {
            // A bare point, so no agreement half: this key verifies signatures and nothing more.
            return PublicKey(
                cryptoProvider().importPublicKey(keyBytes(der), cs::KeyFormat::Raw, cs::AsymAlg::secp256k1),
                cs::AsymAlg::secp256k1
            );
        }
        if (der.size() != COMPRESSED_LENGTH) {
            throw MalformedEncryptionKeyException("public key DER of unexpected length: " + std::to_string(der.size()));
        }
        // secp256k1 by definition, not by this build's default: a 33-byte compressed point is one of
        // that curve's encodings and nothing else's. Reading it as whatever the build happens to
        // generate made a secp256k1 key unparseable under an Ed25519 build — which is exactly what the
        // handshake does with its transport key.
        return PublicKey(
            cryptoProvider().importPublicKey(keyBytes(der), cs::KeyFormat::Der, cs::AsymAlg::secp256k1),
            cs::AsymAlg::secp256k1
        );
    });
}

const cs::IPublicKey& PublicKey::require() const {
    if (_key == nullptr) {
        throw MalformedEncryptionKeyException("operation on an empty public key");
    }
    return *_key;
}

std::shared_ptr<cs::IPublicKey> PublicKey::agreementImpl() const {
    require();
    if (_agreementKey == nullptr) {
        throw MalformedEncryptionKeyException(
            "public key carries no key-agreement half, so no shared secret can be agreed with it"
        );
    }
    return _agreementKey;
}

bool PublicKey::operator==(const PublicKey& other) const {
    if (empty() || other.empty()) {
        return empty() && other.empty();
    }
    return toBase58DER() == other.toBase58DER();
}

std::string PublicKey::toDER() const {
    return mapCryptoErrors("PublicKey::toDER", [&] {
        if (_agreementKey == nullptr) {
            return keyString(require().export_(cs::KeyFormat::Der));
        }
        // A composed identity has no DER of its own — pmx-crypto does not implement one for 25519 —
        // and it would be the wrong shape anyway, being several keys. Its binary form is the same
        // bytes the tagged encoding carries, without the tag: the signing half in its own format,
        // then x25519(32), then the ML-KEM-768 half for a post-quantum identity.
        //
        // Every half has to be here. Leaving the post-quantum one out still produced a readable key
        // — the composed Ed25519 one — so an author recorded in a group envelope came back as a
        // *different identity* than the one that wrote it, and the roster check failed on a key
        // nobody had mistyped.
        return keyString(require().export_(signingKeyFormatFor(_algorithm))) +
            keyString(_agreementKey->export_(cs::KeyFormat::Raw)) +
            (_kemKey != nullptr ? keyString(_kemKey->export_(cs::KeyFormat::Raw)) : std::string());
    });
}

std::string PublicKey::toBase58DER() const {
    return mapCryptoErrors("PublicKey::toBase58DER", [&] {
        // Built from the DER export rather than asking the provider for `Base58Der`, because the tag
        // has to go **inside** the Base58Check payload — a checksum over untagged bytes would not
        // cover the tag. A key read from an uncompressed point exports compressed, so a key has
        // exactly one spelling however it was read in.
        const cs::AsymAlg algorithm = _algorithm;
        if (!keyAlgorithmNeedsAgreementKey(algorithm)) {
            return encodeTaggedPublicKey(
                keyString(require().export_(signingKeyFormatFor(algorithm))), algorithm
            );
        }
        if (_agreementKey == nullptr) {
            throw MalformedEncryptionKeyException(
                "an identity of this algorithm needs an agreement key and carries none"
            );
        }
        if (keyAlgorithmNeedsKemKey(algorithm) && _kemKey == nullptr) {
            throw MalformedEncryptionKeyException(
                "a post-quantum identity needs a key-encapsulation key and carries none"
            );
        }
        return encodeTaggedPublicKey(
            keyString(require().export_(signingKeyFormatFor(algorithm))), algorithm,
            keyString(_agreementKey->export_(cs::KeyFormat::Raw)),
            _kemKey != nullptr ? keyString(_kemKey->export_(cs::KeyFormat::Raw)) : std::string()
        );
    });
}

bool PublicKey::verifyCompactSignatureWithHash(const std::string& message, const std::string& signature) const {
#ifdef PRIVMX_SIGNATURE_COUNTERS
    privmx::crypto::SignatureCounters::verifies.fetch_add(1, std::memory_order_relaxed);
#endif
    return mapCryptoErrors("PublicKey::verifyCompactSignatureWithHash", [&] {
        // The scheme comes from **this** key's algorithm, not from a constant: a user's key may be
        // of any algorithm, and verifying with the wrong scheme would reject valid signatures.
        const std::string signed_ = messageToSignFor(_algorithm, message);
        return require().verify(keyBytes(signed_), keyBytes(signature), signatureSchemeFor(_algorithm));
    });
}
