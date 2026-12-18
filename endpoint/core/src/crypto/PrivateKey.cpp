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
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/crypto/ProviderAccess.hpp>

using namespace privmx::endpoint::core;

namespace cs = privmx::cryptoservice;

namespace {

/**
 * Builds an identity out of one secret.
 *
 * An algorithm that signs and agrees keys with the same key — secp256k1 — gets that one key, and the
 * secret *is* that key's scalar. One that only signs gets a second, key-agreement key beside it, and
 * both come from the secret through `IExtKey`: pmx-crypto splits the seed and knows which algorithm
 * answers which job (`KeyUsageScheme`). That is what keeps an identity a single private key — a WIF
 * still carries everything needed to rebuild it — while leaving the derivation to the crypto library
 * rather than defining a second one here.
 */
constexpr std::size_t IDENTITY_SECRET_LENGTH = 32;

PrivateKey identityFromSecret(const std::string& secret, cs::AsymAlg algorithm) {
    if (!keyAlgorithmNeedsAgreementKey(algorithm)) {
        // `Seed`, not `Raw`. For secp256k1 pmx-crypto's `Raw` is the 97-byte `uncompressed point ||
        // scalar` pair and refuses a bare scalar outright ("fromRawP256: Incorrect input data size");
        // `Seed` is the 32 bytes this whole identity model is built on. The retired `PrivmxSecp256k1`
        // flavour took the scalar under `Raw`, which is the only reason that spelling existed.
        return PrivateKey(
            cryptoProvider().importPrivateKey(keyBytes(secret), cs::KeyFormat::Seed, algorithm), algorithm
        );
    }
    // Checked rather than left to the key derivation, which hashes whatever it is given into a seed,
    // so without this a one-byte "secret" would quietly become a perfectly valid identity. The
    // one-key path gets this check from the provider, which rejects a wrong-sized scalar.
    if (secret.size() != IDENTITY_SECRET_LENGTH) {
        throw MalformedEncryptionKeyException(
            "identity secret of " +
            std::to_string(secret.size()) +
            " bytes, expected " +
            std::to_string(IDENTITY_SECRET_LENGTH)
        );
    }
    // The signing and agreement halves come from one ext key, so pmx-crypto keeps them on separate
    // sub-seeds. Both algorithms are named explicitly: an ext key validates each half against the
    // scheme it has to serve, and Ed25519 — which cannot agree keys — is rejected as the derivation
    // half. The post-quantum half is a third algorithm with no place in that pairing, so it gets an
    // ext key of its own, whose signing half is unused and only names something that can sign.
    //
    // What that second ext key actually yields is worth spelling out, because the seed split in
    // `ExtKey` does not depend on the algorithms it was built with. Writing `S` for the secret and
    // `MS` for pmx-crypto's master secret, every ext key here derives the same pair
    //
    //     L || R = HMAC-SHA512(MS, HMAC-SHA512(MS, S)[0:32])
    //
    // and hands `L` to the signing half and `R` to the derivation half — then, for ML-KEM-768 only,
    // seeds it with `HMAC-SHA512(MS, R)` instead. So this identity is Ed25519 from `L`, X25519 from
    // `R`, and ML-KEM-768 from `HMAC(MS, R)`.
    //
    // Two consequences follow, both intended:
    //
    //  - the Ed25519 and X25519 halves of an `ed25519x25519mlkem768` identity are bit-identical to
    //    those of the `ed25519` identity built from the same secret. Taking a secret from 0x82 to
    //    0x83 therefore adds the encapsulation half without changing who the holder is to anyone
    //    they already agreed keys with. It also means the upgrade does nothing for wraps already
    //    recorded: those were addressed to `R` and stay addressed to `R`. The post-quantum half
    //    protects wraps made *after* it, which is what harvest-now-decrypt-later calls for.
    //
    //  - the ML-KEM seed is a one-way function of `R`, not an independent value. Recovering the
    //    X25519 private key recovers the ML-KEM one; the reverse does not hold. That costs nothing
    //    against the attacker the hybrid is for — one who breaks X25519 *as a primitive* learns
    //    nothing about `R` itself — and both halves are in one holder's hands regardless.
    const auto extKey = cryptoProvider()
                            .extKeyFromSeed(
                                keyBytes(secret), signingAlgorithmFor(algorithm), agreementAlgorithmFor(algorithm)
                            );
    std::shared_ptr<cs::IPrivateKey> kemKey;
    if (keyAlgorithmNeedsKemKey(algorithm)) {
        kemKey = cryptoProvider()
                     .extKeyFromSeed(keyBytes(secret), signingAlgorithmFor(algorithm), kemAlgorithmFor(algorithm))
                     ->privateKey(cs::KeyUsageScheme::DerEnc);
    }
    return PrivateKey(
        extKey->privateKey(cs::KeyUsageScheme::Sign), algorithm, extKey->privateKey(cs::KeyUsageScheme::DerEnc), secret,
        kemKey
    );
}

} // namespace

// The algorithm comes from the key, never from this build. A build option picks what *new* keys are
// made of; it must not decide whether an existing key can be used at all, or the same private key
// would be a different identity — or none — depending on how the library happened to be configured.
PrivateKey PrivateKey::fromBase58(const std::string& wif) {
    return mapCryptoErrors("PrivateKey::fromBase58", [&] {
        // Both spellings go through `identityFromSecret`, because both carry the same thing: the
        // 32-byte secret an identity is built from. A WIF used to be imported through the provider
        // instead, so that it round-tripped to the exact string it came from, compression flag and
        // all. That cannot hold any more and should not: importing a WIF as a key yields a **bare**
        // secp256k1 key, with no X25519 half, and such a key is no longer an identity — nothing can
        // be wrapped to it and it has no tagged encoding. Reading a WIF has to produce the same
        // identity its secret would under any other spelling, so `toBase58` now answers with the tagged
        // encoding for it as for every other identity.
        const TaggedPrivateKey decoded = decodePrivateKey(wif);
        return identityFromSecret(decoded.secret, decoded.algorithm);
    });
}

PrivateKey PrivateKey::fromRaw(const std::string& raw) {
    return fromRaw(raw, defaultKeyAlgorithm());
}

PrivateKey PrivateKey::fromRaw(const std::string& raw, cs::AsymAlg algorithm) {
    return mapCryptoErrors("PrivateKey::fromRaw", [&] { return identityFromSecret(raw, algorithm); });
}

PrivateKey PrivateKey::generateRandom() {
    return generateRandom(defaultKeyAlgorithm());
}

// Takes the algorithm from the key rather than from this build, for the same reason `fromBase58` does: what
// an identity is, is decided where it lives, not by how the client minting it happened to be configured.
PrivateKey PrivateKey::generateRandomLike(const PublicKey& identity) {
    return generateRandom(identity.algorithm());
}

PrivateKey PrivateKey::generateRandom(cs::AsymAlg algorithm) {
    return mapCryptoErrors("PrivateKey::generateRandom", [&] {
        if (!keyAlgorithmNeedsAgreementKey(algorithm)) {
            return PrivateKey(cryptoProvider().generatePrivateKey(algorithm), algorithm);
        }
        // Generated through a secret rather than two independent keys, so the identity stays
        // reconstructible from one value — the property `toBase58` depends on.
        return identityFromSecret(keyString(cryptoProvider().randomBytes(32)), algorithm);
    });
}

const cs::IPrivateKey& PrivateKey::require() const {
    if (_key == nullptr) {
        throw MalformedEncryptionKeyException("operation on an empty private key");
    }
    return *_key;
}

std::shared_ptr<cs::IPrivateKey> PrivateKey::agreementImpl() const {
    require();
    if (_agreementKey == nullptr) {
        throw MalformedEncryptionKeyException(
            "private key carries no key-agreement half, so no shared secret can be agreed with it"
        );
    }
    return _agreementKey;
}

PublicKey PrivateKey::getPublicKey() const {
    // The public key inherits its private half's algorithm — otherwise a signature made with one
    // would be verified under the other's scheme — and both halves, so it can be wrapped to.
    return mapCryptoErrors("PrivateKey::getPublicKey", [&] {
        return PublicKey(
            require().publicKey(), _algorithm, _agreementKey != nullptr ? _agreementKey->publicKey() : nullptr,
            _kemKey != nullptr ? _kemKey->publicKey() : nullptr
        );
    });
}

std::string PrivateKey::getPrivateEncKey() const {
    return mapCryptoErrors("PrivateKey::getPrivateEncKey", [&] {
        if (!_secret.empty()) {
            // The 32 secret bytes, same as for a one-key identity: this is what callers use as a
            // symmetric key or feed back to `fromRaw`, and for a composed identity the secret is the
            // only value that stands for the whole of it.
            require();
            return _secret;
        }
        // `Seed` for the same reason `identityFromSecret` imports by it: these 32 bytes are the
        // secret, while secp256k1's `Raw` export is the 97-byte point-and-scalar pair.
        return keyString(require().export_(cs::KeyFormat::Seed));
    });
}

/**
 * One encoding for every private key: `Base58Check(tag || 32-byte secret)`.
 *
 * Despite the name, this has not produced a WIF since 3.0.0, and cannot. A WIF holds an elliptic
 * curve scalar and says nothing about which algorithm it is for, so it can express neither a
 * composed identity — which is every identity now — nor a post-quantum one, whose key material is
 * not a curve scalar at all. pmx-crypto's own `KeyFormat::Wif` is EC-only for the same reason.
 *
 * The tagged form has none of those limits: the payload is the secret an identity is built from and
 * the tag says which algorithm to build. One format for all three, and self-describing, which is
 * what a WIF was valued for in the first place.
 */
std::string PrivateKey::toBase58() const {
    return mapCryptoErrors("PrivateKey::toBase58", [&] {
        require();
        if (_secret.empty()) {
            // Only a key that was never built from a secret can land here, which an identity never
            // is — `identityFromSecret` is the one way in. Refused rather than papered over, because
            // the alternative is handing back something that cannot be read as an identity.
            throw MalformedEncryptionKeyException("private key carries no secret to encode");
        }
        return encodePrivateKey(_secret, _algorithm);
    });
}

std::string PrivateKey::signToCompactSignatureWithHash(const std::string& message) const {
#ifdef PRIVMX_SIGNATURE_COUNTERS
    privmx::crypto::SignatureCounters::signs.fetch_add(1, std::memory_order_relaxed);
#endif
    return mapCryptoErrors("PrivateKey::signToCompactSignatureWithHash", [&] {
        const std::string toSign = messageToSignFor(_algorithm, message);
        return keyString(require().sign(keyBytes(toSign), signatureSchemeFor(_algorithm)));
    });
}

std::string PrivateKey::derive(const PublicKey& publicKey) const {
    return mapCryptoErrors("PrivateKey::derive", [&] {
        if (publicKey.empty()) {
            throw MalformedEncryptionKeyException("cannot derive against an empty public key");
        }
        return keyString(agreementImpl()->deriveSharedSecret(publicKey.agreementImpl()));
    });
}
