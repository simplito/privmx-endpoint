/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_CORE_CRYPTO_PRIVATEKEY_HPP_
#define _PRIVMXLIB_ENDPOINT_CORE_CRYPTO_PRIVATEKEY_HPP_

#include <memory>
#include <string>

#include <privmx/cryptoservice/base/CoreInterfaces.hpp>

#include <privmx/endpoint/core/crypto/PublicKey.hpp>

namespace privmx {
namespace endpoint {
namespace core {

/**
 * @brief A private key as a **value type**. For the rationale see `core::PublicKey`.
 *
 * Copying shares the handle, it does not clone the key.
 */
class PrivateKey {
public:
    /**
     * @brief Reads a private key from `Base58Check(tag || secret)`, the one encoding there is.
     *
     * Named `fromWIF` until 3.0.0, and it no longer reads one: a WIF holds a bare elliptic curve
     * scalar and names no algorithm, which can express neither a composed identity — every identity
     * is one now — nor a post-quantum key. A WIF is refused here rather than accepted as a second
     * spelling; see `decodePrivateKey`.
     *
     * @throws privmx::cryptoservice::Exception when the string is not such a key
     */
    static PrivateKey fromBase58(const std::string& base58);

    /**
     * @brief A key from the raw 32 bytes of the private part.
     *
     * The equivalent of the former `ECC::fromPrivateKey` — used where a container key plays the role
     * of an asymmetric key (inbox, key conversion).
     *
     * Raw bytes name no algorithm, so one has to be supplied from outside. The overload without it
     * takes this build's default, which is right only where the key is being **made**; a key that has
     * to match one somebody else already derived must be given that one's algorithm, or the two sides
     * compute different keys from the same bytes.
     */
    static PrivateKey fromRaw(const std::string& raw);
    static PrivateKey fromRaw(const std::string& raw, privmx::cryptoservice::AsymAlg algorithm);

    /**
     * @brief A fresh random key.
     *
     * The overload without an algorithm uses this build's default — correct for a key that answers to
     * nothing else. A key that will take part in a shared secret with an existing key must be made
     * with **that** key's algorithm instead: Diffie-Hellman needs both ends on the same curve, so a
     * key generated to this build's taste cannot be wrapped to, or signed for, an identity of another.
     */
    static PrivateKey generateRandom();
    static PrivateKey generateRandom(privmx::cryptoservice::AsymAlg algorithm);

    /**
     * @brief A fresh random key of the same algorithm as an identity that already exists.
     *
     * The form to reach for when minting an identity that has to work **alongside** others — a user
     * joining a context, a member being added to a group. Such identities are not independent: a
     * container key reaches a member by Diffie-Hellman with their public key, so every identity meeting
     * in one place has to share an algorithm. That algorithm is a property of the place, which this
     * build has no way of knowing; `generateRandom()` would answer with whatever
     * `PRIVMX_DEFAULT_KEY_ALGORITHM` it was compiled with and produce an identity the place refuses.
     *
     * Any existing identity from that place will do — they all name the same algorithm, which is the
     * invariant the bridge keeps (a user whose key is of another algorithm is refused at
     * `addUserToContext`). `listContextUsers` is one way to get one.
     */
    static PrivateKey generateRandomLike(const PublicKey& identity);

    /// @brief An empty handle. Anything beyond `empty()` throws.
    PrivateKey() = default;

    /// @brief A handle together with its algorithm. For the rationale see `core::PublicKey`.
    explicit PrivateKey(
        std::shared_ptr<privmx::cryptoservice::IPrivateKey> key,
        privmx::cryptoservice::AsymAlg algorithm = defaultKeyAlgorithm(),
        std::shared_ptr<privmx::cryptoservice::IPrivateKey> agreementKey = nullptr,
        const std::string& secret = "",
        std::shared_ptr<privmx::cryptoservice::IPrivateKey> kemKey = nullptr
    )
        : _key(std::move(key)), _algorithm(algorithm), _agreementKey(std::move(agreementKey)),
          _kemKey(std::move(kemKey)), _secret(secret) {}

    bool empty() const { return _key == nullptr; }

    /// @brief This key's algorithm. An empty handle reports the default and is not usable.
    privmx::cryptoservice::AsymAlg algorithm() const { return _algorithm; }

    PublicKey getPublicKey() const;

    /// @brief The raw 32 bytes of the private part.
    std::string getPrivateEncKey() const;

    /// @brief The key as `Base58Check(tag || secret)`. Not a WIF — see `fromBase58`.
    std::string toBase58() const;

    /**
     * @brief Signs the message's SHA-256 digest.
     *
     * Maps to `SigScheme::Compact` — see the note on
     * `PublicKey::verifyCompactSignatureWithHash`.
     */
    std::string signToCompactSignatureWithHash(const std::string& message) const;

    /// @brief The shared ECDH secret with the given public key.
    std::string derive(const PublicKey& publicKey) const;

    std::shared_ptr<privmx::cryptoservice::IPrivateKey> impl() const { return _key; }

    /**
     * @brief The half a shared secret is agreed with, which is never the half that signs.
     *
     * The counterpart of `PublicKey::agreementImpl()`, and it dropped its fallback for the same
     * reason: every identity is composed, so a missing agreement half means the key was built from
     * a bare encoding and cannot agree at all.
     *
     * @throws MalformedEncryptionKeyException when the key carries no agreement half
     */
    std::shared_ptr<privmx::cryptoservice::IPrivateKey> agreementImpl() const;

    /**
     * @brief The half that decapsulates, or null when the identity has no post-quantum one.
     *
     * No fallback, for the same reason as `PublicKey::kemImpl()`: decapsulation is not something
     * another kind of key can stand in for.
     */
    std::shared_ptr<privmx::cryptoservice::IPrivateKey> kemImpl() const { return _kemKey; }

private:
    const privmx::cryptoservice::IPrivateKey& require() const;

    std::shared_ptr<privmx::cryptoservice::IPrivateKey> _key;
    privmx::cryptoservice::AsymAlg _algorithm = defaultKeyAlgorithm();
    /// Null unless the algorithm signs but cannot agree keys; see `agreementImpl()`.
    std::shared_ptr<privmx::cryptoservice::IPrivateKey> _agreementKey;
    /// Null unless the algorithm has a key-encapsulation half; see `kemImpl()`.
    std::shared_ptr<privmx::cryptoservice::IPrivateKey> _kemKey;
    /**
     * The secret both halves of a composed identity were derived from; empty otherwise.
     *
     * A composed identity has no single key to export, and pmx-crypto's WIF is an EC-only format, so
     * `toBase58` and `getPrivateEncKey` hand back this instead. It is the identity in the sense that
     * matters: feed it back to `fromRaw` and the same two halves come out.
     */
    std::string _secret;
};

} // namespace core
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_CORE_CRYPTO_PRIVATEKEY_HPP_
