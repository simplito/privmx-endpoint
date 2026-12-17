/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_CRYPTO_EXTKEY_HPP_
#define _PRIVMXLIB_ENDPOINT_CRYPTO_EXTKEY_HPP_

#include <cstdint>
#include <memory>
#include <privmx/endpoint/core/Buffer.hpp>
#include <string>

namespace privmx {
namespace cryptoservice {
class IExtKey;
} // namespace cryptoservice

namespace endpoint {
namespace crypto {
/**
 * 'ExtKey' is a class representing Extended keys and operations on it.
 */
class ExtKey {
public:
    /**
     * Creates ExtKey from given seed.
     * @param seed the seed used to generate Key
     * @return ExtKey object
    */
    static ExtKey fromSeed(const core::Buffer& seed);
    /**
     * Decodes ExtKey from Base58 format.
     *
     * @param base58 the ExtKey in Base58
     * @return ExtKey object
    */
    static ExtKey fromBase58(const std::string& base58);
    /**
     * Generates a new ExtKey.
     *
     * @return ExtKey object
    */
    static ExtKey generateRandom();
    /**
     * //doc-gen:ignore
     */
    ExtKey();
    /**
     * //doc-gen:ignore
     */
    ExtKey(std::shared_ptr<privmx::cryptoservice::IExtKey> impl, bool isPrivate);

    /**
     * Generates child ExtKey from a current ExtKey using BIP32.
     *
     * @param index number from 0 to 2^31-1

     * @return ExtKey object 
     */
    ExtKey derive(uint32_t index) const;

    /**
     * Generates hardened child ExtKey from a current ExtKey using BIP32.
     *
     * @param index number from 0 to 2^31-1

     * @return ExtKey object 
     */
    ExtKey deriveHardened(uint32_t index) const;

    /**
     * Converts ExtKey to Base58 string.
     *
     * @return ExtKey in Base58 format
    */
    std::string getPrivatePartAsBase58() const;

    /**
     * Converts the public part of ExtKey to Base58 string.
     *
     * @return ExtKey in Base58 format
    */
    std::string getPublicPartAsBase58() const;

    /**
     * Extracts ECC PrivateKey.
     *
     * @return private key as `Base58Check(tag || secret)`
    */
    std::string getPrivateKey() const;

    /**
     * Extracts ECC PublicKey.
     *
     * @return ECC key in BASE58DER format
    */
    std::string getPublicKey() const;

    /**
     * Extracts raw ECC PrivateKey.
     *
     * @return ECC PrivateKey 
    */
    core::Buffer getPrivateEncKey() const;

    /**
     * Extracts ECC PublicKey Address.
     *
     * @return ECC Address in BASE58 format
    */
    std::string getPublicKeyAsBase58Address() const;

    /**
     * @brief Gets the chain code of Extended Key.
     * 
     * @return Raw chain code
     */
    core::Buffer getChainCode() const;

    /**
     * @brief Validates a signature of a message.
     * 
     * @param message data used on validation
     * @param signature signature of data to verify
     * @return message validation result
     */
    bool verifyCompactSignatureWithHash(const core::Buffer& message, const core::Buffer& signature) const;
    /**
     * Checks if ExtKey is Private.
     *
     * @return returns true if ExtKey is private
    */
    bool isPrivate() const;

private:
    std::shared_ptr<privmx::cryptoservice::IExtKey> _impl;
    // Held beside the key because `IExtKey` does not report it, and every private operation here has
    // to refuse a public-only key rather than ask it for a private part.
    bool _isPrivate = false;
};

} // namespace crypto
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_CRYPTO_EXTKEY_HPP_
