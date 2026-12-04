/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_CRYPTO_PRIVATEKEY_HPP_
#define _PRIVMXLIB_CRYPTO_PRIVATEKEY_HPP_

#include <atomic>
#include <cstdint>
#include <string>

#include <privmx/crypto/ecc/ECC.hpp>
#include <privmx/crypto/ecc/PublicKey.hpp>

namespace privmx {
namespace crypto {

// ECDSA signatures made and verified, counted only in builds with tests (`PRIVMX_SIGNATURE_COUNTERS`, set with
// `PRIVMX_ENABLE_TESTS`); elsewhere both stay 0. For tests that pin how many signatures an operation costs.
struct SignatureCounters {
    static std::atomic<std::uint64_t> signs;
    static std::atomic<std::uint64_t> verifies;
};

class PrivateKey
{
public:
    static PrivateKey fromWIF(const std::string& wif);
    static PrivateKey generateRandom();
    PrivateKey() {}
    PrivateKey(const ECC& key);
    PublicKey getPublicKey() const;
    std::string getPrivateEncKey() const;
    std::string signToCompactSignature(const std::string& message) const;
    std::string signToCompactSignatureWithHash(const std::string& message) const;
    std::string derive(const PublicKey& public_key) const;
    ECC getEccKey() const;
    std::string toWIF() const;

private:
    ECC _key;
};

inline PublicKey PrivateKey::getPublicKey() const {
    return PublicKey(_key);
}

inline ECC PrivateKey::getEccKey() const {
    return _key;
}

} // crypto
} // privmx

#endif // _PRIVMXLIB_CRYPTO_PRIVATEKEY_HPP_
