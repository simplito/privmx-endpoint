/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include <regex>

#include <privmx/crypto/CryptoException.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/crypto/PublicKey.hpp>
#include <privmx/utils/Utils.hpp>

#include "privmx/endpoint/crypto/KeyConverter.hpp"

using namespace privmx::endpoint::crypto;

std::string KeyConverter::cryptoKeyConvertPEMToPrivateKey(const std::string& keyPEM) {
    std::string startMarker{"-----BEGIN EC PRIVATE KEY-----"};
    std::string endMarker{"-----END EC PRIVATE KEY-----"};

    std::size_t b64begin = keyPEM.find(startMarker);
    if (b64begin == std::string::npos) {
        throw privmx::crypto::UnsupportedKeyFormatException();
    }
    auto startPos = b64begin + startMarker.size() + 1;
    std::size_t b64end = keyPEM.find(endMarker, b64begin + startPos);
    if (b64end == std::string::npos) {
        throw privmx::crypto::UnsupportedKeyFormatException();
    }

    std::string base64 = keyPEM.substr(startPos, b64end - startPos);
    base64 = std::regex_replace(base64, std::regex("\n|\r|\t"), "");
    auto decoded = utils::Base64::toString(base64);
    std::string extractedKey{decoded.substr(7, 32)};
    // An EC key by the marker it arrived under, so the scalar is read on secp256k1 whatever this
    // build generates with. Letting `fromRaw` take the build's default turned an "EC PRIVATE KEY"
    // into an Ed25519 identity, and the key handed back named one the caller never had.
    auto privateKey{core::PrivateKey::fromRaw(extractedKey, privmx::cryptoservice::AsymAlg::secp256k1)};
    return privateKey.toBase58();
}

// `cryptoKeyConvertPGPToBase58DER` was removed at 3.0.0. It pulled the secp256k1 point out of a PGP
// public key block and encoded it as a PrivMX public key. That is no longer a thing an identity can
// be: every identity is a signing key **and** an X25519 agreement key, because a container key
// reaches a member by a wrap that encapsulates. A PGP signing key carries no agreement half, and
// none can be derived from a public key, so there is nothing to encode — the conversion could only
// ever have produced a key nobody could be wrapped to.
//
// The private-key direction survives as `cryptoKeyConvertPEMToPrivateKey`: a secret determines both halves.
