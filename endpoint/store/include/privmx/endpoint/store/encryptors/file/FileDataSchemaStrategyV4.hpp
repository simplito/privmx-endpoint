/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STORE_FILEDATASCHEMASTRATEGYV4_HPP_
#define _PRIVMXLIB_ENDPOINT_STORE_FILEDATASCHEMASTRATEGYV4_HPP_

#include <tuple>

#include <privmx/endpoint/core/CoreTypes.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/encryptors/TypedDataSchemaStrategyDIO.hpp>

#include "privmx/endpoint/store/ServerTypes.hpp"
#include "privmx/endpoint/store/StoreTypes.hpp"
#include "privmx/endpoint/store/Types.hpp"
#include "privmx/endpoint/store/encryptors/file/FileMetaEncryptorV4.hpp"

namespace privmx {
namespace endpoint {
namespace store {

// clang-format off
class FileDataSchemaStrategyV4 : public core::TypedDataSchemaStrategyDIO<
    server::File,
    DecryptedFileMetaV4,
    File
> {
    // clang-format on
public:
    DecryptedFileMetaV4 decrypt(const server::File& file, const core::DecryptedEncKey& encKey) const override;
    DecryptedFileMetaV4 decryptFileMeta(const server::File& file, const core::DecryptedEncKey& encKey) const;
    std::tuple<File, core::DataIntegrityObject> convert(
        const server::File& file,
        const DecryptedFileMetaV4& raw
    ) const override;
    server::EncryptedFileMetaV4 encrypt(
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const core::Buffer& internalMeta,
        const core::PrivateKey& userPrivKey,
        const core::EncKey& key
    ) const;
    File toLibError(const server::File& file, const std::optional<core::Error>& error) const override;

private:
    mutable FileMetaEncryptorV4 _encryptor;
};

} // namespace store
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STORE_FILEDATASCHEMASTRATEGYV4_HPP_
