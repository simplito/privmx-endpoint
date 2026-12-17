/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STORE_FILEDATASCHEMASTRATEGYV5_HPP_
#define _PRIVMXLIB_ENDPOINT_STORE_FILEDATASCHEMASTRATEGYV5_HPP_

#include <tuple>

#include <privmx/endpoint/core/CoreTypes.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/encryptors/TypedDataSchemaStrategyV5.hpp>

#include "privmx/endpoint/store/ServerTypes.hpp"
#include "privmx/endpoint/store/StoreTypes.hpp"
#include "privmx/endpoint/store/Types.hpp"
#include "privmx/endpoint/store/encryptors/file/FileMetaEncryptorV5.hpp"

namespace privmx {
namespace endpoint {
namespace store {

// clang-format off
class FileDataSchemaStrategyV5 : public core::TypedDataSchemaStrategyV5<
    FileMetaEncryptorV5,
    server::EncryptedFileMetaV5,
    DecryptedFileMetaV5,
    server::File,
    File
> {
    // clang-format on
public:
    DecryptedFileMetaV5 decryptFileMeta(const server::File& file, const core::DecryptedEncKey& encKey) const;
    std::tuple<File, core::DataIntegrityObject> convert(
        const server::File& file,
        const DecryptedFileMetaV5& raw
    ) const override;
    File toLibError(const server::File& file, const std::optional<core::Error>& error) const override;
    server::EncryptedFileMetaV5 encrypt(
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const core::Buffer& internalMeta,
        const core::PrivateKey& userPrivKey,
        const core::EncKey& key,
        const core::DataIntegrityObject& dio
    ) const;

protected:
    server::EncryptedFileMetaV5 getEncryptedData(const server::File& model) const override;
};

} // namespace store
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STORE_FILEDATASCHEMASTRATEGYV5_HPP_
