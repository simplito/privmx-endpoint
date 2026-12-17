/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_KVDB_KVDBDATASCHEMAMAPPER_HPP_
#define _PRIVMXLIB_ENDPOINT_KVDB_KVDBDATASCHEMAMAPPER_HPP_

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <Poco/Dynamic/Var.h>
#include <privmx/endpoint/core/BaseModuleDataSchemaMapper.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/CoreTypes.hpp>
#include <privmx/endpoint/core/DynamicTypes.hpp>
#include <privmx/endpoint/core/KeyProvider.hpp>
#include <privmx/endpoint/core/TimestampValidator.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/encryptors/VersionStrategyMapper.hpp>
#include <privmx/endpoint/core/encryptors/module/Types.hpp>

#include "privmx/endpoint/kvdb/Constants.hpp"
#include "privmx/endpoint/kvdb/ServerTypes.hpp"
#include "privmx/endpoint/kvdb/Types.hpp"
#include "privmx/endpoint/kvdb/encryptors/kvdb/KvdbDataSchemaStrategyV5.hpp"

namespace privmx {
namespace endpoint {
namespace kvdb {

class KvdbDataSchemaMapper : public core::BaseModuleDataSchemaMapper {
public:
    KvdbDataSchemaMapper(const core::PrivateKey& userPrivKey, const core::Connection& connection);

    Poco::Dynamic::Var encrypt(const core::ModuleDataToEncryptV5& data, const core::EncKey& key);

    std::tuple<Kvdb, core::DataIntegrityObject> decrypt(
        const server::KvdbInfo& kvdb,
        const core::DecryptedEncKey& encKey,
        const std::optional<core::DataIntegrityObject>& verifiedDio = std::nullopt
    );

    // Returns the head entry's DIO, so the decrypt that follows need not verify it again.
    std::optional<core::DataIntegrityObject> assertDataIntegrity(const server::KvdbInfo& kvdb);

    std::pair<std::optional<core::Error>, std::optional<core::DataIntegrityObject>> validateDataIntegrity(
        const server::KvdbInfo& kvdb
    );

    std::vector<Kvdb> validateDecryptAndConvertKvdbs(
        const std::vector<server::KvdbInfo>& kvdbs,
        const std::shared_ptr<core::KeyProvider>& keyProvider,
        const core::KeyProvider::GroupPrivKeyResolver& groupPrivKeyResolver,
        const std::optional<std::string>& expectedContextId
    );

    Kvdb validateDecryptAndConvertKvdb(
        const server::KvdbInfo& kvdb,
        const std::shared_ptr<core::KeyProvider>& keyProvider,
        const core::KeyProvider::GroupPrivKeyResolver& groupPrivKeyResolver = nullptr
    );

    static Kvdb toLibKvdb(
        const server::KvdbInfo& info,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const std::optional<core::Error>& error,
        int64_t schemaVersion
    );

private:
    core::VersionStrategyMapper<server::KvdbInfo, std::tuple<Kvdb, core::DataIntegrityObject>> _strategyMapper;
    std::shared_ptr<KvdbDataSchemaStrategyV5> _strategyV5;
};

} // namespace kvdb
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_KVDB_KVDBDATAENCRYPTORMAPPER_HPP_
