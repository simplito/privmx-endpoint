/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_THREAD_THREADDATASCHEMASTRATEGYV5_HPP_
#define _PRIVMXLIB_ENDPOINT_THREAD_THREADDATASCHEMASTRATEGYV5_HPP_

#include <tuple>

#include <privmx/endpoint/core/CoreTypes.hpp>
#include <privmx/endpoint/core/DynamicTypes.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/encryptors/TypedDataSchemaStrategyV5.hpp>
#include <privmx/endpoint/core/encryptors/module/ModuleDataEncryptorV5.hpp>
#include <privmx/endpoint/core/encryptors/module/Types.hpp>

#include "privmx/endpoint/thread/ServerTypes.hpp"
#include "privmx/endpoint/thread/Types.hpp"

namespace privmx {
namespace endpoint {
namespace thread {
// clang-format off
class ThreadDataSchemaStrategyV5 : public core::TypedDataSchemaStrategyV5<
    core::ModuleDataEncryptorV5,
    core::dynamic::EncryptedModuleDataV5,
    core::DecryptedModuleDataV5,
    server::ThreadInfo,
    Thread
> {
    // clang-format on
public:
    core::dynamic::EncryptedModuleDataV5 encrypt(
        const core::ModuleDataToEncryptV5& data,
        const core::PrivateKey& userPrivKey,
        const core::EncKey& key
    ) const;
    std::tuple<Thread, core::DataIntegrityObject> convert(
        const server::ThreadInfo& thread,
        const core::DecryptedModuleDataV5& raw
    ) const override;
    Thread toLibError(const server::ThreadInfo& thread, const std::optional<core::Error>& error) const override;

protected:
    core::dynamic::EncryptedModuleDataV5 getEncryptedData(const server::ThreadInfo& model) const override;
};

} // namespace thread
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_THREAD_THREADDATASCHEMASTRATEGYV5_HPP_
