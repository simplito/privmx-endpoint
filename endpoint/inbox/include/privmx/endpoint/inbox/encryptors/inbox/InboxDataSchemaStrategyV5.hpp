/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_INBOX_INBOXDATASCHEMASTRATEGYV5_HPP_
#define _PRIVMXLIB_ENDPOINT_INBOX_INBOXDATASCHEMASTRATEGYV5_HPP_

#include <optional>
#include <tuple>

#include <Poco/Dynamic/Var.h>
#include <privmx/endpoint/core/CoreTypes.hpp>
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/encryptors/TypedDataSchemaStrategy.hpp>

#include "privmx/endpoint/inbox/InboxTypes.hpp"
#include "privmx/endpoint/inbox/ServerTypes.hpp"
#include "privmx/endpoint/inbox/Types.hpp"
#include "privmx/endpoint/inbox/encryptors/inbox/InboxDataProcessorV5.hpp"

namespace privmx {
namespace endpoint {
namespace inbox {

// clang-format off
class InboxDataSchemaStrategyV5 : public core::TypedDataSchemaStrategy<
    server::InboxInfo,
    InboxDataResultV5,
    std::tuple<Inbox, core::DataIntegrityObject>
> {
    // clang-format on
public:
    InboxDataResultV5 decrypt(const server::InboxInfo& inbox, const core::DecryptedEncKey& encKey) const override;
    InboxDataResultV5 decrypt(
        const server::InboxInfo& inbox,
        const core::DecryptedEncKey& encKey,
        const std::optional<core::DataIntegrityObject>& verifiedDio
    ) const override;
    std::tuple<Inbox, core::DataIntegrityObject> convert(
        const server::InboxInfo& inbox,
        const InboxDataResultV5& raw
    ) const override;
    std::tuple<Inbox, core::DataIntegrityObject> makeErrorResult(
        const server::InboxInfo& inbox,
        const std::optional<core::Error>& error
    ) const override;
    core::DataIntegrityObject getDIOAndAssertIntegrity(const server::InboxData& data) const;
    InboxPublicDataV5AsResult unpackPublicOnly(const Poco::Dynamic::Var& publicData) const;
    InboxPublicViewData getPublicViewData(const server::InboxGetPublicViewResult& publicView) const;
    InboxInternalMetaV5 decryptInternalMeta(
        const server::InboxDataEntry& entry,
        const core::DecryptedEncKey& encKey
    ) const;
    server::InboxData packForServer(
        const InboxDataProcessorModelV5& data,
        const core::PrivateKey& authorPrivateKey,
        const core::EncKey& inboxKey
    ) const;

private:
    mutable InboxDataProcessorV5 _processor;
};

} // namespace inbox
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_INBOX_INBOXDATASCHEMASTRATEGYV5_HPP_
