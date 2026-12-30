/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_CORE_IGATEWAY_HPP_
#define _PRIVMXLIB_ENDPOINT_CORE_IGATEWAY_HPP_

#include <Poco/Dynamic/Var.h>
#include <Poco/JSON/Object.h>
#include <privmx/rpc/AuthorizedConnection.hpp>
#include <privmx/rpc/Types.hpp>
#include <privmx/utils/CancellationToken.hpp>
#include <privmx/utils/Types.hpp>
#include <string>

namespace privmx {
namespace endpoint {
namespace core {

// Transport gateway through which the endpoint modules talk to the Bridge.
class IGateway {
public:
    virtual ~IGateway() = default;

    virtual Poco::Dynamic::Var request(
        const std::string& method,
        Poco::JSON::Object::Ptr params = new Poco::JSON::Object(),
        rpc::MessageSendOptionsEx settings = rpc::MessageSendOptionsEx(),
        utils::CancellationToken::Ptr token = utils::CancellationToken::create()
    ) = 0;
    virtual bool isConnected() = 0;
    virtual void destroy() = 0;

    virtual int addNotificationEventListener(
        const utils::Callback<rpc::NotificationEvent>& event_listener,
        int listener_id = -1
    ) = 0;
    virtual int addSessionLostEventListener(
        const utils::Callback<rpc::SessionLostEvent>& event_listener,
        int listener_id = -1
    ) = 0;
    virtual int addConnectedEventListener(
        const utils::Callback<rpc::ConnectedEvent>& event_listener,
        int listener_id = -1
    ) = 0;
    virtual int addDisconnectedEventListener(
        const utils::Callback<rpc::DisconnectedEvent>& event_listener,
        int listener_id = -1
    ) = 0;
    virtual void removeNotificationEventListener(int listener_id) = 0;
    virtual void removeSessionLostEventListener(int listener_id) = 0;
    virtual void removeConnectedEventListener(int listener_id) = 0;
    virtual void removeDisconnectedEventListener(int listener_id) = 0;
};

} // namespace core
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_CORE_IGATEWAY_HPP_
