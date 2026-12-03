/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STREAM_STREAMAPILOWVARINTERFACE_HPP_
#define _PRIVMXLIB_ENDPOINT_STREAM_STREAMAPILOWVARINTERFACE_HPP_

#include <Poco/Dynamic/Var.h>

#include "privmx/endpoint/stream/StreamApiLow.hpp"
#include "privmx/endpoint/stream/StreamVarSerializer.hpp"
#include <mutex>
#include <optional>
#include <privmx/endpoint/core/VarDeserializer.hpp>
#include <privmx/endpoint/group/GroupApi.hpp>
#include <privmx/endpoint/stream/StreamVarDeserializer.hpp>
#include <shared_mutex>
namespace privmx {
namespace endpoint {
namespace stream {

class StreamApiLowVarInterface {
public:
    enum METHOD {
        Create = 0,
        GetTurnCredentials = 1,
        CreateStreamRoom = 2,
        UpdateStreamRoom = 3,
        ListStreamRooms = 4,
        GetStreamRoom = 5,
        DeleteStreamRoom = 6,

        SubscribeFor = 7,
        UnsubscribeFrom = 8,
        BuildSubscriptionQuery = 9,

        ListStreams = 10,
        JoinStreamRoom = 11,
        LeaveStreamRoom = 12,

        CreateStream = 13,
        PublishStream = 14,
        RemoveStream = 15,

        CreateSubscriberStream = 16,
        UpdateSubscriberStream = 17,
        RemoveSubscriberStream = 18,
        Trickle = 19,
        UpdateStream = 20,
        JoinStreamRoomEx = 21,
        ListStreamRoomParticipants = 22,
        EncryptDataChannelMessage = 23,
        DecryptDataChannelMessage = 24,

        SetNewOfferOnReconfigure = 25,
        RestartSubscriberIce = 26,
        RefreshStreamRoomKeys = 27,
        RotateStreamRoomKeys = 28
    };

    /**
     * `groupApi` is optional: without it the StreamApiLow is group-unaware, exactly as when `StreamApiLow::create`
     * is called with no GroupApi. Passed through the constructor rather than as a `create` argument because a
     * GroupApi is an object, not something that survives Var serialization.
     */
    StreamApiLowVarInterface(
        core::Connection connection,
        const core::VarSerializer& serializer,
        std::optional<group::GroupApi> groupApi = std::nullopt
    )
        : _connection(std::move(connection)), _groupApi(std::move(groupApi)), _serializer(serializer) {}

    Poco::Dynamic::Var create(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var getTurnCredentials(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var createStreamRoom(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var updateStreamRoom(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var rotateStreamRoomKeys(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var listStreamRooms(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var getStreamRoom(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var deleteStreamRoom(const Poco::Dynamic::Var& args);

    Poco::Dynamic::Var subscribeFor(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var unsubscribeFrom(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var buildSubscriptionQuery(const Poco::Dynamic::Var& args);

    Poco::Dynamic::Var listStreams(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var joinStreamRoom(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var joinStreamRoomEx(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var leaveStreamRoom(const Poco::Dynamic::Var& args);

    Poco::Dynamic::Var createStream(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var publishStream(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var updateStream(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var removeStream(const Poco::Dynamic::Var& args);

    Poco::Dynamic::Var createSubscriberStream(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var updateSubscriberStream(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var removeSubscriberStream(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var listStreamRoomParticipants(const Poco::Dynamic::Var& args);

    Poco::Dynamic::Var trickle(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var setNewOfferOnReconfigure(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var restartSubscriberIce(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var refreshStreamRoomKeys(const Poco::Dynamic::Var& args);

    Poco::Dynamic::Var encryptDataChannelMessage(const Poco::Dynamic::Var& args);
    Poco::Dynamic::Var decryptDataChannelMessage(const Poco::Dynamic::Var& args);

    Poco::Dynamic::Var exec(METHOD method, const Poco::Dynamic::Var& args);

    std::shared_ptr<WebRTCInterface> getWebRtcInterface();
    void setWebRtcInterface(std::shared_ptr<WebRTCInterface> webRtcInterface);
    int64_t getWebRtcInterfaceRawPtr();

private:
    static std::map<METHOD, Poco::Dynamic::Var (StreamApiLowVarInterface::*)(const Poco::Dynamic::Var&)> methodMap;

    core::Connection _connection;
    std::optional<group::GroupApi> _groupApi;
    StreamApiLow _streamApi;
    core::VarSerializer _serializer;
    core::VarDeserializer _deserializer;
    std::shared_ptr<WebRTCInterface> _webRtcInterface;
    std::shared_mutex _mutex;
};

} // namespace stream
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STREAM_STREAMAPILOWVARINTERFACE_HPP_
