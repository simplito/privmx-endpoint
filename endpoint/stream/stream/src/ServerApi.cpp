/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/
#include "privmx/endpoint/stream/ServerApi.hpp"
#include "privmx/endpoint/stream/StreamException.hpp"
#include "privmx/utils/Logger.hpp"
#include <privmx/endpoint/core/EndpointUtils.hpp>

using namespace privmx::endpoint::stream;
using namespace privmx::endpoint;

ServerApi::ServerApi(privmx::privfs::RpcGateway::Ptr gateway) : _gateway(gateway) {}

server::StreamRoomCreateResult ServerApi::streamRoomCreate(server::StreamRoomCreateModel model) {
    return request<server::StreamRoomCreateResult>("streamRoomCreate", model.toJSON());
}

void ServerApi::streamRoomRotateKeys(server::StreamRoomRotateKeysModel model) {
    request("streamRoomRotateKeys", model.toJSON());
}

void ServerApi::streamRoomUpdate(server::StreamRoomUpdateModel model) {
    request("streamRoomUpdate", model.toJSON());
}

server::StreamRoomListResult ServerApi::streamRoomList(server::StreamRoomListModel model) {
    return request<server::StreamRoomListResult>("streamRoomList", model.toJSON());
}

server::StreamRoomGetResult ServerApi::streamRoomGet(server::StreamRoomGetModel model) {
    auto result = request<server::StreamRoomGetResult>("streamRoomGet", model.toJSON());
    core::EndpointUtils::assertServedId(model.id, result.streamRoom.id);
    return result;
}

void ServerApi::streamRoomDelete(server::StreamRoomDeleteModel model) {
    request("streamRoomDelete", model.toJSON());
}

server::StreamGetTurnCredentialsResult ServerApi::streamGetTurnCredentials() {
    return requestWS<server::StreamGetTurnCredentialsResult>(
        "streamGetTurnCredentials", Poco::JSON::Object::Ptr(new Poco::JSON::Object())
    );
}

server::StreamListResult ServerApi::streamList(server::StreamListModel model) {
    return requestWS<server::StreamListResult>("streamList", model.toJSON());
}

server::StreamPublishResult ServerApi::streamPublish(server::StreamPublishModel model) {
    return requestWS<server::StreamPublishResult>("streamPublish", model.toJSON());
}

server::StreamPublishResult ServerApi::streamUpdate(server::StreamUpdateModel model) {
    return requestWS<server::StreamPublishResult>("streamUpdate", model.toJSON());
}

void ServerApi::streamAcceptOffer(server::StreamAcceptOfferModel model) {
    requestWS("streamAcceptOffer", model.toJSON());
}

server::StreamSetNewOfferResult ServerApi::streamSetNewOffer(server::StreamSetNewOfferModel model) {
    return requestWS<server::StreamSetNewOfferResult>("streamSetNewOffer", model.toJSON());
}

server::StreamRestartSubscriberIceResult ServerApi::streamRestartSubscriberIce(
    server::StreamRestartSubscriberIceModel model
) {
    return requestWS<server::StreamRestartSubscriberIceResult>("streamRestartSubscriberIce", model.toJSON());
}

void ServerApi::streamUnpublish(server::StreamUnpublishModel model) {
    requestWS("streamUnpublish", model.toJSON());
}

server::StreamsSubscribeResult ServerApi::streamsUpdateRemoteSubscriptions(
    server::StreamUpdateRemoteSubscriptionsModel model
) {
    return requestWS<server::StreamsSubscribeResult>("streamsUpdateRemoteSubscriptions", model.toJSON());
}

void ServerApi::streamRoomJoin(server::StreamRoomJoinModel model) {
    requestWS("streamRoomJoin", model.toJSON());
}

void ServerApi::streamRoomLeave(server::StreamRoomLeaveModel model) {
    requestWS("streamRoomLeave", model.toJSON());
}

server::StreamRoomListParticipantsResult ServerApi::streamRoomListParticipants(
    server::StreamRoomListParticipantsModel model
) {
    return requestWS<server::StreamRoomListParticipantsResult>("streamRoomListParticipants", model.toJSON());
}

void ServerApi::trickle(server::StreamTrickleModel model) {
    requestWS("streamTrickle", model.toJSON());
}

template<class T>
T ServerApi::request(const std::string& method, Poco::JSON::Object::Ptr params) {
    return T::fromJSON(_gateway->request("stream." + method, params));
}

Poco::Dynamic::Var ServerApi::request(const std::string& method, Poco::JSON::Object::Ptr params) {
    return _gateway->request("stream." + method, params);
}

template<class T>
T ServerApi::requestWS(const std::string& method, Poco::JSON::Object::Ptr params) {
    return T::fromJSON(
        _gateway->request("stream." + method, params, {.channel_type = privmx::rpc::ChannelType::WEBSOCKET})
    );
}

Poco::Dynamic::Var ServerApi::requestWS(const std::string& method, Poco::JSON::Object::Ptr params) {
    return _gateway->request("stream." + method, params, {.channel_type = privmx::rpc::ChannelType::WEBSOCKET});
}
