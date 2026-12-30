/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include "privmx/endpoint/store/RequestApi.hpp"
#include <privmx/utils/JsonHelper.hpp>

using namespace privmx::endpoint::store;

RequestApi::RequestApi(std::shared_ptr<core::IGateway> gateway) : _gateway(gateway) {}

server::CreateRequestResult RequestApi::createRequest(const server::CreateRequestModel& model) {
    return request<server::CreateRequestResult>("createRequest", model.toJSON());
}

void RequestApi::sendChunk(const server::ChunkModel& model) {
    requestVoid("sendChunk", model.toJSON());
}

void RequestApi::commitFile(const server::CommitFileModel& model) {
    requestVoid("commitFile", model.toJSON());
}

template<class T>
T RequestApi::request(const std::string& method, Poco::JSON::Object::Ptr params) {
    return T::fromJSON(_gateway->request("request." + method, params));
}

void RequestApi::requestVoid(const std::string& method, Poco::JSON::Object::Ptr params) {
    _gateway->request("request." + method, params);
}
