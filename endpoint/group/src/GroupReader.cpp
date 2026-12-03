/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include "privmx/endpoint/group/GroupReader.hpp"

#include <algorithm>
#include <utility>

#include <privmx/endpoint/core/EndpointUtils.hpp>

#include "privmx/endpoint/group/GroupException.hpp"

using namespace privmx::endpoint::group;
using namespace privmx::endpoint;

GroupReader::GroupReader(ServerApi& serverApi) : _serverApi(serverApi) {}

ServerApi& GroupReader::serverApi() const {
    return _serverApi;
}

bool GroupReader::plainRead(const server::GroupGetModel& model) {
    return !model.type.has_value() &&
        !model.scope.has_value() &&
        !model.forUserIds.has_value() &&
        !model.forNewMembers.has_value() &&
        !model.fromRosterVersion.has_value();
}

server::GroupInfo GroupReader::read(const server::GroupGetModel& model) {
    if (plainRead(model)) {
        std::unique_lock<std::shared_mutex> lock(_mutex);
        const auto kept = _prefetched.find(model.groupId);
        if (kept != _prefetched.end()) {
            // Taken, not kept: a read after a failed verification has to reach the bridge.
            server::GroupInfo group = std::move(kept->second);
            _prefetched.erase(kept);
            return group;
        }
    }
    server::GroupInfo group = _serverApi.groupGet(model).group;
    core::EndpointUtils::assertServedId(model.groupId, group.id);
    return group;
}

server::GroupPublicInfo GroupReader::readPublicKey(const std::string& groupId) {
    server::GroupGetPublicKeyModel model;
    model.groupId = groupId;
    server::GroupPublicInfo group = _serverApi.groupGetPublicKey(model).group;
    core::EndpointUtils::assertServedId(groupId, group.id);
    return group;
}

void GroupReader::prefetch(const std::vector<std::string>& groupIds) {
    for (std::size_t from = 0; from < groupIds.size(); from += ServerApi::MAX_GROUPS_PER_GET_MANY) {
        const std::size_t to = std::min(groupIds.size(), from + ServerApi::MAX_GROUPS_PER_GET_MANY);
        server::GroupGetManyModel model;
        model.groupIds.assign(groupIds.begin() + from, groupIds.begin() + to);
        const server::GroupGetManyResult answer = _serverApi.groupGetMany(model);
        // One entry per id asked, in the order asked: anything else says nothing about which group is which.
        if (answer.results.size() != model.groupIds.size()) {
            throw GroupDataIntegrityException();
        }
        for (std::size_t i = 0; i < model.groupIds.size(); ++i) {
            const auto& entry = answer.results[i];
            if (!entry.group.has_value()) {
                continue;
            }
            core::EndpointUtils::assertServedId(model.groupIds[i], entry.group->id);
            std::unique_lock<std::shared_mutex> lock(_mutex);
            _prefetched.insert_or_assign(model.groupIds[i], entry.group.value());
        }
    }
}

void GroupReader::dropPrefetched() {
    std::unique_lock<std::shared_mutex> lock(_mutex);
    _prefetched.clear();
}
