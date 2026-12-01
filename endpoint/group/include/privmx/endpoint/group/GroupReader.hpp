/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_GROUP_GROUPREADER_HPP_
#define _PRIVMXLIB_ENDPOINT_GROUP_GROUPREADER_HPP_

#include <map>
#include <shared_mutex>
#include <string>
#include <vector>

#include "privmx/endpoint/group/ServerApi.hpp"
#include "privmx/endpoint/group/ServerTypes.hpp"

namespace privmx {
namespace endpoint {
namespace group {

// Every read of a group goes through here, bound to the id asked for. In front of the reads sits a cache of whole
// answers filled by `prefetch`: what it holds is what `groupGet` would have served, so nothing is verified any less.
class GroupReader {
public:
    explicit GroupReader(ServerApi& serverApi);

    // The prefetched answer for a plain read of this group, once, else `groupGet`.
    server::GroupInfo read(const server::GroupGetModel& model);
    // The identity key with what vouches for it, for a caller who may hold no seat in the group.
    server::GroupPublicInfo readPublicKey(const std::string& groupId);

    // Reads `groupIds` in one request per ServerApi::MAX_GROUPS_PER_GET_MANY and keeps each group served: the next
    // plain `read` of that id returns it instead of asking again, once. An id the bridge answered with an error
    // keeps nothing, so its `read` asks, and throws what the bridge says.
    void prefetch(const std::vector<std::string>& groupIds);
    void dropPrefetched();

    ServerApi& serverApi() const;

private:
    // A read of nothing but the group: the one shape a prefetched answer stands for.
    static bool plainRead(const server::GroupGetModel& model);

    ServerApi& _serverApi;
    mutable std::shared_mutex _mutex;
    std::map<std::string, server::GroupInfo> _prefetched;
};

} // namespace group
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_GROUP_GROUPREADER_HPP_
