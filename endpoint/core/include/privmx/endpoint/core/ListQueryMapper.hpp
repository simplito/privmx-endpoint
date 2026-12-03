/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_CORE_LISTQUERYMAPPER_HPP_
#define _PRIVMXLIB_ENDPOINT_CORE_LISTQUERYMAPPER_HPP_

#include <Poco/JSON/Array.h>
#include <Poco/JSON/Object.h>
#include <cstddef>
#include <privmx/utils/Utils.hpp>
#include <string>
#include <vector>

#include "privmx/endpoint/core/ServerTypes.hpp"
#include "privmx/endpoint/core/Types.hpp"

namespace privmx {
namespace endpoint {
namespace core {

class ListQueryMapper {
public:
    // The bridge's list calls answer at most this many items a page.
    static constexpr std::size_t BRIDGE_MAX_BATCH_SIZE = 100;

    // One page of the items whose `field` is one of `ids` (at most BRIDGE_MAX_BATCH_SIZE of them).
    static PagingQuery pageOfIds(const std::string& field, const std::vector<std::string>& ids) {
        Poco::JSON::Array::Ptr idArray = new Poco::JSON::Array();
        for (const std::string& id : ids) {
            idArray->add(id);
        }
        Poco::JSON::Object::Ptr in = new Poco::JSON::Object();
        in->set("$in", idArray);
        Poco::JSON::Object::Ptr query = new Poco::JSON::Object();
        query->set(field, in);
        return PagingQuery{
            .skip = 0,
            .limit = static_cast<int64_t>(ids.size()),
            .sortOrder = "asc",
            .lastId = std::nullopt,
            .sortBy = std::nullopt,
            .queryAsJson = privmx::utils::Utils::stringify(query)
        };
    }

    static void map(server::ListModel& obj, const PagingQuery& listQuery) {
        obj.sortOrder = listQuery.sortOrder;
        obj.limit = listQuery.limit;
        obj.skip = listQuery.skip;
        if (listQuery.lastId.has_value())
            obj.lastId = listQuery.lastId.value();
        if (listQuery.sortBy.has_value())
            obj.sortBy = listQuery.sortBy.value();
        if (listQuery.queryAsJson.has_value())
            obj.query = privmx::utils::Utils::parseJson(listQuery.queryAsJson.value());
    }
};

} // namespace core
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_CORE_LISTQUERYMAPPER_HPP_
