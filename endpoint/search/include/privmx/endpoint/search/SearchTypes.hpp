/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_SEARCH_SEARCHTYPES_HPP_
#define _PRIVMXLIB_ENDPOINT_SEARCH_SEARCHTYPES_HPP_

#include <string>

#include "privmx/endpoint/core/Connection.hpp"
#include "privmx/endpoint/kvdb/KvdbApi.hpp"
#include "privmx/endpoint/lock/LockApi.hpp"
#include "privmx/endpoint/store/StoreApi.hpp"

namespace privmx {
namespace endpoint {
namespace search {

// The `PagingQuery::sortBy` value that orders a search by how well each document matches. Part of the public
// contract, so it is documented on SearchApi::searchDocuments; kept here so the two readers of it agree.
inline constexpr const char* SORT_BY_RELEVANCE = "relevance";

struct PrivmxSession {
    std::string id;
    privmx::endpoint::core::Connection connection;
    privmx::endpoint::store::StoreApi storeApi;
    privmx::endpoint::kvdb::KvdbApi kvdbApi;
    privmx::endpoint::lock::LockApi lockApi;
    std::string kvdbId;
    std::string storeId;
};

enum LockLevel {
    NONE = 0,
    SHARED = 1,
    RESERVED = 2,
    PENDING = 3,
    EXCLUSIVE = 4
};

} // namespace search
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_SEARCH_SEARCHTYPES_HPP_
