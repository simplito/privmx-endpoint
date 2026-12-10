/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/
#ifndef _PRIVMXLIB_ENDPOINT_SEARCH_VALIDATOR_HPP_
#define _PRIVMXLIB_ENDPOINT_SEARCH_VALIDATOR_HPP_

#include <string>
#include <vector>

#include "privmx/endpoint/core/Types.hpp"

namespace privmx {
namespace endpoint {
namespace search {

// Every PagingQuery the Search module accepts is checked here: core's rules, plus the two core cannot know -
// a cursor into an Index is a document ID, and relevance is an order no document ID can address. Each entry
// point carries the sortBy fields its own call allows, so a caller never has to be told them twice.
// Failures come back as core::InvalidParamsException, the same as core's own, except a cursor combined with
// a relevance order, which the caller can tell apart as LastIdWithRelevanceException.
class Validator {
public:
    static void validateSearchIndexPagingQuery(const core::PagingQuery& pagingQuery);
    static void validateListDocumentsPagingQuery(const core::PagingQuery& pagingQuery);
    static void validateSearchDocumentsPagingQuery(const core::PagingQuery& pagingQuery);

private:
    static void validateDocumentPagingQuery(
        const core::PagingQuery& pagingQuery,
        const std::vector<std::string>& sortByFields
    );
    static void validateDocumentCursor(const std::string& lastId);
};

} // namespace search
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_SEARCH_VALIDATOR_HPP_
