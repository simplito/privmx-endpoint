/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/
#include <algorithm>
#include <cctype>
#include <stdexcept>

#include <privmx/endpoint/core/CoreException.hpp>

#include "privmx/endpoint/core/Validator.hpp"
#include "privmx/endpoint/search/SearchException.hpp"
#include "privmx/endpoint/search/SearchTypes.hpp"
#include "privmx/endpoint/search/Validator.hpp"

using namespace privmx::endpoint;
using namespace privmx::endpoint::search;

// An Index is listed by the Bridge, which sorts it by its own fields, so there is no sortBy to allow here.
void Validator::validateSearchIndexPagingQuery(const core::PagingQuery& pagingQuery) {
    core::Validator::validatePagingQuery(pagingQuery, {}, "field:pagingQuery ");
}

// A document has one sortable field of its own, its ID, so a listing takes no other sortBy: relevance is a
// property of a MATCH, which a listing has none of.
void Validator::validateListDocumentsPagingQuery(const core::PagingQuery& pagingQuery) {
    static const std::vector<std::string> sortByFields = {"documentId"};
    validateDocumentPagingQuery(pagingQuery, sortByFields);
}

// A search sorts by document ID or by relevance, and a cursor is a document ID: relevance paged with `lastId`
// would serve a page that silently skips matches, so the two together are refused.
void Validator::validateSearchDocumentsPagingQuery(const core::PagingQuery& pagingQuery) {
    static const std::vector<std::string> sortByFields = {"documentId", SORT_BY_RELEVANCE};
    validateDocumentPagingQuery(pagingQuery, sortByFields);
    if (pagingQuery.lastId.has_value() && pagingQuery.sortBy.value_or("") == SORT_BY_RELEVANCE) {
        throw LastIdWithRelevanceException();
    }
}

void Validator::validateDocumentPagingQuery(
    const core::PagingQuery& pagingQuery,
    const std::vector<std::string>& sortByFields
) {
    core::Validator::validatePagingQuery(pagingQuery, sortByFields, "field:pagingQuery ");
    if (pagingQuery.lastId.has_value()) {
        validateDocumentCursor(pagingQuery.lastId.value());
    }
}

// A Search Index cursor is a document ID, so it has to be digits that fit one. Every way of malforming it is
// the same error to the caller, and each says which way it was malformed.
void Validator::validateDocumentCursor(const std::string& lastId) {
    if (lastId.empty()) {
        throw core::InvalidParamsException(
            "field:pagingQuery PagingQuery.lastId | Invalid lastId, received an "
            "empty string"
        );
    }
    bool digitsOnly = std::all_of(lastId.begin(), lastId.end(), [](unsigned char character) {
        return std::isdigit(character) != 0;
    });
    if (!digitsOnly) {
        throw core::InvalidParamsException(
            "field:pagingQuery PagingQuery.lastId | Invalid lastId, expected a document ID, received '" + lastId + "'"
        );
    }
    try {
        std::stoll(lastId);
    } catch (const std::out_of_range&) {
        throw core::InvalidParamsException(
            "field:pagingQuery PagingQuery.lastId | Invalid lastId, too large for a document ID, received '" +
            lastId +
            "'"
        );
    }
}
