/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/
#ifndef _PRIVMXLIB_ENDPOINT_SEARCH_FULLTEXTSEARCH_HPP_
#define _PRIVMXLIB_ENDPOINT_SEARCH_FULLTEXTSEARCH_HPP_

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <sqlite3.h>

#include "privmx/endpoint/core/Types.hpp"
#include "privmx/endpoint/search/Types.hpp"

namespace privmx {
namespace endpoint {
namespace search {

class FullTextSearch {
public:
    static std::shared_ptr<FullTextSearch> openDb(
        const std::string& filename,
        const IndexMode mode,
        const IndexDetail detail = IndexDetail::FULL
    );
    FullTextSearch(std::shared_ptr<sqlite3> db, const IndexMode mode, const IndexDetail detail = IndexDetail::FULL);
    int64_t addDocument(const std::string& name, const std::string& content);
    Document getDocument(const int64_t documentId);
    core::PagingList<Document> listDocuments(const core::PagingQuery& pagingQuery);
    void updateDocument(const Document& document);
    void deleteDocument(const int64_t documentId);
    core::PagingList<Document> search(
        const std::string& query,
        const core::PagingQuery& pagingQuery,
        const bool withTotal = true
    );
    void optimize();
    void beginTransaction();
    void commit();
    void rollback();
    void ensureTableCreated();
    void createTable();
    void close();

private:
    // One page of documents, and how many the same filter matches in all. `matchQuery` unset lists everything;
    // set, it is the fts5 MATCH expression. Both honour the paging query's sortOrder and lastId.
    // `withTotal` false skips the count, reported as -1.
    core::PagingList<Document> selectPage(
        const std::optional<std::string>& matchQuery,
        const core::PagingQuery& pagingQuery,
        const bool withTotal = true
    );
    int64_t countFromAverages();
    // `cursorRow` is the paging query's `lastId` already parsed, and is read only when it carries one.
    int64_t countMatching(
        const std::optional<std::string>& matchQuery,
        const core::PagingQuery& pagingQuery,
        int64_t cursorRow
    );

    // The pieces a document SELECT is built from, none of them touching the database itself.
    static bool isDescending(const core::PagingQuery& pagingQuery);
    static bool isByRelevance(const core::PagingQuery& pagingQuery, bool hasMatch);
    static std::string orderClause(const core::PagingQuery& pagingQuery, bool hasMatch);
    static std::string cursorClause(const core::PagingQuery& pagingQuery, bool hasWhere);
    static int64_t cursorRowId(const core::PagingQuery& pagingQuery);
    static Document readDocument(sqlite3_stmt* stmt);
    void exec(const char* sql);

    std::shared_ptr<sqlite3> _db;
    IndexMode _mode;
    IndexDetail _detail;
};

} // namespace search
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_SEARCH_FULLTEXTSEARCH_HPP_
