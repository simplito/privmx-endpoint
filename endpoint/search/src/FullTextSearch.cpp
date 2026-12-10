/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include <exception>

#include "privmx/endpoint/search/FullTextSearch.hpp"
#include "privmx/endpoint/search/PrivmxSqliteVFS.hpp"
#include "privmx/endpoint/search/SearchException.hpp"
#include "privmx/endpoint/search/SearchTypes.hpp"
#include <privmx/utils/Logger.hpp>

using namespace privmx::endpoint;
using namespace privmx::endpoint::search;

bool FullTextSearch::isDescending(const core::PagingQuery& pagingQuery) {
    return pagingQuery.sortOrder == "desc";
}

// `rank` is only a column of a MATCH, so without one a relevance order is not refused here but simply not
// available; SearchApi is where a caller asking for it on a plain listing is told so.
bool FullTextSearch::isByRelevance(const core::PagingQuery& pagingQuery, bool hasMatch) {
    return hasMatch && pagingQuery.sortBy.value_or("") == SORT_BY_RELEVANCE;
}

// Documents sort by their ID unless relevance was asked for: fts5 scores that in `rank`, more negative being
// the better match, so "desc" - best first, the way any other score reads - takes the column ascending.
std::string FullTextSearch::orderClause(const core::PagingQuery& pagingQuery, bool hasMatch) {
    if (isByRelevance(pagingQuery, hasMatch)) {
        return isDescending(pagingQuery) ? " ORDER BY rank ASC" : " ORDER BY rank DESC";
    }
    return isDescending(pagingQuery) ? " ORDER BY rowid DESC" : " ORDER BY rowid ASC";
}

// `lastId` names the document a page starts after, exclusive and in the query's own direction. Empty without
// one; `hasWhere` says whether the statement being built already opened a WHERE.
std::string FullTextSearch::cursorClause(const core::PagingQuery& pagingQuery, bool hasWhere) {
    if (!pagingQuery.lastId.has_value()) {
        return "";
    }
    return std::string(hasWhere ? " AND rowid" : " WHERE rowid") + (isDescending(pagingQuery) ? " < ?" : " > ?");
}

// Takes a `lastId` SearchApi has already checked is a document ID, so the conversion cannot fail here. Only
// called once the caller has given one.
int64_t FullTextSearch::cursorRowId(const core::PagingQuery& pagingQuery) {
    return std::stoll(pagingQuery.lastId.value());
}

Document FullTextSearch::readDocument(sqlite3_stmt* stmt) {
    Document document;
    document.documentId = sqlite3_column_int64(stmt, 0);
    const unsigned char* name = sqlite3_column_text(stmt, 1);
    if (name) {
        document.name = reinterpret_cast<const char*>(name);
    }
    const unsigned char* content = sqlite3_column_text(stmt, 2);
    if (content) {
        document.content = reinterpret_cast<const char*>(content);
    }
    return document;
}

namespace {

// Runs a read as one transaction, so its statements share one lock and one hot-journal check: each of those is a
// request to the server. Joins the caller's transaction when one is open.
class ReadTransaction {
public:
    explicit ReadTransaction(sqlite3* db) : _db(db), _own(sqlite3_get_autocommit(db) != 0) {
        if (_own) {
            run("BEGIN;", false);
        }
    }
    ~ReadTransaction() {
        if (_own) {
            sqlite3_exec(_db, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    }
    void commit() {
        if (_own) {
            run("COMMIT;", true);
            _own = false; // a failed COMMIT leaves the transaction open, for the destructor to roll back
        }
    }

private:
    void run(const char* sql, bool isCommit) {
        char* err = nullptr;
        if (sqlite3_exec(_db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : sqlite3_errmsg(_db);
            sqlite3_free(err);
            rethrowStashedVfsException();
            if (isCommit) {
                throw TransactionCommitException(msg);
            }
            throw TransactionBeginException(msg);
        }
    }

    sqlite3* _db;
    bool _own;
};

} // namespace

std::shared_ptr<FullTextSearch> FullTextSearch::openDb(
    const std::string& filename,
    const IndexMode mode,
    const IndexDetail detail
) {
    clearStashedVfsException();
    sqlite3* db;
    int rc;

    // Not the process default: the ATTACH below names it, and nothing else in the process (the app's own databases,
    // sqlite's temporary files) should reach the Store through it
    rc = sqlite3_vfs_register(sqlite3_privmxvfs(), 0);
    if (rc) {
        throw DatabaseVFSRegisterException();
    }

    // SQLITE_OPEN_URI: the ATTACH below picks the VFS with `?vfs=`. Without it the whole URI went, unparsed, to the
    // default VFS, which only worked while the index VFS was that default.
    rc = sqlite3_open_v2(":memory:", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, nullptr);
    if (rc) {
        rethrowStashedVfsException();
        throw DatabaseOpenException();
    }
    std::shared_ptr<sqlite3> db2 = std::shared_ptr<sqlite3>(db, sqlite3_close);

    sqlite3_busy_timeout(db, 10000);

    // A sort or statement journal that outgrows memory stays in memory: the index VFS has no temporary files
    rc = sqlite3_exec(db, "PRAGMA temp_store=MEMORY;", 0, 0, 0);
    if (rc != SQLITE_OK) {
        throw DatabaseOpenException();
    }

    rc = sqlite3_exec(db, (std::string("ATTACH 'file:") + filename + "?vfs=privmxvfs' AS pmx;").c_str(), 0, 0, 0);
    if (rc != SQLITE_OK) {
        rethrowStashedVfsException();
        throw DatabaseAttachException(sqlite3_errmsg(db));
    }

    // synchronous=NORMAL: one sync of the rollback journal instead of two, and every sync of an index file is a write
    // request. A journal reaches the server in one atomic write, so the ordering FULL protects is already there.
    // cache_size: pages kept decrypted across transactions while the file is unchanged.
    rc = sqlite3_exec(db, "PRAGMA pmx.synchronous=NORMAL; PRAGMA pmx.cache_size=-8192;", 0, 0, 0);
    if (rc != SQLITE_OK) {
        rethrowStashedVfsException();
        throw DatabaseAttachException(sqlite3_errmsg(db));
    }

    return std::make_shared<FullTextSearch>(db2, mode, detail);
}

FullTextSearch::FullTextSearch(std::shared_ptr<sqlite3> db, const IndexMode mode, const IndexDetail detail)
    : _db(std::move(db)), _mode(mode), _detail(detail) {}

int64_t FullTextSearch::addDocument(const std::string& name, const std::string& content) {
    clearStashedVfsException();
    const char* insertSql = "INSERT INTO pmx.documents (name, content) VALUES (?, ?);";
    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(_db.get(), insertSql, -1, &stmt, nullptr) != SQLITE_OK) {
        rethrowStashedVfsException();
        throw InsertPrepareException(sqlite3_errmsg(_db.get()));
    }

    sqlite3_bind_text(stmt, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, content.c_str(), -1, SQLITE_TRANSIENT);

    int status = sqlite3_step(stmt);
    if (status != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        rethrowStashedVfsException();
        throw InsertExecuteException(sqlite3_errmsg(_db.get()));
    }

    sqlite3_finalize(stmt);

    return sqlite3_last_insert_rowid(_db.get());
}

Document FullTextSearch::getDocument(const int64_t documentId) {
    clearStashedVfsException();
    Document result;
    const char* searchSql = "SELECT rowid, name, content FROM pmx.documents WHERE rowid=?;";

    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(_db.get(), searchSql, -1, &stmt, nullptr) != SQLITE_OK) {
        rethrowStashedVfsException();
        throw SelectPrepareException(sqlite3_errmsg(_db.get()));
    }

    sqlite3_bind_int64(stmt, 1, documentId);

    int stepStatus;
    while ((stepStatus = sqlite3_step(stmt)) == SQLITE_ROW) {
        result = readDocument(stmt);
    }

    sqlite3_finalize(stmt);
    if (stepStatus != SQLITE_DONE) {
        rethrowStashedVfsException();
        throw SelectExecuteException(sqlite3_errmsg(_db.get()));
    }

    return result;
}

core::PagingList<Document> FullTextSearch::listDocuments(const core::PagingQuery& pagingQuery) {
    return selectPage(std::nullopt, pagingQuery);
}

void FullTextSearch::updateDocument(const Document& document) {
    clearStashedVfsException();
    const char* updateSql = "UPDATE pmx.documents SET name=?, content=? WHERE rowid=?;";
    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(_db.get(), updateSql, -1, &stmt, nullptr) != SQLITE_OK) {
        rethrowStashedVfsException();
        throw UpdatePrepareException(sqlite3_errmsg(_db.get()));
    }

    sqlite3_bind_text(stmt, 1, document.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, document.content.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, document.documentId);

    int status = sqlite3_step(stmt);
    if (status != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        rethrowStashedVfsException();
        throw UpdateExecuteException(sqlite3_errmsg(_db.get()));
    }

    int64_t rowsUpdated = sqlite3_changes64(_db.get());

    sqlite3_finalize(stmt);

    if (rowsUpdated == 0) {
        throw InvalidDocumentIdException();
    }
}

void FullTextSearch::deleteDocument(const int64_t documentId) {
    clearStashedVfsException();
    const char* deleteSql = "DELETE FROM pmx.documents WHERE rowid=?;";
    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(_db.get(), deleteSql, -1, &stmt, nullptr) != SQLITE_OK) {
        rethrowStashedVfsException();
        throw DeletePrepareException(sqlite3_errmsg(_db.get()));
    }

    sqlite3_bind_int64(stmt, 1, documentId);

    int status = sqlite3_step(stmt);
    if (status != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        rethrowStashedVfsException();
        throw DeleteExecuteException(sqlite3_errmsg(_db.get()));
    }

    int64_t rowsDeleted = sqlite3_changes64(_db.get());

    sqlite3_finalize(stmt);

    if (rowsDeleted == 0) {
        throw InvalidDocumentIdException();
    }
}

core::PagingList<Document> FullTextSearch::search(
    const std::string& query,
    const core::PagingQuery& pagingQuery,
    const bool withTotal
) {
    return selectPage(query, pagingQuery, withTotal);
}

// `skip` and `lastId` compose rather than override one another: the cursor picks where the matches start, and
// skip then drops that many of them. Anything that can throw runs before the statement, finalized by hand.
core::PagingList<Document> FullTextSearch::selectPage(
    const std::optional<std::string>& matchQuery,
    const core::PagingQuery& pagingQuery,
    const bool withTotal
) {
    clearStashedVfsException();
    // The count and the page in one read transaction: one lock and one hot-journal check, each a server request
    ReadTransaction transaction(_db.get());
    int64_t cursorRow = pagingQuery.lastId.has_value() ? cursorRowId(pagingQuery) : 0;
    // Counting reads every match, where the page stops at its limit: for a common term, twice the pages
    int64_t total = withTotal ? countMatching(matchQuery, pagingQuery, cursorRow) : -1;

    std::string sql = std::string("SELECT rowid, name, content FROM pmx.documents") +
        (matchQuery.has_value() ? " WHERE documents MATCH ?" : "") +
        cursorClause(pagingQuery, matchQuery.has_value()) +
        orderClause(pagingQuery, matchQuery.has_value()) +
        " LIMIT ? OFFSET ?;";

    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(_db.get(), sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        rethrowStashedVfsException();
        throw SelectPrepareException(sqlite3_errmsg(_db.get()));
    }

    int parameter = 1;
    if (matchQuery.has_value()) {
        sqlite3_bind_text(stmt, parameter++, matchQuery.value().c_str(), -1, SQLITE_TRANSIENT);
    }
    if (pagingQuery.lastId.has_value()) {
        sqlite3_bind_int64(stmt, parameter++, cursorRow);
    }
    sqlite3_bind_int64(stmt, parameter++, pagingQuery.limit);
    sqlite3_bind_int64(stmt, parameter++, pagingQuery.skip);

    std::vector<Document> results;
    int stepStatus;
    while ((stepStatus = sqlite3_step(stmt)) == SQLITE_ROW) {
        results.push_back(readDocument(stmt));
    }

    sqlite3_finalize(stmt);
    if (stepStatus != SQLITE_DONE) {
        rethrowStashedVfsException();
        throw SelectExecuteException(sqlite3_errmsg(_db.get()));
    }

    transaction.commit();
    return {total, results};
}

void FullTextSearch::optimize() {
    clearStashedVfsException();
    exec("INSERT INTO pmx.documents(documents) VALUES('optimize');");
}

void FullTextSearch::exec(const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(_db.get(), sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : sqlite3_errmsg(_db.get());
        sqlite3_free(err);
        rethrowStashedVfsException();
        throw InsertExecuteException(msg);
    }
}

void FullTextSearch::beginTransaction() {
    clearStashedVfsException();
    char* err = nullptr;
    if (sqlite3_exec(_db.get(), "BEGIN TRANSACTION;", nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err;
        sqlite3_free(err);
        rethrowStashedVfsException();
        throw TransactionBeginException(msg);
    }
}

void FullTextSearch::commit() {
    clearStashedVfsException();
    char* err = nullptr;
    if (sqlite3_exec(_db.get(), "COMMIT;", nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err;
        sqlite3_free(err);
        rethrowStashedVfsException();
        throw TransactionCommitException(msg);
    }
}

void FullTextSearch::rollback() {
    clearStashedVfsException();
    char* err = nullptr;
    if (sqlite3_exec(_db.get(), "ROLLBACK;", nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err;
        sqlite3_free(err);
        rethrowStashedVfsException();
        throw TransactionRollbackException(msg);
    }
}

void FullTextSearch::ensureTableCreated() {
    try {
        createTable();
    } catch (const privmx::endpoint::core::Exception& e) {
        LOG_ERROR("FullTextSearch::ensureTableCreated() recived endpoint::core::Exception ->\n", e.getFull())
    } catch (const std::exception& e) {
        LOG_FATAL("FullTextSearch::ensureTableCreated() recived std::exception->\n", e.what())
    } catch (...) { LOG_FATAL("FullTextSearch::ensureTableCreated() recived unknown exception\n") }
}

void FullTextSearch::createTable() {
    clearStashedVfsException();
    // The options below apply to a new index only. An existing one keeps those it was created with: its page size, and
    // for WITHOUT_CONTENT the lack of contentless_delete (its documents cannot be deleted or updated; enabling it on an
    // existing table corrupts it, so only rebuilding the index from the app's data fixes it).
    std::string detail = _detail == IndexDetail::NONE ? ", detail=none" : "";
    std::string columns = _mode == IndexMode::WITH_CONTENT ?
        "name UNINDEXED, content, tokenize='unicode61'" :
        "name UNINDEXED, content, content='', contentless_unindexed=1, contentless_delete=1, tokenize='unicode61'";
    // One transaction: the page size takes effect only before the first table of a new file is written
    std::string createTableSql = "BEGIN; PRAGMA pmx.page_size=" +
        std::to_string(INDEX_PAGE_SIZE) +
        "; CREATE VIRTUAL TABLE IF NOT EXISTS pmx.documents USING fts5(" +
        columns +
        detail +
        "); COMMIT;";
    char* err = nullptr;
    if (sqlite3_exec(_db.get(), createTableSql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : sqlite3_errmsg(_db.get());
        sqlite3_exec(_db.get(), "ROLLBACK;", nullptr, nullptr, nullptr);
        sqlite3_free(err);
        rethrowStashedVfsException();
        throw TableCreationException(msg);
    }
}

void FullTextSearch::close() {
    clearStashedVfsException();
    _db.reset();
}

// Counted behind the same cursor as the page, so totalAvailable is what is left to page through rather than
// what the Index holds. This is how the Bridge counts a cursored list too.
int64_t FullTextSearch::countMatching(
    const std::optional<std::string>& matchQuery,
    const core::PagingQuery& pagingQuery,
    int64_t cursorRow
) {
    std::string sql = std::string("SELECT count(*) FROM pmx.documents") +
        (matchQuery.has_value() ? " WHERE documents MATCH ?" : "") +
        cursorClause(pagingQuery, matchQuery.has_value()) +
        ";";

    sqlite3_stmt* stmt;
    if (sqlite3_prepare_v2(_db.get(), sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        rethrowStashedVfsException();
        throw SelectPrepareException(sqlite3_errmsg(_db.get()));
    }

    int parameter = 1;
    if (matchQuery.has_value()) {
        sqlite3_bind_text(stmt, parameter++, matchQuery.value().c_str(), -1, SQLITE_TRANSIENT);
    }
    if (pagingQuery.lastId.has_value()) {
        sqlite3_bind_int64(stmt, parameter++, cursorRow);
    }

    int64_t resultCount = 0;
    int stepStatus = sqlite3_step(stmt);
    if (stepStatus == SQLITE_ROW) {
        resultCount = sqlite3_column_int64(stmt, 0);
    }

    sqlite3_finalize(stmt);
    if (stepStatus != SQLITE_ROW && stepStatus != SQLITE_DONE) {
        rethrowStashedVfsException();
        throw SelectExecuteException(sqlite3_errmsg(_db.get()));
    }

    return resultCount;
}
