/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/
#ifndef _PRIVMXLIB_ENDPOINT_SEARCH_SEARCHAPI_HPP_
#define _PRIVMXLIB_ENDPOINT_SEARCH_SEARCHAPI_HPP_

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "privmx/endpoint/core/BaseApiClass.hpp"
#include "privmx/endpoint/core/Connection.hpp"
#include "privmx/endpoint/core/Types.hpp"
#include "privmx/endpoint/kvdb/KvdbApi.hpp"
#include "privmx/endpoint/lock/LockApi.hpp"
#include "privmx/endpoint/search/Types.hpp"
#include "privmx/endpoint/store/StoreApi.hpp"

namespace privmx {
namespace endpoint {
namespace search {

class SearchApiImpl;

/**
 * 'SearchApi' is a class representing Endpoint's API for Search Indexes and their Documents.
 *
 * A Search Index is not a container of one item per document: it is a single SQLite database living in one
 * Store file, with a KVDB holding its metadata. Every document write - addDocument, updateDocument,
 * deleteDocument - is therefore a write to that one shared file, and is governed by the item policy of the two
 * containers rather than by anything per-document.
 *
 * Because of that, createSearchIndex sets `item.update` and `item.delete` to "user" on both containers unless
 * the caller sets them itself. The Bridge's own default, "itemOwner&user,manager", names the creator of the
 * item - here the one member who happened to open the Index first - and would leave every other member able to
 * search the Index but not to write to it. `item.delete` is part of that because SQLite writes through a
 * journal/WAL file, itself a Store file, which it removes once the transaction closes.
 *
 * The consequence to weigh: under that default any member of the Index can change or remove any document,
 * whoever added it, and can in principle empty the Index. An Index that only its managers may write to needs
 * `item.update` and `item.delete` passed explicitly - "manager", or the Bridge's "itemOwner&user,manager".
 * These defaults are set on the container, so they also override a stricter item policy set on the Context:
 * an Index is exempt from a Context-wide tightening of Store and KVDB item policies unless it is passed one.
 */
class SearchApi : public privmx::endpoint::core::BaseApiClass<SearchApiImpl> {
public:
    /**
     * Creates an instance of 'SearchApi'.
     *
     * A Search Index is a KVDB and a Store, so group support comes from the APIs given here: to read and write
     * Indexes granted to groups, create `storeApi` and `kvdbApi` with a GroupApi of their own.
     *
     * @param connection instance of 'Connection'
     * @param storeApi instance of 'StoreApi', holds the Index's documents
     * @param kvdbApi instance of 'KvdbApi', holds the Index's metadata
     * @param lockApi instance of 'LockApi', serializes concurrent writes to the Index
     *
     * @return SearchApi object
     */
    static SearchApi create(
        core::Connection& connection,
        store::StoreApi& storeApi,
        kvdb::KvdbApi& kvdbApi,
        lock::LockApi& lockApi
    );

    /**
     * //doc-gen:ignore
     */
    SearchApi();
    SearchApi(const SearchApi& obj);
    SearchApi& operator=(const SearchApi& obj);
    SearchApi(SearchApi&& obj);
    ~SearchApi();

    /**
     * Creates a new Search Index in a given Context.
     *
     * @param contextId ID of the Context to create the Index in
     * @param users vector of UserWithPubKey structs which indicates who will have access to the created Index
     * @param managers vector of UserWithPubKey structs which indicates who will have access (and management rights) to
     * the created Index
     * @param publicMeta public (unencrypted) metadata
     * @param privateMeta private (encrypted) metadata
     * @param mode mode the operational mode of the Serach Index
     * @param policies Index's policies, applied to both containers backing it. `item.update` and `item.delete`
     * default to "user" here rather than to the Bridge's "itemOwner&user,manager", so that every member can
     * write to the Index and not only the one who opened it first; pass them to override that
     * @param groups groups granted access to the Index, with their verified epoch public keys; the same grants
     * are applied to both containers backing the Index
     * @param detail what the Index records about term positions, see IndexDetail; fixed for the Index's lifetime
     * @return ID of the created Search Index
     */
    std::string createSearchIndex(
        const std::string& contextId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const IndexMode mode,
        const std::optional<core::ContainerPolicy>& policies = std::nullopt,
        const std::vector<core::GroupGrantWithKey>& groups = {},
        const IndexDetail detail = IndexDetail::FULL
    );

    /**
     * Updates an existing Search Index.
     *
     * @param indexId ID of the Index to update
     * @param users vector of UserWithPubKey structs which indicates who will have access to the Index
     * @param managers vector of UserWithPubKey structs which indicates who will have access (and management rights) to
     * the Index
     * @param publicMeta public (unencrypted) metadata
     * @param privateMeta private (encrypted) metadata
     * @param version current version of the updated Index
     * @param force force update (without checking version)
     * @param forceGenerateNewKey force to regenerate a key for the Index
     * @param policies Index's policies; left unset the stored policies are kept untouched, and a policy passed
     * here gets the same `item.update` and `item.delete` defaults createSearchIndex applies. Passing one at all
     * needs the separate updatePolicy right, so a caller who may update the Index but not its policy must omit it
     * @param groups groups granted access to the Index, with their verified epoch public keys; the list is
     * authoritative — an empty list revokes every group grant the Index had
     */
    void updateSearchIndex(
        const std::string& indexId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const int64_t version,
        const bool force,
        const bool forceGenerateNewKey,
        const std::optional<core::ContainerPolicy>& policies = std::nullopt,
        const std::vector<core::GroupGrantWithKey>& groups = {}
    );

    /**
     * Re-encrypts the Search Index keys for all current members without changing data, membership, or policy.
     * Unlike updateSearchIndex, this can be called by any Index member (not just managers) when the default
     * rotateKeys policy of "user" is in effect.
     *
     * Both containers backing the Index are re-keyed, each against its own current version, so a half that was
     * already re-keyed on its own (see `SearchIndex::staleGroups`) does not fail the call.
     *
     * The keys are re-wrapped to every one of the Index's grantee groups at that group's current epoch, whether
     * or not it names the group in `groups`: the grantee list comes from the Index itself, and any epoch public
     * key missing from `groups` is read from the Bridge. A caller who belongs to none of the Index's grantee
     * groups, and cannot supply their epoch keys in `groups` either, gets `UnresolvedGroupGranteeException`
     * naming the group it could not resolve.
     *
     * @param indexId ID of the Index to re-key
     * @param users current Index users with their public keys
     * @param managers current Index managers with their public keys
     * @param version current Index version (optimistic lock guard)
     * @param force skip the version check when true
     * @param groups epoch public keys of grantee groups the caller has verified itself; optional, and groups the
     * Index does not grant are ignored — a re-key changes no grants
     */
    void rotateSearchIndexKeys(
        const std::string& indexId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const int64_t version,
        const bool force,
        const std::vector<core::GroupGrantWithKey>& groups = {}
    );

    /**
     * Deletes a Search Index by given Index ID.
     *
     * @param indexId ID of the Index to delete
     */
    void deleteSearchIndex(const std::string& indexId);

    /**
     * Gets a Search Index by given Index ID.
     *
     * @param indexId ID of the Index to get
     * @return SearchIndex struct containing info about the Index
     */
    SearchIndex getSearchIndex(const std::string& indexId);

    /**
     * Gets a list of Search Indexes in given Context.
     *
     * @param contextId ID of the Context to get the Indexes from
     * @param pagingQuery struct with list query parameters
     * @return struct containing a list of Search Indexes
     */
    core::PagingList<SearchIndex> listSearchIndexes(const std::string& contextId, const core::PagingQuery& pagingQuery);

    /**
     * Opens a Search Index for use and returns a handle.
     *
     * @param indexId ID of the Index to open
     * @return Handle to the opened Search Index
     */
    int64_t openSearchIndex(const std::string& indexId);

    /**
     * Closes the Search Index associated with the given handle.
     *
     * @param indexHandle Handle of the Search Index to close
     */
    void closeSearchIndex(const int64_t indexHandle);

    /**
     * Begins a SQLite transaction on the Search Index.
     *
     * @param indexHandle Handle of the Index to begin the transaction on
     */
    void beginTransaction(const int64_t indexHandle);

    /**
     * Commits the active transaction on the Search Index.
     *
     * @param indexHandle Handle of the Index to commit the transaction on
     */
    void commit(const int64_t indexHandle);

    /**
     * Rolls back the active transaction on the Search Index.
     *
     * @param indexHandle Handle of the Index to roll back the transaction on
     */
    void rollback(const int64_t indexHandle);

    /**
     * Adds a new document to the Search Index.
     *
     * Writes to the one Store file backing the Index, so it is the Index's `item.update` policy that decides
     * who may call it, not `item.create`. Throws `AccessDeniedException` when that policy is not met.
     *
     * @param indexHandle Handle of the Index to add the document to
     * @param name name of the document
     * @param content content of the document
     * @return ID of the newly added document
     */
    int64_t addDocument(const int64_t indexHandle, const std::string& name, const std::string& content);

    /**
     * Updates an existing document in the Search Index.
     *
     * Governed by the Index's `item.update` policy, which covers the whole database and not the one document:
     * a caller who may update any document may update them all. Throws `AccessDeniedException` if not met.
     *
     * @param indexHandle Handle of the Index containing the document
     * @param document Document struct with data for update
     */
    void updateDocument(const int64_t indexHandle, const Document& document);

    /**
     * Deletes a document by given document ID from the Search Index.
     *
     * Removing a row rewrites the database file, so this is governed by the Index's `item.update` policy.
     * `item.delete` is needed as well: SQLite writes through a journal/WAL file, itself a Store file, and
     * removes it once the transaction closes. Throws `AccessDeniedException` if either policy is not met.
     *
     * @param indexHandle Handle of the Index to delete the document from
     * @param documentId ID of the document to delete
     */
    void deleteDocument(const int64_t indexHandle, int64_t documentId);

    /**
     * Gets a document by given document ID from the Search Index.
     *
     * @param indexHandle Handle of the Index containing the document
     * @param documentId ID of the document to get
     * @return Document struct containing the document data
     */
    Document getDocument(const int64_t indexHandle, const int64_t documentId);

    /**
     * Gets a list of documents (e.g., messages, threads, or custom documents) from a Search Index.
     *
     * Documents come back ordered by `documentId`, ascending or descending as `pagingQuery.sortOrder` says.
     * That is the only order available: `sortBy` may name `documentId` or be left unset, and nothing else.
     * `queryAsJson` is not supported here and is ignored.
     *
     * @param indexId Handle of the Index containing documents
     * @param pagingQuery struct with list query parameters. `lastId` is the ID of the document the page starts
     * after, exclusive and read in `sortOrder`'s direction; `skip` still applies on top of it, dropping that
     * many of the documents behind the cursor, and `totalAvailable` counts what is left after the cursor
     * rather than the whole Index. A `lastId` that is not a document ID raises `InvalidParamsException`, the
     * same as any other malformed paging field; one naming a document that is gone is not an error
     * @param withTotal true also counts the documents (behind the cursor, if any) into `totalAvailable`, which reads a
     * page per few hundred documents across the whole Index; false, the default, skips it and `totalAvailable` is -1
     * @return struct containing a list of documents
     */
    core::PagingList<Document> listDocuments(
        const int64_t indexHandle,
        const core::PagingQuery& pagingQuery,
        const bool withTotal = false
    );

    /**
     * Searches for documents in the Index.
     *
     * Matches come back ordered by `documentId` by default, the same way listDocuments orders them and under
     * the same `sortOrder`, `skip` and `lastId` rules. `queryAsJson` is not supported here either and is
     * ignored; `searchQuery` is where a search is expressed.
     *
     * `sortBy` set to "relevance" orders them by how well they match instead, using fts5's BM25 score: a
     * document scores higher for containing the searched terms more often and for being shorter. `sortOrder`
     * reads as it would for any score, so "desc" puts the best match first and "asc" the worst. Relevance
     * ranks one search's matches against each other and is not a number comparable across searches.
     *
     * A relevance order cannot be paged with `lastId`, which is a document ID and says nothing about where a
     * document falls in that order; the two together raise `LastIdWithRelevanceException`. Page a relevance
     * search with `skip` and `limit`.
     *
     * @param indexHandle Handle of the Index to search
     * @param searchQuery Search query
     * @param pagingQuery struct with list query parameters (e.g., search query, pagination)
     * @param withTotal false skips counting all matches, which for a common term reads about twice the pages of the
     * returned page itself; totalAvailable is then -1
     * @return struct containing a list of matching Documents
     */
    core::PagingList<Document> searchDocuments(
        const int64_t indexHandle,
        const std::string& searchQuery,
        const core::PagingQuery& pagingQuery,
        const bool withTotal = true
    );

    /**
     * Merges the Index's internal segments into one, so later searches read fewer pages. It works in small steps, each
     * a transaction of its own, so other members are never locked out for long; still, it reads and rewrites the whole
     * Index: call it where the Index is already cached (after a run of writes, or when idle), not on a device that
     * has just opened it.
     *
     * @param indexHandle Handle of the Index to optimize
     */
    void optimizeSearchIndex(const int64_t indexHandle);

private:
    SearchApi(const std::shared_ptr<SearchApiImpl>& impl);
};

} // namespace search
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_SEARCH_SEARCHAPI_HPP_
