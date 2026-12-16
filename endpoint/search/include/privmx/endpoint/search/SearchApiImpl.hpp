/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/
#ifndef _PRIVMXLIB_ENDPOINT_SEARCH_SEARCHAPIIMPL_HPP_
#define _PRIVMXLIB_ENDPOINT_SEARCH_SEARCHAPIIMPL_HPP_

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "privmx/endpoint/core/Connection.hpp"
#include "privmx/endpoint/core/Types.hpp"
#include "privmx/endpoint/kvdb/KvdbApi.hpp"
#include "privmx/endpoint/lock/LockApi.hpp"
#include "privmx/endpoint/search/Types.hpp"
#include "privmx/endpoint/store/StoreApi.hpp"

#include "privmx/endpoint/search/FullTextSearch.hpp"

#include "privmx/endpoint/search/DynamicTypes.hpp"
#include "privmx/endpoint/search/SearchException.hpp"
#include "privmx/endpoint/search/SearchTypes.hpp"
#include "privmx/utils/ThreadSaveMap.hpp"

namespace privmx {
namespace endpoint {
namespace search {

class FtsContainer {
public:
    int64_t add(std::shared_ptr<FullTextSearch> fts) {
        int64_t handle = index++;
        _ftsMap.set(handle, fts);
        return handle;
    }

    void remove(int64_t handle) { _ftsMap.erase(handle); }

    std::shared_ptr<FullTextSearch> get(int64_t handle) {
        auto val = _ftsMap.get(handle);
        if (val.has_value()) {
            return val.value();
        }
        throw InvalidIndexHandleException();
    }

private:
    std::atomic<int64_t> index = 1;
    privmx::utils::ThreadSaveMap<int64_t, std::shared_ptr<FullTextSearch>> _ftsMap;
};

class SearchApiImpl {
public:
    SearchApiImpl(
        const core::Connection& connection,
        const store::StoreApi& storeApi,
        const kvdb::KvdbApi& kvdbApi,
        const lock::LockApi& lockApi
    );
    ~SearchApiImpl();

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

    void rotateSearchIndexKeys(
        const std::string& indexId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const int64_t version,
        const bool force,
        const std::vector<core::GroupGrantWithKey>& groups = {}
    );

    void deleteSearchIndex(const std::string& indexId);

    SearchIndex getSearchIndex(const std::string& indexId);

    core::PagingList<SearchIndex> listSearchIndexes(const std::string& contextId, const core::PagingQuery& pagingQuery);

    int64_t openSearchIndex(const std::string& indexId);

    void closeSearchIndex(const int64_t indexHandle);

    void beginTransaction(const int64_t indexHandle);
    void commit(const int64_t indexHandle);
    void rollback(const int64_t indexHandle);

    int64_t addDocument(const int64_t indexHandle, const std::string& name, const std::string& content);

    void updateDocument(const int64_t indexHandle, const Document& document);

    void deleteDocument(const int64_t indexHandle, int64_t documentId);

    Document getDocument(const int64_t indexHandle, const int64_t documentId);

    core::PagingList<Document> listDocuments(
        const int64_t indexHandle,
        const core::PagingQuery& pagingQuery,
        const bool withTotal = false
    );

    core::PagingList<Document> searchDocuments(
        const int64_t indexHandle,
        const std::string& searchQuery,
        const core::PagingQuery& pagingQuery,
        const bool withTotal = true
    );

    void optimizeSearchIndex(const int64_t indexHandle);

private:
    static const std::string SEARCH_TYPE_FILTER_FLAG;

    dynamic::IndexData getIndexData(const std::string& indexId);
    int64_t storeVersionGuard(const std::string& storeId, bool force);
    void setIndexData(
        const std::string& indexId,
        const std::string& storeId,
        const IndexMode mode,
        const IndexDetail detail
    );
    static IndexDetail detailOf(const dynamic::IndexData& data);
    // Drops what createSearchIndex managed to create before it failed; `storeId` empty means it got no further
    // than the KVDB. Never throws: the failure being unwound is the one the caller has to see.
    void discardPartialIndex(const std::string& indexId, const std::string& storeId) noexcept;

    static core::Buffer serializeIndexData(const dynamic::IndexData& indexData);
    static dynamic::IndexData deserializeIndexData(const core::Buffer& buf);

    // The item policy an Index needs on both containers backing it, over whatever the caller asked for.
    static core::ContainerPolicy withSharedItemWriteAccess(const core::ContainerPolicy& policies);
    static std::optional<core::ContainerPolicy> indexPoliciesForUpdate(
        const std::optional<core::ContainerPolicy>& policies
    );
    SearchIndex mapSearchIndex(const kvdb::Kvdb& kvdb);
    std::vector<SearchIndex> mapSearchIndexes(const std::vector<kvdb::Kvdb>& kvdbs);

    core::Connection _connection;
    store::StoreApi _storeApi;
    kvdb::KvdbApi _kvdbApi;
    lock::LockApi _lockApi;
    FtsContainer _fts;
};

} // namespace search
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_SEARCH_SEARCHAPIIMPL_HPP_
