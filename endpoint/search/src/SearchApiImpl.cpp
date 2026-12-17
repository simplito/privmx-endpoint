/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include "privmx/endpoint/search/SearchApiImpl.hpp"
#include "privmx/endpoint/search/PrivmxFS.hpp"
#include "privmx/endpoint/search/SearchException.hpp"
#include "privmx/utils/ThreadSaveMap.hpp"

#include "privmx/endpoint/search/DynamicTypes.hpp"
#include "privmx/utils/Logger.hpp"
#include "privmx/utils/Utils.hpp"

#include "privmx/endpoint/kvdb/KvdbApiImpl.hpp"
#include "privmx/endpoint/store/StoreApiImpl.hpp"

using namespace privmx::endpoint;
using namespace privmx::endpoint::search;

const std::string SearchApiImpl::SEARCH_TYPE_FILTER_FLAG = "search";

core::Buffer SearchApiImpl::serializeIndexData(const dynamic::IndexData& indexData) {
    return core::Buffer::from(indexData.serialize());
}

dynamic::IndexData SearchApiImpl::deserializeIndexData(const core::Buffer& buf) {
    return dynamic::IndexData::deserialize(buf.stdString());
}

// An Index is one Store file and one KVDB, so the Bridge's default item policy of "itemOwner&user,manager"
// would leave the member who opened the Index first the only one able to write. Fields the caller set stand.
core::ContainerPolicy SearchApiImpl::withSharedItemWriteAccess(const core::ContainerPolicy& policies) {
    core::ContainerPolicy result = policies;
    core::ItemPolicy item = result.item.value_or(core::ItemPolicy{});
    if (!item.update.has_value()) {
        item.update = "user";
    }
    if (!item.delete_.has_value()) {
        item.delete_ = "user";
    }
    result.item = item;
    return result;
}

// Only an update that sends a policy gets those defaults folded in: sending one at all is what the separate
// updatePolicy right guards, so an update that was handed none has to keep sending none.
std::optional<core::ContainerPolicy> SearchApiImpl::indexPoliciesForUpdate(
    const std::optional<core::ContainerPolicy>& policies
) {
    if (!policies.has_value()) {
        return std::nullopt;
    }
    return withSharedItemWriteAccess(policies.value());
}

SearchApiImpl::SearchApiImpl(
    const core::Connection& connection,
    const store::StoreApi& storeApi,
    const kvdb::KvdbApi& kvdbApi,
    const lock::LockApi& lockApi
) {
    _connection = connection;
    _storeApi = storeApi;
    _kvdbApi = kvdbApi;
    _lockApi = lockApi;
}

SearchApiImpl::~SearchApiImpl() {}

std::string SearchApiImpl::createSearchIndex(
    const std::string& contextId,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const core::Buffer& publicMeta,
    const core::Buffer& privateMeta,
    const IndexMode mode,
    const std::optional<core::ContainerPolicy>& policies,
    const std::vector<core::GroupGrantWithKey>& groups,
    const IndexDetail detail
) {
    auto indexPolicies = withSharedItemWriteAccess(policies.value_or(core::ContainerPolicy{}));
    std::string indexId = _kvdbApi.getImpl()->createKvdb(
        contextId, users, managers, publicMeta, privateMeta, indexPolicies, groups, SEARCH_TYPE_FILTER_FLAG
    );
    std::string storeId;
    try {
        storeId = _storeApi.getImpl()->createStore(
            contextId, users, managers, {}, {}, indexPolicies, SEARCH_TYPE_FILTER_FLAG, groups
        );
        setIndexData(indexId, storeId, mode, detail);
    } catch (...) {
        discardPartialIndex(indexId, storeId);
        throw;
    }
    return indexId;
}

void SearchApiImpl::discardPartialIndex(const std::string& indexId, const std::string& storeId) noexcept {
    try {
        if (!storeId.empty()) {
            _storeApi.getImpl()->deleteStore(storeId);
        }
    } catch (...) { LOG_ERROR("SearchApiImpl::discardPartialIndex - could not delete store ", storeId) }
    try {
        _kvdbApi.getImpl()->deleteKvdb(indexId);
    } catch (...) { LOG_ERROR("SearchApiImpl::discardPartialIndex - could not delete kvdb ", indexId) }
}

void SearchApiImpl::updateSearchIndex(
    const std::string& indexId,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const core::Buffer& publicMeta,
    const core::Buffer& privateMeta,
    const int64_t version,
    const bool force,
    const bool forceGenerateNewKey,
    const std::optional<core::ContainerPolicy>& policies,
    const std::vector<core::GroupGrantWithKey>& groups
) {
    auto data = getIndexData(indexId);
    auto indexPolicies = indexPoliciesForUpdate(policies);
    _kvdbApi.getImpl()->updateKvdb(
        indexId, users, managers, publicMeta, privateMeta, version, force, forceGenerateNewKey, indexPolicies, groups
    );
    _storeApi.getImpl()->updateStore(
        data.storeId, users, managers, {}, {}, storeVersionGuard(data.storeId, force), force, forceGenerateNewKey,
        indexPolicies, groups
    );
}

void SearchApiImpl::rotateSearchIndexKeys(
    const std::string& indexId,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const int64_t version,
    const bool force,
    const std::vector<core::GroupGrantWithKey>& groups
) {
    auto data = getIndexData(indexId);
    _kvdbApi.getImpl()->rotateKvdbKeys(indexId, users, managers, version, force, groups);
    _storeApi.getImpl()->rotateStoreKeys(
        data.storeId, users, managers, storeVersionGuard(data.storeId, force), force, groups
    );
}

void SearchApiImpl::deleteSearchIndex(const std::string& indexId) {
    auto data = getIndexData(indexId);
    _kvdbApi.getImpl()->deleteKvdb(indexId);
    _storeApi.getImpl()->deleteStore(data.storeId);
}

SearchIndex SearchApiImpl::getSearchIndex(const std::string& indexId) {
    auto kvdb = _kvdbApi.getImpl()->getKvdb(indexId, SEARCH_TYPE_FILTER_FLAG);
    return mapSearchIndex(kvdb);
}

core::PagingList<SearchIndex> SearchApiImpl::listSearchIndexes(
    const std::string& contextId,
    const core::PagingQuery& pagingQuery
) {
    auto kvdbs = _kvdbApi.getImpl()->listKvdbs(contextId, pagingQuery, SEARCH_TYPE_FILTER_FLAG);
    return {.totalAvailable = kvdbs.totalAvailable, .readItems = mapSearchIndexes(kvdbs.readItems)};
}

// Re-keys the KVDB half when a group epoch has passed it by. The Store half does this for itself in
// `StoreApiImpl::openFile`, which opening the index file reaches, but nothing ever opens a KVDB.
int64_t SearchApiImpl::openSearchIndex(const std::string& indexId) {
    _kvdbApi.getImpl()->autoRotateKvdbKeys(indexId);
    auto data = getIndexData(indexId);
    auto session = SessionManager::get()->addSession(_connection, _storeApi, _kvdbApi, _lockApi, indexId, data.storeId);
    std::string filename = "/pmx/" + session->id + "/index.db";
    auto fts = FullTextSearch::openDb(filename, (IndexMode)data.mode, detailOf(data));
    fts->ensureTableCreated();
    return _fts.add(fts);
}

void SearchApiImpl::closeSearchIndex(const int64_t indexHandle) {
    auto fts = _fts.get(indexHandle);
    fts->close();
    _fts.remove(indexHandle);
}

void SearchApiImpl::beginTransaction(const int64_t indexHandle) {
    auto fts = _fts.get(indexHandle);
    fts->beginTransaction();
}

void SearchApiImpl::commit(const int64_t indexHandle) {
    auto fts = _fts.get(indexHandle);
    fts->commit();
}

void SearchApiImpl::rollback(const int64_t indexHandle) {
    auto fts = _fts.get(indexHandle);
    fts->rollback();
}

int64_t SearchApiImpl::addDocument(const int64_t indexHandle, const std::string& name, const std::string& content) {
    auto fts = _fts.get(indexHandle);
    return fts->addDocument(name, content);
}

void SearchApiImpl::updateDocument(const int64_t indexHandle, const Document& document) {
    auto fts = _fts.get(indexHandle);
    fts->updateDocument(document);
}

void SearchApiImpl::deleteDocument(const int64_t indexHandle, int64_t documentId) {
    auto fts = _fts.get(indexHandle);
    fts->deleteDocument(documentId);
}

Document SearchApiImpl::getDocument(const int64_t indexHandle, const int64_t documentId) {
    auto fts = _fts.get(indexHandle);
    return fts->getDocument(documentId);
}

core::PagingList<Document> SearchApiImpl::listDocuments(
    const int64_t indexHandle,
    const core::PagingQuery& pagingQuery,
    const bool withTotal
) {
    auto fts = _fts.get(indexHandle);
    return fts->listDocuments(pagingQuery, withTotal);
}

core::PagingList<Document> SearchApiImpl::searchDocuments(
    const int64_t indexHandle,
    const std::string& searchQuery,
    const core::PagingQuery& pagingQuery,
    const bool withTotal
) {
    auto fts = _fts.get(indexHandle);
    return fts->search(searchQuery, pagingQuery, withTotal);
}

void SearchApiImpl::optimizeSearchIndex(const int64_t indexHandle) {
    auto fts = _fts.get(indexHandle);
    fts->optimize();
}

dynamic::IndexData SearchApiImpl::getIndexData(const std::string& indexId) {
    auto data = _kvdbApi.getImpl()->getEntry(indexId, "data");
    return deserializeIndexData(data.data);
}

int64_t SearchApiImpl::storeVersionGuard(const std::string& storeId, bool force) {
    return force ? 0 : _storeApi.getImpl()->getStore(storeId, SEARCH_TYPE_FILTER_FLAG).version;
}

void SearchApiImpl::setIndexData(
    const std::string& indexId,
    const std::string& storeId,
    const IndexMode mode,
    const IndexDetail detail
) {
    dynamic::IndexData indexData{.storeId = storeId, .mode = mode, .detail = static_cast<int64_t>(detail)};
    _kvdbApi.getImpl()->setEntry(indexId, "data", {}, {}, serializeIndexData(indexData), 0);
}

// Indexes created before `detail` existed have none recorded: FULL.
IndexDetail SearchApiImpl::detailOf(const dynamic::IndexData& data) {
    return data.detail.has_value() && data.detail.value() == static_cast<int64_t>(IndexDetail::NONE) ?
        IndexDetail::NONE :
        IndexDetail::FULL;
}

SearchIndex SearchApiImpl::mapSearchIndex(const kvdb::Kvdb& kvdb) {
    std::optional<dynamic::IndexData> data;
    if (!kvdb.error.has_value()) {
        data = getIndexData(kvdb.kvdbId);
    }
    return SearchIndex{
        .contextId = kvdb.contextId,
        .indexId = kvdb.kvdbId,
        .createDate = kvdb.createDate,
        .creator = kvdb.creator,
        .lastModificationDate = kvdb.lastModificationDate,
        .lastModifier = kvdb.lastModifier,
        .users = kvdb.users,
        .managers = kvdb.managers,
        .version = kvdb.version,
        .publicMeta = kvdb.publicMeta,
        .privateMeta = kvdb.privateMeta,
        .policy = kvdb.policy,
        .mode = data.has_value() ? (IndexMode)data->mode : IndexMode::UNKNOWN,
        .error = kvdb.error,
        .schemaVersion = kvdb.schemaVersion,
        .groups = kvdb.groups,
        .staleGroups = kvdb.staleGroups,
        .detail = data.has_value() ? detailOf(data.value()) : IndexDetail::FULL
    };
}

std::vector<SearchIndex> SearchApiImpl::mapSearchIndexes(const std::vector<kvdb::Kvdb>& kvdbs) {
    std::vector<SearchIndex> results;
    results.resize(kvdbs.size());
    for (std::size_t i = 0; i < kvdbs.size(); ++i) {
        results[i] = mapSearchIndex(kvdbs[i]);
    }
    return results;
}
