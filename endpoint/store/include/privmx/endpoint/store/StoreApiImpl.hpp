/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STORE_STOREAPIIMPL_HPP_
#define _PRIVMXLIB_ENDPOINT_STORE_STOREAPIIMPL_HPP_

#include <atomic>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <privmx/utils/ThreadSaveMap.hpp>

#include "privmx/endpoint/core/Factory.hpp"
#include "privmx/endpoint/store/Constants.hpp"
#include "privmx/endpoint/store/DynamicTypes.hpp"
#include "privmx/endpoint/store/Events.hpp"
#include "privmx/endpoint/store/FileDataProvider.hpp"
#include "privmx/endpoint/store/FileHandle.hpp"
#include "privmx/endpoint/store/RequestApi.hpp"
#include "privmx/endpoint/store/ServerApi.hpp"
#include "privmx/endpoint/store/StoreApi.hpp"
#include "privmx/endpoint/store/SubscriberImpl.hpp"
#include "privmx/endpoint/store/cache/CacheInterface.hpp"
#include "privmx/endpoint/store/encryptors/file/FileMetaDataSchemaMapper.hpp"
#include "privmx/endpoint/store/encryptors/store/StoreDataSchemaMapper.hpp"
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/ConnectionImpl.hpp>
#include <privmx/endpoint/core/EventMiddleware.hpp>
#include <privmx/endpoint/core/KeyProvider.hpp>
#include <privmx/endpoint/core/encryptors/DataEncryptorV4.hpp>
#include <privmx/endpoint/group/GroupApi.hpp>
#include <privmx/endpoint/group/GroupAwareModuleApi.hpp>

namespace privmx {
namespace endpoint {
namespace store {

class StoreApiImpl : protected group::GroupAwareModuleApi {
public:
    StoreApiImpl(
        const std::shared_ptr<core::KeyProvider>& keyProvider,
        const std::shared_ptr<ServerApi>& serverApi,
        const std::string& host,
        const core::PrivateKey& userPrivKey,
        const std::shared_ptr<RequestApi>& requestApi,
        const std::shared_ptr<FileDataProvider>& fileDataProvider,
        const std::shared_ptr<core::EventMiddleware>& eventMiddleware,
        const std::shared_ptr<core::HandleManager>& handleManager,
        const core::Connection& connection,
        size_t serverRequestChunkSize,
        const std::optional<group::GroupApi>& groupApi = std::nullopt
    );
    ~StoreApiImpl();
    std::string createStore(
        const std::string& contextId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const std::optional<core::ContainerPolicy>& policies,
        const std::string& type = STORE_TYPE_FILTER_FLAG,
        const std::vector<core::GroupGrantWithKey>& groups = {}
    );
    void updateStore(
        const std::string& storeId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const int64_t version,
        const bool force,
        const bool forceGenerateNewKey,
        const std::optional<core::ContainerPolicy>& policies,
        const std::vector<core::GroupGrantWithKey>& groups = {}
    );
    void rotateStoreKeys(
        const std::string& storeId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const int64_t version,
        const bool force,
        const std::vector<core::GroupGrantWithKey>& knownGroupKeys = {}
    );
    void deleteStore(const std::string& storeId);
    Store getStore(const std::string& storeId, const std::string& type = STORE_TYPE_FILTER_FLAG);
    core::PagingList<Store> listStores(
        const std::string& contextId,
        const core::PagingQuery& query,
        const std::string& type = STORE_TYPE_FILTER_FLAG
    );
    File getFile(const std::string& fileId);
    core::PagingList<store::File> listFiles(const std::string& storeId, const core::PagingQuery& query);
    void deleteFile(const std::string& fileId);
    int64_t createFile(
        const std::string& storeId,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const int64_t size,
        bool randomWriteSupport = false,
        std::optional<size_t> chunkSize = std::nullopt
    );
    int64_t updateFile(
        const std::string& fileId,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const int64_t size
    );
    void updateFileMeta(const std::string& fileId, const core::Buffer& publicMeta, const core::Buffer& privateMeta);
    // `readSegmentSize`: bytes per read request of a random-write handle (default: the server's request chunk size).
    int64_t openFile(const std::string& fileId, std::optional<size_t> readSegmentSize = std::nullopt);
    void writeToFile(const int64_t handle, const core::Buffer& dataChunk, bool truncate = false);
    core::Buffer readFromFile(const int64_t handle, const int64_t length);
    void seekInFile(const int64_t handle, const int64_t pos);
    void syncFile(const int64_t handle);
    void flushFile(const int64_t handle);
    // Batch atomic write on a random-write handle, see `FileHandler::beginAtomicWrite`.
    void beginAtomicWrite(const int64_t handle);
    bool commitAtomicWrite(const int64_t handle);
    void rollbackAtomicWrite(const int64_t handle);
    uint64_t getFileSize(const int64_t handle);
    std::string closeFile(const int64_t handle);
    FileDecryptionParams getFileDecryptionParams(server::File file, const core::DecryptedEncKey& encKey);
    std::vector<std::string> subscribeFor(const std::vector<std::string>& subscriptionQueries);
    void unsubscribeFrom(const std::vector<std::string>& subscriptionIds);
    std::string buildSubscriptionQuery(
        EventType eventType,
        EventSelectorType selectorType,
        const std::string& selectorId
    );
    inline FileMetaDataSchemaMapper& getFileMetaDataSchemaMapper() { return _fileMetaDataSchemaMapper; }

private:
    std::string storeFileFinalizeWriteRequest(
        const std::shared_ptr<FileWriteHandle>& handle,
        const ChunksSentInfo& data,
        const core::ModuleKeys& storeKey
    );

    void processNotificationEvent(const std::string& type, const core::NotificationEvent& notification);
    void processConnectedEvent();
    void processDisconnectedEvent();
    virtual std::pair<core::ModuleKeys, int64_t> getModuleKeysAndVersionFromServer(std::string moduleId) override;

    core::ModuleKeys getFileDecryptionKeys(server::File file);
    core::DecryptedEncKey currentWriteKey(
        const server::StoreFileGetResult& file_raw,
        const core::DecryptedEncKey& fileKey
    );
    core::DecryptedEncKey getCurrentFileEncKey(const std::string& fileId);
    std::string storeFileFinalizeWrite(const std::shared_ptr<FileWriteHandle>& handle);
    FileEncryptionParams getFileEncryptionParams(server::File file, const core::DecryptedEncKey& encKey);
    FileEncryptionParams getFileEncryptionParams(server::File file, server::Store store);
    FileDecryptionParams getFileDecryptionParams(server::File file, dynamic::InternalStoreFileMeta internalMeta);

    int64_t createFileReadHandle(const FileDecryptionParams& storeFileDecryptionParams);
    int64_t createFileRandomWriteHandle(
        const FileDecryptionParams& storeFileDecryptionParams,
        const FileMeta& fileMeta
    );
    /// @brief Checks that the store exists and returns it — the caller needs its policy.
    store::server::Store assertStoreExist(const std::string& storeId);

    /// @brief The file-data write format following from the store's policy; `defaultForWrite()` without one.
    static FileCipher fileCipherFor(const store::server::Store& store);
    void autoRotateStoreKeys(const std::string& storeId);
    void assertFileExist(const std::string& fileId);

    static const size_t _CHUNK_SIZE;

    std::shared_ptr<ServerApi> _serverApi;
    std::shared_ptr<RequestApi> _requestApi;
    std::shared_ptr<FileDataProvider> _fileDataProvider;
    std::shared_ptr<core::HandleManager> _handleManager;
    size_t _serverRequestChunkSize;

    std::shared_ptr<CacheInterface> _chunksCache;
    FileHandleManager _fileHandleManager;
    friend struct StoreApiImplTestAccess; // tests open a read-write handle without a real file
    SubscriberImpl _subscriber;
    int _notificationListenerId, _connectedListenerId, _disconnectedListenerId;
    std::string _fileDecryptorId, _fileOpenerId, _fileSeekerId, _fileReaderId, _fileCloserId;

    std::shared_ptr<StoreDataSchemaMapper> _storeDataSchemaMapper;
    FileMetaDataSchemaMapper _fileMetaDataSchemaMapper;
    core::DataEncryptorV4 _eventDataEncryptorV4;

    inline static const std::string STORE_TYPE_FILTER_FLAG = "store";
};

} // namespace store
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STORE_STOREAPIIMPL_HPP_
