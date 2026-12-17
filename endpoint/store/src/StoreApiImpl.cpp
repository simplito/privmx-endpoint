/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include <Poco/ByteOrder.h>

#include <privmx/utils/Utils.hpp>

#include <privmx/endpoint/core/EndpointUtils.hpp>
#include <privmx/endpoint/core/TimestampValidator.hpp>
#include <privmx/endpoint/core/VarDeserializer.hpp>

#include "privmx/endpoint/core/ListQueryMapper.hpp"
#include "privmx/endpoint/core/UsersKeysResolver.hpp"
#include "privmx/endpoint/core/Validator.hpp"
#include "privmx/endpoint/store/DynamicTypes.hpp"
#include "privmx/endpoint/store/Mapper.hpp"
#include "privmx/endpoint/store/ServerTypes.hpp"
#include "privmx/endpoint/store/StoreApiImpl.hpp"
#include <privmx/endpoint/store/StoreException.hpp>

#include "privmx/endpoint/core/EventBuilder.hpp"
#include "privmx/endpoint/core/Mapper.hpp"
#include "privmx/endpoint/store/ChunkDataProvider.hpp"
#include "privmx/endpoint/store/ChunkReader.hpp"
#include "privmx/endpoint/store/FileHandler.hpp"
#include "privmx/endpoint/store/cache/CacheScopedNamespace.hpp"
#include "privmx/endpoint/store/cache/GlobalCache.hpp"
#include "privmx/endpoint/store/encryptors/fileData/ChunkEncryptor.hpp"
#include "privmx/endpoint/store/encryptors/fileData/HmacList.hpp"
#include "privmx/endpoint/store/interfaces/IChunkDataProvider.hpp"
#include "privmx/endpoint/store/interfaces/IFileHandler.hpp"
#include <privmx/endpoint/core/ConvertedExceptions.hpp>

using namespace privmx::endpoint;
using namespace privmx::endpoint::store;

const size_t StoreApiImpl::_CHUNK_SIZE = 128 * 1024;

StoreApiImpl::StoreApiImpl(
    const std::shared_ptr<core::KeyProvider>& keyProvider,
    const std::shared_ptr<ServerApi>& serverApi,
    const std::string& host,
    const core::PrivateKey& userPrivKey,
    const std::shared_ptr<RequestApi>& requestApi,
    const std::shared_ptr<store::FileDataProvider>& fileDataProvider,
    const std::shared_ptr<core::EventMiddleware>& eventMiddleware,
    const std::shared_ptr<core::HandleManager>& handleManager,
    const core::Connection& connection,
    size_t serverRequestChunkSize,
    const std::optional<group::GroupApi>& groupApi
)
    : GroupAwareModuleApi(userPrivKey, keyProvider, host, eventMiddleware, connection, groupApi), _serverApi(serverApi),
      _requestApi(requestApi), _fileDataProvider(fileDataProvider), _handleManager(handleManager),
      _serverRequestChunkSize(serverRequestChunkSize),
      _chunksCache(
          std::make_shared<CacheScopedNamespace>(
              host + ";" + userPrivKey.getPublicKey().toBase58DER() + ";",
              GlobalCache::getChunksCacheInstance()
          )
      ),

      _fileHandleManager(FileHandleManager(handleManager, "Store")),
      _subscriber(connection.getImpl()->getGateway(), STORE_TYPE_FILTER_FLAG),
      _storeDataSchemaMapper(std::make_shared<StoreDataSchemaMapper>(userPrivKey, connection)),
      _fileMetaDataSchemaMapper(userPrivKey, connection) {
    initModuleDataSchemaMapper(_storeDataSchemaMapper);
    _notificationListenerId = _eventMiddleware->addNotificationEventListener(
        std::bind(&StoreApiImpl::processNotificationEvent, this, std::placeholders::_1, std::placeholders::_2)
    );
    _connectedListenerId = _eventMiddleware->addConnectedEventListener(
        std::bind(&StoreApiImpl::processConnectedEvent, this)
    );
    _disconnectedListenerId = _eventMiddleware->addDisconnectedEventListener(
        std::bind(&StoreApiImpl::processDisconnectedEvent, this)
    );
}

StoreApiImpl::~StoreApiImpl() {
    _eventMiddleware->removeNotificationEventListener(_notificationListenerId);
    _eventMiddleware->removeConnectedEventListener(_connectedListenerId);
    _eventMiddleware->removeDisconnectedEventListener(_disconnectedListenerId);
    _guardedExecutor.reset();
    LOG_TRACE("~StoreApiImpl Done");
}

std::string StoreApiImpl::createStore(
    const std::string& contextId,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const core::Buffer& publicMeta,
    const core::Buffer& privateMeta,
    const std::optional<core::ContainerPolicy>& policies,
    const std::string& type,
    const std::vector<core::GroupGrantWithKey>& groups
) {
    auto ctx = prepareContainerCreate(contextId, users, managers, policies);
    core::ModuleDataToEncryptV5 storeDataToEncrypt{
        .publicMeta = publicMeta,
        .privateMeta = privateMeta,
        .internalMeta = core::
            ModuleInternalMetaV5{.secret = ctx.secret, .resourceId = ctx.resourceId, .randomId = ctx.dio.randomId},
        .dio = ctx.dio
    };
    server::StoreCreateModel storeCreateModel;
    fillContainerCreateModel(
        storeCreateModel, contextId, users, managers, ctx, _storeDataSchemaMapper->encrypt(storeDataToEncrypt, ctx.key),
        groups
    );
    if (type.length() > 0) {
        storeCreateModel.type = type;
    }
    if (policies.has_value()) {
        storeCreateModel.policy = privmx::endpoint::core::Factory::createPolicyServerObject(policies.value());
    }
    auto result = _serverApi->storeCreate(storeCreateModel);
    return result.storeId;
}

void StoreApiImpl::updateStore(
    const std::string& storeId,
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

    server::StoreGetModel getModel;
    getModel.storeId = storeId;
    auto currentStore{_serverApi->storeGet(getModel).store};
    auto currentStoreEntry = currentStore.data.back();
    auto currentStoreResourceId = currentStore.resourceId.has_value() ? currentStore.resourceId.value() :
                                                                        core::EndpointUtils::generateId();
    auto ctx = prepareContainerUpdate(
        currentStore, currentStoreEntry, currentStoreResourceId, users, managers,
        forceGenerateNewKey || doesGroupStateForceNewKey(currentStore, groups)
    );
    server::StoreUpdateModel model;
    // The grant list is the caller's: this is the call that adds and removes group grantees, so an empty list
    // revokes every grant the Store had.
    fillContainerUpdateModel(model, storeId, currentStoreResourceId, users, managers, ctx, version, force, groups);
    if (policies.has_value()) {
        model.policy = privmx::endpoint::core::Factory::createPolicyServerObject(
            policyForUpdate(currentStore, policies.value())
        );
    }
    core::ModuleDataToEncryptV5 storeDataToEncrypt{
        .publicMeta = publicMeta,
        .privateMeta = privateMeta,
        .internalMeta =
            core::ModuleInternalMetaV5{
                .secret = ctx.secret, .resourceId = currentStoreResourceId, .randomId = ctx.dio.randomId
            },
        .dio = ctx.dio
    };
    model.data = _storeDataSchemaMapper->encrypt(storeDataToEncrypt, ctx.key);
    _serverApi->storeUpdate(model);
    invalidateModuleKeysInCache(storeId);
}

void StoreApiImpl::rotateStoreKeys(
    const std::string& storeId,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const int64_t version,
    const bool force,
    const std::vector<core::GroupGrantWithKey>& knownGroupKeys
) {
    server::StoreGetModel getModel;
    getModel.storeId = storeId;
    auto currentStore = _serverApi->storeGet(getModel).store;
    rotateContainerKeys<server::StoreRotateKeysModel>(
        storeId, currentStore, users, managers, version, force, knownGroupKeys,
        [&](const server::StoreRotateKeysModel& model) { _serverApi->storeRotateKeys(model); }
    );
}

void StoreApiImpl::autoRotateStoreKeys(const std::string& storeId) {
    autoRotateContainerKeys<server::StoreRotateKeysModel, server::Store>(
        storeId,
        [&] {
            server::StoreGetModel getModel;
            getModel.storeId = storeId;
            return _serverApi->storeGet(getModel).store;
        },
        [&](const server::StoreRotateKeysModel& model) { _serverApi->storeRotateKeys(model); }
    );
}

void StoreApiImpl::deleteStore(const std::string& storeId) {
    server::StoreDeleteModel model;
    model.storeId = storeId;
    _serverApi->storeDelete(model);
    invalidateModuleKeysInCache(storeId);
}

Store StoreApiImpl::getStore(const std::string& storeId, const std::string& type) {
    server::StoreGetModel model;
    model.storeId = storeId;
    if (type.length() > 0) {
        model.type = type;
    }
    auto store = _serverApi->storeGet(model).store;
    setNewModuleKeysInCache(store.id, containerToModuleKeys(store), store.version);
    auto result = _storeDataSchemaMapper->validateDecryptAndConvertStore(store, _keyProvider, _groupPrivKeyResolver);
    return result;
}

core::PagingList<Store> StoreApiImpl::listStores(
    const std::string& contextId,
    const core::PagingQuery& query,
    const std::string& type
) {
    server::StoreListModel storeListModel;
    storeListModel.contextId = contextId;
    if (type.length() > 0) {
        storeListModel.type = type;
    }
    core::ListQueryMapper::map(storeListModel, query);
    auto storesList = _serverApi->storeList(storeListModel);
    auto stores = _storeDataSchemaMapper->validateDecryptAndConvertStores(
        storesList.stores, _keyProvider, _groupPrivKeyResolver, contextId
    );
    cacheKeysOfValid(storesList.stores, stores);
    return core::PagingList<Store>({.totalAvailable = storesList.count, .readItems = stores});
}

File StoreApiImpl::getFile(const std::string& fileId) {
    server::StoreFileGetModel storeFileGetModel;
    storeFileGetModel.fileId = fileId;
    auto serverFileResult = _serverApi->storeFileGet(storeFileGetModel);
    auto store = serverFileResult.store;
    _storeDataSchemaMapper->assertDataIntegrity(store);
    setNewModuleKeysInCache(store.id, containerToModuleKeys(store), store.version);
    auto error = _fileMetaDataSchemaMapper.validateDataIntegrity(serverFileResult.file, store.resourceId.value_or(""))
                     .first;
    if (error.has_value()) {
        File result;
        result.error = error;
        return result;
    }
    auto ret{_fileMetaDataSchemaMapper.validateDecryptAndConvertFile(
        serverFileResult.file, containerToModuleKeys(store), _keyProvider, _groupPrivKeyResolver
    )};
    return ret;
}

core::PagingList<File> StoreApiImpl::listFiles(const std::string& storeId, const core::PagingQuery& query) {
    server::StoreFileListModel model;
    model.storeId = storeId;
    core::ListQueryMapper::map(model, query);
    auto serverFilesResult = _serverApi->storeFileList(model);
    auto store = serverFilesResult.store;
    _storeDataSchemaMapper->assertDataIntegrity(store);
    setNewModuleKeysInCache(store.id, containerToModuleKeys(store), store.version);
    auto files = _fileMetaDataSchemaMapper.validateDecryptAndConvertFiles(
        serverFilesResult.files, containerToModuleKeys(store), _keyProvider, _groupPrivKeyResolver
    );
    return core::PagingList<File>({.totalAvailable = serverFilesResult.count, .readItems = files});
}

void StoreApiImpl::deleteFile(const std::string& fileId) {
    server::StoreFileDeleteModel model;
    model.fileId = fileId;
    _serverApi->storeFileDelete(model);
}

int64_t StoreApiImpl::createFile(
    const std::string& storeId,
    const core::Buffer& publicMeta,
    const core::Buffer& privateMeta,
    const int64_t size,
    bool randomWriteSupport,
    std::optional<size_t> chunkSize
) {
    const auto store = assertStoreExist(storeId);
    std::shared_ptr<FileWriteHandle> handle = _fileHandleManager.createFileWriteHandle(
        storeId, std::string(), core::EndpointUtils::generateId(), (uint64_t)size, publicMeta, privateMeta,
        chunkSize.value_or(_CHUNK_SIZE), _serverRequestChunkSize, _requestApi, randomWriteSupport,
        fileCipherFor(store)
    );
    handle->createRequestData();
    return handle->getId();
}

int64_t StoreApiImpl::updateFile(
    const std::string& fileId,
    const core::Buffer& publicMeta,
    const core::Buffer& privateMeta,
    const int64_t size
) {
    server::StoreFileGetModel storeFileGetModel;
    storeFileGetModel.fileId = fileId;
    auto result = _serverApi->storeFileGet(storeFileGetModel);
    auto internalMeta = _fileMetaDataSchemaMapper.validateDecryptFileInternalMeta(
        result.file, containerToModuleKeys(result.store), _keyProvider, _groupPrivKeyResolver
    );
    std::shared_ptr<FileWriteHandle> handle = _fileHandleManager.createFileWriteHandle(
        result.store.id, fileId, result.file.resourceId, (uint64_t)size, publicMeta, privateMeta, _CHUNK_SIZE,
        _serverRequestChunkSize, _requestApi, internalMeta.randomWrite.value_or(false),
        // `updateFile` overwrites the content in full, so it does not inherit the old version's
        // `cipherType` — it follows the store's policy just as `createFile` does.
        fileCipherFor(result.store)
    );
    handle->createRequestData();
    return handle->getId();
}

int64_t StoreApiImpl::openFile(const std::string& fileId, std::optional<size_t> readSegmentSize) {
    server::StoreFileGetModel storeFileGetModel;
    storeFileGetModel.fileId = fileId;
    auto file_raw = _serverApi->storeFileGet(storeFileGetModel);
    auto encryptionParams = getFileEncryptionParams(file_raw.file, file_raw.store);
    if (encryptionParams.fileMeta.internalFileMeta.randomWrite.value_or(false)) {
        // A random-write handle is opened to be written through, and every write needs the container's current
        // key. Re-key here rather than letting the first write fail
        if (isRekeyNeeded(file_raw.store)) {
            autoRotateStoreKeys(file_raw.store.id);
            file_raw = _serverApi->storeFileGet(storeFileGetModel);
            encryptionParams = getFileEncryptionParams(file_raw.file, file_raw.store);
        }
        encryptionParams.encKey = currentWriteKey(file_raw, encryptionParams.encKey);
        if (file_raw.file.storeId.empty()) {
            throw core::ContainerMismatchException("a file served in no store"); // `syncFile` checks the handle's store
        }
        std::shared_ptr<FileReadWriteHandle> handle = _fileHandleManager.createFileReadWriteHandle(
            privmx::endpoint::store::FileInfo{
                .contextId = file_raw.file.contextId,
                .storeId = file_raw.file.storeId,
                .storeResourceId = file_raw.store.resourceId.value_or(""),
                .fileId = file_raw.file.id,
                .resourceId = file_raw.file.resourceId
            },
            encryptionParams, readSegmentSize.value_or(_serverRequestChunkSize), _userPrivKey, _connection, _serverApi,
            _chunksCache
        );
        return handle->getId();
    }
    return createFileReadHandle(encryptionParams.fileDecryptionParams);
}

FileDecryptionParams StoreApiImpl::getFileDecryptionParams(server::File file, const core::DecryptedEncKey& encKey) {
    auto internalMeta = _fileMetaDataSchemaMapper.decryptFileInternalMeta(file, core::DecryptedEncKey(encKey));
    return getFileDecryptionParams(file, internalMeta);
}

FileDecryptionParams StoreApiImpl::getFileDecryptionParams(
    server::File file,
    dynamic::InternalStoreFileMeta internalMeta
) {
    if ((uint64_t)internalMeta.chunkSize > SIZE_MAX) {
        throw NumberToBigForCPUArchitectureException("chunkSize to big for this CPU architecture");
    }
    return FileDecryptionParams{
        .fileId = file.id,
        .resourceId = file.resourceId,
        .sizeOnServer = (uint64_t)file.size,
        .originalSize = (uint64_t)internalMeta.size,
        .cipherType = internalMeta.cipherType,
        .chunkSize = (size_t)internalMeta.chunkSize,
        .key = privmx::utils::Base64::toString(internalMeta.key),
        .hmac = privmx::utils::Base64::toString(internalMeta.hmac),
        .version = file.version
    };
}

int64_t StoreApiImpl::createFileReadHandle(const FileDecryptionParams& storeFileDecryptionParams) {
    // We reject only a format this build does not know — not everything other than 1. `FileCipher`
    // then carries the whole file layout: the IV length, the hash-table stride and the size
    // arithmetic. The read registry is complete in every build so that a client does not stop
    // reading its own files after the write format changes.
    if (!FileCipher::isKnown(storeFileDecryptionParams.cipherType)) {
        throw UnsupportedCipherTypeException("cipherType: " + std::to_string(storeFileDecryptionParams.cipherType));
    }
    std::shared_ptr<FileReadHandle> handle = _fileHandleManager.createFileReadHandle(
        storeFileDecryptionParams, _serverRequestChunkSize, _serverApi, _chunksCache
    );
    return handle->getId();
}

void StoreApiImpl::writeToFile(const int64_t handleId, const core::Buffer& dataChunk, bool truncate) {
    std::shared_ptr<FileReadWriteHandle> rw_handle = _fileHandleManager.tryGetFileReadWriteHandle(handleId);
    if (rw_handle) {
        core::Validator::validateBufferSize(dataChunk, 0, 512 * 1024, "field:dataChunk");
        rw_handle->file->write(dataChunk, truncate);
        return;
    }
    std::shared_ptr<FileWriteHandle> handle = _fileHandleManager.getFileWriteHandle(handleId);
    handle->write(dataChunk.stdString());
}

core::Buffer StoreApiImpl::readFromFile(const int64_t handle, const int64_t length) {
    std::shared_ptr<FileReadWriteHandle> rw_handle = _fileHandleManager.tryGetFileReadWriteHandle(handle);
    if (rw_handle) {
        return rw_handle->file->read(length);
    }
    std::shared_ptr<FileReadHandle> handlePtr = _fileHandleManager.getFileReadHandle(handle);
    return core::Buffer::from(handlePtr->read(length));
}

void StoreApiImpl::seekInFile(const int64_t handle, const int64_t pos) {
    std::shared_ptr<FileReadWriteHandle> rw_handle = _fileHandleManager.tryGetFileReadWriteHandle(handle);
    if (rw_handle) {
        rw_handle->file->seekg(pos);
        rw_handle->file->seekp(pos);
        return;
    }
    std::shared_ptr<FileReadHandle> handlePtr = _fileHandleManager.getFileReadHandle(handle);
    handlePtr->seek(pos);
}

void StoreApiImpl::syncFile(const int64_t handle) {
    std::shared_ptr<FileHandle> fileHandle = _fileHandleManager.getFileHandle(handle);
    server::StoreFileGetModel storeFileGetModel;
    storeFileGetModel.fileId = fileHandle->getFileId();
    // The file the handle was opened on, in its store: never another store's key and metadata under its id.
    // Decided by the handle's kind, never by its value: a read handle records no store, every writing one does.
    const auto read = [&] {
        auto raw = _serverApi->storeFileGet(storeFileGetModel);
        if (!fileHandle->isReadHandle()) {
            core::EndpointUtils::assertServedId(fileHandle->getStoreId(), raw.file.storeId);
        }
        return raw;
    };
    auto file_raw = read();
    auto encryptionParams = getFileEncryptionParams(file_raw.file, file_raw.store);

    std::shared_ptr<FileReadWriteHandle> rw_handle = _fileHandleManager.tryGetFileReadWriteHandle(handle);
    if (rw_handle) {
        // Re-keyed here as in `openFile`: kept, the stale key would stamp every later write, and a removed
        // member holds it. Only when stale, so the sqlite lock escalations that call this pay nothing otherwise.
        if (isRekeyNeeded(file_raw.store)) {
            autoRotateStoreKeys(file_raw.store.id);
            file_raw = read();
            encryptionParams = getFileEncryptionParams(file_raw.file, file_raw.store);
        }
        const auto writeKey = currentWriteKey(file_raw, encryptionParams.encKey);
        rw_handle->file->sync(encryptionParams.fileMeta, encryptionParams.fileDecryptionParams, writeKey);
        return;
    }
    std::shared_ptr<FileReadHandle> handlePtr = _fileHandleManager.getFileReadHandle(handle);
    try {
        handlePtr->sync(encryptionParams.fileDecryptionParams);
    } catch (const store::FileCorruptedException& e) {
        _fileHandleManager.removeHandle(handle);
        throw FileSyncFailedHandleCloseException("in file read handle", e);
    }
}

void StoreApiImpl::flushFile(const int64_t handle) {
    std::shared_ptr<FileReadWriteHandle> rw_handle = _fileHandleManager.tryGetFileReadWriteHandle(handle);
    if (!rw_handle) {
        throw InvalidFileReadWriteHandleException();
    }
    try {
        rw_handle->file->flush();
        return;
    } catch (const core::Exception& e) {
        if (e.getCode() != privmx::endpoint::server::InvalidKeyException().getCode()) {
            e.rethrow();
        }
    }
    try {
        rw_handle->file->refreshEncKey(getCurrentFileEncKey(rw_handle->getFileId()));
        rw_handle->file->flush();
    } catch (const core::Exception& e) {
        rw_handle->file->discardPending();
        e.rethrow();
    }
}

void StoreApiImpl::beginAtomicWrite(const int64_t handle) {
    std::shared_ptr<FileReadWriteHandle> rw_handle = _fileHandleManager.tryGetFileReadWriteHandle(handle);
    if (!rw_handle) {
        throw InvalidFileReadWriteHandleException();
    }
    rw_handle->file->beginAtomicWrite();
}

bool StoreApiImpl::commitAtomicWrite(const int64_t handle) {
    std::shared_ptr<FileReadWriteHandle> rw_handle = _fileHandleManager.tryGetFileReadWriteHandle(handle);
    if (!rw_handle) {
        throw InvalidFileReadWriteHandleException();
    }
    try {
        return rw_handle->file->commitAtomicWrite();
    } catch (const core::Exception& e) {
        if (e.getCode() != privmx::endpoint::server::InvalidKeyException().getCode()) {
            e.rethrow();
        }
    }
    // Re-keyed meanwhile, as in `flushFile`: commit the pending batch again.
    try {
        rw_handle->file->refreshEncKey(getCurrentFileEncKey(rw_handle->getFileId()));
        return rw_handle->file->commitAtomicWrite();
    } catch (const core::Exception& e) {
        rw_handle->file->discardPending();
        e.rethrow();
    }
    return false;
}

void StoreApiImpl::rollbackAtomicWrite(const int64_t handle) {
    std::shared_ptr<FileReadWriteHandle> rw_handle = _fileHandleManager.tryGetFileReadWriteHandle(handle);
    if (!rw_handle) {
        throw InvalidFileReadWriteHandleException();
    }
    rw_handle->file->rollbackAtomicWrite();
}

// A random-write handle writes the file's metadata under the Store's current key, never the file's own when a
// re-key replaced it. Equal keyIds mean `fileKey` already is that key: skip decrypting the entry again.
core::DecryptedEncKey StoreApiImpl::currentWriteKey(
    const server::StoreFileGetResult& file_raw,
    const core::DecryptedEncKey& fileKey
) {
    if (file_raw.file.keyId == file_raw.store.keyId) {
        assertRekeyNotNeeded(file_raw.store);
        assertWriteKey(fileKey);
        return fileKey;
    }
    auto storeKey = containerToModuleKeys(file_raw.store);
    setNewModuleKeysInCache(file_raw.store.id, storeKey, file_raw.store.version);
    return core::DecryptedEncKey(getAndValidateModuleCurrentEncKey(storeKey));
}

core::DecryptedEncKey StoreApiImpl::getCurrentFileEncKey(const std::string& fileId) {
    server::StoreFileGetModel storeFileGetModel;
    storeFileGetModel.fileId = fileId;
    auto store = _serverApi->storeFileGet(storeFileGetModel).store;
    if (isRekeyNeeded(store)) {
        autoRotateStoreKeys(store.id);
        store = _serverApi->storeFileGet(storeFileGetModel).store;
    }
    auto storeKey = containerToModuleKeys(store);
    setNewModuleKeysInCache(store.id, storeKey, store.version);
    auto key = getAndValidateModuleCurrentEncKey(storeKey);
    if (key.error) {
        throw core::EncryptionKeyValidationException("current encryption key cannot be used", *key.error);
    }
    return key;
}

uint64_t StoreApiImpl::getFileSize(const int64_t handle) {
    std::shared_ptr<FileReadWriteHandle> rw_handle = _fileHandleManager.tryGetFileReadWriteHandle(handle);
    if (!rw_handle) {
        throw InvalidFileReadWriteHandleException();
    }
    return rw_handle->file->size();
}

std::string StoreApiImpl::closeFile(const int64_t handle) {
    std::shared_ptr<FileReadWriteHandle> rw_handle = _fileHandleManager.tryGetFileReadWriteHandle(handle);
    if (rw_handle) {
        rw_handle->file->close();
        _fileHandleManager.removeHandle(handle);
        return rw_handle->getFileId();
    }
    std::shared_ptr<FileHandle> handlePtr = _fileHandleManager.getFileHandle(handle);
    _fileHandleManager.removeHandle(handle);
    if (handlePtr->isWriteHandle()) {
        try {
            return storeFileFinalizeWrite(std::dynamic_pointer_cast<FileWriteHandle>(handlePtr));
        } catch (const core::DataDifferentThanDeclaredException& e) {
            throw WritingToFileInteruptedWrittenDataSmallerThenDeclaredException(e);
        }
    }
    return handlePtr->getFileId();
}

std::string StoreApiImpl::storeFileFinalizeWrite(const std::shared_ptr<FileWriteHandle>& handle) {
    auto data = handle->finalize();
    if (handle->getFileId().empty()) {
        return withKeyRefresh<std::string>(
            handle->getStoreId(), privmx::endpoint::server::InvalidKeyException().getCode(),
            [&](const core::ModuleKeys& keys) { return storeFileFinalizeWriteRequest(handle, data, keys); },
            [&] { autoRotateStoreKeys(handle->getStoreId()); }
        );
    }
    server::StoreFileGetModel storeFileGetModel;
    storeFileGetModel.fileId = handle->getFileId();
    auto store = _serverApi->storeFileGet(storeFileGetModel).store;
    // Overwriting an existing file reaches the Store through the file rather than through `withKeyRefresh`, so
    // the stale key has to be caught by hand. Re-keying invalidates what was just cached, hence the re-read.
    if (isRekeyNeeded(store)) {
        autoRotateStoreKeys(store.id);
        store = _serverApi->storeFileGet(storeFileGetModel).store;
    }
    auto storeKey = containerToModuleKeys(store);
    setNewModuleKeysInCache(store.id, storeKey, store.version);
    return storeFileFinalizeWriteRequest(handle, data, storeKey);
}

std::string StoreApiImpl::storeFileFinalizeWriteRequest(
    const std::shared_ptr<FileWriteHandle>& handle,
    const ChunksSentInfo& data,
    const core::ModuleKeys& storeKey
) {
    auto serverId = _host;
    auto key = getAndValidateModuleCurrentEncKey(storeKey);
    if (key.error) {
        throw core::EncryptionKeyValidationException("current encryption key cannot be used", *key.error);
    }
    dynamic::InternalStoreFileMeta internalFileMeta;
    internalFileMeta.version = 4;
    internalFileMeta.size = handle->getSize();
    internalFileMeta.cipherType = data.cipherType;
    internalFileMeta.chunkSize = data.chunkSize;
    internalFileMeta.key = utils::Base64::from(data.key);
    internalFileMeta.hmac = utils::Base64::from(data.hmac);
    internalFileMeta.randomWrite = handle->getRandomWriteSupport();
    auto encryptedMetaVar = _fileMetaDataSchemaMapper.encrypt(
        handle->getStoreId(), handle->getResourceId(), storeKey.contextId, storeKey.moduleResourceId,
        handle->getPublicMeta(), handle->getPrivateMeta(), core::Buffer::from(internalFileMeta.serialize()), key
    );
    if (handle->getFileId().empty()) {
        server::StoreFileCreateModel storeFileCreateModel;
        storeFileCreateModel.fileIndex = 0;
        storeFileCreateModel.resourceId = handle->getResourceId();
        storeFileCreateModel.storeId = handle->getStoreId();
        storeFileCreateModel.meta = encryptedMetaVar;
        storeFileCreateModel.keyId = key.id;
        storeFileCreateModel.requestId = data.requestId;
        return _serverApi->storeFileCreate(storeFileCreateModel).fileId;
    } else {
        server::StoreFileWriteModel storeFileWriteModel;
        storeFileWriteModel.fileIndex = 0;
        storeFileWriteModel.fileId = handle->getFileId();
        storeFileWriteModel.meta = encryptedMetaVar;
        storeFileWriteModel.keyId = key.id;
        storeFileWriteModel.requestId = data.requestId;
        _serverApi->storeFileWrite(storeFileWriteModel);
        return handle->getFileId();
    }
}

void StoreApiImpl::processNotificationEvent(const std::string& type, const core::NotificationEvent& notification) {
    auto subscriptionQuery = _subscriber.getSubscriptionQuery(notification.subscriptions);
    if (!subscriptionQuery.has_value()) {
        return;
    }
    _guardedExecutor->exec([&, type, notification]() {
        if (type == "storeCreated") {
            auto raw = server::Store::fromJSON(notification.data);
            if (raw.type.value_or(std::string(STORE_TYPE_FILTER_FLAG)) == STORE_TYPE_FILTER_FLAG) {
                setNewModuleKeysInCache(raw.id, containerToModuleKeys(raw), raw.version);
                auto data = _storeDataSchemaMapper->validateDecryptAndConvertStore(
                    raw, _keyProvider, _groupPrivKeyResolver
                );
                auto event = core::EventBuilder::buildEvent<StoreCreatedEvent>("store", data, notification);
                _eventMiddleware->emitApiEvent(event);
            }
        } else if (type == "storeUpdated") {
            auto raw = server::Store::fromJSON(notification.data);
            if (raw.type.value_or(std::string(STORE_TYPE_FILTER_FLAG)) == STORE_TYPE_FILTER_FLAG) {
                setNewModuleKeysInCache(raw.id, containerToModuleKeys(raw), raw.version);
                auto data = _storeDataSchemaMapper->validateDecryptAndConvertStore(
                    raw, _keyProvider, _groupPrivKeyResolver
                );
                auto event = core::EventBuilder::buildEvent<StoreUpdatedEvent>("store", data, notification);
                _eventMiddleware->emitApiEvent(event);
            }
        } else if (type == "storeDeleted") {
            auto raw = server::StoreDeletedEventData::fromJSON(notification.data);
            if (raw.type.value_or(std::string(STORE_TYPE_FILTER_FLAG)) == STORE_TYPE_FILTER_FLAG) {
                invalidateModuleKeysInCache(raw.storeId);
                auto data = Mapper::mapToStoreDeletedEventData(raw);
                auto event = core::EventBuilder::buildEvent<StoreDeletedEvent>("store", data, notification);
                _eventMiddleware->emitApiEvent(event);
            }
        } else if (type == "storeStatsChanged") {
            auto raw = server::StoreStatsChangedEventData::fromJSON(notification.data);
            if (raw.type.value_or(std::string(STORE_TYPE_FILTER_FLAG)) == STORE_TYPE_FILTER_FLAG) {
                auto data = Mapper::mapToStoreStatsChangedEventData(raw);
                auto event = core::EventBuilder::buildEvent<StoreStatsChangedEvent>("store", data, notification);
                _eventMiddleware->emitApiEvent(event);
            }
        } else if (type == "storeFileCreated") {
            auto raw = server::StoreFileEventData::fromJSON(notification.data);
            if (raw.containerType.value_or(std::string(STORE_TYPE_FILTER_FLAG)) == STORE_TYPE_FILTER_FLAG) {
                auto file = _fileMetaDataSchemaMapper.validateDecryptAndConvertFile(
                    raw, getFileDecryptionKeys(raw), _keyProvider, _groupPrivKeyResolver
                );
                auto event = core::EventBuilder::buildEvent<StoreFileCreatedEvent>(
                    "store/" + raw.storeId + "/files", file, notification
                );
                _eventMiddleware->emitApiEvent(event);
            }
        } else if (type == "storeFileUpdated") {
            auto raw = server::StoreFileUpdatedEventData::fromJSON(notification.data);
            if (raw.containerType.value_or(std::string(STORE_TYPE_FILTER_FLAG)) == STORE_TYPE_FILTER_FLAG) {
                auto storeKeys = getFileDecryptionKeys(raw);
                auto file = _fileMetaDataSchemaMapper.validateDecryptAndConvertFile(
                    raw, storeKeys, _keyProvider, _groupPrivKeyResolver
                );
                auto internalMeta = _fileMetaDataSchemaMapper.validateDecryptFileInternalMeta(
                    raw, storeKeys, _keyProvider, _groupPrivKeyResolver
                );
                auto fileDecryptionParams = getFileDecryptionParams(raw, internalMeta);
                auto data = Mapper::mapToStoreFileUpdatedEventData(raw, file, fileDecryptionParams);
                auto event = core::EventBuilder::buildEvent<StoreFileUpdatedEvent>(
                    "store/" + raw.storeId + "/files", data, notification
                );
                _eventMiddleware->emitApiEvent(event);
            }
        } else if (type == "storeFileDeleted") {
            auto raw = server::StoreFileDeletedEventData::fromJSON(notification.data);
            if (raw.containerType.value_or(std::string(STORE_TYPE_FILTER_FLAG)) == STORE_TYPE_FILTER_FLAG) {
                auto data = Mapper::mapToStoreFileDeletedEventData(raw);
                auto event = core::EventBuilder::buildEvent<StoreFileDeletedEvent>(
                    "store/" + raw.storeId + "/files", data, notification
                );
                _eventMiddleware->emitApiEvent(event);
            }
        } else if (type == "storeCollectionChanged") {
            auto raw = core::server::CollectionChangedEventData::fromJSON(notification.data);
            if (raw.containerType.value_or(std::string(STORE_TYPE_FILTER_FLAG)) == STORE_TYPE_FILTER_FLAG) {
                auto data = core::Mapper::mapToCollectionChangedEventData(STORE_TYPE_FILTER_FLAG, raw);
                auto event = core::EventBuilder::buildEvent<core::CollectionChangedEvent>(
                    "store/collectionChanged", data, notification
                );
                _eventMiddleware->emitApiEvent(event);
            }
        } else {
            LOG_ERROR("UNRESOLVED EVENT in CPP layer: '", type, "'");
        }
    });
}

void StoreApiImpl::processConnectedEvent() {
    invalidateModuleKeysInCache();
}

void StoreApiImpl::processDisconnectedEvent() {
    LOG_TRACE("StoreApiImpl recived DisconnectedEvent");
    invalidateModuleKeysInCache();
}

FileEncryptionParams StoreApiImpl::getFileEncryptionParams(server::File file, const core::DecryptedEncKey& encKey) {
    File decryptedFile;
    core::DataIntegrityObject fileDIO;
    std::tie(decryptedFile, fileDIO) = _fileMetaDataSchemaMapper.decrypt(file, core::DecryptedEncKey(encKey));
    auto internalMeta = _fileMetaDataSchemaMapper.decryptFileInternalMeta(file, core::DecryptedEncKey(encKey));
    return FileEncryptionParams{
        FileMeta{
            .publicMeta = decryptedFile.publicMeta,
            .privateMeta = decryptedFile.privateMeta,
            .internalFileMeta = internalMeta
        },
        getFileDecryptionParams(file, internalMeta), encKey
    };
}

FileEncryptionParams StoreApiImpl::getFileEncryptionParams(server::File file, server::Store store) {
    core::KeyDecryptionAndVerificationRequest keyProviderRequest;
    core::EncKeyLocation location{.contextId = store.contextId, .resourceId = store.resourceId.value_or("")};
    keyProviderRequest.addOne(store.keys, file.keyId, location);
    keyProviderRequest.addGroupKeys(store.groupKeys, location);
    auto key = _keyProvider->getKeysAndVerify(keyProviderRequest, _groupPrivKeyResolver).at(location).at(file.keyId);
    return getFileEncryptionParams(file, key);
}

core::ModuleKeys StoreApiImpl::getFileDecryptionKeys(server::File file) {
    return getModuleKeysForItem(file.storeId, file.keyId, _fileMetaDataSchemaMapper.getMinimumStoreSchemaVersion(file));
}

void StoreApiImpl::updateFileMeta(
    const std::string& fileId,
    const core::Buffer& publicMeta,
    const core::Buffer& privateMeta
) {
    server::StoreFileGetModel storeFileGetModel;
    storeFileGetModel.fileId = fileId;

    auto storeFileGetResult = _serverApi->storeFileGet(storeFileGetModel);
    server::Store store = storeFileGetResult.store;
    // Like the overwrite path in `storeFileFinalizeWrite`: this reaches the Store through the file, so the stale
    // key is caught by hand rather than by `withKeyRefresh`, and the re-key means the fetch has to be redone.
    if (isRekeyNeeded(store)) {
        autoRotateStoreKeys(store.id);
        storeFileGetResult = _serverApi->storeFileGet(storeFileGetModel);
        store = storeFileGetResult.store;
    }
    auto storeKey = containerToModuleKeys(store);
    setNewModuleKeysInCache(store.id, storeKey, store.version);
    server::File file = storeFileGetResult.file;
    auto error = _fileMetaDataSchemaMapper.validateDataIntegrity(file, store.resourceId.value_or("")).first;
    if (error.has_value()) {
        throw FileDataIntegrityException(error->_what);
    }
    // The Store's current key, not the newest data entry's: a re-key leaves that one under the key it replaced.
    // Still guarded, the re-key above not being guaranteed to have happened.
    auto key = getAndValidateModuleCurrentEncKey(storeKey);
    auto fileInternalMeta = _fileMetaDataSchemaMapper.validateDecryptFileInternalMeta(
        file, storeKey, _keyProvider, _groupPrivKeyResolver
    );
    auto internalMeta = core::Buffer::from(fileInternalMeta.serialize());
    auto encryptedMetaVar = _fileMetaDataSchemaMapper.encrypt(
        file.storeId, file.resourceId.empty() ? core::EndpointUtils::generateId() : file.resourceId, file.contextId,
        store.resourceId.value_or(""), publicMeta, privateMeta, internalMeta, key
    );
    server::StoreFileUpdateModel storeFileUpdateModel;
    storeFileUpdateModel.fileId = fileId;
    storeFileUpdateModel.meta = encryptedMetaVar;
    storeFileUpdateModel.keyId = key.id;
    _serverApi->storeFileUpdate(storeFileUpdateModel);
}

store::server::Store StoreApiImpl::assertStoreExist(const std::string& storeId) {
    store::server::StoreGetModel params{.storeId = storeId, .type = std::nullopt};
    // Returns the store instead of discarding the response: `createFile` needs its policy to pick
    // the file-data write format, and this request goes out here anyway.
    return _serverApi->storeGet(params).store;
}

FileCipher StoreApiImpl::fileCipherFor(const store::server::Store& store) {
    // Level 2: file data uses the same algorithm as the rest of the container's contents. A store
    // with no policy gets the build's default format (level 1) — which is why we pass an `optional`
    // rather than `suiteFromPolicy`, which returns the default suite for "no policy" too.
    const auto policy = core::Factory::parsePolicyServerObjectWithoutItem(store.policy);
    if (!policy.cryptoSuite.has_value()) {
        return FileCipher::defaultForWrite();
    }
    return FileCipher::forContainerSuite(core::CryptoSuite::forPolicyValue(policy.cryptoSuite.value()));
}

void StoreApiImpl::assertFileExist(const std::string& fileId) {
    server::StoreFileGetModel storeFileGetModel{.fileId = fileId};
    _serverApi->storeFileGet(storeFileGetModel).file;
}

std::pair<core::ModuleKeys, int64_t> StoreApiImpl::getModuleKeysAndVersionFromServer(std::string moduleId) {
    store::server::StoreGetModel params{.storeId = moduleId, .type = std::nullopt};
    auto store = _serverApi->storeGet(params).store;
    _storeDataSchemaMapper->assertDataIntegrity(store);
    return std::make_pair(containerToModuleKeys(store), store.version);
}

std::vector<std::string> StoreApiImpl::subscribeFor(const std::vector<std::string>& subscriptionQueries) {
    auto result = _subscriber.subscribeFor(subscriptionQueries);
    _eventMiddleware->notificationEventListenerAddSubscriptionIds(_notificationListenerId, result);
    return result;
}

void StoreApiImpl::unsubscribeFrom(const std::vector<std::string>& subscriptionIds) {
    _subscriber.unsubscribeFrom(subscriptionIds);
    _eventMiddleware->notificationEventListenerRemoveSubscriptionIds(_notificationListenerId, subscriptionIds);
}

std::string StoreApiImpl::buildSubscriptionQuery(
    EventType eventType,
    EventSelectorType selectorType,
    const std::string& selectorId
) {
    return SubscriberImpl::buildQuery(eventType, selectorType, selectorId);
}
