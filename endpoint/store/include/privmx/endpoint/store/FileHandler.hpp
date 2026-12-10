/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STORE_FILE_HANDLER_HPP_
#define _PRIVMXLIB_ENDPOINT_STORE_FILE_HANDLER_HPP_

#include "privmx/endpoint/store/DynamicTypes.hpp"
#include "privmx/endpoint/store/ServerApi.hpp"
#include "privmx/endpoint/store/StoreException.hpp"
#include "privmx/endpoint/store/StoreTypes.hpp"
#include <cstdint>
#include <map>
#include <privmx/endpoint/core/Buffer.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/CoreTypes.hpp>
#include <string>

#include "privmx/endpoint/store/encryptors/file/FileMetaEncryptor.hpp"
#include "privmx/endpoint/store/interfaces/IChunkDataProvider.hpp"
#include "privmx/endpoint/store/interfaces/IChunkEncryptor.hpp"
#include "privmx/endpoint/store/interfaces/IChunkReader.hpp"
#include "privmx/endpoint/store/interfaces/IFileHandler.hpp"
#include "privmx/endpoint/store/interfaces/IHashList.hpp"

namespace privmx {
namespace endpoint {
namespace store {

class FileHandler {
public:
    FileHandler(
        std::shared_ptr<IChunkDataProvider> chunkDataProvider,
        std::shared_ptr<IChunkEncryptor> chunkEncryptor,
        std::shared_ptr<IHashList> hashList,
        std::shared_ptr<IChunkReader> chunkReader,
        std::shared_ptr<FileMetaEncryptor> metaEncryptor,
        uint64_t plainfileSize,
        uint64_t encryptedFileSize,
        int64_t version,
        FileInfo fileInfo,
        FileMeta fileMeta,
        core::DecryptedEncKey fileEncKey,
        std::shared_ptr<ServerApi> server
    );

    void write(uint64_t offset, const core::Buffer& data, bool truncate = false);
    void truncate(uint64_t length);
    core::Buffer read(uint64_t offset, uint64_t size);
    uint64_t getFileSize();
    void sync(
        const FileMeta& fileMeta,
        const store::FileDecryptionParams& newParms,
        const core::DecryptedEncKey& fileEncKey
    );
    void close();
    void flush();
    void refreshEncKey(const core::DecryptedEncKey& fileEncKey);
    void discardPending();
    // Batch atomic write: the writes from begin to commit reach the server as one request, which the server applies
    // atomically, or not at all. `commitAtomicWrite` returns false, and drops the batch, when it does not fit in one
    // request; the caller then writes it another way (sqlite falls back to its rollback journal).
    void beginAtomicWrite();
    bool commitAtomicWrite();
    void rollbackAtomicWrite();

private:
    struct UpdateChunkData {
        store::IChunkEncryptor::Chunk chunk;
        uint64_t chunkIndex;
    };

    struct PendingChunk {
        std::string rawPlain;
        uint64_t chunkIndex;
        uint64_t expectedSize;
    };

    static constexpr size_t FLUSH_DIRTY_CHUNK_THRESHOLD = 35;
    static constexpr uint64_t MAX_UPDATE_SERVER_BYTES = 5ULL * 1024 * 1024;

    void loadChunkIntoDirty(uint64_t chunkIndex);
    size_t chunksPerRequest();
    size_t pendingUploadChunkCountUpperBound() const;
    bool isMidTruncateActive() const;
    uint64_t midTruncateClearStart() const;
    uint64_t committedChunkCount() const;
    void updateOnServer(
        const std::vector<UpdateChunkData>& chunks,
        Poco::Dynamic::Var updatedMeta,
        const std::string& encKeyId,
        bool truncate
    );

    std::shared_ptr<IChunkDataProvider> _chunkDataProvider;
    std::shared_ptr<IChunkEncryptor> _chunkEncryptor;
    std::shared_ptr<IHashList> _hashList;
    std::shared_ptr<IChunkReader> _chunkReader;
    std::shared_ptr<store::FileMetaEncryptor> _fileMetaEncryptor;
    uint64_t _plainfileSize = 0;
    uint64_t _encryptedFileSize = 0;
    int64_t _version = 0;
    FileInfo _fileInfo;
    FileMeta _fileMeta;
    core::DecryptedEncKey _fileEncKey;
    std::shared_ptr<ServerApi> _server;
    size_t _plainChunkSize;
    size_t _encryptedChunkSize;
    uint64_t _pendingPlainfileSize = 0;
    uint64_t _pendingTruncateBoundary = UINT64_MAX;
    std::map<uint64_t, std::string> _dirtyChunks;
    bool _atomicWrite = false;
};

class FileHandlerImpl : public IFileHandler {
public:
    FileHandlerImpl(std::shared_ptr<FileHandler> file);

    uint64_t size() override;
    void seekg(const uint64_t pos) override;
    void seekp(const uint64_t pos) override;
    core::Buffer read(const uint64_t length) override;
    void write(const core::Buffer& chunk, bool truncate = false) override;

    inline void close() override { _file->close(); }
    inline void sync(
        const FileMeta& fileMeta,
        const store::FileDecryptionParams& newParms,
        const core::DecryptedEncKey& fileEncKey
    ) override {
        return _file->sync(fileMeta, newParms, fileEncKey);
    }
    inline void flush() override { _file->flush(); }
    inline void refreshEncKey(const core::DecryptedEncKey& fileEncKey) override { _file->refreshEncKey(fileEncKey); }
    inline void discardPending() override { _file->discardPending(); }
    inline void beginAtomicWrite() override { _file->beginAtomicWrite(); }
    inline bool commitAtomicWrite() override { return _file->commitAtomicWrite(); }
    inline void rollbackAtomicWrite() override { _file->rollbackAtomicWrite(); }

private:
    std::shared_ptr<FileHandler> _file;
    uint64_t _readPos = 0;
    uint64_t _writePos = 0;
};

} // namespace store
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STORE_FILE_HANDLER_HPP_
