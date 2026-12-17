/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STORE_CHUNK_DATA_PROVIDER_HPP_
#define _PRIVMXLIB_ENDPOINT_STORE_CHUNK_DATA_PROVIDER_HPP_

#include <memory>
#include <optional>
#include <string>

#include "privmx/endpoint/store/ServerApi.hpp"
#include "privmx/endpoint/store/ServerTypes.hpp"
#include "privmx/endpoint/store/cache/CacheInterface.hpp"
#include "privmx/endpoint/store/interfaces/IChunkDataProvider.hpp"
#include "privmx/endpoint/store/interfaces/IChunkEncryptor.hpp"
#include <Poco/Types.h>

namespace privmx {
namespace endpoint {
namespace store {

class ChunkDataProvider : public IChunkDataProvider {
public:
    ChunkDataProvider() = default;
    ChunkDataProvider(
        std::shared_ptr<ServerApi> server,
        std::shared_ptr<IChunkEncryptor> chunkEncryptor,
        size_t encryptedChunkSize,
        size_t serverChunkSize,
        const std::string& fileId,
        uint64_t serverFileSize,
        int64_t fileVersion,
        std::shared_ptr<CacheInterface> cache
    );
    virtual void sync(int64_t newfileVersion, int64_t encryptedFileSize) override;
    virtual std::string getChunk(uint32_t chunkNumber, const std::string& hash) override;
    virtual std::string getChunk(uint32_t chunkNumber, int64_t fileVersion, const std::string& hash) override;
    virtual void update(
        int64_t newfileVersion,
        uint32_t chunkNumber,
        const std::string newChunkEncryptedData,
        int64_t encryptedFileSize,
        bool truncate
    ) override;
    virtual void cacheChunk(uint32_t chunkNumber, const std::string& encryptedData) override;
    virtual std::string getCurrentChecksumsFromBridge() override;
    virtual std::string getChecksums(
        const std::string& topHashKey,
        const std::string& topHash,
        const FileCipher& cipher
    ) override;

private:
    static int64_t getSegmentSize(int64_t encryptedChunkSize, int64_t serverChunkSize);
    std::string requestSegment(uint32_t segmentNumber);

    std::shared_ptr<ServerApi> _server;
    std::shared_ptr<IChunkEncryptor> _chunkEncryptor;
    size_t _encryptedChunkSize;
    size_t _segmentSize;
    std::string _fileId;
    uint64_t _serverFileSize;
    int64_t _fileVersion;
    std::shared_ptr<CacheInterface> _cache;

    std::string _lastSegment;
    std::optional<uint32_t> _lastSegmentNumber = -1;
};

} // namespace store
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STORE_CHUNK_DATA_PROVIDER_HPP_