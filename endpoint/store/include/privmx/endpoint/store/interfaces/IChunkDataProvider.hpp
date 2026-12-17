/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STORE_CHUNK_DATA_PROVIDER_INTERFACE_HPP_
#define _PRIVMXLIB_ENDPOINT_STORE_CHUNK_DATA_PROVIDER_INTERFACE_HPP_

#include <cstdint>
#include <string>

#include "privmx/endpoint/store/encryptors/fileData/FileCipher.hpp"

namespace privmx {
namespace endpoint {
namespace store {

class IChunkDataProvider {
public:
    virtual ~IChunkDataProvider() = default;
    virtual void sync(int64_t newfileVersion, int64_t encryptedFileSize) = 0;
    virtual std::string getChunk(uint32_t chunkNumber, const std::string& hash) = 0;
    virtual std::string getChunk(uint32_t chunkNumber, int64_t fileVersion, const std::string& hash) = 0;
    virtual void update(
        int64_t newfileVersion,
        uint32_t chunkNumber,
        const std::string newChunkEncryptedData,
        int64_t encryptedFileSize,
        bool truncate
    ) = 0;
    virtual void cacheChunk(uint32_t chunkNumber, const std::string& encryptedData) = 0;

    virtual std::string getCurrentChecksumsFromBridge() = 0;
    // Returns the file's checksum list, from the cache when its top hash matches, otherwise from the bridge.
    // The cipher is the file's: it is what decides how the top hash over the list is taken.
    virtual std::string getChecksums(
        const std::string& topHashKey,
        const std::string& topHash,
        const FileCipher& cipher
    ) = 0;
};

} // namespace store
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STORE_CHUNK_DATA_PROVIDER_INTERFACE_HPP_