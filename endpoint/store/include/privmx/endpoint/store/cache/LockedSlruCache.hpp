/*
PrivMX Endpoint.
Copyright © 2026 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STORE_CACHE_LOCKED_SLRU_CACHE_HPP_
#define _PRIVMXLIB_ENDPOINT_STORE_CACHE_LOCKED_SLRU_CACHE_HPP_

#include <memory>
#include <mutex>

#include <privmx/endpoint/store/cache/CacheBackendInterface.hpp>
#include <privmx/endpoint/store/cache/CacheInterface.hpp>
#include <privmx/endpoint/store/cache/SlruBackedCache.hpp>

namespace privmx {
namespace endpoint {
namespace store {

/**
 * The built-in chunk cache: SlruBackedCache over a backend it owns, behind one mutex.
 *
 * The chunk cache is shared by every connection and every thread of the runtime, while neither
 * SlruBackedCache, SlruPolicy, nor the backends synchronize anything themselves. The mutex also
 * means a backend is never called concurrently.
 */
class LockedSlruCache : public CacheInterface {
public:
    LockedSlruCache(std::shared_ptr<CacheBackendInterface> backend, size_t maxBytes);

    std::optional<core::Buffer> get(const std::string& key) override;
    void put(const std::string& key, const core::Buffer& data) override;
    void del(const std::string& key) override;

private:
    std::shared_ptr<CacheBackendInterface> _backend; // owned here: SlruBackedCache keeps only a reference
    std::mutex _mutex;
    SlruBackedCache _cache;
};

} // namespace store
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STORE_CACHE_LOCKED_SLRU_CACHE_HPP_
