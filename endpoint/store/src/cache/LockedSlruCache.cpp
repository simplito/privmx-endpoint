/*
PrivMX Endpoint.
Copyright © 2026 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include <privmx/endpoint/store/cache/LockedSlruCache.hpp>

using namespace privmx::endpoint;
using namespace privmx::endpoint::store;

LockedSlruCache::LockedSlruCache(std::shared_ptr<CacheBackendInterface> backend, size_t maxBytes)
    : _backend(std::move(backend)), _cache(*_backend, maxBytes) {}

std::optional<core::Buffer> LockedSlruCache::get(const std::string& key) {
    std::lock_guard<std::mutex> lock(_mutex);
    return _cache.get(key);
}

void LockedSlruCache::put(const std::string& key, const core::Buffer& data) {
    std::lock_guard<std::mutex> lock(_mutex);
    _cache.put(key, data);
}

void LockedSlruCache::del(const std::string& key) {
    std::lock_guard<std::mutex> lock(_mutex);
    _cache.del(key);
}
