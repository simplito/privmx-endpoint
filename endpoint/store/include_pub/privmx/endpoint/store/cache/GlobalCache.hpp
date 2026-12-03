/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STORE_GLOBAL_CACHE_HPP_
#define _PRIVMXLIB_ENDPOINT_STORE_GLOBAL_CACHE_HPP_

#include <memory>
#include <mutex>

#include <privmx/endpoint/store/cache/CacheBackendInterface.hpp>
#include <privmx/endpoint/store/cache/CacheInterface.hpp>

namespace privmx {
namespace endpoint {
namespace store {

/**
 * Runtime-wide singleton holding the shared chunk data cache.
 *
 * To configure the cache, call exactly one of the following before the first
 * call to Connection::connect():
 *   - setChunksCache()        — provide a custom CacheInterface implementation
 *   - setChunksCacheEnabled() — enable or disable the built-in in-memory cache
 *
 * Calling both is not supported: setChunksCache() takes precedence and
 * setChunksCacheEnabled() will have no effect once an instance is set.
 *
 * The cache is called from many threads at once. The built-in caches are thread-safe and call a
 * backend set with setChunksCacheBackend() from one thread at a time. A CacheInterface passed to
 * setChunksCache() is called concurrently and has to synchronize itself.
 * After the first connect(), the cache instance is frozen and further calls
 * to either method have no effect.
 */
class GlobalCache {
public:
    /**
     * Enables or disables the built-in in-memory cache.
     * Must be called before Connection::connect(). Has no effect if setChunksCache() or
     * setChunksCacheBackend() was already called.
     *
     * @param enabled true to use the built-in CacheInMemory (default), false to use a no-op cache
     */
    static void setChunksCacheEnabled(bool enabled);

    /**
     * Sets a custom cache implementation for the entire runtime.
     * Must be called before Connection::connect(). Takes precedence over all other setup methods.
     *
     * @param cache custom CacheInterface implementation (e.g. disk-backed or Redis cache)
     */
    static void setChunksCache(std::shared_ptr<CacheInterface> cache);

    /**
     * Sets the size limit of the built-in in-memory cache (default: CacheBackendInterface::DEFAULT_MAX_BYTES).
     * Must be called before Connection::connect(). Set it on runtimes with a fixed memory budget, such as
     * WebAssembly without memory growth, where the default can exceed the whole heap.
     * To turn the cache off, use setChunksCacheEnabled(false); a limit of 0 still keeps the latest chunk.
     *
     * @param maxBytes maximum total size of cached chunk data before SLRU eviction kicks in
     */
    static void setChunksCacheMaxBytes(size_t maxBytes);

    /**
     * Creates a new, thread-safe in-memory SLRU cache, the same kind the runtime uses by default.
     * Does not touch the global instance. For building a custom cache from it, for example a
     * small in-memory tier in front of persistent storage passed to setChunksCache().
     *
     * @param maxBytes maximum total size of cached chunk data before SLRU eviction kicks in
     * @return a cache that is safe to call from many threads at once
     */
    static std::shared_ptr<CacheInterface> createMemoryCache(size_t maxBytes);

    /**
     * Configures the built-in SLRU cache backed by the given persistent backend.
     * Must be called before Connection::connect(). Takes precedence over setChunksCacheEnabled()
     * but is overridden by setChunksCache().
     *
     * @param backend  storage backend (e.g. LevelDB wrapper); GlobalCache takes shared ownership
     * @param maxBytes maximum total size of cached data before SLRU eviction kicks in
     */
    static void setChunksCacheBackend(
        std::shared_ptr<CacheBackendInterface> backend,
        size_t maxBytes = CacheBackendInterface::DEFAULT_MAX_BYTES
    );

    /**
     * Returns the shared cache instance, initializing it on the first call.
     * After the first call the instance is frozen — subsequent setChunksCache()
     * and setChunksCacheEnabled() calls have no effect.
     */
    static std::shared_ptr<CacheInterface> getChunksCacheInstance();

    GlobalCache() = delete;

private:
    static bool _isChunksCacheEnabled;
    static std::shared_ptr<CacheInterface> _chunksCacheImpl;
    static std::shared_ptr<CacheBackendInterface> _chunksCacheBackend;
    static size_t _chunksCacheMaxBytes;
    static std::once_flag _chunksCacheInitFlag;
};

} // namespace store
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STORE_GLOBAL_CACHE_HPP_
