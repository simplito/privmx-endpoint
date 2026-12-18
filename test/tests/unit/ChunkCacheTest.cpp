#include <gtest/gtest.h>

#include <string>
#include <thread>
#include <vector>

#include <privmx/endpoint/store/ChunkDataProvider.hpp>
#include <privmx/endpoint/store/encryptors/fileData/FileCipher.hpp>
#include <privmx/endpoint/store/cache/GlobalCache.hpp>

using namespace privmx::endpoint;
using namespace privmx::endpoint::store;

namespace {

core::Buffer chunkOf(size_t size, char fill) {
    return core::Buffer::from(std::string(size, fill));
}

// Serves `checksums` as the bridge's checksum list and counts the requests.
class FakeBridgeChunkDataProvider : public ChunkDataProvider {
public:
    FakeBridgeChunkDataProvider(std::shared_ptr<CacheInterface> cache)
        : ChunkDataProvider(nullptr, nullptr, 1024, 1024, "file1", 0, 1, std::move(cache)) {}
    std::string getCurrentChecksumsFromBridge() override {
        ++requests;
        return checksums;
    }
    std::string checksums;
    int requests = 0;
};

} // namespace

// Reopening an unchanged file reuses the cached checksum list; once the file changes (new top hash in its metadata)
// the cached list no longer matches and is fetched again.
TEST(ChunkCacheTest, checksum_list_is_fetched_only_when_top_hash_changes) {
    auto cache = GlobalCache::createMemoryCache(64 * 1024);
    const std::string key(32, 'k');
    const std::string v1 = std::string(32, 'a') + std::string(32, 'b');
    const std::string v2 = std::string(32, 'a') + std::string(32, 'c');
    // The cache compares the list against the top hash the file's cipher computes, so the test has to use
    // the same one the provider is given.
    const FileCipher cipher = FileCipher::defaultForWrite();
    const auto topHash1 = cipher.topHash(key, v1);
    const auto topHash2 = cipher.topHash(key, v2);

    FakeBridgeChunkDataProvider firstOpen(cache);
    firstOpen.checksums = v1;
    EXPECT_EQ(firstOpen.getChecksums(key, topHash1, cipher), v1);
    EXPECT_EQ(firstOpen.requests, 1);

    FakeBridgeChunkDataProvider secondOpen(cache);
    secondOpen.checksums = v1;
    EXPECT_EQ(secondOpen.getChecksums(key, topHash1, cipher), v1);
    EXPECT_EQ(secondOpen.requests, 0);

    FakeBridgeChunkDataProvider afterChange(cache);
    afterChange.checksums = v2;
    EXPECT_EQ(afterChange.getChecksums(key, topHash2, cipher), v2);
    EXPECT_EQ(afterChange.requests, 1);
}

TEST(ChunkCacheTest, memory_cache_keeps_within_its_limit) {
    auto cache = GlobalCache::createMemoryCache(3 * 1024);
    for (int i = 0; i < 10; ++i) {
        cache->put("chunk;" + std::to_string(i), chunkOf(1024, 'a'));
    }
    size_t kept = 0;
    for (int i = 0; i < 10; ++i) {
        kept += cache->get("chunk;" + std::to_string(i)).has_value() ? 1 : 0;
    }
    EXPECT_LE(kept, 3u);
    EXPECT_TRUE(cache->get("chunk;9").has_value());
}

// The chunk cache is one instance shared by all worker threads; without a lock the SLRU lists and
// the backend map are corrupted (crash or TSan report) under this load.
TEST(ChunkCacheTest, memory_cache_survives_concurrent_use) {
    auto cache = GlobalCache::createMemoryCache(64 * 1024);
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([cache, t]() {
            for (int i = 0; i < 2000; ++i) {
                const std::string key = "chunk;" + std::to_string((t * 7 + i) % 50);
                switch (i % 3) {
                case 0:
                    cache->put(key, chunkOf(512 + (i % 7) * 64, static_cast<char>('a' + t)));
                    break;
                case 1:
                    cache->get(key);
                    break;
                default:
                    cache->del(key);
                }
            }
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    cache->put("chunk;last", chunkOf(16, 'z'));
    auto last = cache->get("chunk;last");
    ASSERT_TRUE(last.has_value());
    EXPECT_EQ(last->stdString(), std::string(16, 'z'));
}
