/**
 * Several clients working on one index at the same time. Each open handle has its own sqlite connection, Store file
 * handle and server lock identity, so handles on two connections act as independent clients contending for the
 * index's lock. Uses only the SearchApi that existed before the search optimizations, so it builds on both sides.
 */
#include <gtest/gtest.h>
#include "BaseTest.hpp"
#include <Poco/Util/IniFileConfiguration.h>
#include <atomic>
#include <functional>
#include <iostream>
#include <mutex>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/EventQueueImpl.hpp>
#include <privmx/endpoint/core/Exception.hpp>
#include <privmx/endpoint/kvdb/KvdbApi.hpp>
#include <privmx/endpoint/lock/LockApi.hpp>
#include <privmx/endpoint/search/SearchApi.hpp>
#include <privmx/endpoint/store/StoreApi.hpp>
#include <thread>

using namespace privmx::endpoint;

namespace {

struct Client {
    std::shared_ptr<core::Connection> connection;
    std::shared_ptr<store::StoreApi> storeApi;
    std::shared_ptr<kvdb::KvdbApi> kvdbApi;
    std::shared_ptr<lock::LockApi> lockApi;
    std::shared_ptr<search::SearchApi> searchApi;
};

core::PagingQuery onePage() {
    return core::PagingQuery{.skip = 0, .limit = 1, .sortOrder = "desc"};
}

} // namespace

class SearchConcurrencyTest : public privmx::test::BaseTest {
protected:
    SearchConcurrencyTest() : BaseTest(privmx::test::BaseTestMode::online) {}

    Client connectAs(const std::string& user) {
        Client client;
        client.connection = std::make_shared<core::Connection>(core::Connection::connect(
            reader->getString("Login." + user + "_privKey"), reader->getString("Login.solutionId"),
            getPlatformUrl(reader->getString("Login.instanceUrl"))
        ));
        client.storeApi = std::make_shared<store::StoreApi>(store::StoreApi::create(*client.connection));
        client.kvdbApi = std::make_shared<kvdb::KvdbApi>(kvdb::KvdbApi::create(*client.connection));
        client.lockApi = std::make_shared<lock::LockApi>(lock::LockApi::create(*client.connection));
        client.searchApi = std::make_shared<search::SearchApi>(
            search::SearchApi::create(*client.connection, *client.storeApi, *client.kvdbApi, *client.lockApi)
        );
        return client;
    }

    void customSetUp() override { reader = new Poco::Util::IniFileConfiguration(INI_FILE_PATH); }
    void customTearDown() override {
        reader.reset();
        core::EventQueueImpl::getInstance()->clear();
    }

    Poco::Util::IniFileConfiguration::Ptr reader;
};

// DISABLED_: fails on devel as it is, independently of the search index optimizations. Writers that collide get
// "database is locked" at once instead of waiting their turn: a write starts as a read (SHARED) and sqlite refuses to
// wait for RESERVED from there, and a reader gives up after the 10 s busy timeout. The index itself stays whole.
// Enable once writes start with BEGIN IMMEDIATE (and the busy timeout suits the network).
TEST_F(SearchConcurrencyTest, DISABLED_concurrentWritersAndReadersKeepTheIndexWhole) {
    Client user1 = connectAs("user_1");
    Client user2 = connectAs("user_2");
    std::vector<core::UserWithPubKey> users;
    for (const std::string user : {"user_1", "user_2"}) {
        users.push_back(core::UserWithPubKey{
            .userId = reader->getString("Login." + user + "_id"), .pubKey = reader->getString("Login." + user + "_pubKey")
        });
    }
    std::string indexId = user1.searchApi->createSearchIndex(
        reader->getString("Context_1.contextId"), users, users, core::Buffer::from("p"), core::Buffer::from("p"),
        search::IndexMode::WITH_CONTENT
    );
    // Four independent clients: two per connection
    int64_t writerA = user1.searchApi->openSearchIndex(indexId);
    int64_t batcher = user1.searchApi->openSearchIndex(indexId);
    int64_t writerB = user2.searchApi->openSearchIndex(indexId);
    int64_t searcher = user2.searchApi->openSearchIndex(indexId);

    const int singles = 20, batches = 3, perBatch = 10;
    std::mutex errorsMutex;
    std::vector<std::string> errors;
    std::atomic<bool> writing{true};
    auto guarded = [&](const std::string& who, std::function<void()> work) {
        return std::thread([&, who, work] {
            try {
                work();
            } catch (const core::Exception& e) {
                std::lock_guard<std::mutex> lock(errorsMutex);
                errors.push_back(who + ": " + e.getFull());
            } catch (const std::exception& e) {
                std::lock_guard<std::mutex> lock(errorsMutex);
                errors.push_back(who + ": " + e.what());
            }
        });
    };

    std::vector<std::thread> writers;
    writers.push_back(guarded("writerA", [&] {
        for (int i = 0; i < singles; i++) {
            user1.searchApi->addDocument(writerA, "a", "everydoc alpha" + std::to_string(i));
        }
    }));
    writers.push_back(guarded("writerB", [&] {
        for (int i = 0; i < singles; i++) {
            user2.searchApi->addDocument(writerB, "b", "everydoc beta" + std::to_string(i));
        }
    }));
    writers.push_back(guarded("batcher", [&] {
        for (int t = 0; t < batches; t++) {
            user1.searchApi->beginTransaction(batcher);
            for (int i = 0; i < perBatch; i++) {
                user1.searchApi->addDocument(batcher, "g", "everydoc gamma" + std::to_string(t * perBatch + i));
            }
            user1.searchApi->commit(batcher);
        }
    }));
    int searches = 0;
    std::thread reader = guarded("searcher", [&] {
        int64_t seen = 0;
        while (writing) {
            int64_t now = user2.searchApi->searchDocuments(searcher, "everydoc", onePage()).totalAvailable;
            // A search sees committed transactions only: never fewer documents than before, never a partial batch
            if (now < seen) {
                throw std::runtime_error("document count went back from " + std::to_string(seen) + " to " +
                                         std::to_string(now));
            }
            seen = now;
            searches++;
        }
    });
    for (auto& t : writers) {
        t.join();
    }
    writing = false;
    reader.join();
    for (const auto& error : errors) {
        ADD_FAILURE() << error;
    }

    const int64_t expected = 2 * singles + batches * perBatch;
    for (auto [api, handle] : std::vector<std::pair<search::SearchApi*, int64_t>>{
             {user1.searchApi.get(), writerA}, {user2.searchApi.get(), searcher}
         }) {
        EXPECT_EQ(api->searchDocuments(handle, "everydoc", onePage()).totalAvailable, expected);
        EXPECT_EQ(api->listDocuments(handle, onePage()).totalAvailable, expected);
        for (int i = 0; i < singles; i++) {
            EXPECT_EQ(api->searchDocuments(handle, "alpha" + std::to_string(i), onePage()).totalAvailable, 1);
            EXPECT_EQ(api->searchDocuments(handle, "beta" + std::to_string(i), onePage()).totalAvailable, 1);
        }
        for (int i = 0; i < batches * perBatch; i++) {
            EXPECT_EQ(api->searchDocuments(handle, "gamma" + std::to_string(i), onePage()).totalAvailable, 1);
        }
    }
    // A client that joins afterwards reads the same index
    int64_t fresh = user1.searchApi->openSearchIndex(indexId);
    EXPECT_EQ(user1.searchApi->searchDocuments(fresh, "everydoc", onePage()).totalAvailable, expected);
    std::cout << "searches during writes: " << searches << std::endl;

    for (auto [api, handle] : std::vector<std::pair<search::SearchApi*, int64_t>>{
             {user1.searchApi.get(), writerA}, {user1.searchApi.get(), batcher}, {user1.searchApi.get(), fresh},
             {user2.searchApi.get(), writerB}, {user2.searchApi.get(), searcher}
         }) {
        api->closeSearchIndex(handle);
    }
    user1.searchApi->deleteSearchIndex(indexId);
}
