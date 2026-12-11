/**
 * Crash safety of index commits, run by hand (cases are DISABLED_ so the e2e runner skips them):
 *   1. CRASH_INDEX_FILE=f test_e2e_SearchCrashTest --gtest_also_run_disabled_tests --gtest_filter='*writer' -b .. -i ..
 *      and kill -9 it at any moment. It commits batches in a loop, alternating small ones (one atomic write) and
 *      large ones (beyond one request: through the rollback journal), and logs each batch before and after commit.
 *   2. CRASH_INDEX_FILE=f test_e2e_SearchCrashTest --gtest_also_run_disabled_tests --gtest_filter='*checker' -b .. -i ..
 *      waits out the dead writer's lock lease, opens the index (rolling back a hot journal if one is left) and checks
 *      that every batch is there whole or not at all, and that every batch logged as committed is there.
 */
#include <gtest/gtest.h>
#include "BaseTest.hpp"
#include <Poco/Util/IniFileConfiguration.h>
#include <chrono>
#include <fstream>
#include <iostream>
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

int batchSize(int batch) {
    return batch % 2 == 0 ? 5 : 450; // odd batches: ~6 MB, more than one write request carries
}

core::PagingQuery onePage() {
    return core::PagingQuery{.skip = 0, .limit = 1, .sortOrder = "desc"};
}

} // namespace

class SearchCrashTest : public privmx::test::BaseTest {
protected:
    SearchCrashTest() : BaseTest(privmx::test::BaseTestMode::online) {}

    void customSetUp() override {
        reader = new Poco::Util::IniFileConfiguration(INI_FILE_PATH);
        connection = std::make_shared<core::Connection>(core::Connection::connect(
            reader->getString("Login.user_1_privKey"), reader->getString("Login.solutionId"),
            getPlatformUrl(reader->getString("Login.instanceUrl"))
        ));
        storeApi = std::make_shared<store::StoreApi>(store::StoreApi::create(*connection));
        kvdbApi = std::make_shared<kvdb::KvdbApi>(kvdb::KvdbApi::create(*connection));
        lockApi = std::make_shared<lock::LockApi>(lock::LockApi::create(*connection));
        searchApi = std::make_shared<search::SearchApi>(
            search::SearchApi::create(*connection, *storeApi, *kvdbApi, *lockApi)
        );
        stateFile = std::getenv("CRASH_INDEX_FILE") ? std::getenv("CRASH_INDEX_FILE") : "crash_index.txt";
    }
    void customTearDown() override {
        searchApi.reset();
        reader.reset();
        core::EventQueueImpl::getInstance()->clear();
    }

    std::shared_ptr<core::Connection> connection;
    std::shared_ptr<store::StoreApi> storeApi;
    std::shared_ptr<kvdb::KvdbApi> kvdbApi;
    std::shared_ptr<lock::LockApi> lockApi;
    std::shared_ptr<search::SearchApi> searchApi;
    Poco::Util::IniFileConfiguration::Ptr reader;
    std::string stateFile;
};

TEST_F(SearchCrashTest, DISABLED_writer) {
    std::string indexId;
    std::ifstream existing(stateFile);
    if (!(existing >> indexId)) {
        std::vector<core::UserWithPubKey> users{core::UserWithPubKey{
            .userId = reader->getString("Login.user_1_id"), .pubKey = reader->getString("Login.user_1_pubKey")
        }};
        indexId = searchApi->createSearchIndex(
            reader->getString("Context_1.contextId"), users, users, core::Buffer::from("p"), core::Buffer::from("p"),
            search::IndexMode::WITH_CONTENT
        );
        std::ofstream(stateFile) << indexId << std::endl;
    }
    std::string filler;
    for (int i = 0; i < 2000; i++) {
        filler += "w" + std::to_string(i * 7919 % 100003) + " ";
    }
    int64_t handle = searchApi->openSearchIndex(indexId);
    // Continue numbering after the batches an earlier, killed run may have committed
    int batch = 0;
    while (searchApi->searchDocuments(handle, "batch" + std::to_string(batch), onePage()).totalAvailable > 0) {
        batch++;
    }
    for (;; batch++) {
        std::ofstream(stateFile, std::ios::app) << "begin " << batch << std::endl;
        searchApi->beginTransaction(handle);
        for (int i = 0; i < batchSize(batch); i++) {
            searchApi->addDocument(handle, "d", "everydoc batch" + std::to_string(batch) + " " + filler);
        }
        searchApi->commit(handle);
        std::ofstream(stateFile, std::ios::app) << "committed " << batch << std::endl;
        std::cout << "committed " << batch << std::endl;
    }
}

TEST_F(SearchCrashTest, DISABLED_checker) {
    std::ifstream state(stateFile);
    std::string indexId, word;
    int number = -1, lastBegun = -1, lastCommitted = -1;
    ASSERT_TRUE(static_cast<bool>(state >> indexId));
    while (state >> word >> number) {
        (word == "begin" ? lastBegun : lastCommitted) = number;
    }
    // The dead writer's server lock outlives it by its lease
    std::this_thread::sleep_for(std::chrono::seconds(35));
    int64_t handle = searchApi->openSearchIndex(indexId);
    int64_t total = 0;
    for (int batch = 0; batch <= lastBegun; batch++) {
        int64_t found = searchApi->searchDocuments(handle, "batch" + std::to_string(batch), onePage()).totalAvailable;
        EXPECT_TRUE(found == 0 || found == batchSize(batch)) << "batch " << batch << " is partial: " << found;
        if (batch <= lastCommitted) {
            EXPECT_EQ(found, batchSize(batch)) << "batch " << batch << " was committed but is missing";
        }
        total += found;
    }
    EXPECT_EQ(searchApi->searchDocuments(handle, "everydoc", onePage()).totalAvailable, total);
    EXPECT_EQ(searchApi->listDocuments(handle, onePage()).totalAvailable, total);
    std::cout << "CHECK last begun " << lastBegun << ", last committed " << lastCommitted << ", documents " << total
              << std::endl;
    searchApi->closeSearchIndex(handle);
}
