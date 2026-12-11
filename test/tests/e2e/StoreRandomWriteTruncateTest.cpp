/**
 * Truncating a random-write file to a chunk boundary while a chunk below the new end is changed in the same flush.
 * sqlite does exactly this when it rolls a hot journal back: it rewrites the pages the interrupted transaction changed
 * and truncates the database to its size before it. Uses only the public StoreApi, so it builds before and after the
 * search index optimizations.
 */
#include <gtest/gtest.h>
#include "BaseTest.hpp"
#include <Poco/Util/IniFileConfiguration.h>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/EventQueueImpl.hpp>
#include <privmx/endpoint/core/Exception.hpp>
#include <privmx/endpoint/store/StoreApi.hpp>

using namespace privmx::endpoint;

namespace {
constexpr int64_t CHUNK = 128 * 1024; // the public StoreApi creates random-write files with 128 KiB chunks

std::string chunkContent(int chunk, char fill) {
    std::string data(CHUNK, fill);
    data.replace(0, std::to_string(chunk).size(), std::to_string(chunk));
    return data;
}
} // namespace

class StoreRandomWriteTruncateTest : public privmx::test::BaseTest {
protected:
    StoreRandomWriteTruncateTest() : BaseTest(privmx::test::BaseTestMode::online) {}
    void customSetUp() override {
        reader = new Poco::Util::IniFileConfiguration(INI_FILE_PATH);
        connection = std::make_shared<core::Connection>(core::Connection::connect(
            reader->getString("Login.user_1_privKey"), reader->getString("Login.solutionId"),
            getPlatformUrl(reader->getString("Login.instanceUrl"))
        ));
        storeApi = std::make_shared<store::StoreApi>(store::StoreApi::create(*connection));
    }
    void customTearDown() override {
        storeApi.reset();
        connection.reset();
        reader.reset();
        core::EventQueueImpl::getInstance()->clear();
    }

    std::shared_ptr<core::Connection> connection;
    std::shared_ptr<store::StoreApi> storeApi;
    Poco::Util::IniFileConfiguration::Ptr reader;
};

TEST_F(StoreRandomWriteTruncateTest, truncateToAChunkBoundaryBelowWhichAChunkChanged) {
    std::vector<core::UserWithPubKey> users{core::UserWithPubKey{
        .userId = reader->getString("Login.user_1_id"), .pubKey = reader->getString("Login.user_1_pubKey")
    }};
    std::string storeId = storeApi->createStore(
        reader->getString("Context_1.contextId"), users, users, core::Buffer::from("p"), core::Buffer::from("p")
    );
    std::string fileId = storeApi->closeFile(storeApi->createFile(storeId, core::Buffer::from("{}"), core::Buffer::from("{}"), 0, true));

    int64_t handle = storeApi->openFile(fileId);
    for (int chunk = 0; chunk < 10; chunk++) {
        storeApi->seekInFile(handle, chunk * CHUNK);
        storeApi->writeToFile(handle, core::Buffer::from(chunkContent(chunk, 'a')));
    }
    storeApi->flushFile(handle);
    ASSERT_EQ(storeApi->getFileSize(handle), static_cast<uint64_t>(10 * CHUNK));

    // One flush: change chunk 2, cut the file to exactly 5 chunks. The last chunk kept (4) is not changed.
    storeApi->seekInFile(handle, 2 * CHUNK);
    storeApi->writeToFile(handle, core::Buffer::from(chunkContent(2, 'b')));
    storeApi->seekInFile(handle, 5 * CHUNK);
    storeApi->writeToFile(handle, core::Buffer::from("", 0), true);
    storeApi->flushFile(handle);
    storeApi->closeFile(handle);

    int64_t reopened = storeApi->openFile(fileId);
    EXPECT_EQ(storeApi->getFileSize(reopened), static_cast<uint64_t>(5 * CHUNK));
    for (int chunk = 0; chunk < 5; chunk++) {
        storeApi->seekInFile(reopened, chunk * CHUNK);
        std::string read;
        EXPECT_NO_THROW(read = storeApi->readFromFile(reopened, CHUNK).stdString()) << "chunk " << chunk;
        EXPECT_EQ(read, chunkContent(chunk, chunk == 2 ? 'b' : 'a')) << "chunk " << chunk;
    }
    storeApi->closeFile(reopened);
    storeApi->deleteStore(storeId);
}
