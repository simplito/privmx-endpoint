/**
 * Behaviour added or changed by the search index optimizations: index options (detail, contentless_delete), search
 * options (relevance order, skipping the count), optimize, and the write path (batch atomic commit with its fallback to the
 * rollback journal, a second client seeing the writes of the first). Each test creates its own index and deletes it.
 */
#include <gtest/gtest.h>
#include "BaseTest.hpp"
#include <Poco/Util/IniFileConfiguration.h>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/EventQueueImpl.hpp>
#include <privmx/endpoint/core/Exception.hpp>
#include <privmx/endpoint/kvdb/KvdbApi.hpp>
#include <privmx/endpoint/lock/LockApi.hpp>
#include <privmx/endpoint/search/SearchApi.hpp>
#include <privmx/endpoint/store/StoreApi.hpp>

using namespace privmx::endpoint;

namespace {

struct Client {
    std::shared_ptr<core::Connection> connection;
    std::shared_ptr<store::StoreApi> storeApi;
    std::shared_ptr<kvdb::KvdbApi> kvdbApi;
    std::shared_ptr<lock::LockApi> lockApi;
    std::shared_ptr<search::SearchApi> searchApi;
};

core::PagingQuery page(int64_t limit, const std::string& sortOrder = "desc", std::optional<std::string> sortBy = {}) {
    return core::PagingQuery{.skip = 0, .limit = limit, .sortOrder = sortOrder, .sortBy = sortBy};
}

std::vector<int64_t> idsOf(const core::PagingList<search::Document>& list) {
    std::vector<int64_t> ids;
    for (const auto& document : list.readItems) {
        ids.push_back(document.documentId);
    }
    return ids;
}

} // namespace

class SearchOptimizationTest : public privmx::test::BaseTest {
protected:
    SearchOptimizationTest() : BaseTest(privmx::test::BaseTestMode::online) {}

    // One connection per user in a process: the second client of a test connects as user_2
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

    std::string createIndex(search::IndexMode mode, search::IndexDetail detail = search::IndexDetail::FULL) {
        std::vector<core::UserWithPubKey> users{
            core::UserWithPubKey{
                .userId = reader->getString("Login.user_1_id"), .pubKey = reader->getString("Login.user_1_pubKey")
            },
            core::UserWithPubKey{
                .userId = reader->getString("Login.user_2_id"), .pubKey = reader->getString("Login.user_2_pubKey")
            }
        };
        std::string indexId = client.searchApi->createSearchIndex(
            reader->getString("Context_1.contextId"), users, users, core::Buffer::from("public"),
            core::Buffer::from("private"), mode, std::nullopt, {}, detail
        );
        createdIndexes.push_back(indexId);
        return indexId;
    }

    void customSetUp() override {
        reader = privmx::test::openDataset({});
        client = connectAs("user_1");
    }

    void customTearDown() override {
        for (const auto& indexId : createdIndexes) {
            try {
                client.searchApi->deleteSearchIndex(indexId);
            } catch (...) {}
        }
        client = Client();
        reader.reset();
        core::EventQueueImpl::getInstance()->clear();
    }

    Client client;
    std::vector<std::string> createdIndexes;
    privmx::test::DatasetPtr reader;
};

// A WITHOUT_CONTENT index created before could neither delete nor update a document (contentless_delete was off)
TEST_F(SearchOptimizationTest, newWithoutContentIndexDeletesAndUpdatesDocuments) {
    std::string indexId = createIndex(search::IndexMode::WITHOUT_CONTENT);
    int64_t handle = client.searchApi->openSearchIndex(indexId);
    int64_t first = client.searchApi->addDocument(handle, "first", "alpha bravo");
    int64_t second = client.searchApi->addDocument(handle, "second", "alpha charlie");
    int64_t third = client.searchApi->addDocument(handle, "third", "alpha delta");

    EXPECT_NO_THROW(client.searchApi->deleteDocument(handle, first));
    EXPECT_NO_THROW(
        client.searchApi->updateDocument(handle, search::Document{.documentId = second, .name = "second", .content = "echo"})
    );

    auto alpha = client.searchApi->searchDocuments(handle, "alpha", page(10));
    EXPECT_EQ(alpha.totalAvailable, 1);
    EXPECT_EQ(idsOf(alpha), std::vector<int64_t>{third});
    auto echo = client.searchApi->searchDocuments(handle, "echo", page(10));
    EXPECT_EQ(idsOf(echo), std::vector<int64_t>{second});
    EXPECT_EQ(echo.readItems[0].name, "second");
    EXPECT_EQ(echo.readItems[0].content, "");
    client.searchApi->closeSearchIndex(handle);
}

TEST_F(SearchOptimizationTest, detailIsRecordedAndNoneRejectsPhraseQueries) {
    std::string fullId = createIndex(search::IndexMode::WITH_CONTENT);
    std::string noneId = createIndex(search::IndexMode::WITH_CONTENT, search::IndexDetail::NONE);
    EXPECT_EQ(client.searchApi->getSearchIndex(fullId).detail, search::IndexDetail::FULL);
    EXPECT_EQ(client.searchApi->getSearchIndex(noneId).detail, search::IndexDetail::NONE);

    for (const auto& indexId : {fullId, noneId}) {
        int64_t handle = client.searchApi->openSearchIndex(indexId);
        client.searchApi->addDocument(handle, "a", "alpha bravo charlie");
        client.searchApi->addDocument(handle, "b", "bravo alpha");
        EXPECT_EQ(client.searchApi->searchDocuments(handle, "alpha", page(10)).totalAvailable, 2);
        EXPECT_EQ(client.searchApi->searchDocuments(handle, "alpha bravo", page(10)).totalAvailable, 2);
        if (indexId == fullId) {
            EXPECT_EQ(client.searchApi->searchDocuments(handle, "\"alpha bravo\"", page(10)).totalAvailable, 1);
        } else {
            EXPECT_THROW(client.searchApi->searchDocuments(handle, "\"alpha bravo\"", page(10)), core::Exception);
        }
        client.searchApi->closeSearchIndex(handle);
    }
}

TEST_F(SearchOptimizationTest, relevanceOrdersMatchesByScore) {
    std::string indexId = createIndex(search::IndexMode::WITH_CONTENT);
    int64_t handle = client.searchApi->openSearchIndex(indexId);
    client.searchApi->beginTransaction(handle);
    int64_t once = client.searchApi->addDocument(handle, "once", "zeta filler filler filler filler filler");
    int64_t often = client.searchApi->addDocument(handle, "often", "zeta zeta zeta zeta zeta filler");
    for (int i = 0; i < 20; i++) {
        client.searchApi->addDocument(handle, "other", "unrelated words here " + std::to_string(i));
    }
    client.searchApi->commit(handle);

    EXPECT_EQ(
        idsOf(client.searchApi->searchDocuments(handle, "zeta", page(10, "asc"))), (std::vector<int64_t>{once, often})
    );
    EXPECT_EQ(
        idsOf(client.searchApi->searchDocuments(handle, "zeta", page(10, "desc", "relevance"))),
        (std::vector<int64_t>{often, once})
    );
    EXPECT_EQ(
        idsOf(client.searchApi->searchDocuments(handle, "zeta", page(10, "asc", "relevance"))),
        (std::vector<int64_t>{once, often})
    );
    EXPECT_THROW(client.searchApi->searchDocuments(handle, "zeta", page(10, "desc", "createDate")), core::Exception);
    client.searchApi->closeSearchIndex(handle);
}

TEST_F(SearchOptimizationTest, searchWithoutTotalSkipsTheCount) {
    std::string indexId = createIndex(search::IndexMode::WITH_CONTENT);
    int64_t handle = client.searchApi->openSearchIndex(indexId);
    client.searchApi->beginTransaction(handle);
    for (int i = 0; i < 7; i++) {
        client.searchApi->addDocument(handle, "doc", "common term " + std::to_string(i));
    }
    client.searchApi->commit(handle);

    auto counted = client.searchApi->searchDocuments(handle, "common", page(3));
    auto uncounted = client.searchApi->searchDocuments(handle, "common", page(3), false);
    EXPECT_EQ(counted.totalAvailable, 7);
    EXPECT_EQ(uncounted.totalAvailable, -1);
    EXPECT_EQ(idsOf(counted), idsOf(uncounted));
    client.searchApi->closeSearchIndex(handle);
}

// listDocuments counts only when asked (withTotal), from documents_docsize rather than the FTS5 content table
TEST_F(SearchOptimizationTest, listDocumentsTotalFollowsAddsDeletesUpdatesAndTransactions) {
    for (auto mode : {search::IndexMode::WITH_CONTENT, search::IndexMode::WITHOUT_CONTENT}) {
        SCOPED_TRACE(mode == search::IndexMode::WITH_CONTENT ? "WITH_CONTENT" : "WITHOUT_CONTENT");
        int64_t handle = client.searchApi->openSearchIndex(createIndex(mode));
        auto total = [&] { return client.searchApi->listDocuments(handle, page(1), true).totalAvailable; };
        EXPECT_EQ(total(), 0);
        std::vector<int64_t> ids;
        for (int i = 0; i < 5; i++) {
            ids.push_back(client.searchApi->addDocument(handle, "doc", "text " + std::to_string(i)));
        }
        EXPECT_EQ(total(), 5);
        client.searchApi->deleteDocument(handle, ids[0]);
        client.searchApi->updateDocument(
            handle, search::Document{.documentId = ids[1], .name = "doc", .content = "new"}
        );
        EXPECT_EQ(total(), 4);

        client.searchApi->beginTransaction(handle);
        client.searchApi->addDocument(handle, "doc", "uncommitted");
        EXPECT_EQ(total(), 5);
        client.searchApi->rollback(handle);
        EXPECT_EQ(total(), 4);

        auto behindCursor = client.searchApi->listDocuments(
            handle,
            core::PagingQuery{.skip = 0, .limit = 1, .sortOrder = "desc", .lastId = std::to_string(ids[3])},
            true
        );
        EXPECT_EQ(behindCursor.totalAvailable, 2);
        auto uncounted = client.searchApi->listDocuments(handle, page(10));
        EXPECT_EQ(uncounted.totalAvailable, -1);
        EXPECT_EQ(uncounted.readItems.size(), 4u);
        client.searchApi->closeSearchIndex(handle);
    }
}

TEST_F(SearchOptimizationTest, optimizeKeepsEveryDocument) {
    std::string indexId = createIndex(search::IndexMode::WITHOUT_CONTENT);
    int64_t handle = client.searchApi->openSearchIndex(indexId);
    // One transaction per document: each leaves a segment for optimize to merge
    for (int i = 0; i < 12; i++) {
        client.searchApi->addDocument(handle, "doc", "merge target " + std::to_string(i));
    }
    auto before = client.searchApi->searchDocuments(handle, "target", page(100));
    EXPECT_NO_THROW(client.searchApi->optimizeSearchIndex(handle));
    auto after = client.searchApi->searchDocuments(handle, "target", page(100));
    EXPECT_EQ(before.totalAvailable, 12);
    EXPECT_EQ(idsOf(before), idsOf(after));
    EXPECT_THROW(client.searchApi->optimizeSearchIndex(0), core::Exception);
    client.searchApi->closeSearchIndex(handle);
}

// A commit too large for one atomic write request goes through the rollback journal instead. Another client then
// reads it whole.
TEST_F(SearchOptimizationTest, largeCommitIsReadWholeByAnotherClient) {
    std::string indexId = createIndex(search::IndexMode::WITH_CONTENT);
    int64_t handle = client.searchApi->openSearchIndex(indexId);
    std::string filler;
    for (int i = 0; i < 2000; i++) {
        filler += "w" + std::to_string(i * 7919 % 100003) + " ";
    }
    const int documents = 600; // ~6 MB of content and index pages: above the 5 MiB a single write request carries
    client.searchApi->beginTransaction(handle);
    for (int i = 0; i < documents; i++) {
        client.searchApi->addDocument(handle, "doc" + std::to_string(i), "bulk marker" + std::to_string(i) + " " + filler);
    }
    client.searchApi->commit(handle);

    Client other = connectAs("user_2");
    int64_t otherHandle = other.searchApi->openSearchIndex(indexId);
    EXPECT_EQ(other.searchApi->searchDocuments(otherHandle, "bulk", page(1)).totalAvailable, documents);
    auto last = other.searchApi->searchDocuments(otherHandle, "marker" + std::to_string(documents - 1), page(5));
    ASSERT_EQ(last.readItems.size(), 1u);
    EXPECT_EQ(last.readItems[0].name, "doc" + std::to_string(documents - 1));
    other.searchApi->closeSearchIndex(otherHandle);
    client.searchApi->closeSearchIndex(handle);
}

// Each client caches the file's checksums and pages, and refetches them only when the file's version moved
TEST_F(SearchOptimizationTest, twoClientsSeeEachOthersWrites) {
    std::string indexId = createIndex(search::IndexMode::WITH_CONTENT);
    Client other = connectAs("user_2");
    int64_t mine = client.searchApi->openSearchIndex(indexId);
    int64_t theirs = other.searchApi->openSearchIndex(indexId);

    for (int round = 0; round < 5; round++) {
        std::string myTerm = "mine" + std::to_string(round);
        std::string theirTerm = "theirs" + std::to_string(round);
        int64_t myDoc = client.searchApi->addDocument(mine, "m", myTerm);
        EXPECT_EQ(idsOf(other.searchApi->searchDocuments(theirs, myTerm, page(5))), std::vector<int64_t>{myDoc});
        int64_t theirDoc = other.searchApi->addDocument(theirs, "t", theirTerm);
        EXPECT_EQ(idsOf(client.searchApi->searchDocuments(mine, theirTerm, page(5))), std::vector<int64_t>{theirDoc});
        client.searchApi->updateDocument(mine, search::Document{.documentId = theirDoc, .name = "t", .content = "moved"});
        EXPECT_EQ(other.searchApi->searchDocuments(theirs, theirTerm, page(5)).totalAvailable, 0);
    }
    EXPECT_EQ(other.searchApi->listDocuments(theirs, page(100), true).totalAvailable, 10);
    other.searchApi->closeSearchIndex(theirs);
    client.searchApi->closeSearchIndex(mine);
}
