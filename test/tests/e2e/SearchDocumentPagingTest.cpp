#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <gtest/gtest.h>
#include "BaseGroupTest.hpp"
#include <Poco/Util/IniFileConfiguration.h>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/EventQueueImpl.hpp>
#include <privmx/endpoint/core/Exception.hpp>
#include <privmx/endpoint/core/Types.hpp>
#include <privmx/endpoint/group/GroupApi.hpp>
#include <privmx/endpoint/kvdb/KvdbApi.hpp>
#include <privmx/endpoint/lock/LockApi.hpp>
#include <privmx/endpoint/search/SearchApi.hpp>
#include <privmx/endpoint/search/SearchException.hpp>
#include <privmx/endpoint/store/StoreApi.hpp>

using namespace privmx::endpoint;

/**
 * What a PagingQuery does to listDocuments and searchDocuments. The second half of the "zwykli użytkownicy nie
 * piszą do indeksu, a sortOrder jest ignorowany" report, which found every field but skip and limit dropped.
 *
 * Documents sort by documentId, the rowid they were inserted under, and that is the only order there is: an
 * Index has no other sortable column, and fts5 relevance cannot be asked for through a PagingQuery. So both
 * calls answer sortOrder, take sortBy only as "documentId", and read lastId as an exclusive cursor in
 * sortOrder's own direction.
 *
 * The cursor cases are what carry the detail worth pinning: with a lastId the page ignores skip, totalAvailable
 * counts what is left behind the cursor rather than what the Index holds, and a cursor naming a document that
 * has since been deleted still yields the right page instead of failing.
 *
 * One session: nothing here turns on who is writing. Documents are seeded in a known order and read back
 * through one handle.
 */
class SearchDocumentPagingTest : public privmx::test::BaseGroupTest {
protected:
    void setUpModuleApis() override {
        storeApi = std::make_shared<store::StoreApi>(store::StoreApi::create(*connection, *groupApi));
        kvdbApi = std::make_shared<kvdb::KvdbApi>(kvdb::KvdbApi::create(*connection, *groupApi));
        lockApi = std::make_shared<lock::LockApi>(lock::LockApi::create(*connection));
        searchApi = std::make_shared<search::SearchApi>(
            search::SearchApi::create(*connection, *storeApi, *kvdbApi, *lockApi)
        );
    }

    void tearDownModuleApis() override {
        if (searchApi && handle != -1) {
            try {
                searchApi->closeSearchIndex(handle);
            } catch (...) {}
            handle = -1;
        }
        searchApi.reset();
        lockApi.reset();
        kvdbApi.reset();
        storeApi.reset();
    }

    // An Index holding the given name/content pairs, opened and left open. Returns their IDs in the order
    // they went in.
    std::vector<int64_t> openIndexWithDocuments(
        const std::string& tag,
        const std::vector<std::pair<std::string, std::string>>& documents,
        const search::IndexMode mode = search::IndexMode::WITH_CONTENT
    ) {
        std::string indexId = searchApi->createSearchIndex(
            contextId(), std::vector<core::UserWithPubKey>{user(1)}, std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from(tag + "_pub"), core::Buffer::from(tag + "_priv"), mode
        );
        handle = searchApi->openSearchIndex(indexId);
        std::vector<int64_t> ids;
        for (const auto& document : documents) {
            ids.push_back(searchApi->addDocument(handle, document.first, document.second));
        }
        return ids;
    }

    // An Index of `count` documents named d1..dN, every one of them carrying SHARED_TERM so one search sees
    // them all.
    std::vector<int64_t> openIndexWith(const std::string& tag, int count) {
        std::vector<std::pair<std::string, std::string>> documents;
        for (int i = 1; i <= count; ++i) {
            const std::string name = "d" + std::to_string(i);
            documents.push_back({name, std::string(SHARED_TERM) + " " + name});
        }
        return openIndexWithDocuments(tag, documents);
    }

    std::vector<int64_t> idsOf(const core::PagingList<search::Document>& list) {
        std::vector<int64_t> ids;
        for (const auto& document : list.readItems) {
            ids.push_back(document.documentId);
        }
        return ids;
    }

    std::vector<int64_t> reversed(std::vector<int64_t> ids) {
        std::reverse(ids.begin(), ids.end());
        return ids;
    }

    core::PagingList<search::Document> list(const core::PagingQuery& pagingQuery) {
        return searchApi->listDocuments(handle, pagingQuery, true);
    }

    core::PagingList<search::Document> find(const core::PagingQuery& pagingQuery) {
        return searchApi->searchDocuments(handle, SHARED_TERM, pagingQuery);
    }

    // Empty when the call went through, so a test can tell "accepted" from "refused for the wrong reason".
    std::optional<core::Exception> tryCall(const std::function<void()>& fn) {
        try {
            fn();
            return std::nullopt;
        } catch (const core::Exception& e) {
            return e;
        }
    }

    static std::string describe(const std::optional<core::Exception>& error) {
        return error.has_value() ? error->getFull() : "no error";
    }

    static constexpr const char* SHARED_TERM = "shared";

    std::shared_ptr<store::StoreApi> storeApi;
    std::shared_ptr<kvdb::KvdbApi> kvdbApi;
    std::shared_ptr<lock::LockApi> lockApi;
    std::shared_ptr<search::SearchApi> searchApi;
    int64_t handle = -1;
};

TEST_F(SearchDocumentPagingTest, list_documents_orders_by_sort_order) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWith("list_order", 3); });

    EXPECT_EQ(idsOf(list({.skip = 0, .limit = 10, .sortOrder = "asc"})), ids);
    EXPECT_EQ(idsOf(list({.skip = 0, .limit = 10, .sortOrder = "desc"})), reversed(ids));
}

TEST_F(SearchDocumentPagingTest, search_documents_orders_by_sort_order) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWith("search_order", 3); });

    EXPECT_EQ(idsOf(find({.skip = 0, .limit = 10, .sortOrder = "asc"})), ids);
    EXPECT_EQ(idsOf(find({.skip = 0, .limit = 10, .sortOrder = "desc"})), reversed(ids));
}

// skip and limit are read in the order sortOrder sets, not against a fixed one, so paging backwards walks the
// Index from the far end.
TEST_F(SearchDocumentPagingTest, skip_and_limit_page_within_the_chosen_order) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWith("paging", 5); });

    auto ascending = list({.skip = 1, .limit = 2, .sortOrder = "asc"});
    EXPECT_EQ(idsOf(ascending), (std::vector<int64_t>{ids[1], ids[2]}));
    EXPECT_EQ(ascending.totalAvailable, 5);

    auto descending = list({.skip = 1, .limit = 2, .sortOrder = "desc"});
    EXPECT_EQ(idsOf(descending), (std::vector<int64_t>{ids[3], ids[2]}));
    EXPECT_EQ(descending.totalAvailable, 5);
}

// The cursor is exclusive: the document lastId names is the one before the page, not its first entry.
TEST_F(SearchDocumentPagingTest, last_id_starts_the_page_after_the_document_it_names) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWith("cursor", 5); });

    auto page = list({.skip = 0, .limit = 2, .sortOrder = "asc", .lastId = std::to_string(ids[1])});
    EXPECT_EQ(idsOf(page), (std::vector<int64_t>{ids[2], ids[3]}));

    auto backwards = list({.skip = 0, .limit = 2, .sortOrder = "desc", .lastId = std::to_string(ids[3])});
    EXPECT_EQ(idsOf(backwards), (std::vector<int64_t>{ids[2], ids[1]}));
}

TEST_F(SearchDocumentPagingTest, search_documents_takes_the_same_cursor) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWith("search_cursor", 5); });

    auto page = find({.skip = 0, .limit = 2, .sortOrder = "asc", .lastId = std::to_string(ids[1])});
    EXPECT_EQ(idsOf(page), (std::vector<int64_t>{ids[2], ids[3]}));
    EXPECT_EQ(page.totalAvailable, 3);
}

// The two compose: the cursor picks where the documents start and skip drops that many of them. Neither is
// dropped in favour of the other, so a caller using both gets what both of them say.
TEST_F(SearchDocumentPagingTest, skip_applies_on_top_of_the_cursor) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWith("cursor_skip", 5); });

    auto withoutSkip = list({.skip = 0, .limit = 2, .sortOrder = "asc", .lastId = std::to_string(ids[1])});
    EXPECT_EQ(idsOf(withoutSkip), (std::vector<int64_t>{ids[2], ids[3]}));

    auto withSkip = list({.skip = 2, .limit = 2, .sortOrder = "asc", .lastId = std::to_string(ids[1])});
    EXPECT_EQ(idsOf(withSkip), (std::vector<int64_t>{ids[4]}));
}

// totalAvailable answers "how much is left to page through", which is what a cursored caller can act on.
TEST_F(SearchDocumentPagingTest, total_available_counts_what_is_left_behind_the_cursor) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWith("cursor_total", 5); });

    EXPECT_EQ(list({.skip = 0, .limit = 10, .sortOrder = "asc"}).totalAvailable, 5);
    EXPECT_EQ(list({.skip = 0, .limit = 10, .sortOrder = "asc", .lastId = std::to_string(ids[1])}).totalAvailable, 3);
    EXPECT_EQ(list({.skip = 0, .limit = 10, .sortOrder = "desc", .lastId = std::to_string(ids[1])}).totalAvailable, 1);
}

// An Index changes under a caller who is paging through it, so a cursor outliving its document has to keep
// working rather than strand them.
TEST_F(SearchDocumentPagingTest, a_cursor_on_a_deleted_document_still_gives_the_right_page) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWith("cursor_deleted", 5); });
    ASSERT_NO_THROW({ searchApi->deleteDocument(handle, ids[1]); });

    core::PagingList<search::Document> page;
    auto error = tryCall([&] {
        page = list({.skip = 0, .limit = 10, .sortOrder = "asc", .lastId = std::to_string(ids[1])});
    });
    ASSERT_FALSE(error.has_value()) << "a stale cursor was refused: " << describe(error);
    EXPECT_EQ(idsOf(page), (std::vector<int64_t>{ids[2], ids[3], ids[4]}));
}

// Walking the whole Index by cursor reaches every document exactly once and then stops.
TEST_F(SearchDocumentPagingTest, paging_by_cursor_walks_the_whole_index) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWith("cursor_walk", 5); });

    std::vector<int64_t> seen;
    std::optional<std::string> cursor;
    for (int page = 0; page < 10 && seen.size() < ids.size(); ++page) {
        auto batch = list({.skip = 0, .limit = 2, .sortOrder = "asc", .lastId = cursor});
        if (batch.readItems.empty()) {
            break;
        }
        for (const auto& document : batch.readItems) {
            seen.push_back(document.documentId);
        }
        cursor = std::to_string(seen.back());
    }
    EXPECT_EQ(seen, ids);
    EXPECT_TRUE(list({.skip = 0, .limit = 2, .sortOrder = "asc", .lastId = std::to_string(ids.back())})
                    .readItems.empty());
}

// A lastId that is not a document ID is an error rather than a page taken from a prefix of it, and it is one
// error: every way of malforming it has to reach the caller as the same type, empty included.
TEST_F(SearchDocumentPagingTest, a_last_id_that_is_not_a_document_id_is_refused) {
    ASSERT_NO_THROW({ openIndexWith("cursor_invalid", 3); });
    const unsigned int invalidParams = core::InvalidParamsException().getCode();

    for (const char* lastId : {"not-a-number", "12abc", "", " 3", "-1", "99999999999999999999"}) {
        auto error = tryCall([&] { list({.skip = 0, .limit = 10, .sortOrder = "asc", .lastId = lastId}); });
        ASSERT_TRUE(error.has_value()) << "lastId '" << lastId << "' was accepted";
        EXPECT_EQ(error->getCode(), invalidParams) << "lastId '" << lastId << "' reported: " << describe(error);
    }
}

// The same rule on the search side, which validates its own paging query.
TEST_F(SearchDocumentPagingTest, search_refuses_a_last_id_that_is_not_a_document_id) {
    ASSERT_NO_THROW({ openIndexWith("search_cursor_invalid", 3); });
    const unsigned int invalidParams = core::InvalidParamsException().getCode();

    auto error = tryCall([&] { find({.skip = 0, .limit = 10, .sortOrder = "asc", .lastId = "12abc"}); });
    ASSERT_TRUE(error.has_value()) << "searchDocuments accepted a malformed lastId";
    EXPECT_EQ(error->getCode(), invalidParams) << describe(error);
}

// sortBy may name the one field documents have, and nothing else; both are the caller's to tell apart.
TEST_F(SearchDocumentPagingTest, sort_by_accepts_document_id_and_refuses_anything_else) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWith("sort_by", 3); });

    core::PagingList<search::Document> byDocumentId;
    auto accepted = tryCall([&] {
        byDocumentId = list({.skip = 0, .limit = 10, .sortOrder = "desc", .sortBy = "documentId"});
    });
    EXPECT_FALSE(accepted.has_value()) << "sortBy 'documentId' was refused: " << describe(accepted);
    EXPECT_EQ(idsOf(byDocumentId), reversed(ids));

    auto refused = tryCall([&] { list({.skip = 0, .limit = 10, .sortOrder = "asc", .sortBy = "name"}); });
    EXPECT_TRUE(refused.has_value()) << "sortBy 'name' was accepted, but nothing sorts by it";
}

// -- Ordering a search by how well a document matches --

// Three documents whose BM25 scores come out in a known order, seeded in a different one so that getting
// document order back instead fails the test. BM25 rewards a repeated term and a short document.
std::vector<std::pair<std::string, std::string>> relevanceDocuments() {
    std::string filler;
    for (int i = 0; i < 60; ++i) {
        filler += " padding" + std::to_string(i);
    }
    return {
        {"faint", "needle" + filler},
        {"strong", "needle needle needle"},
        {"middling", "needle beta gamma"},
    };
}

TEST_F(SearchDocumentPagingTest, search_orders_by_relevance_when_asked_to) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWithDocuments("relevance", relevanceDocuments()); });
    const int64_t faint = ids[0], strong = ids[1], middling = ids[2];

    core::PagingList<search::Document> best;
    auto error = tryCall([&] {
        best = searchApi->searchDocuments(
            handle, "needle", {.skip = 0, .limit = 10, .sortOrder = "desc", .sortBy = "relevance"}
        );
    });
    ASSERT_FALSE(error.has_value()) << "sortBy 'relevance' was refused: " << describe(error);
    EXPECT_EQ(idsOf(best), (std::vector<int64_t>{strong, middling, faint}));

    auto worst = searchApi->searchDocuments(
        handle, "needle", {.skip = 0, .limit = 10, .sortOrder = "asc", .sortBy = "relevance"}
    );
    EXPECT_EQ(idsOf(worst), (std::vector<int64_t>{faint, middling, strong}));

    // And it is a different order from the default, which is what asking for it buys.
    auto byId = searchApi->searchDocuments(handle, "needle", {.skip = 0, .limit = 10, .sortOrder = "asc"});
    EXPECT_EQ(idsOf(byId), (std::vector<int64_t>{faint, strong, middling}));
}

// An Index that keeps no content still indexes it, so relevance is available there too - the mode changes what
// a match hands back, not how well it matched.
TEST_F(SearchDocumentPagingTest, relevance_order_works_without_stored_content) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({
        ids = openIndexWithDocuments("relevance_contentless", relevanceDocuments(),
                                     search::IndexMode::WITHOUT_CONTENT);
    });

    core::PagingList<search::Document> best;
    auto error = tryCall([&] {
        best = searchApi->searchDocuments(
            handle, "needle", {.skip = 0, .limit = 10, .sortOrder = "desc", .sortBy = "relevance"}
        );
    });
    ASSERT_FALSE(error.has_value()) << "relevance failed on a contentless Index: " << describe(error);
    EXPECT_EQ(idsOf(best), (std::vector<int64_t>{ids[1], ids[2], ids[0]}));
    EXPECT_TRUE(best.readItems[0].content.empty()) << "a contentless Index returned content";
}

TEST_F(SearchDocumentPagingTest, relevance_order_pages_with_skip_and_limit) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWithDocuments("relevance_paging", relevanceDocuments()); });

    auto second = searchApi->searchDocuments(
        handle, "needle", {.skip = 1, .limit = 1, .sortOrder = "desc", .sortBy = "relevance"}
    );
    EXPECT_EQ(idsOf(second), (std::vector<int64_t>{ids[2]}));
    EXPECT_EQ(second.totalAvailable, 3);
}

// A cursor is a document ID and says nothing about where a document lands in relevance order, so the two
// together are refused rather than quietly dropping matches.
TEST_F(SearchDocumentPagingTest, relevance_order_refuses_a_cursor) {
    std::vector<int64_t> ids;
    ASSERT_NO_THROW({ ids = openIndexWithDocuments("relevance_cursor", relevanceDocuments()); });

    auto error = tryCall([&] {
        searchApi->searchDocuments(
            handle, "needle",
            {.skip = 0, .limit = 10, .sortOrder = "desc", .lastId = std::to_string(ids[0]), .sortBy = "relevance"}
        );
    });
    ASSERT_TRUE(error.has_value()) << "a cursor was accepted alongside relevance order";
    EXPECT_EQ(error->getCode(), search::LastIdWithRelevanceException().getCode()) << describe(error);
}

// Relevance belongs to a MATCH, so a plain listing has none to sort by and says so instead of ignoring it.
TEST_F(SearchDocumentPagingTest, list_documents_refuses_relevance) {
    ASSERT_NO_THROW({ openIndexWith("relevance_on_list", 3); });

    auto error = tryCall([&] { list({.skip = 0, .limit = 10, .sortOrder = "desc", .sortBy = "relevance"}); });
    ASSERT_TRUE(error.has_value()) << "listDocuments accepted a relevance order it cannot produce";
    EXPECT_EQ(error->getCode(), core::InvalidParamsException().getCode()) << describe(error);
}
