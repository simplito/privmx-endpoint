/**
 * Timings of the search index under network latency, for comparing builds. Not a test: every case is DISABLED_ so the
 * e2e runner skips it. Run it by hand against a Bridge reached through a latency-adding proxy, e.g.
 *   test_e2e_SearchBenchmark --gtest_also_run_disabled_tests -b 127.0.0.1:3101 -i <dataset>/ServerData.ini
 * It uses only the SearchApi that existed before the optimizations, so it builds on both sides of the comparison.
 */
#include <gtest/gtest.h>
#include "BaseTest.hpp"
#include <Poco/Util/IniFileConfiguration.h>
#include <chrono>
#include <cmath>
#include <iostream>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/EventQueueImpl.hpp>
#include <privmx/endpoint/kvdb/KvdbApi.hpp>
#include <privmx/endpoint/lock/LockApi.hpp>
#include <privmx/endpoint/search/SearchApi.hpp>
#include <privmx/endpoint/store/StoreApi.hpp>
#include <random>

using namespace privmx::endpoint;

namespace {

struct Client {
    std::shared_ptr<core::Connection> connection;
    std::shared_ptr<store::StoreApi> storeApi;
    std::shared_ptr<kvdb::KvdbApi> kvdbApi;
    std::shared_ptr<lock::LockApi> lockApi;
    std::shared_ptr<search::SearchApi> searchApi;
};

double msSince(std::chrono::steady_clock::time_point start) {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
}

class Words {
public:
    Words() : _rng(7) {
        std::uniform_int_distribution<int> len(3, 9), letter(0, 25);
        for (int i = 0; i < 20000; i++) {
            std::string w;
            for (int k = len(_rng); k > 0; k--) {
                w += static_cast<char>('a' + letter(_rng));
            }
            _vocab.push_back(w);
        }
    }
    // Zipf-like: a few words common, most rare
    std::string document(int words) {
        std::string out;
        std::uniform_real_distribution<double> u(0.0, 1.0);
        for (int i = 0; i < words; i++) {
            size_t idx = static_cast<size_t>(std::pow(static_cast<double>(_vocab.size()), u(_rng))) - 1;
            out += _vocab[idx] + " ";
        }
        return out;
    }
    const std::string& word(size_t rank) const { return _vocab[rank]; }

private:
    std::mt19937 _rng;
    std::vector<std::string> _vocab;
};

core::PagingQuery firstPage() {
    return core::PagingQuery{.skip = 0, .limit = 20, .sortOrder = "desc"};
}

} // namespace

class SearchBenchmark : public privmx::test::BaseTest {
protected:
    SearchBenchmark() : BaseTest(privmx::test::BaseTestMode::online) {}

    // One connection per user in a process: the second client connects as user_2
    Client connect(const std::string& user = "user_1") {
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

TEST_F(SearchBenchmark, DISABLED_latency) {
    const int seedDocs = std::getenv("BENCH_SEED_DOCS") ? std::atoi(std::getenv("BENCH_SEED_DOCS")) : 2000;
    const int ops = std::getenv("BENCH_OPS") ? std::atoi(std::getenv("BENCH_OPS")) : 10;
    Words words;
    Client writer = connect();
    std::vector<core::UserWithPubKey> users{
        core::UserWithPubKey{
            .userId = reader->getString("Login.user_1_id"), .pubKey = reader->getString("Login.user_1_pubKey")
        },
        core::UserWithPubKey{
            .userId = reader->getString("Login.user_2_id"), .pubKey = reader->getString("Login.user_2_pubKey")
        }
    };
    std::string indexId = writer.searchApi->createSearchIndex(
        reader->getString("Context_1.contextId"), users, users, core::Buffer::from("p"), core::Buffer::from("p"),
        search::IndexMode::WITHOUT_CONTENT
    );
    auto report = [](const std::string& what, double ms) {
        std::cout << "BENCH " << what << " " << static_cast<int64_t>(ms) << " ms" << std::endl;
    };

    auto start = std::chrono::steady_clock::now();
    int64_t handle = writer.searchApi->openSearchIndex(indexId);
    report("open (new index)", msSince(start));

    start = std::chrono::steady_clock::now();
    for (int done = 0; done < seedDocs; done += 500) {
        writer.searchApi->beginTransaction(handle);
        for (int i = done; i < std::min(seedDocs, done + 500); i++) {
            writer.searchApi->addDocument(handle, "doc", words.document(150));
        }
        writer.searchApi->commit(handle);
    }
    report("seed " + std::to_string(seedDocs) + " docs in 500-doc transactions", msSince(start));

    start = std::chrono::steady_clock::now();
    for (int i = 0; i < ops; i++) {
        writer.searchApi->addDocument(handle, "doc", words.document(150));
    }
    report("addDocument, autocommit (avg)", msSince(start) / ops);

    start = std::chrono::steady_clock::now();
    writer.searchApi->beginTransaction(handle);
    for (int i = 0; i < 50; i++) {
        writer.searchApi->addDocument(handle, "doc", words.document(150));
    }
    writer.searchApi->commit(handle);
    report("50 documents in one transaction", msSince(start));

    start = std::chrono::steady_clock::now();
    for (int i = 0; i < ops; i++) {
        writer.searchApi->searchDocuments(handle, words.word(100 + i * 37), firstPage());
    }
    report("searchDocuments, warm cache (avg)", msSince(start) / ops);

    Client reader2 = connect("user_2");
    start = std::chrono::steady_clock::now();
    int64_t readerHandle = reader2.searchApi->openSearchIndex(indexId);
    report("open on a second client", msSince(start));
    start = std::chrono::steady_clock::now();
    reader2.searchApi->searchDocuments(readerHandle, words.word(500), firstPage());
    report("first search on the second client", msSince(start));
    start = std::chrono::steady_clock::now();
    reader2.searchApi->searchDocuments(readerHandle, words.word(5000), firstPage());
    report("second search on the second client", msSince(start));

    double afterChange = 0;
    for (int i = 0; i < ops; i++) {
        writer.searchApi->addDocument(handle, "doc", words.document(150));
        start = std::chrono::steady_clock::now();
        reader2.searchApi->searchDocuments(readerHandle, words.word(200 + i * 53), firstPage());
        afterChange += msSince(start);
    }
    report("search after the other client wrote (avg)", afterChange / ops);

    reader2.searchApi->closeSearchIndex(readerHandle);
    writer.searchApi->closeSearchIndex(handle);
    writer.searchApi->deleteSearchIndex(indexId);
}
