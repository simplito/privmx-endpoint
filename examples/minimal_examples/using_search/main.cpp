#include <iostream>
#include <optional>
#include <privmx/endpoint/core/Buffer.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/kvdb/KvdbApi.hpp>
#include <privmx/endpoint/lock/LockApi.hpp>
#include <privmx/endpoint/search/SearchApi.hpp>
#include <privmx/endpoint/store/StoreApi.hpp>
#include <vector>

using namespace privmx::endpoint;
int main() {
    // the values below should be replaced by the ones corresponding to your Brigde Server instance.
    auto platformUrl{"<YOUR_BRIDGE_URL_HERE>"};
    auto solutionId{"<YOUR_SOLUTION_ID_HERE>"};
    auto contextId{"<YOUR_CONTEXT_ID_HERE>"};

    auto userId{"<YOUR_USER_ID_HERE>"};
    auto userPubKey{"<YOUR_USER_PUB_KEY_HERE>"};
    auto userPrivKey{"<YOUR_USER_PRIV_KEY_HERE>"};

    core::PagingQuery defaultListQuery = {.skip = 0, .limit = 100, .sortOrder = "desc"};
    std::vector<core::UserWithPubKey> indexUsers;
    indexUsers.push_back({.userId = userId, .pubKey = userPubKey});

    // initialize Endpoint connection and the APIs a Search Index is built on:
    // its documents live in a Store, its metadata in a KVDB, and Locks serialize concurrent writes
    auto connection{core::Connection::connect(userPrivKey, solutionId, platformUrl)};
    auto storeApi{store::StoreApi::create(connection)};
    auto kvdbApi{kvdb::KvdbApi::create(connection)};
    auto lockApi{lock::LockApi::create(connection)};
    auto searchApi{search::SearchApi::create(connection, storeApi, kvdbApi, lockApi)};

    // WITH_CONTENT keeps the indexed text in the Index, so searching returns it back
    auto indexId{searchApi.createSearchIndex(
        contextId, indexUsers, indexUsers, core::Buffer::from("some index's public meta-data"),
        core::Buffer::from("some index's private meta-data"), search::IndexMode::WITH_CONTENT
    )};

    // every read and write goes through a handle to an opened Index
    auto indexHandle{searchApi.openSearchIndex(indexId)};

    searchApi.addDocument(indexHandle, "first note", "PrivMX Endpoint keeps the Search Index encrypted");
    searchApi.addDocument(indexHandle, "second note", "Documents are stored in a single Store file");

    // find the documents matching the query
    auto found{searchApi.searchDocuments(indexHandle, "encrypted", defaultListQuery)};
    std::cout << "Documents matching the query: " << std::endl;
    for (auto document : found.readItems) {
        std::cout << "documentId: " << document.documentId << " / name: " << document.name
                  << " / content: " << document.content << std::endl;
    }

    // list all the documents of the Index
    auto documents{searchApi.listDocuments(indexHandle, defaultListQuery)};
    std::cout << "All documents in the Index: " << documents.totalAvailable << std::endl;

    searchApi.closeSearchIndex(indexHandle);
    return 0;
}
