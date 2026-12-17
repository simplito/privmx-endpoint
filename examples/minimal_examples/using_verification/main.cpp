// Who a key belongs to, and what the library is allowed to remember about that between sessions. Every other example
// takes the Bridge's word for every key; this one does not. See README.md for which of the two paths to pick.

#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/Exception.hpp>
#include <privmx/endpoint/core/Types.hpp>
#include <privmx/endpoint/group/GroupApi.hpp>

#include "AppServerUserVerifier.hpp"
#include "FilePinStore.hpp"

using namespace privmx::endpoint;

int main() {
    // the values below should be replaced by the ones corresponding to your Bridge Server instance.
    auto platformUrl{"<YOUR_BRIDGE_URL_HERE>"};
    auto solutionId{"<YOUR_SOLUTION_ID_HERE>"};
    auto contextId{"<YOUR_CONTEXT_ID_HERE>"};

    auto userId{"<YOUR_USER_ID_HERE>"};
    auto userPubKey{"<YOUR_USER_PUB_KEY_HERE>"};
    auto userPrivKey{"<YOUR_USER_PRIV_KEY_HERE>"};

    auto groupId{"<A_GROUP_ID_THIS_USER_BELONGS_TO>"};

    // where this device keeps what it has verified; a real application puts it with that user's own data
    auto store{std::make_shared<FilePinStore>("./pin-store")};
    const bool firstRun{store->isEmpty()};

    // ----- 1. no service to ask: key continuity -----
    auto connection{core::Connection::connect(userPrivKey, solutionId, platformUrl)};

    // both calls belong here, after connect and before any module API: a GroupApi reads the store once, when it is
    // created, and a verifier set afterwards never sees what that GroupApi already read
    connection.setPinStore(store);
    connection.useKeyContinuity();

    // if this user's own identity key changed and the previous one is still at hand, renewIdentity belongs here too:
    // it carries the pins of the previous key over and re-wraps this user's own key material as each Group is read
    // connection.renewIdentity("<THE_PREVIOUS_IDENTITY_PRIV_KEY_HERE>");

    auto groupApi{group::GroupApi::create(connection)};

    // reading the Group is what puts the verifier to work and what fills the store
    auto read{groupApi.getGroup(groupId)};
    if (read.error.has_value()) {
        std::cout << "Group refused: " << read.error.value().name << " - " << read.error.value().message << std::endl;
    } else {
        std::cout << "Group " << read.groupId << " read, " << read.users.size() << " members" << std::endl;
    }
    std::cout << (firstRun ? "First contact: every key was taken on first use and pinned" :
                             "The pins of an earlier run were loaded: no key was taken on trust")
              << std::endl;

    // ----- 2. a key that changed -----
    // Only for a connection that keeps to key continuity, and only with a pair the application has checked itself.
    // The pair a failed decryption reports is the writer's word, so handing those details straight to this call would
    // let a member of the Context have their own key pinned as somebody else's.
    try {
        connection.acceptKeyChange(contextId, "<THE_USER_WHOSE_KEY_CHANGED>", "<THE_KEY_THEY_HAD>", "<THE_KEY_NOW>");
        std::cout << "Key change accepted" << std::endl;
    } catch (const core::Exception& e) {
        // with the placeholders above this is where the example lands: the Bridge does not list that pair
        std::cout << "Key change refused: " << e.getName() << " - " << e.getMessage() << std::endl;
    }
    connection.disconnect();

    // ----- 3. a service of the application's own -----
    // It also answers for the first key a user is seen with, which key continuity cannot: continuity takes that one
    // on trust. An application that has such a service should implement the interface instead of calling continuity.
    std::vector<core::UserWithPubKey> known{{.userId = userId, .pubKey = userPubKey}};
    auto verifier{std::make_shared<AppServerUserVerifier>(known)};

    auto verifiedConnection{core::Connection::connect(userPrivKey, solutionId, platformUrl)};
    verifiedConnection.setUserVerifier(verifier);
    auto verifiedGroupApi{group::GroupApi::create(verifiedConnection)};

    auto verifiedRead{verifiedGroupApi.getGroup(groupId)};
    std::cout << "The verifier was asked about " << verifier->answered() << " keys, and the Group came back "
              << (verifiedRead.error.has_value() ? "refused" : "readable") << std::endl;
    verifiedConnection.disconnect();

    return 0;
}
