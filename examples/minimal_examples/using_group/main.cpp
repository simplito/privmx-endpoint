#include <iostream>
#include <optional>
#include <privmx/endpoint/core/Buffer.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/Exception.hpp>
#include <privmx/endpoint/group/GroupApi.hpp>
#include <vector>

using namespace privmx::endpoint;
int main() {
    // the values below should be replaced by the ones corresponding to your Brigde Server instance.
    auto platformUrl{"<YOUR_BRIDGE_URL_HERE>"};
    auto solutionId{"<YOUR_SOLUTION_ID_HERE>"};
    auto contextId{"<YOUR_CONTEXT_ID_HERE>"};

    auto user1Id{"<FIRST_USER_ID_HERE>"};
    auto user1PubKey{"<FIRST_USER_PUB_KEY_HERE>"};
    auto user1PrivKey{"<FIRST_USER_PRIV_KEY_HERE>"};

    auto user2Id{"<SECOND_USER_ID_HERE>"};
    auto user2PubKey{"<SECOND_USER_PUB_KEY_HERE>"};
    auto user2PrivKey{"<SECOND_USER_PRIV_KEY_HERE>"};

    std::vector<core::UserWithPubKey> groupMembers;
    groupMembers.push_back({.userId = user1Id, .pubKey = user1PubKey});

    // an envelope opens only at the location it was sealed for, so both sides have to spell it the same way
    group::Path noteLocation{
        {.isId = false, .value = core::Buffer::from("note")},
        {.isId = true, .value = group::GroupApi::idFromString("note-1")}
    };

    // initialize the first user's connection and Groups API
    auto connection1{core::Connection::connect(user1PrivKey, solutionId, platformUrl)};
    auto groupApi1{group::GroupApi::create(connection1)};

    // create a Group whose only member is the first user
    auto groupId{groupApi1.createGroup(
        contextId, groupMembers, groupMembers, core::Buffer::from("some group's public meta-data"),
        core::Buffer::from("some group's private meta-data")
    )};

    // seal a note for the Group - the content is encrypted to the Group's current key
    auto envelope{groupApi1.encrypt(groupId, noteLocation, core::Buffer::from("a note only the Group can read"))};
    std::cout << "Sealed envelope size: " << envelope.size() << std::endl;

    // the header is readable without any key, but nothing in it is authenticated
    auto header{group::GroupApi::peekEnvelope(envelope)};
    std::cout << "Envelope of group " << header.groupId << " / epoch " << header.keyVersion << std::endl;

    group::DecryptOptions writtenByUser1{.expectedAuthor = user1Id, .anyAuthor = false, .currentEpochOnly = false};

    // the second user is not in the Group yet, so there is no key for them to open the envelope with
    auto connection2{core::Connection::connect(user2PrivKey, solutionId, platformUrl)};
    auto groupApi2{group::GroupApi::create(connection2)};
    try {
        groupApi2.decrypt(groupId, noteLocation, envelope, writtenByUser1);
        std::cout << "UNEXPECTED: a non-member opened the envelope" << std::endl;
    } catch (const core::Exception& e) {
        std::cout << "Before joining the Group: " << e.getName() << " - " << e.getMessage() << std::endl;
    }
    connection2.disconnect();

    // seat the second user in the Group; this does not advance the key epoch,
    // so the note sealed above stays sealed to the very same key they now hold
    groupApi1.addGroupMembers(
        groupId, {group::GroupMemberToAdd{.user = {.userId = user2Id, .pubKey = user2PubKey}, .role = "user"}}
    );

    // the same envelope, the same location, the same second user - this time from a connection
    // established after they were seated
    auto connection3{core::Connection::connect(user2PrivKey, solutionId, platformUrl)};
    auto groupApi3{group::GroupApi::create(connection3)};
    auto opened{groupApi3.decrypt(groupId, noteLocation, envelope, writtenByUser1)};
    std::cout << "After joining the Group: " << opened.data.stdString() << std::endl;
    std::cout << "Author: " << opened.author.userId << " / role: " << opened.author.role << std::endl;
    return 0;
}
