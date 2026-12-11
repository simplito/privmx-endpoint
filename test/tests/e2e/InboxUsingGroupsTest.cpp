#include <gtest/gtest.h>
#include "BaseGroupTest.hpp"
#include <privmx/endpoint/core/Exception.hpp>
#include <Poco/Util/IniFileConfiguration.h>
#include <privmx/endpoint/core/EventQueueImpl.hpp>
#include <privmx/utils/Utils.hpp>
#include <privmx/endpoint/core/VarSerializer.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/ConnectionImpl.hpp>
#include <privmx/endpoint/inbox/InboxApi.hpp>
#include <privmx/endpoint/inbox/ServerApi.hpp>
#include <privmx/endpoint/inbox/VarSerializer.hpp>
#include <privmx/endpoint/store/StoreApi.hpp>
#include <privmx/endpoint/thread/ThreadApi.hpp>
#include <privmx/endpoint/group/GroupApi.hpp>
#include <privmx/endpoint/group/VarSerializer.hpp>
#include <privmx/endpoint/core/ConvertedExceptions.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
using namespace privmx::endpoint;

class InboxUsingGroupsTest : public privmx::test::BaseGroupTest {
protected:
    std::vector<privmx::test::DatasetChunk> datasetChunks() const override { return {privmx::test::DatasetChunk::GROUPS, privmx::test::DatasetChunk::CONTEXT_2}; }
    // An Inbox grants and re-keys its inner Thread and Store along with itself, so the ThreadApi and StoreApi
    // handed to InboxApi::create must carry the same GroupApi or the inner containers stay unreadable.
    void setUpModuleApis() override {
        threadApi = std::make_shared<thread::ThreadApi>(thread::ThreadApi::create(*connection, *groupApi));
        storeApi = std::make_shared<store::StoreApi>(store::StoreApi::create(*connection, *groupApi));
        inboxApi = std::make_shared<inbox::InboxApi>(
            inbox::InboxApi::create(*connection, *threadApi, *storeApi, *groupApi)
        );
    }
    void tearDownModuleApis() override {
        inboxApi.reset();
        storeApi.reset();
        threadApi.reset();
    }
    std::string createInboxWithGroup(
        const std::string& contextId,
        const std::string& userId,
        const std::string& userPubKey,
        const group::Group& group
    ) {
        return inboxApi->createInbox(
            contextId,
            std::vector<core::UserWithPubKey>{{.userId = userId, .pubKey = userPubKey}},
            std::vector<core::UserWithPubKey>{{.userId = userId, .pubKey = userPubKey}},
            core::Buffer::from("group_inbox_public"),
            core::Buffer::from("group_inbox_private"),
            std::nullopt,
            core::ContainerPolicyWithoutItem(),
            std::vector<core::GroupGrantWithKey>{{
                .groupId = group.groupId,
                .role = "user",
                .groupPubKey = group.groupPubKey
            }}
        );
    }
    // An Inbox whose direct members are `users` (as both users and managers) and whose grantee groups are
    // `groups`. Leaving `groupEpoch` at 0 makes the endpoint resolve each group's current epoch from the Bridge.
    std::string createInboxWithGroups(
        const std::string& contextId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<group::Group>& groups,
        const std::string& role = "user"
    ) {
        std::vector<core::GroupGrantWithKey> grants;
        grants.reserve(groups.size());
        for (const auto& group : groups) {
            grants.push_back(
                core::GroupGrantWithKey{.groupId = group.groupId, .role = role, .groupPubKey = group.groupPubKey}
            );
        }
        return inboxApi->createInbox(
            contextId,
            users,
            users,
            core::Buffer::from("group_inbox_public"),
            core::Buffer::from("group_inbox_private"),
            std::nullopt,
            core::ContainerPolicyWithoutItem(),
            grants
        );
    }
    std::string createInboxWithGroupPolicyReadAll(
        const std::string& contextId,
        const std::string& userId,
        const std::string& userPubKey,
        const group::Group& group
    ) {
        core::ContainerPolicyWithoutItem policy;
        policy.get = "all";
        return inboxApi->createInbox(
            contextId,
            std::vector<core::UserWithPubKey>{{.userId = userId, .pubKey = userPubKey}},
            std::vector<core::UserWithPubKey>{{.userId = userId, .pubKey = userPubKey}},
            core::Buffer::from("group_inbox_public"),
            core::Buffer::from("group_inbox_private"),
            std::nullopt,
            policy,
            std::vector<core::GroupGrantWithKey>{{
                .groupId = group.groupId,
                .role = "user",
                .groupPubKey = group.groupPubKey
            }}
        );
    }
    // Submits one entry. The payload is sealed to the Inbox's public key, so any connection can do this.
    void submitEntry(const std::string& inboxId, const std::string& data) {
        int64_t handle = inboxApi->prepareEntry(inboxId, core::Buffer::from(data));
        inboxApi->sendEntry(handle);
    }
    // The id of the single entry in an Inbox, read through a member's connection.
    std::string onlyEntryId(const std::string& inboxId) {
        auto list = inboxApi->listEntries(inboxId, core::PagingQuery{.skip = 0, .limit = 10, .sortOrder = "desc"});
        if (list.readItems.size() != 1) {
            return std::string();
        }
        return list.readItems[0].entryId;
    }

    std::shared_ptr<inbox::InboxApi> inboxApi;
    std::shared_ptr<store::StoreApi> storeApi;
    std::shared_ptr<thread::ThreadApi> threadApi;
};

TEST_F(InboxUsingGroupsTest, createInbox_with_group_grants) {
    group::Group group_1, group_2;
    ASSERT_NO_THROW({ group_1 = groupApi->getGroup(reader->getString("Group_1.groupId")); });
    ASSERT_NO_THROW({ group_2 = groupApi->getGroup(reader->getString("Group_2.groupId")); });
    ASSERT_EQ(errCode(group_1), 0);
    ASSERT_EQ(errCode(group_2), 0);
    ASSERT_FALSE(group_1.groupPubKey.empty());

    // no grants
    std::string inboxId;
    inbox::Inbox i;
    EXPECT_NO_THROW({
        inboxId = createInboxWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{}
        );
    });
    ASSERT_FALSE(inboxId.empty());
    EXPECT_NO_THROW({ i = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(i), 0);
    EXPECT_EQ(i.groups.size(), 0);

    // one grant
    EXPECT_NO_THROW({
        inboxId = createInboxWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{group_1}
        );
    });
    ASSERT_FALSE(inboxId.empty());
    EXPECT_NO_THROW({ i = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(i), 0);
    ASSERT_EQ(i.groups.size(), 1);
    EXPECT_EQ(i.groups[0].groupId, group_1.groupId);
    EXPECT_EQ(i.groups[0].role, "user");

    // two grants, each carrying its own role
    EXPECT_NO_THROW({
        inboxId = inboxApi->createInbox(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("two_groups_public"),
            core::Buffer::from("two_groups_private"),
            std::nullopt,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{
                core::GroupGrantWithKey{
                    .groupId = group_1.groupId, .role = "user", .groupPubKey = group_1.groupPubKey
                },
                core::GroupGrantWithKey{
                    .groupId = group_2.groupId, .role = "manager", .groupPubKey = group_2.groupPubKey
                }
            }
        );
    });
    ASSERT_FALSE(inboxId.empty());
    EXPECT_NO_THROW({ i = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(i), 0);
    EXPECT_EQ(i.groups.size(), 2);
    bool found1 = false, found2 = false;
    for (const auto& g : i.groups) {
        if (g.groupId == group_1.groupId && g.role == "user") found1 = true;
        if (g.groupId == group_2.groupId && g.role == "manager") found2 = true;
    }
    EXPECT_TRUE(found1);
    EXPECT_TRUE(found2);

    // a grant whose public key is not a key
    EXPECT_THROW({
        inboxApi->createInbox(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            std::nullopt,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{core::GroupGrantWithKey{
                .groupId = reader->getString("Group_1.groupId"),
                .role = "user",
                .groupPubKey = "not_a_valid_base58der_pubkey"
            }}
        );
    }, core::Exception);
}

TEST_F(InboxUsingGroupsTest, updateInbox_add_and_promote_group) {
    group::Group group_1;
    ASSERT_NO_THROW({ group_1 = groupApi->getGroup(reader->getString("Group_1.groupId")); });
    ASSERT_EQ(errCode(group_1), 0);

    // an inbox that starts with no grantee group
    std::string inboxId;
    EXPECT_NO_THROW({
        inboxId = createInboxWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{}
        );
    });
    ASSERT_FALSE(inboxId.empty());
    inbox::Inbox i;
    EXPECT_NO_THROW({ i = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(i.groups.size(), 0);

    // add one
    EXPECT_NO_THROW({
        inboxApi->updateInbox(
            inboxId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("after_group"),
            core::Buffer::from("after_group_private"),
            std::nullopt,
            1,
            false,
            false,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{core::GroupGrantWithKey{
                .groupId = group_1.groupId, .role = "user", .groupPubKey = group_1.groupPubKey
            }}
        );
    });
    inbox::Inbox updated;
    EXPECT_NO_THROW({ updated = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(updated), 0);
    EXPECT_EQ(updated.publicMeta.stdString(), "after_group");
    ASSERT_EQ(updated.groups.size(), 1);
    EXPECT_EQ(updated.groups[0].groupId, group_1.groupId);
    EXPECT_EQ(updated.groups[0].role, "user");

    // promote it from "user" to "manager"
    EXPECT_NO_THROW({
        inboxApi->updateInbox(
            inboxId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("role_change"),
            core::Buffer::from("role_change_private"),
            std::nullopt,
            updated.version,
            false,
            false,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{core::GroupGrantWithKey{
                .groupId = group_1.groupId, .role = "manager", .groupPubKey = group_1.groupPubKey
            }}
        );
    });
    EXPECT_NO_THROW({ updated = inboxApi->getInbox(inboxId); });
    ASSERT_EQ(updated.groups.size(), 1);
    EXPECT_EQ(updated.groups[0].groupId, group_1.groupId);
    EXPECT_EQ(updated.groups[0].role, "manager");
}

TEST_F(InboxUsingGroupsTest, updateInbox_remove_group) {
    group::Group group_2;
    ASSERT_NO_THROW({ group_2 = groupApi->getGroup(reader->getString("Group_2.groupId")); });
    ASSERT_EQ(errCode(group_2), 0);

    // policy.get="all" so user_2 can always call getInbox without throwing; after group removal it
    // receives a set `error` and empty privateMeta because it no longer holds the decryption key.
    core::ContainerPolicyWithoutItem policy;
    policy.get = "all";

    std::string inboxId;
    EXPECT_NO_THROW({
        inboxId = inboxApi->createInbox(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("with_group"),
            core::Buffer::from("with_group_private"),
            std::nullopt,
            policy,
            std::vector<core::GroupGrantWithKey>{core::GroupGrantWithKey{
                .groupId = group_2.groupId, .role = "user", .groupPubKey = group_2.groupPubKey
            }}
        );
    });
    ASSERT_FALSE(inboxId.empty());

    disconnect();
    connectAs(2);
    inbox::Inbox beforeRemoval;
    EXPECT_NO_THROW({ beforeRemoval = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(beforeRemoval), 0);
    EXPECT_FALSE(beforeRemoval.privateMeta.stdString().empty());

    disconnect();
    connectAs(1);
    EXPECT_NO_THROW({
        inboxApi->updateInbox(
            inboxId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("no_group_now"),
            core::Buffer::from("no_group_private"),
            std::nullopt,
            1,
            false,
            false,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{}
        );
    });

    inbox::Inbox updated;
    EXPECT_NO_THROW({ updated = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(updated), 0);
    EXPECT_EQ(updated.groups.size(), 0);

    disconnect();
    connectAs(2);
    inbox::Inbox afterRemoval;
    EXPECT_NO_THROW({ afterRemoval = inboxApi->getInbox(inboxId); });
    EXPECT_NE(errCode(afterRemoval), 0);
    EXPECT_TRUE(afterRemoval.privateMeta.stdString().empty());
}

TEST_F(InboxUsingGroupsTest, listInboxes_includes_groups_field) {
    group::Group group_1;
    ASSERT_NO_THROW({ group_1 = groupApi->getGroup(reader->getString("Group_1.groupId")); });
    ASSERT_EQ(errCode(group_1), 0);

    std::string inboxId;
    ASSERT_NO_THROW({
        inboxId = createInboxWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{group_1}
        );
    });
    ASSERT_FALSE(inboxId.empty());

    core::PagingList<inbox::Inbox> list;
    EXPECT_NO_THROW({
        list = inboxApi->listInboxes(
            reader->getString("Context_1.contextId"),
            core::PagingQuery{.skip = 0, .limit = 100, .sortOrder = "desc"}
        );
    });
    bool found = false;
    for (const auto& i : list.readItems) {
        if (i.inboxId == inboxId) {
            EXPECT_EQ(errCode(i), 0);
            EXPECT_EQ(i.groups.size(), 1);
            if (i.groups.size() == 1) {
                EXPECT_EQ(i.groups[0].groupId, group_1.groupId);
                EXPECT_EQ(i.groups[0].role, "user");
            }
            found = true;
            break;
        }
    }
    EXPECT_TRUE(found);
}

TEST_F(InboxUsingGroupsTest, readEntry_via_group_grant) {
    // user_1 creates an Inbox granted to Group_2; user_2 is a Group_2 member. Entries live in the Inbox's
    // inner Thread, which createInbox grants to the same group - so this read exercises that propagation.
    group::Group group_2;
    ASSERT_NO_THROW({ group_2 = groupApi->getGroup(reader->getString("Group_2.groupId")); });
    ASSERT_EQ(errCode(group_2), 0);

    std::string inboxId;
    ASSERT_NO_THROW({
        inboxId = createInboxWithGroup(
            reader->getString("Context_1.contextId"),
            reader->getString("Login.user_1_id"),
            reader->getString("Login.user_1_pubKey"),
            group_2
        );
    });
    ASSERT_FALSE(inboxId.empty());

    ASSERT_NO_THROW({ submitEntry(inboxId, "entry_data"); });

    disconnect();
    connectAs(2);
    std::string entryId;
    ASSERT_NO_THROW({ entryId = onlyEntryId(inboxId); });
    ASSERT_FALSE(entryId.empty());

    inbox::InboxEntry entry;
    EXPECT_NO_THROW({ entry = inboxApi->readEntry(entryId); });
    EXPECT_EQ(errCode(entry), 0);
    EXPECT_EQ(entry.data.stdString(), "entry_data");
}

TEST_F(InboxUsingGroupsTest, reads_through_a_group_grant) {
    // Inbox_4, Entry_3 and Entry_4 come from the dataset, so this reads bytes an earlier build wrote. Inbox_4
    // wraps its key to user_1 only and is granted to Group_4 (user_1, user_2) and Group_6 (all three): user_2
    // arrives through two grants at one keyId, user_3 through one, and neither holds a direct wrap.
    const std::string dataEntryId = reader->getString("Entry_3.entryId");
    const std::string data = privmx::utils::Hex::toString(reader->getString("Entry_3.data_inHex"));

    for (const int index : {2, 3}) {
        disconnect();
        connectAs(index);

        inbox::Inbox i;
        EXPECT_NO_THROW({ i = inboxApi->getInbox(reader->getString("Inbox_4.inboxId")); })
            << "user_" << index << " could not open the inbox";
        EXPECT_EQ(errCode(i), 0);
        EXPECT_EQ(i.groups.size(), 2);

        inbox::InboxEntry entry;
        EXPECT_NO_THROW({ entry = inboxApi->readEntry(dataEntryId); })
            << "user_" << index << " could not read the entry";
        EXPECT_EQ(errCode(entry), 0);
        EXPECT_EQ(entry.data.stdString(), data);

        // the paging path, which decrypts a batch rather than one row
        core::PagingList<inbox::InboxEntry> list;
        EXPECT_NO_THROW({
            list = inboxApi->listEntries(
                reader->getString("Inbox_4.inboxId"),
                core::PagingQuery{.skip = 0, .limit = 10, .sortOrder = "desc"}
            );
        });
        EXPECT_EQ(list.totalAvailable, 2);
        for (const auto& listed : list.readItems) {
            EXPECT_EQ(errCode(listed), 0);
            EXPECT_FALSE(listed.data.stdString().empty());
        }
    }
}

TEST_F(InboxUsingGroupsTest, user_added_to_group_gains_access_to_inbox_and_entries) {
    // Group_2 has user_1 + user_2; user_3 is not yet a member.
    group::Group group_2;
    ASSERT_NO_THROW({ group_2 = groupApi->getGroup(reader->getString("Group_2.groupId")); });
    ASSERT_EQ(errCode(group_2), 0);

    std::string inboxId;
    ASSERT_NO_THROW({
        inboxId = createInboxWithGroupPolicyReadAll(
            reader->getString("Context_1.contextId"),
            reader->getString("Login.user_1_id"),
            reader->getString("Login.user_1_pubKey"),
            group_2
        );
    });
    ASSERT_FALSE(inboxId.empty());

    ASSERT_NO_THROW({ submitEntry(inboxId, "entry_data"); });

    // Capture the entry id from a member's connection while we still have one.
    std::string entryId;
    ASSERT_NO_THROW({ entryId = onlyEntryId(inboxId); });
    ASSERT_FALSE(entryId.empty());

    disconnect();
    connectAs(3);
    inbox::Inbox iBefore;
    EXPECT_NO_THROW({ iBefore = inboxApi->getInbox(inboxId); });
    EXPECT_NE(errCode(iBefore), 0);

    // Seat user_3's leaf in the key tree - a metadata write would only re-wrap the group's metadata key.
    disconnect();
    connectAs(1);
    EXPECT_NO_THROW({
        groupApi->addGroupMembers(
            reader->getString("Group_2.groupId"),
            {group::GroupMemberToAdd{.user = user(3), .role = "user"}}
        );
    });

    disconnect();
    connectAs(3);
    inbox::Inbox iAfter;
    EXPECT_NO_THROW({ iAfter = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(iAfter), 0);

    inbox::InboxEntry eAfter;
    EXPECT_NO_THROW({ eAfter = inboxApi->readEntry(entryId); });
    EXPECT_EQ(errCode(eAfter), 0);
    EXPECT_EQ(eAfter.data.stdString(), "entry_data");
}

TEST_F(InboxUsingGroupsTest, direct_member_of_granted_group_reads_and_updates) {
    // Every keyId opens from `keys`, so the group branch is skipped. `updateInbox` is the interesting half:
    // `verifyKeysSecret` fails on any non-zero status, and updateInbox runs it once per inner container.
    group::Group group_1;
    ASSERT_NO_THROW({ group_1 = groupApi->getGroup(reader->getString("Group_1.groupId")); });
    ASSERT_EQ(errCode(group_1), 0);

    std::string inboxId;
    ASSERT_NO_THROW({
        inboxId = createInboxWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{group_1}
        );
    });
    ASSERT_FALSE(inboxId.empty());

    ASSERT_NO_THROW({ submitEntry(inboxId, "direct_data"); });

    inbox::Inbox i;
    EXPECT_NO_THROW({ i = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(i), 0);
    EXPECT_EQ(i.groups.size(), 1);

    std::string entryId;
    ASSERT_NO_THROW({ entryId = onlyEntryId(inboxId); });
    ASSERT_FALSE(entryId.empty());
    inbox::InboxEntry entry;
    EXPECT_NO_THROW({ entry = inboxApi->readEntry(entryId); });
    EXPECT_EQ(errCode(entry), 0);
    EXPECT_EQ(entry.data.stdString(), "direct_data");

    EXPECT_NO_THROW({
        inboxApi->updateInbox(
            inboxId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("direct_updated_public"),
            core::Buffer::from("direct_updated_private"),
            std::nullopt,
            i.version,
            false,
            false,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{{
                .groupId = group_1.groupId, .role = "user", .groupPubKey = group_1.groupPubKey
            }}
        );
    });

    inbox::Inbox updated;
    EXPECT_NO_THROW({ updated = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(updated), 0);
    EXPECT_EQ(updated.privateMeta.stdString(), "direct_updated_private");
}

TEST_F(InboxUsingGroupsTest, caller_in_no_granted_group_reads_via_direct_key) {
    // user_2 is a direct member of Inbox_5 and is in no grantee group - Group_7 holds user_1 alone - so the
    // bridge serves it `groupKeys: []` and the read has to come entirely from its own key wrap.
    disconnect();
    connectAs(2);

    inbox::Inbox i;
    EXPECT_NO_THROW({ i = inboxApi->getInbox(reader->getString("Inbox_5.inboxId")); });
    EXPECT_EQ(errCode(i), 0);
    // `groups` stays unnarrowed, so user_2 still sees the grant it is not part of.
    EXPECT_EQ(i.groups.size(), 1);

    inbox::InboxEntry entry;
    EXPECT_NO_THROW({ entry = inboxApi->readEntry(reader->getString("Entry_5.entryId")); });
    EXPECT_EQ(errCode(entry), 0);
    EXPECT_EQ(entry.data.stdString(), privmx::utils::Hex::toString(reader->getString("Entry_5.data_inHex")));
}

TEST_F(InboxUsingGroupsTest, rotateInboxKeys_covers_a_grantee_group_the_caller_did_not_name) {
    // user_2 re-keys naming no groups, so the grantee list comes from the containers - all three of them. The
    // caller must be in that group: the default group policy hands a group's epoch and key to members only.
    group::Group granteeGroup;
    ASSERT_NO_THROW({ granteeGroup = groupApi->getGroup(reader->getString("Group_2.groupId")); });
    ASSERT_EQ(errCode(granteeGroup), 0);

    std::string inboxId;
    ASSERT_NO_THROW({
        inboxId = createInboxWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{
                user(1), user(2)
            },
            std::vector<group::Group>{granteeGroup}
        );
    });
    ASSERT_FALSE(inboxId.empty());

    inbox::Inbox before;
    ASSERT_NO_THROW({ before = inboxApi->getInbox(inboxId); });
    ASSERT_EQ(errCode(before), 0);

    disconnect();
    connectAs(2);
    EXPECT_NO_THROW({
        inboxApi->rotateInboxKeys(
            inboxId,
            std::vector<core::UserWithPubKey>{
                user(1), user(2)
            },
            std::vector<core::UserWithPubKey>{
                user(1), user(2)
            },
            before.version,
            false,
            std::vector<core::GroupGrantWithKey>{}
        );
    });

    disconnect();
    connectAs(1);
    inbox::Inbox after;
    EXPECT_NO_THROW({ after = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(after), 0);
    EXPECT_EQ(after.groups.size(), 1);
    if (after.groups.size() == 1) {
        EXPECT_EQ(after.groups[0].groupId, granteeGroup.groupId);
    }

    // An entry submitted after the re-key is readable, proving all three containers got a usable key.
    ASSERT_NO_THROW({ submitEntry(inboxId, "post_rekey_data"); });
    std::string entryId;
    ASSERT_NO_THROW({ entryId = onlyEntryId(inboxId); });
    ASSERT_FALSE(entryId.empty());
    inbox::InboxEntry entry;
    EXPECT_NO_THROW({ entry = inboxApi->readEntry(entryId); });
    EXPECT_EQ(errCode(entry), 0);
    EXPECT_EQ(entry.data.stdString(), "post_rekey_data");
}

TEST_F(InboxUsingGroupsTest, rotateInboxKeys_clears_staleGroups_after_the_group_advances_its_epoch) {
    // Removing a member advances G to epoch 2, leaving the Inbox's key wrapped to a superseded epoch - which
    // the bridge reports as `staleGroups`. A re-key re-wraps to the current epoch and must clear it.
    std::string groupId;
    ASSERT_NO_THROW({
        groupId = groupApi->createGroup(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{
                user(1),
                user(2),
                user(3)
            },
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("grp_pub"),
            core::Buffer::from("grp_priv")
        );
    });
    ASSERT_FALSE(groupId.empty());

    group::Group group;
    ASSERT_NO_THROW({ group = groupApi->getGroup(groupId); });
    ASSERT_EQ(errCode(group), 0);
    ASSERT_EQ(group.keyVersion, 1);

    std::string inboxId;
    ASSERT_NO_THROW({
        inboxId = createInboxWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{group}
        );
    });
    ASSERT_FALSE(inboxId.empty());

    ASSERT_NO_THROW({ submitEntry(inboxId, "old_epoch_data"); });
    std::string oldEpochEntryId;
    ASSERT_NO_THROW({ oldEpochEntryId = onlyEntryId(inboxId); });
    ASSERT_FALSE(oldEpochEntryId.empty());

    ASSERT_NO_THROW({
        groupApi->removeGroupMembers(groupId, {reader->getString("Login.user_3_id")});
    });

    group::Group rotatedGroup;
    ASSERT_NO_THROW({ rotatedGroup = groupApi->getGroup(groupId); });
    ASSERT_EQ(errCode(rotatedGroup), 0);
    ASSERT_EQ(rotatedGroup.keyVersion, 2);

    inbox::Inbox stale;
    ASSERT_NO_THROW({ stale = inboxApi->getInbox(inboxId); });
    ASSERT_EQ(errCode(stale), 0);
    EXPECT_EQ(stale.staleGroups.size(), 1);
    if (stale.staleGroups.size() == 1) {
        EXPECT_EQ(stale.staleGroups[0], groupId);
    }

    EXPECT_NO_THROW({
        inboxApi->rotateInboxKeys(
            inboxId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            stale.version,
            false,
            std::vector<core::GroupGrantWithKey>{}
        );
    });

    inbox::Inbox fresh;
    EXPECT_NO_THROW({ fresh = inboxApi->getInbox(inboxId); });
    EXPECT_EQ(errCode(fresh), 0);
    EXPECT_EQ(fresh.staleGroups.size(), 0);
    EXPECT_EQ(fresh.groups.size(), 1);

    // user_2 is still in G at epoch 2 and was never a direct Inbox member, so this read can only be served
    // through the re-wrapped group entries - on the Inbox *and* on its inner Thread, where the entry lives.
    disconnect();
    connectAs(2);
    inbox::InboxEntry oldEpochEntry;
    EXPECT_NO_THROW({ oldEpochEntry = inboxApi->readEntry(oldEpochEntryId); });
    EXPECT_EQ(errCode(oldEpochEntry), 0);
    EXPECT_EQ(oldEpochEntry.data.stdString(), "old_epoch_data");
}

TEST_F(InboxUsingGroupsTest, SECURITY_entries_sent_after_a_rekey_are_sealed_to_the_new_key) {
    // Honest Bridge. Senders seal an entry to the public key in the Inbox data, derived from the key the
    // data was written under. A re-key wrote no data, so entries sent after user_3's removal from G and the re-key
    // were still sealed to K1's key pair, which user_3 holds.
    std::string groupId;
    ASSERT_NO_THROW({
        groupId = groupApi->createGroup(
            contextId(), std::vector<core::UserWithPubKey>{user(1), user(2), user(3)},
            std::vector<core::UserWithPubKey>{user(1)}, core::Buffer::from("f05d_pub"), core::Buffer::from("f05d_priv")
        );
    });
    group::Group sharedGroup = groupApi->getGroup(groupId);
    std::string inboxId;
    ASSERT_NO_THROW({
        inboxId = createInboxWithGroups(
            contextId(), std::vector<core::UserWithPubKey>{user(1)}, std::vector<group::Group>{sharedGroup}
        );
    });
    inbox::ServerApi raw(connection->getImpl()->getGateway());
    const auto inboxKeyId = [&] {
        inbox::server::InboxGetModel get;
        get.id = inboxId;
        return raw.inboxGet(get).inbox.keyId;
    };
    // What a sender reads: the key id and public key entries are sealed to.
    const auto entriesKey = [&] {
        inbox::server::InboxGetModel get;
        get.id = inboxId;
        auto publicData = raw.inboxGetPublicView(get).publicData.extract<Poco::JSON::Object::Ptr>();
        return std::make_pair(
            publicData->getValue<std::string>("inboxKeyId"), publicData->getValue<std::string>("inboxPubKey")
        );
    };
    const auto removedMembersEntriesKey = entriesKey();
    ASSERT_EQ(removedMembersEntriesKey.first, inboxKeyId());

    ASSERT_NO_THROW({ groupApi->removeGroupMembers(groupId, {userId(3)}); });
    inbox::Inbox stale = inboxApi->getInbox(inboxId);
    ASSERT_NO_THROW({
        inboxApi->rotateInboxKeys(
            inboxId, std::vector<core::UserWithPubKey>{user(1)}, std::vector<core::UserWithPubKey>{user(1)},
            stale.version, false
        );
    });
    const auto afterRekey = entriesKey();
    EXPECT_EQ(afterRekey.first, inboxKeyId()) << "entries are not sealed to the Inbox's current key";
    EXPECT_NE(afterRekey.first, removedMembersEntriesKey.first);
    EXPECT_NE(afterRekey.second, removedMembersEntriesKey.second) << "entries stay sealed to a key user_3 holds";

    // The re-signed data still verifies, and what is sent now opens for the members who stay.
    inbox::Inbox rekeyed;
    ASSERT_NO_THROW({ rekeyed = inboxApi->getInbox(inboxId); });
    EXPECT_FALSE(rekeyed.error.has_value());
    EXPECT_EQ(rekeyed.publicMeta.stdString(), "group_inbox_public");
    EXPECT_EQ(rekeyed.privateMeta.stdString(), "group_inbox_private");
    ASSERT_NO_THROW({ submitEntry(inboxId, "after_rekey"); });
    disconnect();
    connectAs(2);
    std::string entryId;
    ASSERT_NO_THROW({ entryId = onlyEntryId(inboxId); });
    inbox::InboxEntry entry;
    EXPECT_NO_THROW({ entry = inboxApi->readEntry(entryId); });
    EXPECT_FALSE(entry.error.has_value());
    EXPECT_EQ(entry.data.stdString(), "after_rekey");
    EXPECT_FALSE(inboxApi->getInbox(inboxId).error.has_value());
}

TEST_F(InboxUsingGroupsTest, SECURITY_a_rekey_by_a_plain_user_moves_the_entries_key_and_rewrites_no_inbox_data) {
    // rotateKeys is a user right, update a manager's. A re-key that took the rotator's Inbox data let a plain
    // user replace the metadata, the file limits the Bridge enforces on send and the entries key. Only the
    // entries key may move, so the head keeps the manager's signed data.
    std::string groupId;
    ASSERT_NO_THROW({
        groupId = groupApi->createGroup(
            contextId(), std::vector<core::UserWithPubKey>{user(1), user(2)}, std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("plain_rekey_pub"), core::Buffer::from("plain_rekey_priv")
        );
    });
    group::Group sharedGroup = groupApi->getGroup(groupId);
    std::string inboxId;
    ASSERT_NO_THROW({
        inboxId = createInboxWithGroups(
            contextId(), std::vector<core::UserWithPubKey>{user(1)}, std::vector<group::Group>{sharedGroup}
        );
    });
    inbox::ServerApi rawAsManager(connection->getImpl()->getGateway());
    inbox::server::InboxGetModel get;
    get.id = inboxId;
    const auto keyBefore = rawAsManager.inboxGet(get).inbox.keyId;

    disconnect();
    connectAs(2);
    inbox::Inbox seen;
    ASSERT_NO_THROW({ seen = inboxApi->getInbox(inboxId); });
    ASSERT_FALSE(seen.error.has_value());
    ASSERT_NO_THROW({
        inboxApi->rotateInboxKeys(
            inboxId, std::vector<core::UserWithPubKey>{user(1)}, std::vector<core::UserWithPubKey>{user(1)},
            seen.version, false
        );
    });

    disconnect();
    connectAs(1);
    inbox::ServerApi raw(connection->getImpl()->getGateway());
    const auto keyAfter = raw.inboxGet(get).inbox.keyId;
    ASSERT_NE(keyAfter, keyBefore);
    auto publicData = raw.inboxGetPublicView(get).publicData.extract<Poco::JSON::Object::Ptr>();
    EXPECT_EQ(publicData->getValue<std::string>("inboxKeyId"), keyAfter) << "entries are not sealed to the new key";

    inbox::Inbox after;
    ASSERT_NO_THROW({ after = inboxApi->getInbox(inboxId); });
    EXPECT_FALSE(after.error.has_value());
    EXPECT_EQ(after.lastModifier, userId(1)) << "the head is the plain user's data, not the manager's";
    EXPECT_EQ(after.publicMeta.stdString(), "group_inbox_public");
    EXPECT_EQ(after.privateMeta.stdString(), "group_inbox_private");
    ASSERT_NO_THROW({ submitEntry(inboxId, "after_plain_rekey"); });
    std::string entryId;
    ASSERT_NO_THROW({ entryId = onlyEntryId(inboxId); });
    inbox::InboxEntry entry;
    EXPECT_NO_THROW({ entry = inboxApi->readEntry(entryId); });
    EXPECT_FALSE(entry.error.has_value());
    EXPECT_EQ(entry.data.stdString(), "after_plain_rekey");
}
