#include <gtest/gtest.h>
#include <algorithm>
#include "BaseGroupTest.hpp"
#include <privmx/endpoint/core/Exception.hpp>
#include <Poco/Util/IniFileConfiguration.h>
#include <privmx/endpoint/core/EventQueueImpl.hpp>
#include <privmx/utils/Utils.hpp>
#include <privmx/endpoint/core/VarSerializer.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/ConnectionImpl.hpp>
#include <privmx/endpoint/store/ServerApi.hpp>
#include <privmx/endpoint/store/StoreApi.hpp>
#include <privmx/endpoint/store/VarSerializer.hpp>
#include <privmx/endpoint/group/GroupApi.hpp>
#include <privmx/endpoint/group/VarSerializer.hpp>
#include <privmx/endpoint/core/ConvertedExceptions.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
using namespace privmx::endpoint;

class StoreUsingGroupsTest : public privmx::test::BaseGroupTest {
protected:
    std::vector<privmx::test::DatasetChunk> datasetChunks() const override { return {privmx::test::DatasetChunk::GROUPS, privmx::test::DatasetChunk::CONTEXT_2}; }
    void setUpModuleApis() override {
        storeApi = std::make_shared<store::StoreApi>(store::StoreApi::create(*connection, *groupApi));
    }
    void tearDownModuleApis() override {
        storeApi.reset();
    }
    // A Store whose direct members are `users` (as both users and managers) and whose grantee groups are
    // `groups`. Leaving `groupEpoch` at 0 makes the endpoint resolve each group's current epoch from the Bridge.
    std::string createStoreWithGroups(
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
        return storeApi->createStore(
            contextId,
            users,
            users,
            core::Buffer::from("group_store_public"),
            core::Buffer::from("group_store_private"),
            core::ContainerPolicy(),
            grants
        );
    }
    std::string createStoreWithGroupPolicyReadAll(
        const std::string& contextId,
        const std::string& userId,
        const std::string& userPubKey,
        const group::Group& group
    ) {
        core::ContainerPolicy policy;
        policy.get = "all";
        policy.item = core::ItemPolicy{.get = "all", .listAll = "all"};
        return storeApi->createStore(
            contextId,
            std::vector<core::UserWithPubKey>{{.userId = userId, .pubKey = userPubKey}},
            std::vector<core::UserWithPubKey>{{.userId = userId, .pubKey = userPubKey}},
            core::Buffer::from("group_store_public"),
            core::Buffer::from("group_store_private"),
            policy,
            std::vector<core::GroupGrantWithKey>{{
                .groupId = group.groupId,
                .role = "user",
                .groupPubKey = group.groupPubKey
            }}
        );
    }
    // Uploads one file and returns its id. The whole payload goes in a single write.
    std::string uploadFile(
        const std::string& storeId,
        const std::string& publicMeta,
        const std::string& privateMeta,
        const std::string& data
    ) {
        int64_t handle = storeApi->createFile(
            storeId,
            core::Buffer::from(publicMeta),
            core::Buffer::from(privateMeta),
            (int64_t)data.size()
        );
        storeApi->writeToFile(handle, core::Buffer::from(data));
        return storeApi->closeFile(handle);
    }
    // Reads a whole file back through a read handle.
    std::string downloadFile(const std::string& fileId, int64_t size) {
        int64_t handle = storeApi->openFile(fileId);
        auto data = storeApi->readFromFile(handle, size).stdString();
        storeApi->closeFile(handle);
        return data;
    }

    std::shared_ptr<store::StoreApi> storeApi;
};

TEST_F(StoreUsingGroupsTest, createStore_with_group_grants) {
    group::Group group_1, group_2;
    ASSERT_NO_THROW({ group_1 = groupApi->getGroup(reader->getString("Group_1.groupId")); });
    ASSERT_NO_THROW({ group_2 = groupApi->getGroup(reader->getString("Group_2.groupId")); });
    ASSERT_EQ(errCode(group_1), 0);
    ASSERT_EQ(errCode(group_2), 0);
    ASSERT_FALSE(group_1.groupPubKey.empty());

    // no grants
    std::string storeId;
    store::Store s;
    EXPECT_NO_THROW({
        storeId = createStoreWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{}
        );
    });
    ASSERT_FALSE(storeId.empty());
    EXPECT_NO_THROW({ s = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(s), 0);
    EXPECT_EQ(s.groups.size(), 0);

    // one grant
    EXPECT_NO_THROW({
        storeId = createStoreWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{group_1}
        );
    });
    ASSERT_FALSE(storeId.empty());
    EXPECT_NO_THROW({ s = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(s), 0);
    ASSERT_EQ(s.groups.size(), 1);
    EXPECT_EQ(s.groups[0].groupId, group_1.groupId);
    EXPECT_EQ(s.groups[0].role, "user");

    // two grants, each carrying its own role
    EXPECT_NO_THROW({
        storeId = storeApi->createStore(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("two_groups_public"),
            core::Buffer::from("two_groups_private"),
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
    ASSERT_FALSE(storeId.empty());
    EXPECT_NO_THROW({ s = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(s), 0);
    EXPECT_EQ(s.groups.size(), 2);
    bool found1 = false, found2 = false;
    for (const auto& g : s.groups) {
        if (g.groupId == group_1.groupId && g.role == "user") found1 = true;
        if (g.groupId == group_2.groupId && g.role == "manager") found2 = true;
    }
    EXPECT_TRUE(found1);
    EXPECT_TRUE(found2);

    // a grant whose public key is not a key
    EXPECT_THROW({
        storeApi->createStore(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{core::GroupGrantWithKey{
                .groupId = reader->getString("Group_1.groupId"),
                .role = "user",
                .groupPubKey = "not_a_valid_base58der_pubkey"
            }}
        );
    }, core::Exception);
}

TEST_F(StoreUsingGroupsTest, updateStore_add_and_promote_group) {
    group::Group group_1;
    ASSERT_NO_THROW({ group_1 = groupApi->getGroup(reader->getString("Group_1.groupId")); });
    ASSERT_EQ(errCode(group_1), 0);

    // a store that starts with no grantee group
    std::string storeId;
    EXPECT_NO_THROW({
        storeId = createStoreWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{}
        );
    });
    ASSERT_FALSE(storeId.empty());
    store::Store s;
    EXPECT_NO_THROW({ s = storeApi->getStore(storeId); });
    EXPECT_EQ(s.groups.size(), 0);

    // add one
    EXPECT_NO_THROW({
        storeApi->updateStore(
            storeId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("after_group"),
            core::Buffer::from("after_group_private"),
            1,
            false,
            false,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{core::GroupGrantWithKey{
                .groupId = group_1.groupId, .role = "user", .groupPubKey = group_1.groupPubKey
            }}
        );
    });
    store::Store updated;
    EXPECT_NO_THROW({ updated = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(updated), 0);
    EXPECT_EQ(updated.publicMeta.stdString(), "after_group");
    ASSERT_EQ(updated.groups.size(), 1);
    EXPECT_EQ(updated.groups[0].groupId, group_1.groupId);
    EXPECT_EQ(updated.groups[0].role, "user");

    // promote it from "user" to "manager"
    EXPECT_NO_THROW({
        storeApi->updateStore(
            storeId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("role_change"),
            core::Buffer::from("role_change_private"),
            updated.version,
            false,
            false,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{core::GroupGrantWithKey{
                .groupId = group_1.groupId, .role = "manager", .groupPubKey = group_1.groupPubKey
            }}
        );
    });
    EXPECT_NO_THROW({ updated = storeApi->getStore(storeId); });
    ASSERT_EQ(updated.groups.size(), 1);
    EXPECT_EQ(updated.groups[0].groupId, group_1.groupId);
    EXPECT_EQ(updated.groups[0].role, "manager");
}

TEST_F(StoreUsingGroupsTest, updateStore_remove_group) {
    // Group_2 has user_1 and user_2, so removing the grant is observable from user_2's side.
    group::Group group_2;
    ASSERT_NO_THROW({ group_2 = groupApi->getGroup(reader->getString("Group_2.groupId")); });
    ASSERT_EQ(errCode(group_2), 0);

    // policy.get="all" so user_2 can always call getStore without throwing; after group removal it
    // receives an `error` and empty privateMeta because it no longer holds the decryption key.
    core::ContainerPolicy policy;
    policy.get = "all";

    std::string storeId;
    EXPECT_NO_THROW({
        storeId = storeApi->createStore(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("with_group"),
            core::Buffer::from("with_group_private"),
            policy,
            std::vector<core::GroupGrantWithKey>{core::GroupGrantWithKey{
                .groupId = group_2.groupId, .role = "user", .groupPubKey = group_2.groupPubKey
            }}
        );
    });
    ASSERT_FALSE(storeId.empty());

    store::Store s;
    EXPECT_NO_THROW({ s = storeApi->getStore(storeId); });
    EXPECT_EQ(s.groups.size(), 1);

    disconnect();
    connectAs(2);
    store::Store beforeRemoval;
    EXPECT_NO_THROW({ beforeRemoval = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(beforeRemoval), 0);
    EXPECT_FALSE(beforeRemoval.privateMeta.stdString().empty());

    disconnect();
    connectAs(1);
    EXPECT_NO_THROW({
        storeApi->updateStore(
            storeId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("no_group_now"),
            core::Buffer::from("no_group_private"),
            1,
            false,
            false,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{}
        );
    });

    store::Store updated;
    EXPECT_NO_THROW({ updated = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(updated), 0);
    EXPECT_EQ(updated.publicMeta.stdString(), "no_group_now");
    EXPECT_EQ(updated.groups.size(), 0);

    disconnect();
    connectAs(2);
    store::Store afterRemoval;
    EXPECT_NO_THROW({ afterRemoval = storeApi->getStore(storeId); });
    EXPECT_NE(errCode(afterRemoval), 0);
    EXPECT_TRUE(afterRemoval.privateMeta.stdString().empty());
}

TEST_F(StoreUsingGroupsTest, listStores_includes_groups_field) {
    group::Group group_1;
    ASSERT_NO_THROW({ group_1 = groupApi->getGroup(reader->getString("Group_1.groupId")); });
    ASSERT_EQ(errCode(group_1), 0);

    std::string storeId;
    ASSERT_NO_THROW({
        storeId = createStoreWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{group_1}
        );
    });
    ASSERT_FALSE(storeId.empty());

    core::PagingList<store::Store> list;
    EXPECT_NO_THROW({
        list = storeApi->listStores(
            reader->getString("Context_1.contextId"),
            core::PagingQuery{.skip = 0, .limit = 100, .sortOrder = "desc"}
        );
    });
    bool found = false;
    for (const auto& s : list.readItems) {
        if (s.storeId == storeId) {
            EXPECT_EQ(errCode(s), 0);
            EXPECT_EQ(s.groups.size(), 1);
            if (s.groups.size() == 1) {
                EXPECT_EQ(s.groups[0].groupId, group_1.groupId);
                EXPECT_EQ(s.groups[0].role, "user");
            }
            found = true;
            break;
        }
    }
    EXPECT_TRUE(found);
}

TEST_F(StoreUsingGroupsTest, reads_through_a_group_grant) {
    // Store_4, File_3 and File_4 come from the dataset, so this reads bytes an earlier build wrote. Store_4
    // wraps its key to user_1 only and is granted to Group_4 (user_1, user_2) and Group_6 (all three): user_2
    // arrives through two grants at one keyId, user_3 through one, and neither holds a direct wrap.
    const std::string dataFileId = reader->getString("File_3.info_fileId");
    const std::string privateMeta = privmx::utils::Hex::toString(reader->getString("File_3.privateMeta_inHex"));
    const std::string data = privmx::utils::Hex::toString(reader->getString("File_3.uploaded_data_inHex"));

    for (const int index : {2, 3}) {
        disconnect();
        connectAs(index);

        store::Store s;
        EXPECT_NO_THROW({ s = storeApi->getStore(reader->getString("Store_4.storeId")); })
            << "user_" << index << " could not open the store";
        EXPECT_EQ(errCode(s), 0);
        EXPECT_EQ(s.groups.size(), 2);

        store::File f;
        EXPECT_NO_THROW({ f = storeApi->getFile(dataFileId); })
            << "user_" << index << " could not read the file";
        EXPECT_EQ(errCode(f), 0);
        EXPECT_EQ(f.privateMeta.stdString(), privateMeta);
        std::string content;
        EXPECT_NO_THROW({ content = downloadFile(dataFileId, f.size); });
        EXPECT_EQ(content, data);

        // the paging path, which decrypts a batch rather than one row
        core::PagingList<store::File> list;
        EXPECT_NO_THROW({
            list = storeApi->listFiles(
                reader->getString("Store_4.storeId"),
                core::PagingQuery{.skip = 0, .limit = 10, .sortOrder = "desc"}
            );
        });
        EXPECT_EQ(list.totalAvailable, 2);
        for (const auto& listed : list.readItems) {
            EXPECT_EQ(errCode(listed), 0);
            EXPECT_FALSE(listed.privateMeta.stdString().empty());
        }
    }
}

TEST_F(StoreUsingGroupsTest, getFile_lost_after_group_removal) {
    group::Group group_2;
    ASSERT_NO_THROW({ group_2 = groupApi->getGroup(reader->getString("Group_2.groupId")); });
    ASSERT_EQ(errCode(group_2), 0);

    std::string storeId;
    ASSERT_NO_THROW({
        storeId = createStoreWithGroupPolicyReadAll(
            reader->getString("Context_1.contextId"),
            reader->getString("Login.user_1_id"),
            reader->getString("Login.user_1_pubKey"),
            group_2
        );
    });
    ASSERT_FALSE(storeId.empty());

    std::string fileId;
    ASSERT_NO_THROW({ fileId = uploadFile(storeId, "file_public", "secret_private", "secret_data"); });
    ASSERT_FALSE(fileId.empty());

    disconnect();
    connectAs(2);
    store::File beforeRemoval;
    EXPECT_NO_THROW({ beforeRemoval = storeApi->getFile(fileId); });
    EXPECT_EQ(errCode(beforeRemoval), 0);
    EXPECT_EQ(beforeRemoval.privateMeta.stdString(), "secret_private");

    // user_1 drops the grant, which forces a new container key.
    disconnect();
    connectAs(1);
    EXPECT_NO_THROW({
        storeApi->updateStore(
            storeId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("no_group"),
            core::Buffer::from("no_group_private"),
            1, false, false,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{}
        );
    });

    std::string newFileId;
    ASSERT_NO_THROW({ newFileId = uploadFile(storeId, "new_public", "new_private", "new_data"); });
    ASSERT_FALSE(newFileId.empty());

    // Historical group key entries are preserved for old key versions, so user_2 can still decrypt
    // the file that was uploaded while the group had access - but not the one written after.
    disconnect();
    connectAs(2);
    store::File afterRemoval;
    EXPECT_NO_THROW({ afterRemoval = storeApi->getFile(fileId); });
    EXPECT_EQ(errCode(afterRemoval), 0);
    EXPECT_EQ(afterRemoval.privateMeta.stdString(), "secret_private");

    store::File newFile;
    EXPECT_NO_THROW({ newFile = storeApi->getFile(newFileId); });
    EXPECT_NE(errCode(newFile), 0);
    EXPECT_TRUE(newFile.privateMeta.stdString().empty());
}

TEST_F(StoreUsingGroupsTest, user_added_to_group_gains_access_to_store_and_files) {
    // Group_2 has user_1 + user_2; user_3 is not yet a member.
    group::Group group_2;
    ASSERT_NO_THROW({ group_2 = groupApi->getGroup(reader->getString("Group_2.groupId")); });
    ASSERT_EQ(errCode(group_2), 0);

    std::string storeId;
    ASSERT_NO_THROW({
        storeId = createStoreWithGroupPolicyReadAll(
            reader->getString("Context_1.contextId"),
            reader->getString("Login.user_1_id"),
            reader->getString("Login.user_1_pubKey"),
            group_2
        );
    });
    ASSERT_FALSE(storeId.empty());

    std::string fileId;
    ASSERT_NO_THROW({ fileId = uploadFile(storeId, "file_pub", "file_priv", "file_data"); });
    ASSERT_FALSE(fileId.empty());

    disconnect();
    connectAs(3);
    store::Store sBefore;
    EXPECT_NO_THROW({ sBefore = storeApi->getStore(storeId); });
    EXPECT_NE(errCode(sBefore), 0);
    store::File fBefore;
    EXPECT_NO_THROW({ fBefore = storeApi->getFile(fileId); });
    EXPECT_NE(errCode(fBefore), 0);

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
    store::Store sAfter;
    EXPECT_NO_THROW({ sAfter = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(sAfter), 0);
    store::File fAfter;
    EXPECT_NO_THROW({ fAfter = storeApi->getFile(fileId); });
    EXPECT_EQ(errCode(fAfter), 0);
    EXPECT_EQ(fAfter.privateMeta.stdString(), "file_priv");
}

TEST_F(StoreUsingGroupsTest, direct_member_of_granted_group_reads_and_updates) {
    // Every keyId opens from `keys`, so the group branch is skipped. `updateStore` is the interesting half:
    // `verifyKeysSecret` fails on any non-zero status, so an unresolved group entry throws instead of updating.
    group::Group group_1;
    ASSERT_NO_THROW({ group_1 = groupApi->getGroup(reader->getString("Group_1.groupId")); });
    ASSERT_EQ(errCode(group_1), 0);

    std::string storeId;
    ASSERT_NO_THROW({
        storeId = createStoreWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{group_1}
        );
    });
    ASSERT_FALSE(storeId.empty());

    std::string fileId;
    ASSERT_NO_THROW({ fileId = uploadFile(storeId, "direct_public", "direct_private", "direct_data"); });
    ASSERT_FALSE(fileId.empty());

    store::Store s;
    EXPECT_NO_THROW({ s = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(s), 0);
    EXPECT_EQ(s.groups.size(), 1);

    store::File f;
    EXPECT_NO_THROW({ f = storeApi->getFile(fileId); });
    EXPECT_EQ(errCode(f), 0);
    std::string content;
    EXPECT_NO_THROW({ content = downloadFile(fileId, f.size); });
    EXPECT_EQ(content, "direct_data");

    EXPECT_NO_THROW({
        storeApi->updateStore(
            storeId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            core::Buffer::from("direct_updated_public"),
            core::Buffer::from("direct_updated_private"),
            s.version,
            false,
            false,
            std::nullopt,
            std::vector<core::GroupGrantWithKey>{{
                .groupId = group_1.groupId, .role = "user", .groupPubKey = group_1.groupPubKey
            }}
        );
    });

    store::Store updated;
    EXPECT_NO_THROW({ updated = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(updated), 0);
    EXPECT_EQ(updated.privateMeta.stdString(), "direct_updated_private");
}

TEST_F(StoreUsingGroupsTest, caller_in_no_granted_group_reads_via_direct_key) {
    // user_2 is a direct member of Store_5 and is in no grantee group - Group_7 holds user_1 alone - so the
    // bridge serves it `groupKeys: []` and the read has to come entirely from its own key wrap.
    disconnect();
    connectAs(2);

    store::Store s;
    EXPECT_NO_THROW({ s = storeApi->getStore(reader->getString("Store_5.storeId")); });
    EXPECT_EQ(errCode(s), 0);
    // `groups` stays unnarrowed, so user_2 still sees the grant it is not part of.
    EXPECT_EQ(s.groups.size(), 1);

    store::File f;
    EXPECT_NO_THROW({ f = storeApi->getFile(reader->getString("File_5.info_fileId")); });
    EXPECT_EQ(errCode(f), 0);
    EXPECT_EQ(f.privateMeta.stdString(), privmx::utils::Hex::toString(reader->getString("File_5.privateMeta_inHex")));
}

TEST_F(StoreUsingGroupsTest, rotateStoreKeys_covers_a_grantee_group_the_caller_did_not_name) {
    // user_2 re-keys naming no groups, so the grantee list comes from the Store. The caller must be in that
    // group: the default group policy hands a group's epoch and public key to members only.
    group::Group granteeGroup;
    ASSERT_NO_THROW({ granteeGroup = groupApi->getGroup(reader->getString("Group_2.groupId")); });
    ASSERT_EQ(errCode(granteeGroup), 0);

    std::string storeId;
    ASSERT_NO_THROW({
        storeId = createStoreWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{
                user(1), user(2)
            },
            std::vector<group::Group>{granteeGroup}
        );
    });
    ASSERT_FALSE(storeId.empty());

    store::Store before;
    ASSERT_NO_THROW({ before = storeApi->getStore(storeId); });
    ASSERT_EQ(errCode(before), 0);

    // user_2 re-keys without naming any group at all.
    disconnect();
    connectAs(2);
    EXPECT_NO_THROW({
        storeApi->rotateStoreKeys(
            storeId,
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

    // The grant survives the re-key, and user_1 - who reads through the group - still resolves the new key.
    disconnect();
    connectAs(1);
    store::Store after;
    EXPECT_NO_THROW({ after = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(after), 0);
    EXPECT_EQ(after.groups.size(), 1);
    if (after.groups.size() == 1) {
        EXPECT_EQ(after.groups[0].groupId, granteeGroup.groupId);
    }

    // A file written under the new key is readable, proving the re-key produced a usable key.
    std::string fileId;
    ASSERT_NO_THROW({ fileId = uploadFile(storeId, "post_rekey_pub", "post_rekey_priv", "post_rekey_data"); });
    store::File f;
    EXPECT_NO_THROW({ f = storeApi->getFile(fileId); });
    EXPECT_EQ(errCode(f), 0);
    EXPECT_EQ(f.privateMeta.stdString(), "post_rekey_priv");
}

TEST_F(StoreUsingGroupsTest, rotateStoreKeys_clears_staleGroups_after_the_group_advances_its_epoch) {
    // Removing a member advances G to epoch 2, leaving the Store's key wrapped to a superseded epoch - which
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

    std::string storeId;
    ASSERT_NO_THROW({
        storeId = createStoreWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{group}
        );
    });
    ASSERT_FALSE(storeId.empty());

    std::string oldEpochFileId;
    ASSERT_NO_THROW({
        oldEpochFileId = uploadFile(storeId, "old_epoch_pub", "old_epoch_priv", "old_epoch_data");
    });
    ASSERT_FALSE(oldEpochFileId.empty());

    ASSERT_NO_THROW({
        groupApi->removeGroupMembers(groupId, {reader->getString("Login.user_3_id")});
    });

    group::Group rotatedGroup;
    ASSERT_NO_THROW({ rotatedGroup = groupApi->getGroup(groupId); });
    ASSERT_EQ(errCode(rotatedGroup), 0);
    ASSERT_EQ(rotatedGroup.keyVersion, 2);

    store::Store stale;
    ASSERT_NO_THROW({ stale = storeApi->getStore(storeId); });
    ASSERT_EQ(errCode(stale), 0);
    EXPECT_EQ(stale.staleGroups.size(), 1);
    if (stale.staleGroups.size() == 1) {
        EXPECT_EQ(stale.staleGroups[0], groupId);
    }

    EXPECT_NO_THROW({
        storeApi->rotateStoreKeys(
            storeId,
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<core::UserWithPubKey>{user(1)},
            stale.version,
            false,
            std::vector<core::GroupGrantWithKey>{}
        );
    });

    store::Store fresh;
    EXPECT_NO_THROW({ fresh = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(fresh), 0);
    EXPECT_EQ(fresh.staleGroups.size(), 0);
    EXPECT_EQ(fresh.groups.size(), 1);

    // user_2 is still in G at epoch 2 and was never a direct Store member, so this read can only be served
    // through the re-wrapped group entry.
    disconnect();
    connectAs(2);
    store::File oldEpochFile;
    EXPECT_NO_THROW({ oldEpochFile = storeApi->getFile(oldEpochFileId); });
    EXPECT_EQ(errCode(oldEpochFile), 0);
    EXPECT_EQ(oldEpochFile.privateMeta.stdString(), "old_epoch_priv");
}

TEST_F(StoreUsingGroupsTest, uploading_a_file_auto_rotates_a_stale_store_key) {
    // The same ground as the test above, minus the `rotateStoreKeys` call: a stale key is not the caller's
    // problem to notice. Closing the file re-keys the Store with its own roster and writes under the new key.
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
            core::Buffer::from("auto_grp_pub"),
            core::Buffer::from("auto_grp_priv")
        );
    });
    ASSERT_FALSE(groupId.empty());

    group::Group group;
    ASSERT_NO_THROW({ group = groupApi->getGroup(groupId); });
    ASSERT_EQ(errCode(group), 0);

    std::string storeId;
    ASSERT_NO_THROW({
        storeId = createStoreWithGroups(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{user(1)},
            std::vector<group::Group>{group}
        );
    });
    ASSERT_FALSE(storeId.empty());

    ASSERT_NO_THROW({
        groupApi->removeGroupMembers(groupId, {reader->getString("Login.user_3_id")});
    });

    store::Store stale;
    ASSERT_NO_THROW({ stale = storeApi->getStore(storeId); });
    ASSERT_EQ(errCode(stale), 0);
    ASSERT_EQ(stale.staleGroups.size(), 1);
    ASSERT_EQ(stale.staleGroups[0], groupId);

    std::string fileId;
    EXPECT_NO_THROW({ fileId = uploadFile(storeId, "auto_pub", "auto_priv", "auto_data"); });
    EXPECT_FALSE(fileId.empty());

    store::Store rekeyed;
    ASSERT_NO_THROW({ rekeyed = storeApi->getStore(storeId); });
    EXPECT_EQ(errCode(rekeyed), 0);
    EXPECT_TRUE(rekeyed.staleGroups.empty());
    // Exactly one re-key: a rotation appends one history entry and nothing else wrote to the Store.
    EXPECT_EQ(rekeyed.version, stale.version + 1);
    EXPECT_EQ(rekeyed.users, stale.users);
    EXPECT_EQ(rekeyed.managers, stale.managers);

    // user_2 is in G at its new epoch and holds no direct entry: reading proves the new key was wrapped to the
    // epoch G actually moved to, not the one the Store was stuck on.
    disconnect();
    connectAs(2);
    store::File file;
    EXPECT_NO_THROW({ file = storeApi->getFile(fileId); });
    EXPECT_EQ(errCode(file), 0);
    EXPECT_EQ(downloadFile(fileId, (int64_t)std::string("auto_data").size()), "auto_data");
}

TEST_F(StoreUsingGroupsTest, SECURITY_file_meta_updated_after_a_rekey_goes_under_the_new_key) {
    // Honest Bridge. updateFileMeta took the key of the Store's newest data entry, which a re-key leaves
    // under K1, the key user_3 held before its removal from G. The Bridge refuses meta under any but the current
    // key, so the update failed outright; with the current key it succeeds and the meta is under K2.
    std::string groupId;
    ASSERT_NO_THROW({
        groupId = groupApi->createGroup(
            contextId(), std::vector<core::UserWithPubKey>{user(1), user(2), user(3)},
            std::vector<core::UserWithPubKey>{user(1)}, core::Buffer::from("f05b_pub"), core::Buffer::from("f05b_priv")
        );
    });
    group::Group sharedGroup = groupApi->getGroup(groupId);
    std::string storeId;
    ASSERT_NO_THROW({
        storeId = createStoreWithGroups(
            contextId(), std::vector<core::UserWithPubKey>{user(1)}, std::vector<group::Group>{sharedGroup}
        );
    });
    std::string fileId;
    ASSERT_NO_THROW({ fileId = uploadFile(storeId, "file_pub", "file_priv", "file_data"); });
    store::ServerApi raw(connection->getImpl()->getGateway());
    const auto rawFile = [&] {
        store::server::StoreFileGetModel get;
        get.fileId = fileId;
        return raw.storeFileGet(get);
    };
    const std::string removedMembersKey = rawFile().store.keyId;

    ASSERT_NO_THROW({ groupApi->removeGroupMembers(groupId, {userId(3)}); });
    store::Store stale = storeApi->getStore(storeId);
    ASSERT_NO_THROW({
        storeApi->rotateStoreKeys(
            storeId, std::vector<core::UserWithPubKey>{user(1)}, std::vector<core::UserWithPubKey>{user(1)},
            stale.version, false
        );
    });

    ASSERT_NO_THROW({
        storeApi->updateFileMeta(fileId, core::Buffer::from("file_pub_2"), core::Buffer::from("file_priv_2"));
    });
    const auto after = rawFile();
    EXPECT_NE(after.store.keyId, removedMembersKey);
    EXPECT_EQ(after.file.keyId, after.store.keyId);
    EXPECT_NE(after.file.keyId, removedMembersKey) << "the new meta went under a key user_3 holds";

    // user_2 stays in G and reads the new meta through it.
    disconnect();
    connectAs(2);
    store::File file;
    EXPECT_NO_THROW({ file = storeApi->getFile(fileId); });
    EXPECT_FALSE(file.error.has_value());
    EXPECT_EQ(file.publicMeta.stdString(), "file_pub_2");
    EXPECT_EQ(file.privateMeta.stdString(), "file_priv_2");
}
