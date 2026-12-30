#ifndef _PRIVMXLIB_ENDPOINT_GROUP_SERVER_API_HPP_
#define _PRIVMXLIB_ENDPOINT_GROUP_SERVER_API_HPP_

#include "privmx/endpoint/group/ServerTypes.hpp"
#include <Poco/Dynamic/Var.h>
#include <cstddef>
#include <memory>
#include <privmx/endpoint/core/IGateway.hpp>
#include <privmx/endpoint/core/ServerTypes.hpp>
#include <string>

namespace privmx {
namespace endpoint {
namespace group {

// Transport only: a model goes out, an answer comes back, and nothing here looks at it. Binding an answer to what
// was asked for belongs to its reader (GroupReader, GroupApiImpl::spaceInfo).
class ServerApi {
public:
    // The bridge's cap on one `groupGetMany`.
    static constexpr std::size_t MAX_GROUPS_PER_GET_MANY = 128;

    ServerApi(std::shared_ptr<core::IGateway> gateway);

    server::GroupCreateResult groupCreate(server::GroupCreateModel model);
    // One RPC per metadata plane, plus the policy on its own — each with its own ACL entry on the bridge.
    void groupUpdatePublicMeta(server::GroupUpdatePublicMetaModel model);
    void groupUpdatePrivateMeta(server::GroupUpdatePrivateMetaModel model);
    void groupUpdatePolicy(server::GroupUpdatePolicyModel model);
    void groupDelete(server::GroupDeleteModel model);
    server::GroupGetResult groupGet(server::GroupGetModel model);
    server::GroupListResult groupList(server::GroupListModel model);
    // At most MAX_GROUPS_PER_GET_MANY ids, answered one entry per id in the order asked.
    server::GroupGetManyResult groupGetMany(server::GroupGetManyModel model);
    // The identity key with what vouches for it, for a caller who may hold no seat in the group.
    server::GroupGetPublicKeyResult groupGetPublicKey(server::GroupGetPublicKeyModel model);
    void groupSetVisibility(server::GroupSetVisibilityModel model);

    // ── Tree-backed membership (documents/nested_groups/09-hidden-key-tree.md) ──
    void groupAddMembers(server::GroupAddMembersModel model);
    void groupRemoveMembers(server::GroupRemoveMembersModel model);
    // A removal's request under the `reseat` op: its `userIds` keep their seats.
    void groupReseat(server::GroupRemoveMembersModel model);
    void groupSetRoles(server::GroupSetRolesModel model);

    server::SpaceCreateResult spaceCreate(server::SpaceCreateModel model);
    server::SpaceGetResult spaceGet(server::SpaceIdModel model);
    server::SpaceGetKeyArchiveResult spaceGetKeyArchive(server::SpaceGetKeyArchiveModel model);
    server::SpaceListResult spaceList(server::SpaceListModel model);
    void spaceDelete(server::SpaceIdModel model);
    server::SpaceGetStatementsResult spaceGetStatements(server::SpaceGetStatementsModel model);
    void spaceAddRecipients(server::SpaceAddRecipientsModel model);
    // With `groups` or `users` set in the model this is `spaceRemoveRecipients`.
    server::SpaceRotateKeyResult spaceRotateKey(server::SpaceRotateKeyModel model);
    void spaceSetRoles(server::SpaceSetRolesModel model);
    void spaceUpdateRules(server::SpaceUpdateRulesModel model);
    void spaceUpdatePublicMeta(server::SpaceUpdateMetaModel model);
    void spaceUpdatePrivateMeta(server::SpaceUpdateMetaModel model);
    void groupSelfUpdate(server::GroupSelfUpdateModel model);
    void groupGenerateNewKey(server::GroupGenerateNewKeyModel model);
    server::GroupGetTreeCommitsResult groupGetTreeCommits(server::GroupGetTreeCommitsModel model);
    // The Epoch Ladder, fetched only when a client is actually reaching for an older epoch.
    server::GroupGetKeyArchiveResult groupGetKeyArchive(server::GroupGetKeyArchiveModel model);
    // Past epochs' key entries and grant keys, looked up by keyId or grant key.
    server::GroupGetEpochKeysResult groupGetEpochKeys(server::GroupGetEpochKeysModel model);
    // Appends a repair rung: any seated member holding both keys of the span.
    void groupRepairRung(server::GroupRepairRungModel model);

    void groupSendCustomEvent(server::GroupSendCustomEventModel model);

private:
    template<typename T>
    T request(const std::string& method, Poco::JSON::Object::Ptr params);
    Poco::Dynamic::Var request(const std::string& method, Poco::JSON::Object::Ptr params);

    std::shared_ptr<core::IGateway> _gateway;
};

} // namespace group
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_GROUP_SERVER_API_HPP_
