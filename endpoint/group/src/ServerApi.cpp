#include "privmx/endpoint/group/ServerApi.hpp"
#include <privmx/utils/JsonHelper.hpp>

using namespace privmx::endpoint::group;
using namespace privmx::endpoint;

ServerApi::ServerApi(privmx::privfs::RpcGateway::Ptr gateway) : _gateway(gateway) {}

server::GroupCreateResult ServerApi::groupCreate(server::GroupCreateModel model) {
    auto json = model.toJSON();
    if (json->has("type") && json->get("type").toString().empty()) {
        json->remove("type");
    }
    return request<server::GroupCreateResult>("groupCreate", json);
}

void ServerApi::groupUpdatePublicMeta(server::GroupUpdatePublicMetaModel model) {
    request("groupUpdatePublicMeta", model.toJSON());
}

void ServerApi::groupUpdatePrivateMeta(server::GroupUpdatePrivateMetaModel model) {
    request("groupUpdatePrivateMeta", model.toJSON());
}

void ServerApi::groupUpdatePolicy(server::GroupUpdatePolicyModel model) {
    request("groupUpdatePolicy", model.toJSON());
}

void ServerApi::groupDelete(server::GroupDeleteModel model) {
    request("groupDelete", model.toJSON());
}

server::GroupGetPublicKeyResult ServerApi::groupGetPublicKey(server::GroupGetPublicKeyModel model) {
    return request<server::GroupGetPublicKeyResult>("groupGetPublicKey", model.toJSON());
}
void ServerApi::groupSetVisibility(server::GroupSetVisibilityModel model) {
    request("groupSetVisibility", model.toJSON());
}
server::GroupGetResult ServerApi::groupGet(server::GroupGetModel model) {
    return request<server::GroupGetResult>("groupGet", model.toJSON());
}

server::GroupListResult ServerApi::groupList(server::GroupListModel model) {
    return request<server::GroupListResult>("groupList", model.toJSON());
}

server::GroupGetManyResult ServerApi::groupGetMany(server::GroupGetManyModel model) {
    return request<server::GroupGetManyResult>("groupGetMany", model.toJSON());
}

void ServerApi::groupAddMembers(server::GroupAddMembersModel model) {
    request("groupAddMembers", model.toJSON());
}

void ServerApi::groupRemoveMembers(server::GroupRemoveMembersModel model) {
    request("groupRemoveMembers", model.toJSON());
}

void ServerApi::groupReseat(server::GroupRemoveMembersModel model) {
    request("groupReseat", model.toJSON());
}

void ServerApi::groupSetRoles(server::GroupSetRolesModel model) {
    request("groupSetRoles", model.toJSON());
}

server::SpaceCreateResult ServerApi::spaceCreate(server::SpaceCreateModel model) {
    return request<server::SpaceCreateResult>("spaceCreate", model.toJSON());
}

server::SpaceGetResult ServerApi::spaceGet(server::SpaceIdModel model) {
    return request<server::SpaceGetResult>("spaceGet", model.toJSON());
}

server::SpaceGetKeyArchiveResult ServerApi::spaceGetKeyArchive(server::SpaceGetKeyArchiveModel model) {
    return request<server::SpaceGetKeyArchiveResult>("spaceGetKeyArchive", model.toJSON());
}

server::SpaceListResult ServerApi::spaceList(server::SpaceListModel model) {
    return request<server::SpaceListResult>("spaceList", model.toJSON());
}

server::SpaceGetStatementsResult ServerApi::spaceGetStatements(server::SpaceGetStatementsModel model) {
    return request<server::SpaceGetStatementsResult>("spaceGetStatements", model.toJSON());
}

void ServerApi::spaceDelete(server::SpaceIdModel model) {
    request("spaceDelete", model.toJSON());
}

void ServerApi::spaceAddRecipients(server::SpaceAddRecipientsModel model) {
    request("spaceAddRecipients", model.toJSON());
}

server::SpaceRotateKeyResult ServerApi::spaceRotateKey(server::SpaceRotateKeyModel model) {
    const bool removal = model.groups.has_value() || model.users.has_value();
    return request<server::SpaceRotateKeyResult>(removal ? "spaceRemoveRecipients" : "spaceRotateKey", model.toJSON());
}

void ServerApi::spaceSetRoles(server::SpaceSetRolesModel model) {
    request("spaceSetRoles", model.toJSON());
}

void ServerApi::spaceUpdateRules(server::SpaceUpdateRulesModel model) {
    request("spaceUpdateRules", model.toJSON());
}

void ServerApi::spaceUpdatePublicMeta(server::SpaceUpdateMetaModel model) {
    request("spaceUpdatePublicMeta", model.toJSON());
}

void ServerApi::spaceUpdatePrivateMeta(server::SpaceUpdateMetaModel model) {
    request("spaceUpdatePrivateMeta", model.toJSON());
}

void ServerApi::groupSelfUpdate(server::GroupSelfUpdateModel model) {
    request("groupSelfUpdate", model.toJSON());
}

void ServerApi::groupGenerateNewKey(server::GroupGenerateNewKeyModel model) {
    request("groupGenerateNewKey", model.toJSON());
}

server::GroupGetTreeCommitsResult ServerApi::groupGetTreeCommits(server::GroupGetTreeCommitsModel model) {
    return request<server::GroupGetTreeCommitsResult>("groupGetTreeCommits", model.toJSON());
}

server::GroupGetKeyArchiveResult ServerApi::groupGetKeyArchive(server::GroupGetKeyArchiveModel model) {
    return request<server::GroupGetKeyArchiveResult>("groupGetKeyArchive", model.toJSON());
}

server::GroupGetEpochKeysResult ServerApi::groupGetEpochKeys(server::GroupGetEpochKeysModel model) {
    return request<server::GroupGetEpochKeysResult>("groupGetEpochKeys", model.toJSON());
}

void ServerApi::groupRepairRung(server::GroupRepairRungModel model) {
    request("groupRepairRung", model.toJSON());
}

void ServerApi::groupSendCustomEvent(server::GroupSendCustomEventModel model) {
    request("groupSendCustomEvent", model.toJSON());
}

template<class T>
T ServerApi::request(const std::string& method, Poco::JSON::Object::Ptr params) {
    return T::fromJSON(_gateway->request("context." + method, params));
}

Poco::Dynamic::Var ServerApi::request(const std::string& method, Poco::JSON::Object::Ptr params) {
    return _gateway->request("context." + method, params);
}
