/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include "privmx/endpoint/core/UsersKeysResolver.hpp"

using namespace privmx::endpoint::core;

std::shared_ptr<UsersKeysResolver> UsersKeysResolver::create(
    const std::vector<std::string>& currentUserIds,
    const std::vector<std::string>& currentManagerIds,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const bool forceGenerateNewKey,
    const DecryptedEncKeyV2& moduleCurrentKey
) {
    auto instance = std::make_shared<UsersKeysResolver>();
    instance->init(currentUserIds, currentManagerIds, users, managers, forceGenerateNewKey, moduleCurrentKey);
    return instance;
}

void UsersKeysResolver::init(
    const std::vector<std::string>& currentUserIds,
    const std::vector<std::string>& currentManagerIds,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const bool forceGenerateNewKey,
    const DecryptedEncKeyV2& moduleCurrentKey
) {
    auto oldUsersIds{core::EndpointUtils::uniqueList(currentUserIds, currentManagerIds)};

    _new_users = core::EndpointUtils::uniqueListUserWithPubKey(users, managers);
    auto newUsersIds{core::EndpointUtils::usersWithPubKeyToIds(_new_users)};
    auto deletedUsersIds{core::EndpointUtils::getDifference(oldUsersIds, newUsersIds)};
    auto addedUsersIds{core::EndpointUtils::getDifference(newUsersIds, oldUsersIds)};

    // The diff is by userId, so a user given a new Context pubkey shows none: `forceGenerateNewKey` is how a
    // manager re-wraps the history to the roster's current pubkeys.
    if (moduleCurrentKey.dataStructureVersion < 2 || forceGenerateNewKey) {
        _usersToAddMissingKey = _new_users;
    } else {
        for (auto new_user : _new_users) {
            if (std::find(addedUsersIds.begin(), addedUsersIds.end(), new_user.userId) != addedUsersIds.end()) {
                _usersToAddMissingKey.push_back(new_user);
            }
        }
    }
    // A V1 current key is unsigned, so it is never written under nor re-wrapped: the update replaces it.
    _needNewKey = deletedUsersIds.size() > 0 || forceGenerateNewKey || moduleCurrentKey.dataStructureVersion < 2;
}

std::vector<UserWithPubKey> UsersKeysResolver::getUsersToAddKey() {
    return _usersToAddMissingKey;
}

std::vector<UserWithPubKey> UsersKeysResolver::getNewUsers() {
    return _new_users;
}

bool UsersKeysResolver::doNeedNewKey() {
    return _needNewKey;
}
