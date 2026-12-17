/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_CORE_USERS_KEYS_RESOLVER_HPP_
#define _PRIVMXLIB_ENDPOINT_CORE_USERS_KEYS_RESOLVER_HPP_

#include <algorithm>
#include <map>
#include <memory>
#include <privmx/endpoint/core/CoreTypes.hpp>
#include <privmx/endpoint/core/EndpointUtils.hpp>
#include <privmx/endpoint/core/Utils.hpp>
#include <set>
#include <string>
#include <vector>

namespace privmx {
namespace endpoint {
namespace core {

class UsersKeysResolver {
public:
    template<typename ModuleStructAsTypedObj>
    static auto create(
        ModuleStructAsTypedObj moduleObj,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const bool forceGenerateNewKey,
        const DecryptedEncKeyV2& moduleCurrentKey
    ) -> decltype(moduleObj.users, moduleObj.managers, std::shared_ptr<UsersKeysResolver>());

    static std::shared_ptr<UsersKeysResolver> create(
        const std::vector<std::string>& currentUserIds,
        const std::vector<std::string>& currentManagerIds,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const bool forceGenerateNewKey,
        const DecryptedEncKeyV2& moduleCurrentKey
    );

    std::vector<core::UserWithPubKey> getUsersToAddKey();
    std::vector<core::UserWithPubKey> getNewUsers();
    bool doNeedNewKey();

private:
    template<typename ModuleStructAsTypedObj>
    auto init(
        ModuleStructAsTypedObj moduleObj,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const bool forceGenerateNewKey,
        const DecryptedEncKeyV2& moduleCurrentKey
    ) -> decltype(moduleObj.users, moduleObj.managers, void());

    void init(
        const std::vector<std::string>& currentUserIds,
        const std::vector<std::string>& currentManagerIds,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const bool forceGenerateNewKey,
        const DecryptedEncKeyV2& moduleCurrentKey
    );

    std::vector<core::UserWithPubKey> _usersToAddMissingKey;
    std::vector<core::UserWithPubKey> _new_users;

    bool _needNewKey;
};

template<typename ModuleStructAsTypedObj>
auto UsersKeysResolver::create(
    ModuleStructAsTypedObj moduleObj,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const bool forceGenerateNewKey,
    const DecryptedEncKeyV2& moduleCurrentKey
) -> decltype(moduleObj.users, moduleObj.managers, std::shared_ptr<UsersKeysResolver>()) {
    auto instance = std::make_shared<UsersKeysResolver>();
    instance->init(moduleObj, users, managers, forceGenerateNewKey, moduleCurrentKey);
    return instance;
}

template<typename ModuleStructAsTypedObj>
auto UsersKeysResolver::init(
    ModuleStructAsTypedObj moduleObj,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const bool forceGenerateNewKey,
    const DecryptedEncKeyV2& moduleCurrentKey
) -> decltype(moduleObj.users, moduleObj.managers, void()) {
    auto usersVec{std::vector<std::string>(moduleObj.users.begin(), moduleObj.users.end())};
    auto managersVec{std::vector<std::string>(moduleObj.managers.begin(), moduleObj.managers.end())};
    auto oldUsersIds{core::EndpointUtils::uniqueList(usersVec, managersVec)};

    _new_users = core::EndpointUtils::uniqueListUserWithPubKey(users, managers);
    auto newUsersIds{core::EndpointUtils::usersWithPubKeyToIds(_new_users)};
    auto deletedUsersIds{core::EndpointUtils::getDifference(oldUsersIds, newUsersIds)};
    auto addedUsersIds{core::EndpointUtils::getDifference(newUsersIds, oldUsersIds)};

    // The diff is by userId, so a user given a new Context pubkey shows none: `forceGenerateNewKey` is how a
    // manager re-wraps the history to the roster's current pubkeys. A V1 key is unsigned, so it is replaced.
    if (moduleCurrentKey.dataStructureVersion < 2 || forceGenerateNewKey) {
        _usersToAddMissingKey = _new_users;
    } else {
        for (auto new_user : _new_users) {
            if (std::find(addedUsersIds.begin(), addedUsersIds.end(), new_user.userId) != addedUsersIds.end()) {
                _usersToAddMissingKey.push_back(new_user);
            }
        }
    }
    _needNewKey = deletedUsersIds.size() > 0 || forceGenerateNewKey;
}

} // namespace core
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_CORE_USERS_KEYS_RESOLVER_HPP_