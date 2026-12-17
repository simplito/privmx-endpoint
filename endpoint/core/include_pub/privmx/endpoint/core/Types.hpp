#ifndef _PRIVMXLIB_ENDPOINT_CORE_TYPES_HPP_
#define _PRIVMXLIB_ENDPOINT_CORE_TYPES_HPP_

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace privmx {
namespace endpoint {
namespace core {

template<typename T>
/**
* Contains results of listing methods.
*/
struct PagingList {
    /**
     * total items available to get
     */
    int64_t totalAvailable;

    /**
     * list of items read during single method call
     */
    std::vector<T> readItems;
};

/**
 * Contains query parameters for methods returning lists (PagingList).
 */
struct PagingQuery {
    /**
     * number of elements to skip from result
     */
    int64_t skip;

    /**
     * limit of elements to return for query
     */
    int64_t limit;

    /**
     * order of elements in result ("asc" for ascending, "desc" for descending)
     */
    std::string sortOrder;

    /**
     * ID of the element from which query results should start
     */
    std::optional<std::string> lastId;

    /**
     * field name to sort elements by
     */
    std::optional<std::string> sortBy;

    /**
     * extra query parameters in serialized JSON  
     */
    std::optional<std::string> queryAsJson;
};

/**
 * Contains base Context information.
 */
struct Context {
    /**
     * ID of the user requesting information
     */
    std::string userId;

    /**
     * ID of the Context
     */
    std::string contextId;
};

/**
 * Contains ID of a user and the corresponding public key.
 */
struct UserWithPubKey {
    /**
     * ID of the user
     */
    std::string userId;

    /**
     * user's public key
     */
    std::string pubKey;
};

/**
 * Contains information about the change of user status.
*/
struct UserStatusChange {
    /**
     * User status change action, which can be "login" or "logout"
    */
    std::string action;

    /**
     * Timestamp of the change
    */
    int64_t timestamp;
};

/**
 * Contains information about the user, their status, and the last status change.
*/
struct UserInfo {
    /**
     * User public key and their ID
    */
    UserWithPubKey user;

    /**
     * Determines whether the user is connected to Bridge
    */
    bool isActive;

    /**
     * User last status change or no value if they have never logged in
    */
    std::optional<UserStatusChange> lastStatusChange;
};

/**
 * Contains container's policies.
 */
struct ContainerPolicyWithoutItem {
    /** 
     * Determine who can get a container 
     */
    std::optional<std::string> get;
    /** 
     * Determine who can update a container 
     */
    std::optional<std::string> update;
    /** 
     * Determine who can delete a container 
     */
    std::optional<std::string> delete_;
    /** 
     * Determine who can update policy 
     */
    std::optional<std::string> updatePolicy;
    /** 
     * Determine whether the updater can be removed from the list of managers 
     */
    std::optional<std::string> updaterCanBeRemovedFromManagers;
    /**
     * Determine whether the owner can be removed from the list of managers
     */
    std::optional<std::string> ownerCanBeRemovedFromManagers;
    /**
     * Determine who can rotate container keys (re-encrypt for current members without changing data or membership)
     */
    std::optional<std::string> rotateKeys;
    /**
     * Enforce forward secrecy: block writes when group grants are stale after a group key rotation
     */
    std::optional<std::string> forwardSecrecy;
    /**
     * Determine which set of cryptographic algorithms is used to encrypt new data in the container.
     *
     * Affects writes only - reads always follow the suite recorded in the data itself, so a container
     * may hold objects written under several suites at once.
     */
    std::optional<std::string> cryptoSuite;
};

/**
 * Contains container items policies.
 */
struct ItemPolicy {
    /** 
     * Determine who can get an item
     */
    std::optional<std::string> get;
    /** 
     * Determine who can list items created by me 
     */
    std::optional<std::string> listMy;
    /** 
     * Determine who can list all items
     */
    std::optional<std::string> listAll;
    /** 
     * Determine who can create an item 
     */
    std::optional<std::string> create;
    /**
     *  Determine who can update an item
     */
    std::optional<std::string> update;
    /** 
     * Determine who can delete an item 
     */
    std::optional<std::string> delete_;
};

/**
 * Contains container and its items policies.
 */
struct ContainerPolicy : public ContainerPolicyWithoutItem {
    /** 
     * Policy for container's items
     */
    std::optional<ItemPolicy> item;
};

/**
 * PrivMX Bridge server instance verification options using a PKI server.
 */
struct PKIVerificationOptions {
    /** 
     * Bridge public Key.
     */
    std::optional<std::string> bridgePubKey;
    /** 
     * Bridge instance Id given by PKI.
     */
    std::optional<std::string> bridgeInstanceId;
};

/**
 * Bridge server identification details.
 */
struct BridgeIdentity {
    /**
     * Bridge URL.
     */
    std::string url;
    /** 
     * Bridge public Key.
     */
    std::optional<std::string> pubKey;
    /** 
     * Bridge instance Id given by PKI.
     */
    std::optional<std::string> instanceId;
};

enum EventType : int64_t {
    USER_ADD = 0,
    USER_REMOVE = 1,
    USER_STATUS = 2
};

enum EventSelectorType : int64_t {
    CONTEXT_ID = 0
};

/**
 * Represents a group granted access to a container.
 */
struct GroupGrant {
    /**
     * ID of the group
     */
    std::string groupId;

    /**
     * Role held by the group in the container ("user" or "manager")
     */
    std::string role;
};

/**
 * Carries the group's verified public key along with grant info,
 * used when granting a group access to a container.
 */
struct GroupGrantWithKey {
    /**
     * ID of the group
     */
    std::string groupId;

    /**
     * Role held by the group in the container ("user" or "manager")
     */
    std::string role;

    /**
     * Verified group identity public key (base58-DER encoded)
     */
    std::string groupPubKey;

    /**
     * Epoch at which groupPubKey was verified (= group.keyVersion; required for Phase 2
     * lazy re-key so the bridge can enforce per-epoch coverage). Default 0 for Phase-1 compat.
     */
    int64_t groupEpoch = 0;
};

/**
 * A failure reported through a returned struct instead of a thrown exception. Carries the same
 * information a caught core::Exception would, so a partially decrypted result can still be inspected.
 */
struct Error {
    /**
     * Error name.
     */
    std::string name;
    /**
     * Scope telling from which part of endpoint the error was produced.
     */
    std::string scope;
    /**
     * Unique code representing each possible core::Exception.
     */
    unsigned int code;
    /**
     * Simple message explaining what happened.
     */
    std::string message;
    /**
     * Extra information, for when the one line message is not enough to show the full scope of what happened.
     */
    std::string description;
    /**
     * Equivalent of core::Exception::what() - the message, the description and any cause, joined into one line.
     */
    std::string _what;
};

} // namespace core
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_CORE_TYPES_HPP_
