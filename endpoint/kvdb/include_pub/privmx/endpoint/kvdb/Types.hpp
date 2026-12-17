#ifndef _PRIVMXLIB_ENDPOINT_KVDB_KVDBAPI_TYPES_HPP_
#define _PRIVMXLIB_ENDPOINT_KVDB_KVDBAPI_TYPES_HPP_

#include "privmx/endpoint/core/Buffer.hpp"
#include "privmx/endpoint/core/Types.hpp"
#include <cstdint>

namespace privmx {
namespace endpoint {
namespace kvdb {

/**
 * Holds all available information about a Kvdb.
 */
struct Kvdb {

    /**
     * ID of the Context
     */
    std::string contextId;

    /**
     * ID of the Kvdb
     */
    std::string kvdbId;

    /**
     * Kvdb creation timestamp
     */
    int64_t createDate;

    /**
     * ID of user who created the Kvdb
     */
    std::string creator;

    /**
     * Kvdb last modification timestamp
     */
    int64_t lastModificationDate;

    /**
     * ID of the user who last modified the Kvdb
     */
    std::string lastModifier;

    /**
     * list of users (their IDs) with access to the Kvdb
     */
    std::vector<std::string> users;

    /**
     * list of users (their IDs) with management rights
     */
    std::vector<std::string> managers;

    /**
     * version number (changes on updates)
     */
    int64_t version;

    /**
     * Kvdb's public metadata
     */
    core::Buffer publicMeta;

    /**
     * Kvdb's private metadata
     */
    core::Buffer privateMeta;

    /**
     * total number of entries in the Kvdb
     */
    int64_t entries;

    /**
     * Timestamp of the last added entry
     */
    int64_t lastEntryDate;

    /**
     * Kvdb's policies
     */
    core::ContainerPolicy policy;

    /**
     * Set when retrieval or decryption failed, empty otherwise.
     */
    std::optional<core::Error> error;

    /**
     * Version of the Kvdb data structure and how it is encoded/encrypted
     */
    int64_t schemaVersion;

    /**
     * list of groups granted access to this Kvdb
     */
    std::vector<core::GroupGrant> groups;

    /**
     * IDs of the grantee groups that have rotated past the epoch this Kvdb's current key was wrapped to.
     * Non-empty means the Kvdb needs re-keying — rotateKvdbKeys() re-wraps its key to the current epoch of
     * every grantee. Members of a stale group cannot read content written under the current key until then.
     */
    std::vector<std::string> staleGroups;
};

/**
 * Holds Kvdb entry's information created by the server
 */
struct ServerKvdbEntryInfo {
    /**
     * ID of the Kvdb
     */
    std::string kvdbId;

    /**
     * Kvdb entry's key
     */
    std::string key;

    /**
     * Entry's creation timestamp
     */
    int64_t createDate;

    /**
     * ID of the user who created the entry
     */
    std::string author;

    /**
     * Entry's last modification timestamp
     */
    int64_t lastModificationDate;

    /**
     * ID of the user who last modified the entry
     */
    std::string lastModifier;
};

/**
 * Holds all available information about a Entry.
 */
struct KvdbEntry {

    /**
     * Entry information created by server
     */
    ServerKvdbEntryInfo info;

    /**
     * Entry public metadata
     */
    core::Buffer publicMeta;

    /**
     * Entry private metadata
     */
    core::Buffer privateMeta;

    /**
     * Entry data
     */
    core::Buffer data;

    /**
     * public key of the user who last modified the entry
     */
    std::string lastModifierPubKey;

    /**
     * version number (changes on every on existing item)
     */
    int64_t version;

    /**
     * Set when retrieval or decryption failed, empty otherwise.
     */
    std::optional<core::Error> error;

    /**
     * Version of the Entry data structure and how it is encoded/encrypted
     */
    int64_t schemaVersion;
};

enum EventType : int64_t {
    KVDB_CREATE = 0,
    KVDB_UPDATE = 1,
    KVDB_DELETE = 2,
    KVDB_STATS = 3,
    ENTRY_CREATE = 4,
    ENTRY_UPDATE = 5,
    ENTRY_DELETE = 6,
    COLLECTION_CHANGE = 7,
};

enum EventSelectorType : int64_t {
    CONTEXT_ID = 0,
    KVDB_ID = 1
};

} // namespace kvdb
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_KVDB_KVDBAPI_TYPES_HPP_
