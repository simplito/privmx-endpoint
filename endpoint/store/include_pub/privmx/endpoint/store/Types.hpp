#ifndef _PRIVMXLIB_ENDPOINT_STORE_STOREAPI_TYPES_HPP_
#define _PRIVMXLIB_ENDPOINT_STORE_STOREAPI_TYPES_HPP_

#include "privmx/endpoint/core/Buffer.hpp"
#include "privmx/endpoint/core/Types.hpp"
#include <cstdint>

namespace privmx {
namespace endpoint {
namespace store {

/**
 * Holds file's information created by server
 */
struct ServerFileInfo {
    /**
     * ID of the Store
     */
    std::string storeId;

    /**
     * ID of the file
     */
    std::string fileId;

    /**
     * file's creation timestamp
     */
    int64_t createDate;

    /**
     * ID of the user who created the file
     */
    std::string author;

    /**
     * file's last modification timestamp
     */
    int64_t lastModificationDate;

    /**
     * ID of the user who last modified the file
     */
    std::string lastModifier;
};

/**
 * Holds information about the file change.
 * 
 */
struct FileChange {
    /**
     * position of the first changed chunk
     */
    int64_t pos;
    /**
     * length aligned to full chunks
     */
    int64_t length;
    /**
     * remove all data 
     */
    bool truncate;
};

/**
 * Holds information about the file.
 * 
 */
struct File {

    /**
     * file's information created by server
     */
    ServerFileInfo info;

    /**
     * file's public metadata
     */
    core::Buffer publicMeta;

    /**
     * file's private metadata
     */
    core::Buffer privateMeta;

    /**
     * file's size
     */
    int64_t size;

    /**
     * public key of the user who last modified the file
     */
    std::string lastModifierPubKey;

    /**
     * Set when retrieval or decryption of the file failed, empty otherwise.
     */
    std::optional<core::Error> error;

    /**
     * Version of the file data structure and how it is encoded/encrypted
     */
    int64_t schemaVersion;

    /**
     * randomWrite is enabled 
     */
    bool randomWrite;
};

/**
 * Holds all available information about a Store.
 */
struct Store {

    /**
     * ID ot the Store
     */
    std::string storeId;

    /**
     * ID of the Context
     */
    std::string contextId;

    /**
     * Store creation timestamp
     */
    int64_t createDate;

    /**
     * ID of user who created the Store
     */
    std::string creator;

    /**
     * Store last modification timestamp
     */
    int64_t lastModificationDate;

    /**
     * timestamp of last created file
     */
    int64_t lastFileDate;

    /**
     * ID of the user who last modified the Store
     */
    std::string lastModifier;

    /**
     * list of users (their IDs) with access to the Store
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
     * Store's public metadata
     */
    core::Buffer publicMeta;

    /**
     * Store's private metadata
     */
    core::Buffer privateMeta;

    /**
     * Store's policies
     */
    core::ContainerPolicy policy;

    /**
     * total number of files in the Store
     */
    int64_t filesCount;

    /**
     * Set when retrieval or decryption of the Store failed, empty otherwise.
     */
    std::optional<core::Error> error;

    /**
     * Version of the Store data structure and how it is encoded/encrypted
     */
    int64_t schemaVersion;

    /**
     * list of groups granted access to this Store
     */
    std::vector<core::GroupGrant> groups;

    /**
     * IDs of the grantee groups that have rotated past the epoch this Store's current key was wrapped to.
     * Non-empty means the Store needs re-keying — rotateStoreKeys() re-wraps its key to the current epoch of
     * every grantee. Members of a stale group cannot read content written under the current key until then.
     */
    std::vector<std::string> staleGroups;
};

enum EventType : int64_t {
    STORE_CREATE = 0,
    STORE_UPDATE = 1,
    STORE_DELETE = 2,
    STORE_STATS = 3,
    FILE_CREATE = 4,
    FILE_UPDATE = 5,
    FILE_DELETE = 6,
    COLLECTION_CHANGE = 7,
};

enum EventSelectorType : int64_t {
    CONTEXT_ID = 0,
    STORE_ID = 1,
    FILE_ID = 2,
};

} // namespace store
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STORE_STOREAPI_HPP_
