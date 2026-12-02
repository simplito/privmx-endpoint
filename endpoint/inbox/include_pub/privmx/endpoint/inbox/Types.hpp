#ifndef _PRIVMXLIB_ENDPOINT_INBOX_INBOXAPI_TYPES_HPP_
#define _PRIVMXLIB_ENDPOINT_INBOX_INBOXAPI_TYPES_HPP_

#include "privmx/endpoint/core/Types.hpp"
#include "privmx/endpoint/store/Types.hpp"
#include <cstdint>

namespace privmx {
namespace endpoint {
namespace inbox {

/**
 * Holds Inbox file configuration.
 */
struct FilesConfig {
    /**
     * minimum number of files required when sending inbox entry
     */
    int64_t minCount;

    /**
     * maximum number of files allowed when sending inbox entry
     */
    int64_t maxCount;

    /**
     * maximum file size allowed when sending inbox entry
     */
    int64_t maxFileSize;

    /**
     * maximum size of all files in total allowed when sending inbox entry
     */
    int64_t maxWholeUploadSize;
};

/**
 * Holds public information of an Inbox. 
 */
struct InboxPublicView {
    /**
     * ID of the Inbox
     */
    std::string inboxId;

    /**
     * version of the Inbox
     */
    int64_t version;

    /**
     * Inbox public metadata
     */
    core::Buffer publicMeta;
};

/**
 * Holds all available information about an Inbox.
 */
struct Inbox {
    /**
     * ID ot the Inbox
     */
    std::string inboxId;

    /**
     * ID of the Context
     */
    std::string contextId;

    /**
     * Inbox creation timestamp
     */
    int64_t createDate;

    /**
     * ID of user who created the Inbox
     */
    std::string creator;

    /**
     * Inbox last modification timestamp
     */
    int64_t lastModificationDate;

    /**
     * ID of the user who last modified the Inbox
     */
    std::string lastModifier;

    /**
     * list of users (their IDs) with access to the Inbox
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
     * Inbox public metadata
     */
    core::Buffer publicMeta;

    /**
     * Inbox private metadata
     */
    core::Buffer privateMeta;

    /**
     * Inbox files configuration
     */
    std::optional<FilesConfig> filesConfig;

    /**
     * Inbox policies
     */
    core::ContainerPolicyWithoutItem policy;

    /**
     * Set when retrieval or decryption of the Inbox failed, empty otherwise.
     */
    std::optional<core::Error> error;

    /**
     * Version of the Inbox data structure and how it is encoded/encrypted
     */
    int64_t schemaVersion;

    /**
     * list of groups granted access to this Inbox
     */
    std::vector<core::GroupGrant> groups;

    /**
     * IDs of the grantee groups that have rotated past the epoch this Inbox's current key was wrapped to.
     * Non-empty means the Inbox needs re-keying — rotateInboxKeys() re-wraps its key to the current epoch of
     * every grantee. Members of a stale group cannot read content written under the current key until then.
     */
    std::vector<std::string> staleGroups;
};

/**
 * Holds information about Inbox entry
 */
struct InboxEntry {
    /**
     * ID of the entry
     */
    std::string entryId;

    /**
     * ID of the Inbox
     */
    std::string inboxId;

    /**
     * entry data
     */
    core::Buffer data;

    /**
     * list of files attached to the entry
     */
    std::vector<store::File> files;

    /**
     * public key of the author of the entry
     */
    std::string authorPubKey;

    /**
     * Inbox entry creation timestamp
     */
    int64_t createDate;

    /**
     * Set when retrieval or decryption of the Inbox entry failed, empty otherwise.
     */
    std::optional<core::Error> error;

    /**
     * Version of the Entry data structure and how it is encoded/encrypted
     */
    int64_t schemaVersion;
};

enum EventType : int64_t {
    INBOX_CREATE = 0,
    INBOX_UPDATE = 1,
    INBOX_DELETE = 2,
    ENTRY_CREATE = 3,
    ENTRY_DELETE = 4,
    COLLECTION_CHANGE = 5,
};
enum EventSelectorType : int64_t {
    CONTEXT_ID = 0,
    INBOX_ID = 1,
    ENTRY_ID = 2,
};

} // namespace inbox
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_INBOX_INBOXAPI_TYPES_HPP_
