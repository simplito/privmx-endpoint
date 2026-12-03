#ifndef _PRIVMXLIB_ENDPOINT_GROUP_ENCRYPTORS_GROUP_GROUPDATAENCRYPTORV5_HPP_
#define _PRIVMXLIB_ENDPOINT_GROUP_ENCRYPTORS_GROUP_GROUPDATAENCRYPTORV5_HPP_

#include <privmx/endpoint/core/CoreTypes.hpp>
#include <privmx/endpoint/core/encryptors/DIO/DIOEncryptorV1.hpp>
#include <privmx/endpoint/core/encryptors/DataInnerEncryptorV4.hpp>
#include <privmx/endpoint/core/encryptors/module/Constants.hpp>

#include "privmx/endpoint/group/encryptors/group/DynamicTypes.hpp"
#include "privmx/endpoint/group/encryptors/group/Types.hpp"

namespace privmx {
namespace endpoint {
namespace group {

// Three envelopes, one per plane, each checking only its own field checksums so the three stay separately
// writable. One signature per envelope: the DIO, whose field checksums are what makes the fields authentic. The
// encrypted fields are AES-256-CBC with HMAC-SHA256 under the epoch's key, so they also refuse anybody without it. Driven from `GroupDataSchemaMapper`: `TypedDataSchemaStrategyV5` routes one envelope under one key.
class GroupDataEncryptorV5 {
public:
    dynamic::EncryptedGroupRosterV5 encryptRoster(
        const GroupRosterToEncryptV5& data,
        const privmx::crypto::PrivateKey& authorPrivateKey,
        const std::string& encryptionKey
    );
    DecryptedGroupRosterV5 decryptRoster(
        const dynamic::EncryptedGroupRosterV5& encryptedData,
        const std::string& encryptionKey
    );
    core::DataIntegrityObject getRosterDIOAndAssertIntegrity(const dynamic::EncryptedGroupRosterV5& encryptedData);

    // Takes no encryption key: no field of the public plane is encrypted, each is covered by the DIO's checksum. Whether the
    // entry is attested is the `publicMetaTag` check in `GroupDataSchemaMapper`, not optional for a key holder.
    dynamic::EncryptedGroupPublicMetaV5 encryptPublicMeta(
        const GroupPublicMetaToEncryptV5& data,
        const privmx::crypto::PrivateKey& authorPrivateKey
    );
    DecryptedGroupPublicMetaV5 extractPublicMeta(const dynamic::EncryptedGroupPublicMetaV5& encryptedData);
    core::DataIntegrityObject getPublicMetaDIOAndAssertIntegrity(
        const dynamic::EncryptedGroupPublicMetaV5& encryptedData
    );

    dynamic::EncryptedGroupPrivateMetaV5 encryptPrivateMeta(
        const GroupPrivateMetaToEncryptV5& data,
        const privmx::crypto::PrivateKey& authorPrivateKey,
        const std::string& encryptionKey
    );
    DecryptedGroupPrivateMetaV5 decryptPrivateMeta(
        const dynamic::EncryptedGroupPrivateMetaV5& encryptedData,
        const std::string& encryptionKey
    );
    core::DataIntegrityObject getPrivateMetaDIOAndAssertIntegrity(
        const dynamic::EncryptedGroupPrivateMetaV5& encryptedData
    );

    // A metadata plane's `meta` field, unsigned: call only after that plane's `get*DIOAndAssertIntegrity`.
    dynamic::MetaBlock decodeMetaBlock(const std::string& encoded);

    // The roster's `internalMeta` read through the view, never without its DIO: the signature, the creator being
    // the envelope's author, and the checksum over the ciphertext. Throws on any of them failing.
    core::ModuleInternalMetaV5 decryptInternalMeta(
        const dynamic::EncryptedGroupInternalMetaViewV5& view,
        const std::string& encryptionKey
    );

private:
    // Decrypted, not verified: only for a ciphertext whose roster DIO checksum the caller has already checked.
    core::ModuleInternalMetaV5 decryptInternalMetaField(const std::string& encoded, const std::string& encryptionKey);
    // Only the roster envelope carries `internalMeta` — the module's own identity is read from nowhere else.
    std::string encodeInternalMeta(const core::ModuleInternalMetaV5& internalMeta, const std::string& encryptionKey);

    void assertRosterFormat(const dynamic::EncryptedGroupRosterV5& encryptedData);
    void assertPublicMetaFormat(const dynamic::EncryptedGroupPublicMetaV5& encryptedData);
    void assertPrivateMetaFormat(const dynamic::EncryptedGroupPrivateMetaV5& encryptedData);
    core::DataInnerEncryptorV4 _innerEncryptor;
    core::DIOEncryptorV1 _DIOEncryptor;
};

} // namespace group
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_GROUP_ENCRYPTORS_GROUP_GROUPDATAENCRYPTORV5_HPP_
