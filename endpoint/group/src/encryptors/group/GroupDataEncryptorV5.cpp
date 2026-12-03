#include "privmx/endpoint/group/encryptors/group/GroupDataEncryptorV5.hpp"
#include "privmx/endpoint/core/CoreException.hpp"
#include "privmx/endpoint/core/encryptors/module/DynamicTypes.hpp"
#include <privmx/crypto/Crypto.hpp>
#include <privmx/endpoint/core/encryptors/module/Constants.hpp>
#include <privmx/utils/Utils.hpp>

#include "privmx/endpoint/group/GroupException.hpp"

using namespace privmx::endpoint::group;
using namespace privmx::endpoint;

std::string GroupDataEncryptorV5::encodeInternalMeta(
    const core::ModuleInternalMetaV5& internalMeta,
    const std::string& encryptionKey
) {
    core::dynamic::ModuleInternalMetaV5 internalMetaObj{
        .secret = internalMeta.secret, .resourceId = internalMeta.resourceId, .randomId = internalMeta.randomId
    };
    return _innerEncryptor.encode(
        _innerEncryptor.encrypt(core::Buffer::from(internalMetaObj.serialize()), encryptionKey)
    );
}

core::ModuleInternalMetaV5 GroupDataEncryptorV5::decryptInternalMeta(
    const dynamic::EncryptedGroupInternalMetaViewV5& view,
    const std::string& encryptionKey
) {
    if (view.version != core::ModuleDataSchema::Version::VERSION_5) {
        throw InvalidEncryptedGroupDataVersionException(std::to_string(view.version));
    }
    // The signed DIO, not just a signature over the field: this yields the container's `secret`, which must stay
    // tied to the identity, context and resource the DIO commits to.
    auto dio = _DIOEncryptor.decodeAndVerify(view.dio);
    if (dio.creatorPubKey != view.authorPubKey ||
        dio.fieldChecksums.at("internalMeta") != privmx::crypto::Crypto::sha256(view.internalMeta)) {
        throw core::InvalidDataIntegrityObjectChecksumException();
    }
    return decryptInternalMetaField(view.internalMeta, encryptionKey);
}

core::ModuleInternalMetaV5 GroupDataEncryptorV5::decryptInternalMetaField(
    const std::string& encoded,
    const std::string& encryptionKey
) {
    auto raw = _innerEncryptor.decrypt(_innerEncryptor.decode(encoded), encryptionKey);
    auto parsed = core::dynamic::ModuleInternalMetaV5::fromJSON(privmx::utils::Utils::parseJsonObject(raw.stdString()));
    return core::ModuleInternalMetaV5{
        .secret = parsed.secret, .resourceId = parsed.resourceId, .randomId = parsed.randomId
    };
}

dynamic::EncryptedGroupRosterV5 GroupDataEncryptorV5::encryptRoster(
    const GroupRosterToEncryptV5& data,
    const privmx::crypto::PrivateKey& authorPrivateKey,
    const std::string& encryptionKey
) {
    dynamic::EncryptedGroupRosterV5 result;
    result.version = core::ModuleDataSchema::Version::VERSION_5;
    std::unordered_map<std::string, std::string> fieldChecksums;

    result.internalMeta = encodeInternalMeta(data.internalMeta, encryptionKey);
    fieldChecksums.insert(std::make_pair("internalMeta", privmx::crypto::Crypto::sha256(result.internalMeta)));

    result.membership = _innerEncryptor.encode(
        core::Buffer::from(privmx::utils::Utils::stringifyVar(data.membership.toJSON()))
    );
    fieldChecksums.insert(std::make_pair("membership", privmx::crypto::Crypto::sha256(result.membership)));

    result.authorPubKey = authorPrivateKey.getPublicKey().toBase58DER();
    core::ExpandedDataIntegrityObject expandedDio = {data.dio, .structureVersion = 5, .fieldChecksums = fieldChecksums};
    result.dio = _DIOEncryptor.signAndEncode(expandedDio, authorPrivateKey);
    return result;
}

DecryptedGroupRosterV5 GroupDataEncryptorV5::decryptRoster(
    const dynamic::EncryptedGroupRosterV5& encryptedData,
    const std::string& encryptionKey
) {
    DecryptedGroupRosterV5 result;
    result.dataStructureVersion = core::ModuleDataSchema::Version::VERSION_5;
    try {
        result.dio = getRosterDIOAndAssertIntegrity(encryptedData);
        result.authorPubKey = encryptedData.authorPubKey;

        result.internalMeta = decryptInternalMetaField(encryptedData.internalMeta, encryptionKey);

        auto membershipRaw = _innerEncryptor.decode(encryptedData.membership);
        result.membership = dynamic::MembershipBlock::fromJSON(
            privmx::utils::Utils::parseJsonObject(membershipRaw.stdString())
        );
    } catch (const privmx::endpoint::core::Exception& e) { result.error = core::asError(e); } catch (...) {
        result.error = core::unknownError("decrypting group data");
    }
    return result;
}

core::DataIntegrityObject GroupDataEncryptorV5::getRosterDIOAndAssertIntegrity(
    const dynamic::EncryptedGroupRosterV5& encryptedData
) {
    assertRosterFormat(encryptedData);
    auto dio = _DIOEncryptor.decodeAndVerify(encryptedData.dio);
    if (dio.structureVersion != core::ModuleDataSchema::Version::VERSION_5 ||
        dio.creatorPubKey != encryptedData.authorPubKey ||
        dio.fieldChecksums.at("internalMeta") != privmx::crypto::Crypto::sha256(encryptedData.internalMeta) ||
        dio.fieldChecksums.at("membership") != privmx::crypto::Crypto::sha256(encryptedData.membership)) {
        throw core::InvalidDataIntegrityObjectChecksumException();
    }
    return dio;
}

void GroupDataEncryptorV5::assertRosterFormat(const dynamic::EncryptedGroupRosterV5& encryptedData) {
    if (encryptedData.version != core::ModuleDataSchema::Version::VERSION_5 ||
        encryptedData.internalMeta.empty() ||
        encryptedData.membership.empty() ||
        encryptedData.authorPubKey.empty() ||
        encryptedData.dio.empty()) {
        throw InvalidEncryptedGroupDataVersionException(
            std::to_string(encryptedData.version) +
            " expected version: " +
            std::to_string(core::ModuleDataSchema::Version::VERSION_5)
        );
    }
}

dynamic::MetaBlock GroupDataEncryptorV5::decodeMetaBlock(const std::string& encoded) {
    return dynamic::MetaBlock::fromJSON(
        privmx::utils::Utils::parseJsonObject(_innerEncryptor.decode(encoded).stdString())
    );
}

dynamic::EncryptedGroupPublicMetaV5 GroupDataEncryptorV5::encryptPublicMeta(
    const GroupPublicMetaToEncryptV5& data,
    const privmx::crypto::PrivateKey& authorPrivateKey
) {
    dynamic::EncryptedGroupPublicMetaV5 result;
    result.version = core::ModuleDataSchema::Version::VERSION_5;
    std::unordered_map<std::string, std::string> fieldChecksums;

    result.publicMeta = _innerEncryptor.encode(data.publicMeta);
    fieldChecksums.insert(std::make_pair("publicMeta", privmx::crypto::Crypto::sha256(result.publicMeta)));
    try {
        result.publicMetaObject = privmx::utils::Utils::parseJsonObject(data.publicMeta.stdString());
    } catch (...) { result.publicMetaObject = Poco::Dynamic::Var(); }

    result.meta = _innerEncryptor.encode(core::Buffer::from(privmx::utils::Utils::stringifyVar(data.meta.toJSON())));
    fieldChecksums.insert(std::make_pair("meta", privmx::crypto::Crypto::sha256(result.meta)));

    result.authorPubKey = authorPrivateKey.getPublicKey().toBase58DER();
    // Only this plane's fields, so the private plane can be rewritten without invalidating this entry.
    core::ExpandedDataIntegrityObject expandedDio = {data.dio, .structureVersion = 5, .fieldChecksums = fieldChecksums};
    result.dio = _DIOEncryptor.signAndEncode(expandedDio, authorPrivateKey);
    return result;
}

DecryptedGroupPublicMetaV5 GroupDataEncryptorV5::extractPublicMeta(
    const dynamic::EncryptedGroupPublicMetaV5& encryptedData
) {
    DecryptedGroupPublicMetaV5 result;
    result.dataStructureVersion = core::ModuleDataSchema::Version::VERSION_5;
    try {
        result.dio = getPublicMetaDIOAndAssertIntegrity(encryptedData);
        result.authorPubKey = encryptedData.authorPubKey;
        result.meta = decodeMetaBlock(encryptedData.meta);

        result.publicMeta = _innerEncryptor.decode(encryptedData.publicMeta);
        // The plaintext copy the bridge is allowed to query on is not checksummed, so it is compared instead.
        if (!encryptedData.publicMetaObject.isEmpty()) {
            auto tmp_1 = privmx::utils::Utils::stringifyVar(
                privmx::utils::Utils::parseJsonObject(result.publicMeta.stdString())
            );
            auto tmp_2 = privmx::utils::Utils::stringifyVar(encryptedData.publicMetaObject);
            if (tmp_1 != tmp_2) {
                result.error = core::asError(core::ModulePublicDataMismatchException());
            }
        }
    } catch (const privmx::endpoint::core::Exception& e) { result.error = core::asError(e); } catch (...) {
        result.error = core::unknownError("decrypting group data");
    }
    return result;
}

core::DataIntegrityObject GroupDataEncryptorV5::getPublicMetaDIOAndAssertIntegrity(
    const dynamic::EncryptedGroupPublicMetaV5& encryptedData
) {
    assertPublicMetaFormat(encryptedData);
    auto dio = _DIOEncryptor.decodeAndVerify(encryptedData.dio);
    if (dio.structureVersion != core::ModuleDataSchema::Version::VERSION_5 ||
        dio.creatorPubKey != encryptedData.authorPubKey ||
        dio.fieldChecksums.at("publicMeta") != privmx::crypto::Crypto::sha256(encryptedData.publicMeta) ||
        dio.fieldChecksums.at("meta") != privmx::crypto::Crypto::sha256(encryptedData.meta)) {
        throw core::InvalidDataIntegrityObjectChecksumException();
    }
    return dio;
}

void GroupDataEncryptorV5::assertPublicMetaFormat(const dynamic::EncryptedGroupPublicMetaV5& encryptedData) {
    if (encryptedData.version != core::ModuleDataSchema::Version::VERSION_5 ||
        encryptedData.publicMeta.empty() ||
        encryptedData.meta.empty() ||
        encryptedData.authorPubKey.empty() ||
        encryptedData.dio.empty()) {
        throw InvalidEncryptedGroupDataVersionException(
            std::to_string(encryptedData.version) +
            " expected version: " +
            std::to_string(core::ModuleDataSchema::Version::VERSION_5)
        );
    }
}

dynamic::EncryptedGroupPrivateMetaV5 GroupDataEncryptorV5::encryptPrivateMeta(
    const GroupPrivateMetaToEncryptV5& data,
    const privmx::crypto::PrivateKey& authorPrivateKey,
    const std::string& encryptionKey
) {
    dynamic::EncryptedGroupPrivateMetaV5 result;
    result.version = core::ModuleDataSchema::Version::VERSION_5;
    std::unordered_map<std::string, std::string> fieldChecksums;

    result.privateMeta = _innerEncryptor.encode(_innerEncryptor.encrypt(data.privateMeta, encryptionKey));
    fieldChecksums.insert(std::make_pair("privateMeta", privmx::crypto::Crypto::sha256(result.privateMeta)));

    result.meta = _innerEncryptor.encode(core::Buffer::from(privmx::utils::Utils::stringifyVar(data.meta.toJSON())));
    fieldChecksums.insert(std::make_pair("meta", privmx::crypto::Crypto::sha256(result.meta)));

    result.authorPubKey = authorPrivateKey.getPublicKey().toBase58DER();
    core::ExpandedDataIntegrityObject expandedDio = {data.dio, .structureVersion = 5, .fieldChecksums = fieldChecksums};
    result.dio = _DIOEncryptor.signAndEncode(expandedDio, authorPrivateKey);
    return result;
}

DecryptedGroupPrivateMetaV5 GroupDataEncryptorV5::decryptPrivateMeta(
    const dynamic::EncryptedGroupPrivateMetaV5& encryptedData,
    const std::string& encryptionKey
) {
    DecryptedGroupPrivateMetaV5 result;
    result.dataStructureVersion = core::ModuleDataSchema::Version::VERSION_5;
    try {
        result.dio = getPrivateMetaDIOAndAssertIntegrity(encryptedData);
        result.authorPubKey = encryptedData.authorPubKey;
        result.meta = decodeMetaBlock(encryptedData.meta);

        result.privateMeta = _innerEncryptor.decrypt(_innerEncryptor.decode(encryptedData.privateMeta), encryptionKey);
    } catch (const privmx::endpoint::core::Exception& e) { result.error = core::asError(e); } catch (...) {
        result.error = core::unknownError("decrypting group data");
    }
    return result;
}

core::DataIntegrityObject GroupDataEncryptorV5::getPrivateMetaDIOAndAssertIntegrity(
    const dynamic::EncryptedGroupPrivateMetaV5& encryptedData
) {
    assertPrivateMetaFormat(encryptedData);
    auto dio = _DIOEncryptor.decodeAndVerify(encryptedData.dio);
    if (dio.structureVersion != core::ModuleDataSchema::Version::VERSION_5 ||
        dio.creatorPubKey != encryptedData.authorPubKey ||
        dio.fieldChecksums.at("privateMeta") != privmx::crypto::Crypto::sha256(encryptedData.privateMeta) ||
        dio.fieldChecksums.at("meta") != privmx::crypto::Crypto::sha256(encryptedData.meta)) {
        throw core::InvalidDataIntegrityObjectChecksumException();
    }
    return dio;
}

void GroupDataEncryptorV5::assertPrivateMetaFormat(const dynamic::EncryptedGroupPrivateMetaV5& encryptedData) {
    if (encryptedData.version != core::ModuleDataSchema::Version::VERSION_5 ||
        encryptedData.privateMeta.empty() ||
        encryptedData.meta.empty() ||
        encryptedData.authorPubKey.empty() ||
        encryptedData.dio.empty()) {
        throw InvalidEncryptedGroupDataVersionException(
            std::to_string(encryptedData.version) +
            " expected version: " +
            std::to_string(core::ModuleDataSchema::Version::VERSION_5)
        );
    }
}
