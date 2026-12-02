/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_CORE_DATASCHEMAMAPPERUTILS_HPP_
#define _PRIVMXLIB_ENDPOINT_CORE_DATASCHEMAMAPPERUTILS_HPP_

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <Poco/JSON/Object.h>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/ConnectionImpl.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/CoreTypes.hpp>
#include <privmx/endpoint/core/DynamicTypes.hpp>
#include <privmx/endpoint/core/KeyProvider.hpp>
#include <privmx/endpoint/core/TimestampValidator.hpp>
#include <privmx/endpoint/core/encryptors/module/DynamicTypes.hpp>
#include <privmx/utils/PrivmxException.hpp>

namespace privmx {
namespace endpoint {
namespace core {

template<typename T>
struct type_identity {
    using type = T;
};
template<typename T>
using type_identity_t = typename type_identity<T>::type;

template<typename T, typename = void>
struct has_group_keys : std::false_type {};

template<typename T>
struct has_group_keys<T, std::void_t<decltype(std::declval<T>().groupKeys)>> : std::true_type {};

/** Whether a served module struct carries per-member key entries at all. A group carries none. */
template<typename T, typename = void>
struct has_keys : std::false_type {};
template<typename T>
struct has_keys<T, std::void_t<decltype(std::declval<T>().keys)>> : std::true_type {};

class DataSchemaMapperUtils {
public:
    static std::optional<Error> toError(std::function<void()> fn) noexcept {
        try {
            fn();
            return std::nullopt;
        } catch (const Exception& e) { return toPublicError(e); } catch (...) {
            return toPublicError(*unknownError());
        }
    }

    template<typename TContainer>
    static auto assertContainerDIOIntegrity(
        const DataIntegrityObject& dio,
        const TContainer& c,
        std::function<void()> throwOnFail
    ) -> decltype(c.contextId, c.resourceId, c.lastModifier, c.lastModificationDate, void()) {
        if (dio.contextId != c.contextId ||
            dio.resourceId != c.resourceId ||
            dio.creatorUserId != c.lastModifier ||
            !TimestampValidator::validate(dio.timestamp, c.lastModificationDate)) {
            throwOnFail();
        }
    }

    static void assertEntryDIOIntegrity(
        const DataIntegrityObject& dio,
        const std::string& contextId,
        const std::string& resourceId,
        const std::string& containerId,
        const std::string& containerResourceId,
        const std::string& creatorUserId,
        int64_t date,
        std::function<void()> throwOnFail
    ) {
        if (dio.contextId != contextId ||
            dio.resourceId != resourceId ||
            !dio.containerId ||
            dio.containerId.value() != containerId ||
            !dio.containerResourceId ||
            dio.containerResourceId.value() != containerResourceId ||
            dio.creatorUserId != creatorUserId ||
            !TimestampValidator::validate(dio.timestamp, date)) {
            throwOnFail();
        }
    }

    // Hands back the DIO it decoded, so the decrypt that follows can take it instead of verifying the same
    // signature and checksums over again.
    template<typename TContainer, typename TStrategyV5>
    static DataIntegrityObject assertContainerV5DIOIntegrity(
        const Poco::Dynamic::Var& data,
        const TContainer& container,
        const std::shared_ptr<TStrategyV5>& strategyV5,
        std::function<void()> throwOnFail
    ) {
        auto encData = dynamic::EncryptedModuleDataV5::fromJSON(data);
        auto dio = strategyV5->getDIOAndAssertIntegrity(encData);
        assertContainerDIOIntegrity(dio, container, throwOnFail);
        return dio;
    }

    template<typename VersionEnum>
    static VersionEnum mapVersionedData(
        const Poco::Dynamic::Var& var,
        VersionEnum unknown,
        type_identity_t<std::function<VersionEnum(int64_t)>> mapper
    ) {
        if (var.type() == typeid(Poco::JSON::Object::Ptr)) {
            return mapper(dynamic::VersionedData::fromJSON(var).version);
        }
        return unknown;
    }

    template<typename TLib, typename TServer>
    [[nodiscard]] static std::vector<TLib> batchValidateDecryptVerifyContainers(
        const std::vector<TServer>& items,
        const std::shared_ptr<KeyProvider>& keyProvider,
        const Connection& connection,
        std::function<
            std::pair<std::optional<Error>, std::optional<DataIntegrityObject>>(const type_identity_t<TServer>&)>
            validateIntegrity,
        std::function<EncKeyLocation(const type_identity_t<TServer>&)> getLocation,
        std::function<std::tuple<type_identity_t<TLib>, DataIntegrityObject>(
            const type_identity_t<TServer>&,
            const DecryptedEncKey&,
            const std::optional<DataIntegrityObject>&
        )> decrypt,
        std::function<type_identity_t<TLib>(const type_identity_t<TServer>&, const std::optional<Error>&)> toLibError,
        const KeyProvider::GroupPrivKeyResolver& groupPrivKeyResolver,
        // A context listing: an item the server files under another context is refused, and the verifier is asked
        // under this one. Empty for a by-id read, which has no context of its own to compare with.
        const std::optional<std::string>& expectedContextId
    ) {
        if (items.empty()) {
            return std::vector<TLib>{};
        }

        std::vector<TLib> result(items.size());
        std::vector<DataIntegrityObject> dios(items.size());
        // Empty for a schema with no DIO to carry over, which leaves `decrypt` to do exactly what it did before.
        std::vector<std::optional<DataIntegrityObject>> verifiedDios(items.size());

        for (size_t i = 0; i < items.size(); i++) {
            if (expectedContextId.has_value() && items[i].contextId != expectedContextId.value()) {
                result[i] = toLibError(items[i], toPublicError(UserVerificationFailureException()));
                continue;
            }
            auto [error, verifiedDio] = validateIntegrity(items[i]);
            if (error.has_value()) {
                result[i] = toLibError(items[i], error);
                continue;
            }
            verifiedDios[i] = verifiedDio;
        }

        KeyDecryptionAndVerificationRequest keyRequest;
        for (size_t i = 0; i < items.size(); i++) {
            if (result[i].error.has_value()) {
                continue;
            }
            if constexpr (has_keys<TServer>::value) {
                keyRequest.addOne(items[i].keys, items[i].data.back().keyId, getLocation(items[i]));
            }
            if constexpr (has_group_keys<TServer>::value) {
                keyRequest.addGroupKeys(items[i].groupKeys, getLocation(items[i]));
            }
        }
        if (std::none_of(result.begin(), result.end(), [](const TLib& r) { return !r.error.has_value(); })) {
            return result; // all refused already: nothing to open or verify
        }
        const auto allKeys = keyProvider->getKeysAndVerify(keyRequest, groupPrivKeyResolver);
        std::set<std::string> seenRandomIds;

        for (size_t i = 0; i < items.size(); i++) {
            if (result[i].error.has_value()) {
                continue;
            }
            try {
                if (auto it = allKeys.find(getLocation(items[i])); it != allKeys.end()) {
                    auto [lib, dio] = decrypt(items[i], it->second.at(items[i].data.back().keyId), verifiedDios[i]);
                    result[i] = lib;
                    dios[i] = dio;
                    if (!seenRandomIds.insert(dio.randomId + "-" + std::to_string(dio.timestamp)).second) {
                        result[i].error = toPublicError(DataIntegrityObjectDuplicatedException());
                    }
                } else {
                    result[i] = toLibError(items[i], toPublicError(*unknownError("resolving the item's key")));
                }
            } catch (const Exception& e) { result[i] = toLibError(items[i], toPublicError(e)); } catch (...) {
                result[i] = toLibError(items[i], toPublicError(*unknownError("decrypting the item")));
            }
        }

        std::vector<VerificationRequest> verifyReqs;
        std::vector<size_t> verifyIdxs;
        for (size_t i = 0; i < result.size(); i++) {
            if (result[i].error.has_value()) {
                continue;
            }
            verifyReqs.push_back(
                {.contextId = expectedContextId.value_or(result[i].contextId),
                 .senderId = result[i].lastModifier,
                 .senderPubKey = dios[i].creatorPubKey,
                 .date = result[i].lastModificationDate,
                 .bridgeIdentity = dios[i].bridgeIdentity}
            );
            verifyIdxs.push_back(i);
        }
        auto verified = connection.getImpl()->getUserVerifier()->verify(verifyReqs);
        for (size_t j = 0; j < verifyIdxs.size(); j++) {
            result[verifyIdxs[j]].error = verified[j] ?
                std::optional<Error>{} :
                std::optional<Error>{toPublicError(privmx::endpoint::core::UserVerificationFailureException())};
        }
        return result;
    }

    template<typename TLib, typename TServer>
    [[nodiscard]] static std::vector<TLib> batchValidateDecryptVerifyEntries(
        const std::vector<TServer>& items,
        const ModuleKeys& moduleKeys,
        const std::shared_ptr<KeyProvider>& keyProvider,
        const Connection& connection,
        std::function<
            std::pair<std::optional<Error>, std::optional<DataIntegrityObject>>(const type_identity_t<TServer>&)>
            validateIntegrity,
        std::function<std::optional<Error>(const type_identity_t<TServer>&)> validateKeyId,
        std::function<std::tuple<type_identity_t<TLib>, DataIntegrityObject>(
            const type_identity_t<TServer>&,
            const DecryptedEncKey&,
            const std::optional<DataIntegrityObject>&
        )> decrypt,
        std::function<type_identity_t<TLib>(const type_identity_t<TServer>&, const std::optional<Error>&)> toLibError,
        const KeyProvider::GroupPrivKeyResolver& groupPrivKeyResolver = nullptr
    ) {
        if (items.empty()) {
            return std::vector<TLib>{};
        }

        std::vector<TLib> result(items.size());
        std::vector<DataIntegrityObject> dios(items.size());
        // Empty for a schema with no DIO to carry over, which leaves `decrypt` to do exactly what it did before.
        std::vector<std::optional<DataIntegrityObject>> verifiedDios(items.size());

        for (size_t i = 0; i < items.size(); i++) {
            auto [error, verifiedDio] = validateIntegrity(items[i]);
            if (error.has_value()) {
                result[i] = toLibError(items[i], error);
                continue;
            }
            verifiedDios[i] = verifiedDio;
        }

        const EncKeyLocation location{.contextId = moduleKeys.contextId, .resourceId = moduleKeys.moduleResourceId};
        KeyDecryptionAndVerificationRequest keyRequest;
        for (size_t i = 0; i < items.size(); i++) {
            if (result[i].error.has_value()) {
                continue;
            }
            if (auto error = validateKeyId(items[i]); error.has_value()) {
                result[i] = toLibError(items[i], error);
                continue;
            }
            keyRequest.addOne(moduleKeys.keys, items[i].keyId, location);
        }
        keyRequest.addGroupKeys(moduleKeys.groupKeys, location);
        auto allKeys = keyProvider->getKeysAndVerify(keyRequest, groupPrivKeyResolver);
        const auto keyMapIt = allKeys.find(location);
        const auto* keyMap = keyMapIt != allKeys.end() ? &keyMapIt->second : nullptr;
        std::set<std::string> seenRandomIds;

        for (size_t i = 0; i < items.size(); i++) {
            if (result[i].error.has_value()) {
                continue;
            }
            try {
                if (!keyMap) {
                    result[i] = toLibError(items[i], toPublicError(*unknownError("resolving the module's keys")));
                    continue;
                }
                auto [lib, dio] = decrypt(items[i], keyMap->at(items[i].keyId), verifiedDios[i]);
                result[i] = lib;
                dios[i] = dio;
                if (!seenRandomIds.insert(dio.randomId + "-" + std::to_string(dio.timestamp)).second) {
                    result[i].error = toPublicError(DataIntegrityObjectDuplicatedException());
                }
            } catch (const Exception& e) { result[i] = toLibError(items[i], toPublicError(e)); } catch (...) {
                result[i] = toLibError(items[i], toPublicError(*unknownError("decrypting the entry")));
            }
        }

        std::vector<VerificationRequest> verifyReqs;
        std::vector<size_t> verifyIdxs;
        for (size_t i = 0; i < result.size(); i++) {
            if (result[i].error.has_value()) {
                continue;
            }
            // The DIO describes who signed the item as it stands now, which an edit by another member makes
            // different from the creator the server reports in `info`.
            verifyReqs.push_back(
                {.contextId = moduleKeys.contextId,
                 .senderId = dios[i].creatorUserId,
                 .senderPubKey = dios[i].creatorPubKey,
                 .date = dios[i].timestamp,
                 .bridgeIdentity = dios[i].bridgeIdentity}
            );
            verifyIdxs.push_back(i);
        }
        auto verified = connection.getImpl()->getUserVerifier()->verify(verifyReqs);
        for (size_t j = 0; j < verifyIdxs.size(); j++) {
            result[verifyIdxs[j]].error = verified[j] ?
                std::optional<Error>{} :
                std::optional<Error>{toPublicError(privmx::endpoint::core::UserVerificationFailureException())};
        }
        return result;
    }

    template<typename TLib, typename TServer>
    [[nodiscard]] static std::vector<TLib> batchValidateDecryptVerifyEntries(
        const std::vector<TServer>& items,
        const ModuleKeys& moduleKeys,
        const std::shared_ptr<KeyProvider>& keyProvider,
        const Connection& connection,
        std::function<
            std::pair<std::optional<Error>, std::optional<DataIntegrityObject>>(const type_identity_t<TServer>&)>
            validateIntegrity,
        std::function<std::tuple<type_identity_t<TLib>, DataIntegrityObject>(
            const type_identity_t<TServer>&,
            const DecryptedEncKey&,
            const std::optional<DataIntegrityObject>&
        )> decrypt,
        std::function<type_identity_t<TLib>(const type_identity_t<TServer>&, const std::optional<Error>&)> toLibError,
        const KeyProvider::GroupPrivKeyResolver& groupPrivKeyResolver = nullptr
    ) {
        return batchValidateDecryptVerifyEntries<TLib, TServer>(
            items, moduleKeys, keyProvider, connection, validateIntegrity,
            std::function<std::optional<Error>(const TServer&)>([](const TServer&) { return std::optional<Error>{}; }),
            decrypt, toLibError, groupPrivKeyResolver
        );
    }
};

} // namespace core
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_CORE_DATASCHEMAMAPPERUTILS_HPP_
