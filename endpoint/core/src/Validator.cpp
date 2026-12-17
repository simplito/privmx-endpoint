/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include <string>

#include "privmx/endpoint/core/crypto/PrivateKey.hpp"
#include <privmx/utils/Base58.hpp>

#include "privmx/endpoint/core/CoreException.hpp"
#include "privmx/endpoint/core/Validator.hpp"
#include "privmx/endpoint/core/crypto/FormatHash.hpp"
#include "privmx/utils/Utils.hpp"

using namespace std;
using namespace privmx::endpoint::core;

void Validator::validateMaxLength(const string& value, size_t max_len, const string& stack_trace) {
    if (value.length() > max_len) {
        throw InvalidParamsException(
            stack_trace +
            " | " +
            ("Invalid max length, expected max length " +
             to_string(max_len) +
             ", received length " +
             to_string(value.length()))
        );
    }
}

void Validator::validateLength(const string& value, size_t len, const string& stack_trace) {
    if (value.length() != len) {
        throw InvalidParamsException(
            stack_trace +
            " | " +
            ("Invalid length, expected length " + to_string(len) + ", received length " + to_string(value.length()))
        );
    }
}

void Validator::validateLengthSize(
    const std::string& value,
    size_t min_len,
    size_t max_len,
    const string& stack_trace
) {
    if (value.length() < min_len || value.length() > max_len) {
        throw InvalidParamsException(
            stack_trace +
            " | " +
            ("Invalid length, expected length " +
             to_string(min_len) +
             "-" +
             to_string(max_len) +
             ", received length " +
             to_string(value.length()))
        );
    }
}

void Validator::validateId(const std::string& value, const string& stack_trace) {
    validateLengthSize(value, 1, 128, stack_trace + " | " + ("Validating string Id"));
}

void Validator::validateNumberPositive(int64_t value, const std::string& stack_trace) {
    if (value <= 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected positive number, received " + to_string(value))
        );
    }
}

void Validator::validateNumberPositive(
    [[maybe_unused]] uint64_t value,
    [[maybe_unused]] const std::string& stack_trace
) {
    if (value <= 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected positive number, received " + to_string(value))
        );
    }
}

void Validator::validateNumberPositive(int32_t value, const std::string& stack_trace) {
    if (value <= 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected positive number, received " + to_string(value))
        );
    }
}

void Validator::validateNumberPositive(
    [[maybe_unused]] uint32_t value,
    [[maybe_unused]] const std::string& stack_trace
) {
    if (value <= 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected positive number, received " + to_string(value))
        );
    }
}

void Validator::validateBase64(const string& value, const string& stack_trace) {
    if (!privmx::utils::Base64::is(value)) {
        throw InvalidParamsException(stack_trace + " | " + ("Invalid Base64"));
    }
}

void Validator::validateNumberNegative(int64_t value, const std::string& stack_trace) {
    if (value >= 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected negative number, received " + to_string(value))
        );
    }
}

void Validator::validateNumberNegative(uint64_t value, const std::string& stack_trace) {
    throw InvalidParamsException(
        stack_trace + " | " + ("Invalid number, expected negative number, received " + to_string(value))
    );
}

void Validator::validateNumberNegative(int32_t value, const std::string& stack_trace) {
    if (value >= 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected negative number, received " + to_string(value))
        );
    }
}

void Validator::validateNumberNegative(uint32_t value, const std::string& stack_trace) {
    throw InvalidParamsException(
        stack_trace + " | " + ("Invalid number, expected negative number, received " + to_string(value))
    );
}

void Validator::validateNumberNonNegative(int64_t value, const std::string& stack_trace) {
    if (value < 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected negative number, received " + to_string(value))
        );
    }
}

void Validator::validateNumberNonNegative(
    [[maybe_unused]] uint64_t value,
    [[maybe_unused]] const std::string& stack_trace
) {}

void Validator::validateNumberNonNegative(int32_t value, const std::string& stack_trace) {
    if (value < 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected no negative number, received " + to_string(value))
        );
    }
}

void Validator::validateNumberNonNegative(
    [[maybe_unused]] uint32_t value,
    [[maybe_unused]] const std::string& stack_trace
) {}

void Validator::validateNumberNonPositive(int64_t value, const std::string& stack_trace) {
    if (value > 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected no positive number, received " + to_string(value))
        );
    }
}

void Validator::validateNumberNonPositive(uint64_t value, const std::string& stack_trace) {
    if (value > 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected no positive number, received " + to_string(value))
        );
    }
}

void Validator::validateNumberNonPositive(int32_t value, const std::string& stack_trace) {
    if (value > 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected no positive number, received " + to_string(value))
        );
    }
}

void Validator::validateNumberNonPositive(uint32_t value, const std::string& stack_trace) {
    if (value > 0) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid number, expected no positive number, received " + to_string(value))
        );
    }
}

void Validator::validateBase58(const string& value, const string& stack_trace) {
    if (!privmx::utils::Base58::is(value)) {
        throw InvalidParamsException(stack_trace + " | " + ("Invalid Base64"));
    }
}

void Validator::validateSortOrder(const std::string& value, const std::string& stack_trace) {
    return validateEnumParamString(value, {"asc", "desc"}, "sortOrder", stack_trace);
}

void Validator::validateLastId(const std::string& value, const std::string& stack_trace) {
    if (value.empty()) {
        throw InvalidParamsException(stack_trace + " | " + ("Invalid lastId, is empty"));
    }
    return validateId(value, stack_trace);
}

void Validator::validateEnumParamString(
    const std::string& value,
    const std::vector<std::string>& allowed_values,
    const std::string& param_string_name,
    const std::string& stack_trace
) {
    if (std::find(allowed_values.begin(), allowed_values.end(), value) == allowed_values.end()) {
        std::string error_message = "Invalid " + param_string_name + ", allowed values are:";
        for (const std::string& a : allowed_values) {
            error_message += " '" + a + "'";
        }
        if (value.empty()) {
            error_message += ". Received empty string";
        } else {
            error_message += ". Received '" + value + "'";
        }
        throw InvalidParamsException(stack_trace + " | " + error_message);
    }
}

void Validator::validatePrivKey(const string& value, const string& stack_trace) {
    Validator::validateBase58(value, stack_trace);
    try {
        core::PrivateKey::fromBase58(value);
    } catch (const Exception& e) {
        throw InvalidParamsException(stack_trace + " | " + ("Invalid PrivKey"), e);
    } catch (...) { throw InvalidParamsException(stack_trace + " | " + ("Invalid PrivKey")); }
}

void Validator::validatePubKeyBase58DER(const string& value, const string& stack_trace) {
    Validator::validateBase58(value, stack_trace);
    try {
        core::PublicKey::fromBase58DER(value);
    } catch (const Exception& e) {
        throw InvalidParamsException(stack_trace + " | " + ("Invalid PubKeyBase58DER"), e);
    } catch (...) { throw InvalidParamsException(stack_trace + " | " + ("Invalid PubKeyBase58DER")); }
}

void Validator::validatePubKeyFormat(const string& value, const string& stack_trace) {
    // Base58 alphabet, checksum, a known algorithm tag and the length that algorithm requires — all of
    // which `isTaggedPublicKeyFormat` reads off the encoding, so a corrupted key fails here instead of
    // at decryption time, without the scalar multiplication a full check costs.
    //
    // This replaces the old "33 or 65 bytes after decodeWithChecksum" test, which only knew about a
    // bare secp256k1 point and would reject every tagged key. There is nothing to chain an inner
    // exception onto here: the check reads the encoding itself and throws nothing of its own.
    if (!isTaggedPublicKeyFormat(value)) {
        throw InvalidParamsException(stack_trace + " | " + ("Invalid PubKeyBase58DER"));
    }
}

void Validator::validateUserListFormat(const std::vector<UserWithPubKey>& users, const string& stack_trace) {
    for (std::size_t i = 0; i < users.size(); ++i) {
        const std::string where = stack_trace + "." + std::to_string(i);
        Validator::validateId(users[i].userId, where + ".userId");
        Validator::validatePubKeyFormat(users[i].pubKey, where + ".pubKey");
    }
}

void Validator::validateSignature(const std::string& value, const std::string& stack_trace) {
    // A signature's shape follows the signing algorithm, and there is more than one:
    //
    //   65 B, first byte 27..42 — secp256k1 compact, the recovery header `ECC::verify` range-checks
    //   64 B                    — Ed25519
    //
    // This used to accept only the first, which meant `CryptoApi::verifySignature` refused every
    // Ed25519 signature before looking at it — on an `ed25519` or `ed25519x25519mlkem768` build that
    // is every signature the library itself produces. It went unnoticed because the test handed it a
    // hard-coded secp256k1 key whatever the build was.
    //
    // The validator never sees the public key, so it cannot tell which algorithm a given signature
    // is for. It therefore checks only that the bytes are one of the shapes that exist, and leaves
    // the real decision to verification, which does have the key.
    const bool compactSecp256k1 = value.size() == 65 && value.front() >= 27 && value.front() <= 42;
    const bool ed25519 = value.size() == 64;
    if (!compactSecp256k1 && !ed25519) {
        throw InvalidParamsException(stack_trace + " | " + ("Invalid signature"));
    }
}

void Validator::validateEventType(const Event& value, const std::string& type, const std::string& stack_trace) {
    if (value.type != type) {
        throw InvalidParamsException(
            stack_trace + " | " + ("Invalid Event type, expected '" + type + "', received '" + value.type + "'")
        );
    }
}

void Validator::validatePagingQuery(
    const PagingQuery& value,
    const std::vector<std::string>& sort_by_field,
    const std::string& stack_trace
) {
    Validator::validateNumberPositive(value.limit, stack_trace + "PagingQuery.limit");
    Validator::validateNumberNonNegative(value.skip, stack_trace + "PagingQuery.skip");
    Validator::validateSortOrder(value.sortOrder, stack_trace + "PagingQuery.sortOrder");
    if (value.lastId.has_value()) {
        Validator::validateLastId(value.lastId.value(), stack_trace + "PagingQuery.lastId");
    }
    if (value.sortBy.has_value()) {
        Validator::validateEnumParamString(
            value.sortBy.value(), sort_by_field, "sortBy", stack_trace + "PagingQuery.sortBy"
        );
    }
    if (value.queryAsJson.has_value()) {
        Validator::validateJSON(value.queryAsJson.value(), stack_trace + "PagingQuery.queryAsJson");
    }
}

void Validator::validateBufferSize(
    const core::Buffer& value,
    size_t min_len,
    size_t max_len,
    const std::string& stack_trace
) {
    if (value.size() < min_len || value.size() > max_len) {
        throw InvalidParamsException(
            stack_trace +
            " | " +
            ("Invalid BufferSize, expected size " +
             to_string(min_len) +
             "-" +
             to_string(max_len) +
             ", received size " +
             to_string(value.size()))
        );
    }
}

void Validator::validateJSON(const std::string& value, const std::string& stack_trace) {
    try {
        privmx::utils::Utils::parseJson(value);
    } catch (const Exception& e) {
        throw InvalidParamsException(stack_trace + " | " + ("Invalid JSON"), e);
    } catch (...) { throw InvalidParamsException(stack_trace + " | " + ("Invalid JSON")); }
}

void StructValidator<Context>::validate(const Context& value, const std::string& stack_trace) {
    Validator::validateId(value.userId, stack_trace + ".userId");
    Validator::validateId(value.contextId, stack_trace + ".contextId");
}

void StructValidator<PagingList<Context>>::validate(const PagingList<Context>& value, const std::string& stack_trace) {
    Validator::validateNumberPositive(value.totalAvailable, stack_trace + ".contextsTotal");
    StructValidator<std::vector<Context>>::validate(value.readItems, stack_trace + ".contexts");
}

void StructValidator<UserWithPubKey>::validate(const UserWithPubKey& value, const std::string& stack_trace) {
    Validator::validateId(value.userId, stack_trace + ".userId");
    Validator::validatePubKeyBase58DER(value.pubKey, stack_trace + ".pubKey");
}

void StructValidator<LibPlatformDisconnectedEvent>::validate(
    const LibPlatformDisconnectedEvent& value,
    const std::string& stack_trace
) {
    Validator::validateEventType(value, "libPlatformDisconnected", stack_trace + ".type");
}

void StructValidator<PKIVerificationOptions>::validate(
    const PKIVerificationOptions& value,
    const std::string& stack_trace
) {
    if (value.bridgeInstanceId.has_value() && !value.bridgePubKey.has_value()) {
        throw InvalidParamsException(
            stack_trace +
            " | " +
            ("Invalid PKIVerificationOptions, bridgePubKey cannot be Null, when bridgeInstanceId is not Null")
        );
    }
}

void StructValidator<GroupGrantWithKey>::validate(const GroupGrantWithKey& value, const std::string& stack_trace) {
    Validator::validateId(value.groupId, stack_trace + ".groupId");
    Validator::validateEnumParamString(value.role, {"user", "manager"}, "role", stack_trace + ".role");
    Validator::validatePubKeyBase58DER(value.groupPubKey, stack_trace + ".groupPubKey");
}
