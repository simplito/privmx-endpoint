/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include "privmx/endpoint/core/KeyContinuityVerifier.hpp"

#include <chrono>
#include <cstddef>
#include <optional>
#include <set>
#include <utility>

#include "privmx/endpoint/core/CoreException.hpp"

using namespace privmx::endpoint::core;

namespace {
std::int64_t nowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}
} // namespace

KeyContinuityVerifier::KeyContinuityVerifier(
    std::function<std::string(const std::string& contextId)> ownUserId,
    ListedKeys listedKeys
)
    : _ownUserId(std::move(ownUserId)), _listedKeys(std::move(listedKeys)) {}

std::vector<bool> KeyContinuityVerifier::verify(const std::vector<VerificationRequest>& request) {
    // Which requests present a key of this connection's own user, as that user: looked up outside the lock.
    // UNDECIDED goes through continuity below; the other two are the answer.
    enum class Own {
        UNDECIDED,
        YES,
        NO
    };
    std::vector<Own> own(request.size(), Own::UNDECIDED);
    for (std::size_t i = 0; i < request.size(); ++i) {
        const VerificationRequest& item = request[i];
        std::int64_t validUntil = 0;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            const auto key = _own.find(item.senderPubKey);
            if (key == _own.end()) {
                continue;
            }
            validUntil = key->second;
        }
        // SECURITY: an own key vouches for the own user only. Under any other user id it is a key like any
        // other, and goes through continuity below.
        std::string self;
        try {
            self = _ownUserId ? _ownUserId(item.contextId) : std::string();
        } catch (...) {}
        if (!self.empty() && self == item.senderId) {
            // The connection knows this key of its own user, and until when it was theirs: nothing to guess.
            own[i] = validUntil == CURRENT || item.date <= validUntil ? Own::YES : Own::NO;
        }
    }
    // What the Bridge lists for each user seen for the first time: looked up outside the lock, too.
    std::vector<bool> firstUse(request.size(), false);
    std::map<std::string, std::set<std::string>> unpinned; // contextId -> users seen there for the first time
    for (std::size_t i = 0; i < request.size(); ++i) {
        const VerificationRequest& item = request[i];
        if (own[i] == Own::UNDECIDED && !isPinned(item.contextId, item.senderId)) {
            firstUse[i] = true;
            unpinned[item.contextId].insert(item.senderId);
        }
    }
    // SECURITY: the listing is fetched fresh for each `verify` call, never taken from an earlier call: a key the
    // user replaced (after a compromise, say) must not be pinned off a stale list.
    std::map<std::string, std::optional<std::map<std::string, std::string>>> listings; // this call's only
    for (const auto& [contextId, userIds] : unpinned) {
        std::optional<std::map<std::string, std::string>> users;
        try {
            if (_listedKeys) {
                users = _listedKeys(contextId, std::vector<std::string>(userIds.begin(), userIds.end()));
            }
        } catch (...) {}
        listings.emplace(contextId, std::move(users));
    }
    std::vector<bool> listed(request.size(), false);
    for (std::size_t i = 0; i < request.size(); ++i) {
        if (!firstUse[i]) {
            continue;
        }
        const VerificationRequest& item = request[i];
        const auto& listing = listings.at(item.contextId);
        if (listing.has_value()) {
            const auto user = listing->find(item.senderId);
            listed[i] = user != listing->end() && user->second == item.senderPubKey;
        }
    }
    std::lock_guard<std::mutex> lock(_mutex);
    std::vector<bool> result;
    result.reserve(request.size());
    for (std::size_t i = 0; i < request.size(); ++i) {
        const VerificationRequest& item = request[i];
        if (own[i] != Own::UNDECIDED) {
            result.push_back(own[i] == Own::YES);
            continue;
        }
        std::vector<Known>& known = _keys[{item.contextId, item.senderId}];
        if (known.empty()) {
            // SECURITY: first use takes the Bridge's key for the user, never one pinned to another user.
            const bool ok = listed[i] && !pinnedToAnother(item.contextId, item.senderId, item.senderPubKey);
            if (ok) {
                known.push_back(Known{item.senderPubKey, CURRENT});
            } else {
                _keys.erase({item.contextId, item.senderId});
            }
            result.push_back(ok);
            continue;
        }
        bool ok = false;
        for (const Known& key : known) {
            if (key.pubKey == item.senderPubKey) {
                ok = key.validUntil == CURRENT || item.date <= key.validUntil;
            }
        }
        result.push_back(ok);
    }
    return result;
}

void KeyContinuityVerifier::trustOwn(const std::string& pubKey, bool current) {
    const std::int64_t now = nowMs();
    std::lock_guard<std::mutex> lock(_mutex);
    const auto known = _own.find(pubKey);
    if (current) {
        _own[pubKey] = CURRENT;
    } else if (known == _own.end()) {
        _own[pubKey] = now;
    }
}

void KeyContinuityVerifier::accept(
    const std::string& contextId,
    const std::string& userId,
    const std::string& previousPubKey,
    const std::string& newPubKey
) {
    if (previousPubKey == newPubKey) {
        throw InvalidParamsException("the new key is the previous key");
    }
    const std::int64_t now = nowMs();
    std::lock_guard<std::mutex> lock(_mutex);
    std::vector<Known>& known = _keys[{contextId, userId}];
    for (const Known& key : known) {
        if (key.validUntil == CURRENT && key.pubKey != previousPubKey) {
            throw InvalidParamsException("previousPubKey is not the key this client knows the user by");
        }
    }
    bool retired = false;
    for (Known& key : known) {
        if (key.pubKey == previousPubKey) {
            key.validUntil = now;
            retired = true;
        }
    }
    if (!retired) {
        known.push_back(Known{previousPubKey, now}); // a user not seen yet: both keys are the caller's word
    }
    for (Known& key : known) {
        if (key.pubKey == newPubKey) {
            key.validUntil = CURRENT;
            return;
        }
    }
    known.push_back(Known{newPubKey, CURRENT});
}

bool KeyContinuityVerifier::isPinned(const std::string& contextId, const std::string& userId) {
    std::lock_guard<std::mutex> lock(_mutex);
    const auto known = _keys.find({contextId, userId});
    return known != _keys.end() && !known->second.empty();
}

bool KeyContinuityVerifier::pinnedToAnother(
    const std::string& contextId,
    const std::string& userId,
    const std::string& pubKey
) {
    for (auto it = _keys.lower_bound({contextId, ""}); it != _keys.end() && it->first.first == contextId; ++it) {
        if (it->first.second == userId) {
            continue;
        }
        for (const Known& key : it->second) {
            if (key.pubKey == pubKey) {
                return true;
            }
        }
    }
    return false;
}
