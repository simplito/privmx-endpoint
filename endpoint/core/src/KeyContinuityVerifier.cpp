/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include "privmx/endpoint/core/KeyContinuityVerifier.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <optional>
#include <set>
#include <utility>

#include "privmx/endpoint/core/BigEndian.hpp"
#include "privmx/endpoint/core/CoreException.hpp"
#include <privmx/utils/Logger.hpp>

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
    std::vector<bool> result;
    result.reserve(request.size());
    bool pinned = false;
    {
        std::lock_guard<std::mutex> lock(_mutex);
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
                    pinned = true;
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
    }
    if (pinned) {
        changed();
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
    // SECURITY: an accepted change is held to the Bridge's listing, as a first use is. On the application's word
    // alone, the pair an envelope's failure reports would pin a member's own key to the user id that envelope names.
    if (!listsKeyFor(contextId, userId, newPubKey)) {
        throw InvalidParamsException("newPubKey is not the key the Bridge lists for this user in this Context");
    }
    const std::int64_t now = nowMs();
    {
        std::lock_guard<std::mutex> lock(_mutex);
        // SECURITY: neither key may be taken from another user here, current or retired: a key is one user's.
        if (pinnedToAnother(contextId, userId, newPubKey) || pinnedToAnother(contextId, userId, previousPubKey)) {
            throw InvalidParamsException("the key named is pinned to another user in this Context");
        }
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
        bool present = false;
        for (Known& key : known) {
            if (key.pubKey == newPubKey) {
                key.validUntil = CURRENT;
                present = true;
            }
        }
        if (!present) {
            known.push_back(Known{newPubKey, CURRENT});
        }
    }
    changed();
}

std::string KeyContinuityVerifier::save() {
    std::lock_guard<std::mutex> lock(_mutex);
    return write(_keys);
}

void KeyContinuityVerifier::load(const std::string& body) {
    Pins stored = parse(body);
    std::lock_guard<std::mutex> lock(_mutex);
    _keys = combine(std::move(stored), _keys);
}

std::string KeyContinuityVerifier::join(const std::optional<std::string>& stored, const std::string& mine) {
    return write(combine(stored.has_value() ? parse(stored.value()) : Pins{}, parse(mine)));
}

void KeyContinuityVerifier::onChange(std::function<void()> callback) {
    std::lock_guard<std::mutex> lock(_mutex);
    _onChange = std::move(callback);
}

void KeyContinuityVerifier::changed() {
    std::function<void()> callback;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        callback = _onChange;
    }
    if (!callback) {
        return;
    }
    try {
        callback();
    } catch (const std::exception& e) {
        LOG_WARN("KeyContinuityVerifier: the key pins were not saved: ", e.what())
    } catch (...) { LOG_WARN("KeyContinuityVerifier: the key pins were not saved") }
}

// u32 count, then per user: lp(contextId) lp(userId) u32 keys, per key: lp(pubKey) u64(validUntil + 1).
KeyContinuityVerifier::Pins KeyContinuityVerifier::parse(const std::string& body) {
    Pins pins;
    bigendian::Reader reader(body);
    const std::uint32_t users = reader.u32();
    for (std::uint32_t i = 0; i < users; ++i) {
        const std::string contextId = reader.lp();
        const std::string userId = reader.lp();
        const std::uint32_t count = reader.u32();
        std::vector<Known>& keys = pins[{contextId, userId}];
        for (std::uint32_t j = 0; j < count; ++j) {
            const std::string pubKey = reader.lp();
            const std::int64_t validUntil = static_cast<std::int64_t>(reader.u64()) - 1;
            keys.push_back(Known{pubKey, validUntil});
        }
    }
    if (!reader.done()) {
        throw std::out_of_range("trailing bytes after the key pins");
    }
    return pins;
}

std::string KeyContinuityVerifier::write(const Pins& pins) {
    std::string out;
    std::uint32_t users = 0;
    std::string entries;
    for (const auto& [user, keys] : pins) {
        if (keys.empty()) {
            continue;
        }
        ++users;
        bigendian::putLp(entries, user.first);
        bigendian::putLp(entries, user.second);
        bigendian::putU32(entries, static_cast<std::uint32_t>(keys.size()));
        for (const Known& key : keys) {
            bigendian::putLp(entries, key.pubKey);
            bigendian::putU64(entries, static_cast<std::uint64_t>(key.validUntil + 1));
        }
    }
    bigendian::putU32(out, users);
    return out + entries;
}

KeyContinuityVerifier::Pins KeyContinuityVerifier::combine(Pins base, const Pins& other) {
    // CURRENT is "no end", so the earlier end wins: a key retired on either side stays retired.
    const auto earlier = [](std::int64_t a, std::int64_t b) {
        return a == CURRENT ? b : b == CURRENT ? a : std::min(a, b);
    };
    for (const auto& [user, keys] : other) {
        std::vector<Known>& merged = base[user];
        const auto find = [&](const std::string& pubKey) {
            return std::find_if(merged.begin(), merged.end(), [&](const Known& k) { return k.pubKey == pubKey; });
        };
        for (const Known& key : keys) {
            const auto found = find(key.pubKey);
            if (found != merged.end()) {
                found->validUntil = earlier(found->validUntil, key.validUntil);
            }
        }
        for (const Known& key : keys) {
            if (key.validUntil != CURRENT && find(key.pubKey) == merged.end()) {
                merged.push_back(key);
            }
        }
        // SECURITY: a first key pinned on one side never replaces the other side's current key: two first uses that
        // disagree keep the one already kept, and the other needs an accepted change like any new key.
        const bool hasCurrent = std::any_of(merged.begin(), merged.end(), [](const Known& k) {
            return k.validUntil == CURRENT;
        });
        for (const Known& key : keys) {
            if (key.validUntil == CURRENT && !hasCurrent && find(key.pubKey) == merged.end()) {
                merged.push_back(key);
                break;
            }
        }
    }
    return base;
}

bool KeyContinuityVerifier::isPinned(const std::string& contextId, const std::string& userId) {
    std::lock_guard<std::mutex> lock(_mutex);
    const auto known = _keys.find({contextId, userId});
    return known != _keys.end() && !known->second.empty();
}

bool KeyContinuityVerifier::listsKeyFor(
    const std::string& contextId,
    const std::string& userId,
    const std::string& pubKey
) {
    std::map<std::string, std::string> listing;
    try {
        if (!_listedKeys) {
            return false;
        }
        listing = _listedKeys(contextId, {userId});
    } catch (...) { return false; }
    const auto user = listing.find(userId);
    return user != listing.end() && user->second == pubKey;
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
