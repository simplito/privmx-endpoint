/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

// The verifier of Connection::useKeyContinuity: the first key a user is seen with is theirs when the Bridge lists it
// for them, and another is refused until the application accepts the change - which is held to the Bridge's listing
// too, so the pair a forged author id puts in a failure's details cannot be handed to it to pin one member's key as
// another member's.

#include <gtest/gtest.h>

#include <stdexcept>

#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/core/KeyContinuityVerifier.hpp>

using namespace privmx::endpoint::core;

namespace {

const std::int64_t FAR_FUTURE = 4102444800000; // 2100-01-01

// What the Bridge lists, by Context.
std::map<std::string, std::map<std::string, std::string>> directory = {
    {"ctx", {{"bob", "K1"}, {"carol", "K2"}, {"dave", "D2"}, {"me", "OLD"}, {"ceo", "CEO"}, {"eve", "EVE"}}},
    {"other", {{"bob", "K2"}}},
};

std::vector<std::vector<std::string>> asked; // the user ids of every listing asked for, in order

// The directory's answer for the users asked about, as `listContextUsers` filtered by id serves it.
KeyContinuityVerifier::ListedKeys listed() {
    return [](const std::string& contextId, const std::vector<std::string>& userIds) {
        asked.push_back(userIds);
        std::map<std::string, std::string> keys;
        for (const std::string& id : userIds) {
            const auto user = directory[contextId].find(id);
            if (user != directory[contextId].end()) {
                keys.insert(*user);
            }
        }
        return keys;
    };
}

auto me() {
    return [](const std::string&) { return std::string("me"); };
}

// A key change as it really happens: the Bridge lists the user's new key, and the application accepts the change.
// The listing is put back afterwards, so one test's change is not every later test's starting point.
void change(KeyContinuityVerifier& verifier, const std::string& user, const std::string& from, const std::string& to) {
    const std::string listedBefore = directory["ctx"][user];
    directory["ctx"][user] = to;
    try {
        verifier.accept("ctx", user, from, to);
    } catch (...) {
        directory["ctx"][user] = listedBefore;
        throw;
    }
    directory["ctx"][user] = listedBefore;
}

bool ask(KeyContinuityVerifier& verifier, const std::string& user, const std::string& key, std::int64_t date = 1) {
    return verifier.verify({VerificationRequest{
        .contextId = "ctx", .senderId = user, .senderPubKey = key, .date = date, .bridgeIdentity = std::nullopt
    }})[0];
}

} // namespace

TEST(KeyContinuityVerifier, SECURITY_TheFirstKeyIsKeptAndAnotherIsRefused) {
    KeyContinuityVerifier verifier(nullptr, listed());
    EXPECT_TRUE(ask(verifier, "bob", "K1"));
    EXPECT_TRUE(ask(verifier, "bob", "K1"));
    EXPECT_FALSE(ask(verifier, "bob", "K2")) << "a key swapped by the Bridge";
    EXPECT_TRUE(ask(verifier, "carol", "K2")) << "users are told apart";
    // The same user id in another Context is another user.
    EXPECT_TRUE(verifier.verify({VerificationRequest{
        .contextId = "other", .senderId = "bob", .senderPubKey = "K2", .date = 1, .bridgeIdentity = std::nullopt
    }})[0]);
}

TEST(KeyContinuityVerifier, AnAcceptedChangeMovesTheUserToTheNewKey) {
    KeyContinuityVerifier verifier(nullptr, listed());
    ASSERT_TRUE(ask(verifier, "bob", "K1"));
    change(verifier, "bob", "K1", "B2");
    EXPECT_TRUE(ask(verifier, "bob", "B2"));
    EXPECT_TRUE(ask(verifier, "bob", "B2", FAR_FUTURE));
    // What the old key signed before stays the user's; nothing it signs from now on does.
    EXPECT_TRUE(ask(verifier, "bob", "K1", 1));
    EXPECT_FALSE(ask(verifier, "bob", "K1", FAR_FUTURE));
    EXPECT_FALSE(ask(verifier, "bob", "K3"));
}

TEST(KeyContinuityVerifier, SECURITY_AChangeIsAcceptedOnlyFromTheKeyTheUserIsKnownBy) {
    KeyContinuityVerifier verifier(nullptr, listed());
    ASSERT_TRUE(ask(verifier, "bob", "K1"));
    EXPECT_THROW(change(verifier, "bob", "K9", "B2"), InvalidParamsException);
    EXPECT_THROW(verifier.accept("ctx", "bob", "K1", "K1"), InvalidParamsException);
    EXPECT_FALSE(ask(verifier, "bob", "B2")) << "a refused accept changes nothing";
    // A user not seen yet: the previous key is the application's word, the new one the Bridge's.
    verifier.accept("ctx", "dave", "D1", "D2");
    EXPECT_TRUE(ask(verifier, "dave", "D2"));
    EXPECT_FALSE(ask(verifier, "dave", "D1", FAR_FUTURE));
}

TEST(KeyContinuityVerifier, SECURITY_AChangeToAKeyTheBridgeDoesNotListForTheUserIsRefused) {
    // Eve signs an envelope naming "bob" as its author. The failure reports bob with eve's key, and an application
    // that hands that pair straight to `accept` must not have eve's key pinned as bob's.
    KeyContinuityVerifier verifier(nullptr, listed());
    ASSERT_TRUE(ask(verifier, "bob", "K1"));
    EXPECT_THROW(verifier.accept("ctx", "bob", "K1", "EVE"), InvalidParamsException);
    EXPECT_FALSE(ask(verifier, "bob", "EVE"));
    EXPECT_TRUE(ask(verifier, "bob", "K1")) << "the refusal retired nothing";
    EXPECT_THROW(verifier.accept("ctx", "nobody", "N1", "N2"), InvalidParamsException) << "a user not listed";
    KeyContinuityVerifier unlisted;
    EXPECT_THROW(unlisted.accept("ctx", "bob", "K1", "B2"), InvalidParamsException) << "nothing to ask";
}

TEST(KeyContinuityVerifier, SECURITY_AChangeNamingAKeyPinnedToAnotherUserIsRefused) {
    KeyContinuityVerifier verifier(nullptr, listed());
    ASSERT_TRUE(ask(verifier, "bob", "K1"));
    ASSERT_TRUE(ask(verifier, "eve", "EVE"));
    // The Bridge lists eve's key for bob as well, after this client pinned it as eve's.
    EXPECT_THROW(change(verifier, "bob", "K1", "EVE"), InvalidParamsException);
    EXPECT_FALSE(ask(verifier, "bob", "EVE"));
    // The same from the other end: dave is not pinned yet, so his previous key is the application's word alone, and
    // retiring eve's key under him would read what she signed as his.
    EXPECT_THROW(verifier.accept("ctx", "dave", "EVE", "D2"), InvalidParamsException);
    EXPECT_FALSE(ask(verifier, "dave", "EVE", 1));
    EXPECT_TRUE(ask(verifier, "eve", "EVE"));
}

TEST(KeyContinuityVerifier, TheConnectionsOwnKeysAreAcceptedForItsOwnUser) {
    KeyContinuityVerifier verifier(me(), listed());
    ASSERT_TRUE(ask(verifier, "me", "OLD")); // a statement signed before the key change, seen first
    verifier.trustOwn("NEW", true);
    EXPECT_TRUE(ask(verifier, "me", "NEW")) << "the user's own current key, after a change";
    EXPECT_TRUE(ask(verifier, "me", "NEW", FAR_FUTURE));
    EXPECT_FALSE(ask(verifier, "me", "ELSE"));
}

TEST(KeyContinuityVerifier, SECURITY_AnOwnKeyVouchesForTheOwnUserOnly) {
    KeyContinuityVerifier verifier(me(), listed());
    verifier.trustOwn("MINE", true);
    ASSERT_TRUE(ask(verifier, "bob", "K1"));
    EXPECT_FALSE(ask(verifier, "bob", "MINE")) << "the Bridge presenting this user's key as bob's";
    // Without knowing who this connection is, an own key is a key like any other.
    KeyContinuityVerifier anonymous(nullptr, listed());
    anonymous.trustOwn("MINE", true);
    ASSERT_TRUE(ask(anonymous, "bob", "K1"));
    EXPECT_FALSE(ask(anonymous, "bob", "MINE"));
}

TEST(KeyContinuityVerifier, SECURITY_APreviousOwnKeyIsGoodOnlyForWhatWasDatedBeforeItWasAdopted) {
    KeyContinuityVerifier verifier(me(), listed());
    verifier.trustOwn("NEW", true);
    ASSERT_TRUE(ask(verifier, "me", "NEW"));
    verifier.trustOwn("OLD", false);
    EXPECT_TRUE(ask(verifier, "me", "OLD", 1));
    EXPECT_FALSE(ask(verifier, "me", "OLD", FAR_FUTURE)) << "whoever holds the old key signs nothing new";
}

TEST(KeyContinuityVerifier, SECURITY_AForgedAuthorIdOnFirstContactIsRefused) {
    KeyContinuityVerifier verifier(nullptr, listed());
    // Eve signs a header naming "ceo" as its author, with her own key: the Bridge lists another key for ceo.
    EXPECT_FALSE(ask(verifier, "ceo", "EVE"));
    EXPECT_TRUE(ask(verifier, "ceo", "CEO")) << "the refusal pinned nothing";
    EXPECT_TRUE(ask(verifier, "eve", "EVE"));
    EXPECT_FALSE(ask(verifier, "nobody", "EVE")) << "a user the Bridge does not list";
}

TEST(KeyContinuityVerifier, SECURITY_AKeyPinnedToOneUserIsNotTakenForAnother) {
    KeyContinuityVerifier verifier(nullptr, listed());
    ASSERT_TRUE(ask(verifier, "eve", "EVE"));
    directory["ctx"]["mallory"] = "EVE"; // the Bridge lists Eve's key for another user as well
    EXPECT_FALSE(ask(verifier, "mallory", "EVE"));
    directory["ctx"].erase("mallory");
}

TEST(KeyContinuityVerifier, SECURITY_WithoutTheBridgesListNoFirstUseIsAccepted) {
    KeyContinuityVerifier unlisted;
    EXPECT_FALSE(ask(unlisted, "bob", "K1"));
    KeyContinuityVerifier failing(nullptr, [](const std::string&, const std::vector<std::string>&) -> std::map<std::string, std::string> {
        throw std::runtime_error("unreachable");
    });
    EXPECT_FALSE(ask(failing, "bob", "K1"));
}

TEST(KeyContinuityVerifier, AUserTheBridgeListsLaterIsAskedForAgain) {
    KeyContinuityVerifier verifier(nullptr, listed());
    ASSERT_TRUE(ask(verifier, "bob", "K1")); // the list is cached now
    directory["ctx"]["frank"] = "F1";
    EXPECT_TRUE(ask(verifier, "frank", "F1"));
    directory["ctx"].erase("frank");
}

TEST(KeyContinuityVerifier, SECURITY_AFirstUseIsHeldToTheBridgesListAsItIsNow) {
    KeyContinuityVerifier verifier(nullptr, listed());
    directory["ctx"]["frank"] = "F-OLD";
    ASSERT_TRUE(ask(verifier, "carol", "K2")); // the Context was listed with frank on his old key
    directory["ctx"]["frank"] = "F-NEW";       // frank replaced a compromised key since
    EXPECT_FALSE(ask(verifier, "frank", "F-OLD")) << "a key replaced since an earlier listing is not pinned";
    EXPECT_TRUE(ask(verifier, "frank", "F-NEW"));
    directory["ctx"].erase("frank");
}

TEST(KeyContinuityVerifier, OnlyTheUsersSeenForTheFirstTimeAreListedOncePerCall) {
    KeyContinuityVerifier verifier(nullptr, listed());
    ASSERT_TRUE(ask(verifier, "bob", "K1"));
    asked.clear();
    const auto request = [](const std::string& user, const std::string& key) {
        return VerificationRequest{
            .contextId = "ctx", .senderId = user, .senderPubKey = key, .date = 1, .bridgeIdentity = std::nullopt
        };
    };
    EXPECT_EQ(
        verifier.verify({request("bob", "K1"), request("carol", "K2"), request("eve", "EVE"), request("carol", "K2")}),
        std::vector<bool>({true, true, true, true})
    );
    EXPECT_EQ(asked, std::vector<std::vector<std::string>>({{"carol", "eve"}})) << "bob is pinned, carol asked once";
    asked.clear();
    EXPECT_TRUE(ask(verifier, "carol", "K2"));
    EXPECT_TRUE(asked.empty()) << "nobody left to list";
}

// The pins kept between sessions (ConnectionImpl seals `save` into the PinStore and hands it to `load`).

TEST(KeyContinuityVerifier, SECURITY_APinnedKeySurvivesIntoANewVerifier) {
    KeyContinuityVerifier first(nullptr, listed());
    ASSERT_TRUE(ask(first, "bob", "K1"));
    const std::string body = first.save();

    // The next session: the Bridge now lists another key for bob.
    directory["ctx"]["bob"] = "SWAPPED";
    KeyContinuityVerifier next(nullptr, listed());
    next.load(body);
    EXPECT_FALSE(ask(next, "bob", "SWAPPED")) << "a swap between sessions is a swap, not a first use";
    EXPECT_TRUE(ask(next, "bob", "K1"));
    directory["ctx"]["bob"] = "K1";
}

TEST(KeyContinuityVerifier, AnAcceptedChangeSurvivesIntoANewVerifier) {
    KeyContinuityVerifier first(nullptr, listed());
    ASSERT_TRUE(ask(first, "bob", "K1"));
    change(first, "bob", "K1", "B2");
    KeyContinuityVerifier next(nullptr, listed());
    next.load(first.save());
    EXPECT_TRUE(ask(next, "bob", "B2", FAR_FUTURE));
    EXPECT_TRUE(ask(next, "bob", "K1", 1)) << "the old key still vouches for what it signed before the change";
    EXPECT_FALSE(ask(next, "bob", "K1", FAR_FUTURE));
}

TEST(KeyContinuityVerifier, SECURITY_JoiningTwoFirstUsesKeepsTheStoredOne) {
    // Two sessions on one device pinned bob before either saved, and the Bridge answered them differently.
    KeyContinuityVerifier stored(nullptr, listed());
    ASSERT_TRUE(ask(stored, "bob", "K1"));
    directory["ctx"]["bob"] = "OTHER";
    KeyContinuityVerifier mine(nullptr, listed());
    ASSERT_TRUE(ask(mine, "bob", "OTHER"));
    directory["ctx"]["bob"] = "K1";

    KeyContinuityVerifier joined(nullptr, listed());
    joined.load(KeyContinuityVerifier::join(stored.save(), mine.save()));
    EXPECT_TRUE(ask(joined, "bob", "K1"));
    EXPECT_FALSE(ask(joined, "bob", "OTHER")) << "the later first use needs an accepted change like any new key";

    // `load` into a verifier that pinned differently keeps the stored key, too.
    mine.load(stored.save());
    EXPECT_TRUE(ask(mine, "bob", "K1"));
    EXPECT_FALSE(ask(mine, "bob", "OTHER"));
}

TEST(KeyContinuityVerifier, SECURITY_ARetirementOnEitherSideStaysRetired) {
    KeyContinuityVerifier stored(nullptr, listed());
    ASSERT_TRUE(ask(stored, "bob", "K1"));
    KeyContinuityVerifier mine(nullptr, listed());
    mine.load(stored.save());
    change(mine, "bob", "K1", "B2");

    // The store still has K1 as bob's current key; joining keeps the change made since.
    KeyContinuityVerifier joined(nullptr, listed());
    joined.load(KeyContinuityVerifier::join(stored.save(), mine.save()));
    EXPECT_TRUE(ask(joined, "bob", "B2", FAR_FUTURE));
    EXPECT_FALSE(ask(joined, "bob", "K1", FAR_FUTURE));
}

TEST(KeyContinuityVerifier, EveryNewPinAndAcceptedChangeIsReported) {
    KeyContinuityVerifier verifier(nullptr, listed());
    int changes = 0;
    verifier.onChange([&] { ++changes; });
    ASSERT_TRUE(ask(verifier, "bob", "K1"));
    EXPECT_EQ(changes, 1);
    ASSERT_TRUE(ask(verifier, "bob", "K1"));
    ASSERT_FALSE(ask(verifier, "bob", "K2"));
    EXPECT_EQ(changes, 1) << "a key already pinned, or refused, changes nothing to save";
    EXPECT_THROW(verifier.accept("ctx", "bob", "K1", "K2"), InvalidParamsException);
    EXPECT_EQ(changes, 1) << "a refused change has nothing to save either";
    change(verifier, "bob", "K1", "B2");
    EXPECT_EQ(changes, 2);
    // A failing save never fails the verification.
    verifier.onChange([] { throw std::runtime_error("the store is full"); });
    EXPECT_TRUE(ask(verifier, "dave", "D2"));
}

TEST(KeyContinuityVerifier, AMalformedBodyIsRefused) {
    KeyContinuityVerifier verifier(nullptr, listed());
    EXPECT_THROW(verifier.load("xx"), std::out_of_range);
    EXPECT_THROW(verifier.load(KeyContinuityVerifier::join(std::nullopt, "") + "trailing"), std::out_of_range);
}
