/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_CORE_CONNECTIONIMPL_HPP_
#define _PRIVMXLIB_ENDPOINT_CORE_CONNECTIONIMPL_HPP_

#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <vector>

#include "privmx/endpoint/core/Connection.hpp"
#include "privmx/endpoint/core/ContextProvider.hpp"
#include "privmx/endpoint/core/DefaultUserVerifierInterface.hpp"
#include "privmx/endpoint/core/EventMiddleware.hpp"
#include "privmx/endpoint/core/HandleManager.hpp"
#include "privmx/endpoint/core/KeyContinuityVerifier.hpp"
#include "privmx/endpoint/core/KeyProvider.hpp"
#include "privmx/endpoint/core/PinStoreInterface.hpp"
#include "privmx/endpoint/core/ServerApi.hpp"
#include "privmx/endpoint/core/SubscriberImpl.hpp"
#include "privmx/endpoint/core/Types.hpp"
#include "privmx/endpoint/core/UserVerifier.hpp"
#include "privmx/endpoint/core/UserVerifierInterface.hpp"
#include <privmx/endpoint/core/crypto/PrivateKey.hpp>
#include <privmx/endpoint/core/crypto/PublicKey.hpp>
#include <privmx/privfs/gateway/RpcGateway.hpp>
#include <privmx/utils/GuardedExecutor.hpp>
#include <privmx/utils/NotificationQueue.hpp>

namespace privmx {
namespace endpoint {
namespace core {

class ConnectionImpl {
public:
    ConnectionImpl();
    ~ConnectionImpl();
    void connect(
        const std::string& userPrivKey,
        const std::string& solutionId,
        const std::string& platformUrl,
        const PKIVerificationOptions& verificationOptions = PKIVerificationOptions()
    );
    // `connect` past opening the channel to the bridge: a unit test drives it over a gateway of its own (and names
    // the Bridge it stands for with `bridge`).
    void connectOver(
        const privfs::RpcGateway::Ptr& gateway,
        const core::PrivateKey& key,
        const std::optional<BridgeIdentity>& bridge = std::nullopt
    );
    void connectPublic(
        const std::string& solutionId,
        const std::string& platformUrl,
        const PKIVerificationOptions& verificationOptions = PKIVerificationOptions()
    );
    int64_t getConnectionId();
    core::PagingList<Context> listContexts(const PagingQuery& pagingQuery);
    PagingList<UserInfo> listContextUsers(const std::string& contextId, const PagingQuery& pagingQuery);
    // userId -> public key (Base58DER) the Context lists for `userIds`; one it does not list is left out.
    // Asked in pages of ListQueryMapper::BRIDGE_MAX_BATCH_SIZE.
    std::map<std::string, std::string> listedPubKeys(
        const std::string& contextId,
        const std::vector<std::string>& userIds
    );
    std::vector<std::string> subscribeFor(const std::vector<std::string>& subscriptionQueries);
    void unsubscribeFrom(const std::vector<std::string>& subscriptionIds);
    std::string buildSubscriptionQuery(
        EventType eventType,
        EventSelectorType selectorType,
        const std::string& selectorId
    );
    void disconnect();
    const privfs::RpcGateway::Ptr& getGateway() const { return _gateway; }
    const core::PrivateKey& getUserPrivKey() const { return _userPrivKey; }

    /**
     * @brief Whether this connection has no user behind it (`connectPublic`).
     *
     * Its private key is then a throwaway minted at connect time and stands for nobody, so a caller
     * that needs a key of some particular algorithm may mint another one instead of reporting that
     * this one will not do. For a named user the key is the user, and swapping it would mean sending
     * under somebody else's name.
     */
    bool isAnonymous() const { return _isAnonymous; }
    const std::string& getHost() const { return _host; }
    const std::shared_ptr<KeyProvider>& getKeyProvider() const { return _keyProvider; }
    const std::shared_ptr<EventMiddleware>& getEventMiddleware() const { return _eventMiddleware; }
    const std::shared_ptr<HandleManager>& getHandleManager() const { return _handleManager; }

    const rpc::ServerConfig& getServerConfig() const { return _serverConfig; }

    void setUserVerifier(std::shared_ptr<UserVerifierInterface> verifier);
    const std::shared_ptr<UserVerifier> getUserVerifier() {
        std::shared_lock lock(_mutex);
        return _userVerifier;
    }
    // Where the library keeps state between sessions; nullptr (the default, and always for `connectPublic`,
    // whose key is random) keeps it in memory only. A GroupApi reads it once, when created.
    void setPinStore(std::shared_ptr<PinStoreInterface> store);
    std::shared_ptr<PinStoreInterface> getPinStore();
    // `<kind>/<scope>/<public key of identity>`, scope = `localStateScope()`.
    std::string localStateSlot(const std::string& kind, const core::PublicKey& identity);
    // The group pins the store holds for `previous` (an identity key this user had before), opened with it and
    // kept for every GroupApi created afterwards to adopt. Nothing stored: nothing to adopt. Throws
    // LocalStateIntegrityException when the stored blob does not open (nothing is staged).
    void adoptPreviousIdentity(const core::PrivateKey& previous);
    // The bodies `adoptPreviousIdentity` staged, by previous public key.
    std::map<std::string, std::string> getStagedPinBodies();
    // The keys `adoptPreviousIdentity` was called with, other than the current one (stored pins or not): the only
    // knowledge of an identity key change this client has that the Bridge did not supply.
    std::vector<core::PrivateKey> previousIdentities();
    // `adoptPreviousIdentity`, and from then on a GroupApi re-wraps the caller's own leaf with `previous` by itself
    // (once per group) where the current key does not open it.
    void renewIdentity(const core::PrivateKey& previous);
    bool renewsLeaves();
    // Replaces the UserVerifier with the built-in key-continuity one (KeyContinuityVerifier), which knows this
    // connection's own keys from the start.
    void useKeyContinuity();
    // Accepts a user's key change in the key-continuity verifier. Throws InvalidParamsException when that verifier is
    // not the one in use: the application's own decides then, and is the thing to update.
    void acceptKeyChange(
        const std::string& contextId,
        const std::string& userId,
        const std::string& previousPubKey,
        const std::string& newPubKey
    );
    std::string getMyUserId(const std::string& contextId);
    DataIntegrityObject createDIO(
        const std::string& contextId,
        const std::string& resourceId,
        const std::optional<std::string>& containerId = std::nullopt,
        const std::optional<std::string>& containerResourceId = std::nullopt
    );
    DataIntegrityObject createPublicDIO(
        const std::string& contextId,
        const std::string& resourceId,
        const core::PublicKey& pubKey,
        const std::optional<std::string>& containerId = std::nullopt,
        const std::optional<std::string>& containerResourceId = std::nullopt
    );
    inline bool isConnected() { return _gateway->isConnected(); };

private:
    // hex(SHA256(lp(url) || lp(pubKey or "") || lp(instanceId or ""))) of the Bridge this connection reached: every
    // local-state slot is named and sealed under it, so a second Bridge reached with the same key has slots of its own.
    std::string localStateScope();
    // Key continuity's pins in the PinStore, next to the group pins. `loadKeyPins` throws LocalStateIntegrityException
    // when the slot does not open; `saveKeyPins` joins what the store holds (another connection on the device may
    // have pinned more) and takes the result back in.
    void loadKeyPins(const std::shared_ptr<KeyContinuityVerifier>& verifier);
    void saveKeyPins(const std::shared_ptr<KeyContinuityVerifier>& verifier);
    // `store`'s pins for `identity` into `verifier`, and the bodies `adoptPreviousIdentity` staged. Whether the
    // current slot had to take staged pins in: they are then saved under it.
    bool loadKeyPinsFrom(PinStoreInterface& store, KeyContinuityVerifier& verifier);
    // The key pins sealed for `identity` in `store`, nullopt when there are none. Throws LocalStateIntegrityException
    // when the slot does not open.
    std::optional<std::string> openKeyPins(PinStoreInterface& store, const core::PrivateKey& identity);
    void assertServerVersion();
    std::string generateDIORandomId();
    DataIntegrityObject createDIOExt(
        const std::string& contextId,
        const std::string& resourceId,
        const std::optional<std::string>& containerId,
        const std::optional<std::string>& containerResourceId,
        const std::optional<std::string>& creatorUserId = std::nullopt,
        const std::optional<core::PublicKey>& creatorPublicKey = std::nullopt
    );
    int64_t generateConnectionId();
    NotificationEvent convertRpcNotificationEventToCoreNotificationEvent(const rpc::NotificationEvent& event);
    NotificationEvent convertJanusEventToCoreNotificationEvent(const rpc::NotificationEvent& event);
    void processNotificationEvent(const std::string& type, const core::NotificationEvent& notification);
    void emitLibConnectionStateChangeUnlocked(bool connected);
    void emitLibConnectionStateChange(bool connected);
    void emitLibConnectionStateFromGateway();

    const int64_t _connectionId;
    privfs::RpcGateway::Ptr _gateway;
    core::PrivateKey _userPrivKey;
    bool _isAnonymous = false;
    std::string _host;
    BridgeIdentity _bridgeIdentity;
    rpc::ServerConfig _serverConfig;
    std::shared_ptr<KeyProvider> _keyProvider;
    std::shared_ptr<EventMiddleware> _eventMiddleware;
    std::shared_ptr<HandleManager> _handleManager;
    std::shared_ptr<UserVerifier> _userVerifier;
    std::shared_ptr<KeyContinuityVerifier> _keyContinuity; // under _mutex; set by useKeyContinuity, null otherwise
    bool _renewsLeaves = false;                            // under _mutex
    std::shared_ptr<PinStoreInterface> _pinStore;          // under _mutex
    std::map<std::string, std::string> _stagedPinBodies;   // under _mutex
    std::vector<std::string> _stagedKeyPinBodies;          // previous identities' key pins, under _mutex
    std::vector<core::PrivateKey> _previousIdentities;     // under _mutex
    bool _public = false;                                  // set once, in connectPublic, before the impl is shared
    std::shared_ptr<ContextProvider> _contextProvider;
    std::shared_mutex _mutex;
    std::shared_ptr<SubscriberImpl> _subscriber;
    std::optional<ServerApi> _serverApi;
    std::shared_ptr<privmx::utils::GuardedExecutor> _guardedExecutor;
    // -1 is never handed out as a listener id, so an unregistered listener removes nothing.
    int _gatewayNotificationEventListener = -1, _gatewayConnectedEventListener = -1,
        _gatewayDisconnectedEventListener = -1, _gatewaySessionLostEventListener = -1;
    int _notificationListenerId = -1;
    // libConnected and libDisconnected report transitions, so each is emitted once per flip of this.
    bool _connectedEventEmitted = false;
    // Also held while the gateway state is read, so an event cannot overtake that read.
    std::mutex _connectedEventMutex;
};

} // namespace core
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_CORE_CONNECTIONIMPL_HPP_
