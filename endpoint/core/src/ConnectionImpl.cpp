/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include "privmx/endpoint/core/ConnectionImpl.hpp"

#include "privmx/endpoint/core/BigEndian.hpp"
#include "privmx/endpoint/core/Constants.hpp"
#include "privmx/endpoint/core/CoreException.hpp"
#include "privmx/endpoint/core/EndpointUtils.hpp"
#include "privmx/endpoint/core/EventBuilder.hpp"
#include "privmx/endpoint/core/EventQueueImpl.hpp"
#include "privmx/endpoint/core/ListQueryMapper.hpp"
#include "privmx/endpoint/core/LocalSeal.hpp"
#include "privmx/endpoint/core/Mapper.hpp"
#include "privmx/endpoint/core/ServerTypes.hpp"
#include "privmx/endpoint/core/crypto/FormatHash.hpp"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <privmx/endpoint/core/SingletonsHolder.hpp>
#include <privmx/rpc/Types.hpp>
#include <privmx/utils/Logger.hpp>
#include <privmx/utils/Utils.hpp>
#include <set>

using namespace privmx::endpoint::core;

ConnectionImpl::ConnectionImpl() : _connectionId(generateConnectionId()) {
    LOG_TRACE("ConnectionImpl");
    _userVerifier = std::make_shared<core::UserVerifier>(std::make_shared<core::DefaultUserVerifierInterface>());
    _guardedExecutor = std::make_shared<privmx::utils::GuardedExecutor>();
}

ConnectionImpl::~ConnectionImpl() {
    if (_gateway) {
        _gateway->removeNotificationEventListener(_gatewayNotificationEventListener);
        _gateway->removeConnectedEventListener(_gatewayConnectedEventListener);
        _gateway->removeDisconnectedEventListener(_gatewayDisconnectedEventListener);
        _gateway->removeSessionLostEventListener(_gatewaySessionLostEventListener);
    }
    _guardedExecutor.reset();
    LOG_TRACE("~ConnectionImpl Done");
}

void ConnectionImpl::connect(
    const std::string& userPrivKey,
    const std::string& solutionId,
    const std::string& platformUrl,
    const PKIVerificationOptions& verificationOptions
) {
    LOG_TIME_DEBUG_START(Platform platformConnect, "")
    rpc::ConnectionOptions options;
    auto port = Poco::URI(platformUrl).getPort();
    options.host = Poco::URI(platformUrl).getHost() + ":" + std::to_string(port);
    options.url = platformUrl + (platformUrl.back() == '/' ? "" : "/") + "api/v2.0";
    options.websocket = true;
    _bridgeIdentity = BridgeIdentity{
        .url = options.url,
        .pubKey = verificationOptions.bridgePubKey,
        .instanceId = verificationOptions.bridgeInstanceId
    };
    auto key = core::PrivateKey::fromBase58(userPrivKey);
    // The boundary with the network layer: `privfs`/`rpc` still work on `privmx::crypto`, because
    // migrating them is a separate task. To be removed once the network layer moves to pmx-crypto.
    //
    // An identity cannot be the key the channel runs on: every identity is composed, so its signing
    // half is not what agrees keys, and the legacy stack below knows only a bare secp256k1 scalar.
    // The two roles therefore come apart — a throwaway secp256k1 key carries the channel and the
    // identity only signs — and the signature has to name the transport key, see `SplitIdentity`.
    auto legacyKey = privmx::crypto::PrivateKey::generateRandom();
    std::optional<rpc::SplitIdentity> splitIdentity = rpc::SplitIdentity{
        .identityKey = key.getPublicKey().toBase58DER(),
        // Spelled the way the bridge spells the transport key it derives from the handshake, or the
        // signature covers a different string on each side. That spelling is the **session** tag
        // 0x81, not an identity's: a bare point has no agreement half, so `toBase58DER` could not
        // encode it at all once 0x81 was retired as an identity.
        .transportKey = core::encodeSessionPublicKey(legacyKey.getPublicKey().toDER()),
        .sign = [key](const std::string& message) { return key.signToCompactSignatureWithHash(message); },
    };
    if (verificationOptions.bridgePubKey.has_value()) {
        _gateway = privfs::RpcGateway::createGatewayFromEcdhexConnection(
            legacyKey, options, solutionId,
            privmx::crypto::PublicKey::fromBase58DER(verificationOptions.bridgePubKey.value()), splitIdentity
        );
    } else {
        _gateway = privfs::RpcGateway::createGatewayFromEcdhexConnection(
            legacyKey, options, solutionId, std::nullopt, splitIdentity
        );
    }
    _host = _gateway->getInfo().cast<rpc::EcdhexConnectionInfo>()->host;
    _serverConfig = _gateway->getInfo().cast<rpc::EcdhexConnectionInfo>()->serverConfig;
    connectOver(_gateway, key);
    assertServerVersion();
    LOG_TIME_DEBUG_STOP(Platform platformConnect, "")
}

void ConnectionImpl::connectOver(
    const privfs::RpcGateway::Ptr& gateway,
    const core::PrivateKey& key,
    const std::optional<BridgeIdentity>& bridge
) {
    if (bridge.has_value()) {
        _bridgeIdentity = bridge.value();
    }
    _gateway = gateway;
    _serverApi.emplace(_gateway);
    _userPrivKey = key;
    if (_keyContinuity) {
        _keyContinuity->trustOwn(key.getPublicKey().toBase58DER(), true);
    }
    _keyProvider = std::shared_ptr<KeyProvider>(
        new KeyProvider(key, std::bind(&ConnectionImpl::getUserVerifier, this))
    );
    _eventMiddleware = std::shared_ptr<EventMiddleware>(
        new EventMiddleware(EventQueueImpl::getInstance(), _connectionId)
    );
    _handleManager = std::shared_ptr<HandleManager>(new HandleManager());
    _eventMiddleware->addConnectedEventListener([this] { emitLibConnectionStateChange(true); });
    _contextProvider = std::make_shared<ContextProvider>([&](const std::string& id) {
        server::ContextGetModel model;
        model.id = id;
        return _serverApi->contextGet(model).context;
    });
    _eventMiddleware->addDisconnectedEventListener([this] { emitLibConnectionStateChange(false); });
    _gatewayNotificationEventListener = _gateway->addNotificationEventListener(
        [&, this](const rpc::NotificationEvent& event) {
            if (event.type == "janus") {
                _eventMiddleware->emitNotificationEvent(event.type, convertJanusEventToCoreNotificationEvent(event));
            } else {
                _eventMiddleware->emitNotificationEvent(
                    event.type, convertRpcNotificationEventToCoreNotificationEvent(event)
                );
            }
        }
    );
    _gatewayConnectedEventListener = _gateway->addConnectedEventListener(
        [&, this]([[maybe_unused]] const rpc::ConnectedEvent& event) { _eventMiddleware->emitConnectedEvent(); }
    );
    _gatewayDisconnectedEventListener = _gateway->addDisconnectedEventListener(
        [&, this]([[maybe_unused]] const rpc::DisconnectedEvent& event) { _eventMiddleware->emitDisconnectedEvent(); }
    );
    _gatewaySessionLostEventListener = _gateway->addSessionLostEventListener(
        [&, this]([[maybe_unused]] const rpc::SessionLostEvent& event) { _eventMiddleware->emitDisconnectedEvent(); }
    );
    // Asked only once the listeners are registered, so a connection that completes mid-setup is
    // reported by one path or the other instead of falling between them.
    emitLibConnectionStateFromGateway();
    _notificationListenerId = _eventMiddleware->addNotificationEventListener(
        std::bind(&ConnectionImpl::processNotificationEvent, this, std::placeholders::_1, std::placeholders::_2)
    );
    _subscriber = std::make_shared<SubscriberImpl>(_gateway);
}

void ConnectionImpl::connectPublic(
    const std::string& solutionId,
    const std::string& platformUrl,
    const PKIVerificationOptions& verificationOptions
) {
    // TODO: solutionId is reserved for future use
    LOG_TIME_DEBUG_START(Platform platformConnectPublic, "")
    rpc::ConnectionOptions options;
    auto port = Poco::URI(platformUrl).getPort();
    options.host = Poco::URI(platformUrl).getHost() + ":" + std::to_string(port);
    options.url = platformUrl + (platformUrl.back() == '/' ? "" : "/") + "api/v2.0";
    options.websocket = false;
    _bridgeIdentity = BridgeIdentity{
        .url = options.url,
        .pubKey = verificationOptions.bridgePubKey,
        .instanceId = verificationOptions.bridgeInstanceId
    };
    auto key = core::PrivateKey::generateRandom();
    _public = true;
    _userPrivKey = key;
    _isAnonymous = true;
    if (_keyContinuity) {
        _keyContinuity->trustOwn(key.getPublicKey().toBase58DER(), true);
    }
    _keyProvider = std::shared_ptr<KeyProvider>(
        new KeyProvider(key, std::bind(&ConnectionImpl::getUserVerifier, this))
    );
    // The boundary with the network layer — see the note at `createGatewayFromEcdhexConnection`.
    //
    // The same split of roles as in `connect()`, except that here the identity is throwaway anyway and
    // there is nobody to prove it to, so the channel simply gets its own secp256k1 key with no tie back
    // to it. Passing the identity's own encoding would not work either — a composed identity spells
    // itself with an algorithm tag, which the secp256k1-only legacy parser cannot read.
    auto transportKey = privmx::crypto::PrivateKey::generateRandom();
    _gateway = privfs::RpcGateway::createGatewayFromEcdheConnection(transportKey, options, solutionId);
    _serverApi.emplace(_gateway);
    _serverConfig = _gateway->getInfo().cast<rpc::EcdheConnectionInfo>()->serverConfig;
    _eventMiddleware = std::shared_ptr<EventMiddleware>(
        new EventMiddleware(EventQueueImpl::getInstance(), _connectionId)
    );
    _handleManager = std::shared_ptr<HandleManager>(new HandleManager());
    _eventMiddleware->addConnectedEventListener([this] { emitLibConnectionStateChange(true); });
    _contextProvider = std::make_shared<ContextProvider>([&](const std::string& id) {
        return server::ContextInfo{.userId = "<anonymous>", .contextId = id};
    });
    _eventMiddleware->addDisconnectedEventListener([this] { emitLibConnectionStateChange(false); });
    _gatewayNotificationEventListener = _gateway->addNotificationEventListener([&, this](
                                                                                   const rpc::NotificationEvent& event
                                                                               ) {
        _eventMiddleware->emitNotificationEvent(event.type, convertRpcNotificationEventToCoreNotificationEvent(event));
    });
    _gatewayConnectedEventListener = _gateway->addConnectedEventListener(
        [&, this]([[maybe_unused]] const rpc::ConnectedEvent& event) { _eventMiddleware->emitConnectedEvent(); }
    );
    _gatewayDisconnectedEventListener = _gateway->addDisconnectedEventListener(
        [&, this]([[maybe_unused]] const rpc::DisconnectedEvent& event) { _eventMiddleware->emitDisconnectedEvent(); }
    );
    _gatewaySessionLostEventListener = _gateway->addSessionLostEventListener(
        [&, this]([[maybe_unused]] const rpc::SessionLostEvent& event) { _eventMiddleware->emitDisconnectedEvent(); }
    );
    // Asked only once the listeners are registered, so a connection that completes mid-setup is
    // reported by one path or the other instead of falling between them.
    emitLibConnectionStateFromGateway();
    _notificationListenerId = _eventMiddleware->addNotificationEventListener(
        std::bind(&ConnectionImpl::processNotificationEvent, this, std::placeholders::_1, std::placeholders::_2)
    );
    _subscriber = std::make_shared<SubscriberImpl>(_gateway);
    assertServerVersion();
    LOG_TIME_DEBUG_STOP(Platform platformConnectPublic, "")
}

int64_t ConnectionImpl::getConnectionId() {
    return _connectionId;
}

PagingList<Context> ConnectionImpl::listContexts(const PagingQuery& pagingQuery) {

    LOG_TIME_DEBUG_START(PlatformThread contextList, "")
    server::ListModel listModel;
    ListQueryMapper::map(listModel, pagingQuery);
    LOG_TIME_DEBUG_CHECKPOINT(PlatformThread contextList, "data")
    auto response = _serverApi->contextList(listModel);
    LOG_TIME_DEBUG_CHECKPOINT(PlatformThread contextList, "data send")
    std::vector<Context> contexts{};
    for (const auto& resp : response.contexts) {
        contexts.push_back({.userId = resp.userId, .contextId = resp.contextId});
    }
    LOG_TIME_DEBUG_STOP(PlatformThread contextList, "")
    return PagingList<Context>{.totalAvailable = response.count, .readItems = contexts};
}

PagingList<UserInfo> ConnectionImpl::listContextUsers(const std::string& contextId, const PagingQuery& pagingQuery) {
    server::ContextListUsersModel model;
    model.contextId = contextId;
    ListQueryMapper::map(model, pagingQuery);
    auto response = _serverApi->contextListUsers(model);
    PagingList<UserInfo> result;
    result.readItems.reserve(response.users.size());
    for (const auto& user : response.users) {
        result.readItems.push_back(
            UserInfo{
                .user = UserWithPubKey{.userId = user.id, .pubKey = user.pub},
                .isActive = user.status == "active",
                .lastStatusChange = user.lastStatusChange.has_value() ?
                    std::make_optional(
                        UserStatusChange{
                            .action = user.lastStatusChange->action, .timestamp = user.lastStatusChange->timestamp
                        }
                    ) :
                    std::nullopt
            }
        );
    }
    result.totalAvailable = response.count;
    return result;
}

std::map<std::string, std::string> ConnectionImpl::listedPubKeys(
    const std::string& contextId,
    const std::vector<std::string>& userIds
) {
    const std::set<std::string> wanted(userIds.begin(), userIds.end());
    std::map<std::string, std::string> keys;
    for (auto it = wanted.begin(); it != wanted.end();) {
        std::vector<std::string> page;
        for (std::size_t i = 0; i < ListQueryMapper::BRIDGE_MAX_BATCH_SIZE && it != wanted.end(); ++i, ++it) {
            page.push_back(*it);
        }
        for (const UserInfo& user :
             listContextUsers(contextId, ListQueryMapper::pageOfIds("#userId", page)).readItems) {
            keys.emplace(user.user.userId, user.user.pubKey);
        }
    }
    return keys;
}

void ConnectionImpl::setUserVerifier(std::shared_ptr<UserVerifierInterface> verifier) {
    std::unique_lock lock(_mutex);
    _userVerifier = std::make_shared<UserVerifier>(verifier);
    _keyContinuity.reset();
}

void ConnectionImpl::useKeyContinuity() {
    // `this` outlives the verifier's use: the connection owns it, and drops it with itself.
    auto verifier = std::make_shared<KeyContinuityVerifier>(
        [this](const std::string& contextId) { return getMyUserId(contextId); },
        [this](const std::string& contextId, const std::vector<std::string>& userIds) {
            return listedPubKeys(contextId, userIds);
        }
    );
    std::weak_ptr<KeyContinuityVerifier> weak = verifier;
    verifier->onChange([this, weak]() {
        if (const auto pinned = weak.lock()) {
            saveKeyPins(pinned);
        }
    });
    // Read before the verifier is in use: a slot that does not open leaves the connection as it was.
    loadKeyPins(verifier);
    std::unique_lock lock(_mutex);
    verifier->trustOwn(_userPrivKey.getPublicKey().toBase58DER(), true);
    for (const core::PrivateKey& previous : _previousIdentities) {
        verifier->trustOwn(previous.getPublicKey().toBase58DER(), false);
    }
    _keyContinuity = verifier;
    _userVerifier = std::make_shared<UserVerifier>(verifier);
}

void ConnectionImpl::loadKeyPins(const std::shared_ptr<KeyContinuityVerifier>& verifier) {
    const std::shared_ptr<PinStoreInterface> store = getPinStore();
    if (!store || !verifier) {
        return;
    }
    if (loadKeyPinsFrom(*store, *verifier)) {
        saveKeyPins(verifier);
    }
}

bool ConnectionImpl::loadKeyPinsFrom(PinStoreInterface& store, KeyContinuityVerifier& verifier) {
    const std::optional<std::string> body = openKeyPins(store, _userPrivKey);
    try {
        if (body.has_value()) {
            verifier.load(body.value());
        }
    } catch (const std::out_of_range&) { throw LocalStateIntegrityException("the key pins are malformed"); }
    std::vector<std::string> staged;
    {
        std::shared_lock lock(_mutex);
        staged = _stagedKeyPinBodies;
    }
    for (const std::string& previous : staged) {
        try {
            verifier.load(previous);
        } catch (const std::out_of_range&) {
            throw LocalStateIntegrityException("a previous identity's key pins are malformed");
        }
    }
    return !staged.empty();
}

std::optional<std::string> ConnectionImpl::openKeyPins(PinStoreInterface& store, const core::PrivateKey& identity) {
    const std::string slot = localStateSlot(LocalSeal::KEY_PINS, identity.getPublicKey());
    const std::string blob = store.load(slot).stdString();
    if (blob.empty()) {
        return std::nullopt;
    }
    const std::optional<std::string>
        body = LocalSeal(identity, LocalSeal::KEY_PINS_LABEL, LocalSeal::KEY_PINS_VERSION, slot).open(blob);
    // Never ignored, as with the group pins: a store the Bridge can write must not turn continuity back into first use.
    if (!body.has_value()) {
        throw LocalStateIntegrityException("the key pins do not open");
    }
    return body;
}

void ConnectionImpl::saveKeyPins(const std::shared_ptr<KeyContinuityVerifier>& verifier) {
    const std::shared_ptr<PinStoreInterface> store = getPinStore();
    if (!store) {
        return;
    }
    const std::string slot = localStateSlot(LocalSeal::KEY_PINS, _userPrivKey.getPublicKey());
    const LocalSeal seal(_userPrivKey, LocalSeal::KEY_PINS_LABEL, LocalSeal::KEY_PINS_VERSION, slot);
    const std::string mine = verifier->save();
    // Not LocalSeal::update: a slot that does not open is left alone (and reported), never overwritten.
    for (int attempt = 0; attempt < 8; ++attempt) {
        const std::string loaded = store->load(slot).stdString();
        std::optional<std::string> stored;
        if (!loaded.empty()) {
            stored = seal.open(loaded);
            if (!stored.has_value()) {
                throw LocalStateIntegrityException("the key pins do not open");
            }
        }
        const std::string joined = KeyContinuityVerifier::join(stored, mine);
        if (store->save(slot, Buffer::from(seal.seal(joined)), Buffer::from(loaded))) {
            // What another connection on the device pinned meanwhile comes in, too.
            verifier->load(joined);
            return;
        }
    }
    // ponytail: a store contended past 8 attempts keeps the pins in memory only until the next change.
    LOG_WARN("ConnectionImpl: the key pins were not saved (the pin store kept changing)")
}

void ConnectionImpl::acceptKeyChange(
    const std::string& contextId,
    const std::string& userId,
    const std::string& previousPubKey,
    const std::string& newPubKey
) {
    std::shared_ptr<KeyContinuityVerifier> verifier;
    {
        std::shared_lock lock(_mutex);
        verifier = _keyContinuity;
    }
    if (!verifier) {
        throw InvalidParamsException(
            "key continuity is not on for this connection (useKeyContinuity): with a UserVerifier of the "
            "application's own, a key change is accepted by what that verifier answers"
        );
    }
    verifier->accept(contextId, userId, previousPubKey, newPubKey);
}

void ConnectionImpl::renewIdentity(const core::PrivateKey& previous) {
    adoptPreviousIdentity(previous);
    std::unique_lock lock(_mutex);
    _renewsLeaves = true;
}

bool ConnectionImpl::renewsLeaves() {
    std::shared_lock lock(_mutex);
    return _renewsLeaves;
}

void ConnectionImpl::setPinStore(std::shared_ptr<PinStoreInterface> store) {
    std::shared_ptr<KeyContinuityVerifier> verifier;
    bool isPublic = false;
    {
        std::shared_lock lock(_mutex);
        verifier = _keyContinuity;
        isPublic = _public;
    }
    // Key continuity turned on before the store was set: what the store knows comes in first, and a store whose
    // pins do not open is not taken.
    const bool takeStaged = store && verifier && !isPublic && loadKeyPinsFrom(*store, *verifier);
    {
        std::unique_lock lock(_mutex);
        _pinStore = store;
    }
    if (takeStaged) {
        saveKeyPins(verifier);
    }
}

std::shared_ptr<PinStoreInterface> ConnectionImpl::getPinStore() {
    std::shared_lock lock(_mutex);
    return _public ? nullptr : _pinStore;
}

std::string ConnectionImpl::localStateScope() {
    std::string preimage;
    bigendian::putLp(preimage, _bridgeIdentity.url);
    bigendian::putLp(preimage, _bridgeIdentity.pubKey.value_or(""));
    bigendian::putLp(preimage, _bridgeIdentity.instanceId.value_or(""));
    return privmx::utils::Hex::from(core::FormatHash::sha256(preimage));
}

std::string ConnectionImpl::localStateSlot(const std::string& kind, const core::PublicKey& identity) {
    return kind + "/" + localStateScope() + "/" + identity.toBase58DER();
}

void ConnectionImpl::adoptPreviousIdentity(const core::PrivateKey& previous) {
    const std::shared_ptr<PinStoreInterface> store = getPinStore();
    const std::string previousPub = previous.getPublicKey().toBase58DER();
    if (previousPub == _userPrivKey.getPublicKey().toBase58DER()) {
        return;
    }
    std::optional<std::string> body;
    if (store) {
        const std::string slot = localStateSlot(LocalSeal::GROUP_PINS, previous.getPublicKey());
        const std::string blob = store->load(slot).stdString();
        if (!blob.empty()) {
            body = LocalSeal(previous, LocalSeal::GROUP_PINS_LABEL, LocalSeal::GROUP_PINS_VERSION, slot).open(blob);
            // An authentic blob of an earlier layout: nothing to adopt, as with no slot. Authenticated under its own
            // version first, so a corrupted slot is not taken for one.
            bool earlierLayout = false;
            for (std::uint8_t version = 1; !body.has_value() && version < LocalSeal::GROUP_PINS_VERSION; ++version) {
                earlierLayout = earlierLayout ||
                    LocalSeal(previous, LocalSeal::GROUP_PINS_LABEL, version, slot).open(blob).has_value();
            }
            if (!body.has_value() && !earlierLayout) {
                // Never ignored: a store the Bridge can write must not be able to turn adoption off by corrupting it.
                throw LocalStateIntegrityException("the previous identity's group pins do not open");
            }
        }
    }
    // The previous identity's key pins move to this one, as its group pins do. Opened before anything is recorded.
    const std::optional<std::string> keyPins = store ? openKeyPins(*store, previous) : std::nullopt;
    std::shared_ptr<KeyContinuityVerifier> verifier;
    {
        // Recorded only once the slot opened (or there is none): a failed adoption leaves nothing behind.
        std::unique_lock lock(_mutex);
        verifier = _keyContinuity;
        if (keyPins.has_value()) {
            _stagedKeyPinBodies.push_back(keyPins.value());
        }
        if (_keyContinuity) {
            _keyContinuity->trustOwn(previousPub, false);
        }
        if (std::none_of(_previousIdentities.begin(), _previousIdentities.end(), [&](const core::PrivateKey& k) {
                return k.getPublicKey().toBase58DER() == previousPub;
            })) {
            _previousIdentities.push_back(previous);
        }
        if (body.has_value()) {
            _stagedPinBodies[previousPub] = body.value();
        }
    }
    if (verifier && keyPins.has_value()) {
        try {
            verifier->load(keyPins.value());
        } catch (const std::out_of_range&) {
            throw LocalStateIntegrityException("the previous identity's key pins are malformed");
        }
        saveKeyPins(verifier);
    }
}

std::map<std::string, std::string> ConnectionImpl::getStagedPinBodies() {
    std::shared_lock lock(_mutex);
    return _stagedPinBodies;
}

std::vector<privmx::endpoint::core::PrivateKey> ConnectionImpl::previousIdentities() {
    std::shared_lock lock(_mutex);
    return _previousIdentities;
}

std::vector<std::string> ConnectionImpl::subscribeFor(const std::vector<std::string>& subscriptionQueries) {
    auto result = _subscriber->subscribeFor(subscriptionQueries);
    _eventMiddleware->notificationEventListenerAddSubscriptionIds(_notificationListenerId, result);
    return result;
}

void ConnectionImpl::unsubscribeFrom(const std::vector<std::string>& subscriptionIds) {
    _subscriber->unsubscribeFrom(subscriptionIds);
    _eventMiddleware->notificationEventListenerRemoveSubscriptionIds(_notificationListenerId, subscriptionIds);
}

std::string ConnectionImpl::buildSubscriptionQuery(
    EventType eventType,
    EventSelectorType selectorType,
    const std::string& selectorId
) {
    return SubscriberImpl::buildQuery(eventType, selectorType, selectorId);
}

void ConnectionImpl::disconnect() {
    _eventMiddleware->removeNotificationEventListener(_notificationListenerId);
    if (!_gateway.isNull()) {
        _gateway->destroy();
    }
    _gateway.reset();
    auto event = EventBuilder::buildLibEvent<LibPlatformDisconnectedEvent>();
    _eventMiddleware->emitApiEvent(event);
    LOG_DEBUG("disconnect: disconnected.");
}

int64_t ConnectionImpl::generateConnectionId() {
    return reinterpret_cast<std::intptr_t>(this);
}

std::string ConnectionImpl::getMyUserId(const std::string& contextId) {
    return _contextProvider->get(contextId).container.userId;
}

DataIntegrityObject ConnectionImpl::createDIO(
    const std::string& contextId,
    const std::string& resourceId,
    const std::optional<std::string>& containerId,
    const std::optional<std::string>& containerResourceId
) {
    return createDIOExt(contextId, resourceId, containerId, containerResourceId);
}

DataIntegrityObject ConnectionImpl::createPublicDIO(
    const std::string& contextId,
    const std::string& resourceId,
    const core::PublicKey& pubKey,
    const std::optional<std::string>& containerId,
    const std::optional<std::string>& containerResourceId
) {
    return createDIOExt(contextId, resourceId, containerId, containerResourceId, "<anonymous>", pubKey);
}

DataIntegrityObject ConnectionImpl::createDIOExt(
    const std::string& contextId,
    const std::string& resourceId,
    const std::optional<std::string>& containerId,
    const std::optional<std::string>& containerResourceId,
    const std::optional<std::string>& creatorUserId,
    const std::optional<core::PublicKey>& creatorPublicKey
) {

    return core::DataIntegrityObject{
        .creatorUserId = creatorUserId.has_value() ? creatorUserId.value() : getMyUserId(contextId),
        .creatorPubKey = creatorPublicKey.has_value() ? creatorPublicKey.value().toBase58DER() :
                                                        _userPrivKey.getPublicKey().toBase58DER(),
        .contextId = contextId,
        .resourceId = resourceId,
        .timestamp = privmx::utils::Utils::getNowTimestamp(),
        .randomId = EndpointUtils::generateDIORandomId(),
        .containerId = containerId,
        .containerResourceId = containerResourceId,
        .bridgeIdentity = _bridgeIdentity
    };
}

NotificationEvent ConnectionImpl::convertRpcNotificationEventToCoreNotificationEvent(
    const rpc::NotificationEvent& event
) {
    try {
        auto tmp = server::RpcEvent::fromJSON(event.data);
        return NotificationEvent{
            .source = EventSource::SERVER,
            .type = event.type,
            .data = tmp.data,
            .version = tmp.version,
            .timestamp = tmp.timestamp,
            .subscriptions = tmp.subscriptions
        };
    } catch (std::exception& e) {
        LOG_ERROR("Error on event: ", privmx::utils::Utils::stringifyVar(event.data))
        // FIX ME
        return NotificationEvent{
            .source = EventSource::INTERNAL,
            .type = "Error",
            .data = Poco::Dynamic::Var(),
            .version = 0,
            .timestamp = 0,
            .subscriptions = {}
        };
    }
}

NotificationEvent ConnectionImpl::convertJanusEventToCoreNotificationEvent(const rpc::NotificationEvent& event) {
    return NotificationEvent{
        .source = EventSource::SERVER,
        .type = event.type,
        .data = event.data,
        .version = 0,
        .timestamp = 0,
        .subscriptions = {}
    };
}

void ConnectionImpl::assertServerVersion() {
    if (_serverConfig.serverVersion < privmx::utils::VersionNumber(MINIMUM_REQUIRED_BRIDGE_VERSION)) {
        disconnect();
        throw ServerVersionMismatchException(
            "Bridge Server current version: " +
            (std::string)_serverConfig.serverVersion +
            "\n" +
            "PrivMX Ednpoint library current version: " +
            ENDPOINT_VERSION +
            "\n"
            "Bridge Server minimal expected version: " +
            MINIMUM_REQUIRED_BRIDGE_VERSION
        );
    }
}

void ConnectionImpl::processNotificationEvent(const std::string& type, const core::NotificationEvent& notification) {
    auto subscriptionQuery = _subscriber->getSubscriptionQuery(notification.subscriptions);
    if (!subscriptionQuery.has_value()) {
        return;
    }
    _guardedExecutor->exec([&, type, notification]() {
        if (type == "contextUserAdded") {
            auto raw = server::ContextUserEventData::fromJSON(notification.data);
            auto data = Mapper::mapToContextUserEventData(raw);
            auto event = EventBuilder::buildEvent<ContextUserAddedEvent>("context/userAdded", data, notification);
            _eventMiddleware->emitApiEvent(event);
        } else if (type == "contextUserRemoved") {
            auto raw = server::ContextUserEventData::fromJSON(notification.data);
            auto data = Mapper::mapToContextUserEventData(raw);
            auto event = EventBuilder::buildEvent<ContextUserRemovedEvent>("context/userRemoved", data, notification);
            _eventMiddleware->emitApiEvent(event);
        } else if (type == "contextUserStatusChanged") {
            auto raw = server::ContextUsersStatusChangeEventData::fromJSON(notification.data);
            auto data = Mapper::mapToContextUsersStatusChangedEventData(raw);
            auto event = EventBuilder::buildEvent<ContextUsersStatusChangedEvent>(
                "context/userStatus", data, notification
            );
            _eventMiddleware->emitApiEvent(event);
        } else {
            LOG_ERROR("UNRESOLVED EVENT in CPP layer: '", type, "'");
        }
    });
}

void ConnectionImpl::emitLibConnectionStateChangeUnlocked(bool connected) {
    if (_connectedEventEmitted == connected) {
        return;
    }
    _connectedEventEmitted = connected;
    if (connected) {
        _eventMiddleware->emitApiEvent(EventBuilder::buildLibEvent<LibConnectedEvent>());
    } else {
        _eventMiddleware->emitApiEvent(EventBuilder::buildLibEvent<LibDisconnectedEvent>());
    }
}

void ConnectionImpl::emitLibConnectionStateChange(bool connected) {
    std::lock_guard<std::mutex> lock(_connectedEventMutex);
    emitLibConnectionStateChangeUnlocked(connected);
}

// The gateway state is read under the lock the listeners take, so a disconnect arriving here waits instead of
// being swallowed by the guard and leaving a stale libConnected behind.
void ConnectionImpl::emitLibConnectionStateFromGateway() {
    std::lock_guard<std::mutex> lock(_connectedEventMutex);
    emitLibConnectionStateChangeUnlocked(_gateway->isConnected());
}
