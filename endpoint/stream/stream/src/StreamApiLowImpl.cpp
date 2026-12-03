/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#include "privmx/endpoint/stream/StreamApiLowImpl.hpp"
#include "privmx/endpoint/stream/encryptors/streamRoom/StreamRoomDataSchemaStrategyV5.hpp"

#include <Poco/URI.h>

#include <algorithm>

#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/ConnectionImpl.hpp>
#include <privmx/endpoint/core/EndpointUtils.hpp>
#include <privmx/endpoint/core/Exception.hpp>
#include <privmx/endpoint/core/Factory.hpp>
#include <privmx/endpoint/core/ListQueryMapper.hpp>
#include <privmx/endpoint/core/TimestampValidator.hpp>
#include <privmx/utils/Logger.hpp>

#include "privmx/endpoint/core/EventBuilder.hpp"
#include "privmx/endpoint/stream/Events.hpp"
#include "privmx/endpoint/stream/Mapper.hpp"
#include "privmx/endpoint/stream/StreamException.hpp"

using namespace privmx::endpoint;
using namespace privmx::endpoint::stream;

int32_t StreamApiLowImpl::nextIdCounter = 0;

StreamApiLowImpl::StreamApiLowImpl(
    const core::Connection& connection,
    const privfs::RpcGateway::Ptr& gateway,
    const privmx::crypto::PrivateKey& userPrivKey,
    const std::shared_ptr<core::KeyProvider>& keyProvider,
    const std::string& host,
    const std::shared_ptr<core::EventMiddleware>& eventMiddleware,
    const std::optional<group::GroupApi>& groupApi
)
    : GroupAwareModuleApi(userPrivKey, keyProvider, host, eventMiddleware, connection, groupApi),
      _serverApi(std::make_shared<ServerApi>(gateway)),
      _subscriber(stream::SubscriberImpl(gateway, STREAM_TYPE_FILTER_FLAG)),
      _streamRoomDataSchemaMapper(std::make_shared<StreamRoomDataSchemaMapper>(userPrivKey, connection)) {
    initModuleDataSchemaMapper(_streamRoomDataSchemaMapper);
    _notificationListenerId = _eventMiddleware->addNotificationEventListener(
        std::bind(&StreamApiLowImpl::onNotificationEvent, this, std::placeholders::_1, std::placeholders::_2)
    );
    _connectedListenerId = _eventMiddleware->addConnectedEventListener(
        std::bind(&StreamApiLowImpl::processConnectedEvent, this)
    );
    _disconnectedListenerId = _eventMiddleware->addDisconnectedEventListener(
        std::bind(&StreamApiLowImpl::processDisconnectedEvent, this)
    );
}

StreamApiLowImpl::~StreamApiLowImpl() {
    LOG_TRACE("~StreamApiLowImpl() Start");
    // First no new notification, and the running ones finished (the executor waits for them): only then is the room
    // state torn down, under each room's lock.
    _eventMiddleware->removeNotificationEventListener(_notificationListenerId);
    _eventMiddleware->removeConnectedEventListener(_connectedListenerId);
    _eventMiddleware->removeDisconnectedEventListener(_disconnectedListenerId);
    _guardedExecutor.reset();
    closeAllStreamRoomConnections();
    LOG_TRACE("~StreamApiLowImpl Done");
}

std::vector<TurnCredentials> StreamApiLowImpl::getTurnCredentials() {
    auto credentials = _serverApi->streamGetTurnCredentials().credentials;
    std::vector<TurnCredentials> result;
    for (auto credential : credentials) {
        StreamApiLowImpl::assertTurnServerUri(credential.url);
        result.push_back(
            TurnCredentials{
                .url = credential.url,
                .username = credential.username,
                .password = credential.password,
                .expirationTime = credential.expirationTime
            }
        );
    }
    return result;
}

void StreamApiLowImpl::onNotificationEvent(
    [[maybe_unused]] const std::string& _type,
    const core::NotificationEvent& _notification
) {
    _guardedExecutor->exec([&, _notification]() { return processNotificationEvent(_notification); });
}

void StreamApiLowImpl::processNotificationEvent(const core::NotificationEvent& notification) {
    auto type{notification.type};
    LOG_DEBUG("StreamApiLowImpl::processNotificationEvent event type: " + type);
    Poco::JSON::Object::Ptr data = notification.data.extract<Poco::JSON::Object::Ptr>();
    auto subscriptionQuery = _subscriber.getSubscriptionQuery(notification.subscriptions);
    if (!subscriptionQuery.has_value()) {
        return;
    }
    if (type == "streamRoomCreated") {
        auto raw = server::StreamRoomInfo::fromJSON(data);
        if (raw.type.value_or(std::string(STREAM_TYPE_FILTER_FLAG)) != STREAM_TYPE_FILTER_FLAG) {
            return;
        }
        auto eventData = _streamRoomDataSchemaMapper->validateDecryptAndConvertStreamRoom(
            raw, _keyProvider, _groupPrivKeyResolver
        );
        auto event = core::EventBuilder::buildEvent<StreamRoomCreatedEvent, StreamRoom>(
            "stream", eventData, notification
        );

        _eventMiddleware->emitApiEvent(event);
    } else if (type == "streamRoomUpdated") {
        auto raw = server::StreamRoomInfo::fromJSON(data);
        if (raw.type.value_or(std::string(STREAM_TYPE_FILTER_FLAG)) != STREAM_TYPE_FILTER_FLAG) {
            return;
        }
        auto streamRoomData = _streamRoomMap.get(raw.id);
        StreamRoom eventData;
        try {
            eventData = _streamRoomDataSchemaMapper->validateDecryptAndConvertStreamRoom(
                raw, _keyProvider, _groupPrivKeyResolver
            );
        } catch (...) {
            // E.g. the application's UserVerifier throwing. An update this client could not read may be the re-key
            // of a removal: a live publication does not go on under the key it replaced. Rethrown, so it is logged
            // as any failed notification.
            if (streamRoomData.has_value()) {
                stopPublication(*streamRoomData.value());
            }
            throw;
        }
        auto event = core::EventBuilder::buildEvent<StreamRoomUpdatedEvent, StreamRoom>(
            "stream", eventData, notification
        );
        auto subscriptions = notification.subscriptions;
        // The LOCAL key is chosen again from the updated room: one kept from join time would leave this client's
        // media and data channel under a key a re-key replaced, which a removed member holds.
        if (streamRoomData.has_value()) {
            applyRoomUpdate(*streamRoomData.value(), raw);
            for (const auto& internalSubscription : streamRoomData.value()->subscriptionsIds) {
                subscriptions.erase(
                    remove(subscriptions.begin(), subscriptions.end(), internalSubscription), subscriptions.end()
                );
            }
        }
        if (!_subscriber.getSubscriptionQuery(subscriptions).has_value()) {
            return;
        }
        _eventMiddleware->emitApiEvent(event);
    } else if (type == "streamRoomDeleted") {
        auto raw = server::StreamRoomDeletedEventData::fromJSON(data);
        if (raw.type.value_or(std::string(STREAM_TYPE_FILTER_FLAG)) != STREAM_TYPE_FILTER_FLAG) {
            return;
        }
        auto eventData = StreamRoomDeletedEventData{.streamRoomId = raw.streamRoomId};
        auto event = core::EventBuilder::buildEvent<StreamRoomDeletedEvent, StreamRoomDeletedEventData>(
            "stream", eventData, notification
        );
        _eventMiddleware->emitApiEvent(event);
    } else if (type == "streamPublished") {
        auto raw = server::StreamPublishedEventData::fromJSON(data);
        auto eventData = Mapper::mapToPublishedStreamData(raw);
        auto event = core::EventBuilder::buildEvent<StreamPublishedEvent, StreamPublishedEventData>(
            "stream", eventData, notification
        );
        _eventMiddleware->emitApiEvent(event);
    } else if (type == "streamUpdated") {
        auto raw = server::StreamUpdatedEventData::fromJSON(data);
        auto eventData = Mapper::mapToStreamUpdatedEventData(raw);
        auto event = core::EventBuilder::buildEvent<StreamUpdatedEvent, StreamUpdatedEventData>(
            "stream", eventData, notification
        );
        _eventMiddleware->emitApiEvent(event);
    } else if (type == "streamRoomJoined") {
        auto raw = server::StreamRoomParticipantEventData::fromJSON(data);
        auto eventData = StreamRoomParticipantEventData{.streamRoomId = raw.streamRoomId, .userId = raw.userId};
        auto event = core::EventBuilder::buildEvent<StreamRoomJoinedEvent, StreamRoomParticipantEventData>(
            "stream", eventData, notification
        );
        _eventMiddleware->emitApiEvent(event);
    } else if (type == "streamRoomLeft") {
        auto raw = server::StreamRoomParticipantEventData::fromJSON(data);
        auto eventData = StreamRoomParticipantEventData{.streamRoomId = raw.streamRoomId, .userId = raw.userId};
        auto event = core::EventBuilder::buildEvent<StreamRoomLeftEvent, StreamRoomParticipantEventData>(
            "stream", eventData, notification
        );
        _eventMiddleware->emitApiEvent(event);
    } else if (type == "streamUnpublished") {
        auto raw = server::StreamUnpublishedEventData::fromJSON(data);
        auto eventData = StreamUnpublishedEventData{.streamRoomId = raw.streamRoomId, .streamId = raw.streamId};
        auto event = core::EventBuilder::buildEvent<StreamUnpublishedEvent, StreamUnpublishedEventData>(
            "stream", eventData, notification
        );
        _eventMiddleware->emitApiEvent(event);
    } else if (type == "streamSubscribed") {
        auto raw = server::StreamSubscriptionEventData::fromJSON(data);
        auto eventData = Mapper::mapToStreamSubscriptionEventData(raw);
        auto event = core::EventBuilder::buildEvent<StreamSubscribedEvent, StreamSubscriptionEventData>(
            "stream", eventData, notification
        );
        _eventMiddleware->emitApiEvent(event);
    } else if (type == "streamUnsubscribed") {
        auto raw = server::StreamSubscriptionEventData::fromJSON(data);
        auto eventData = Mapper::mapToStreamSubscriptionEventData(raw);
        auto event = core::EventBuilder::buildEvent<StreamUnsubscribedEvent, StreamSubscriptionEventData>(
            "stream", eventData, notification
        );
        _eventMiddleware->emitApiEvent(event);
    } else if (type == "streamRoomReoffer") {
        auto raw = server::StreamReofferEventData::fromJSON(data);
        auto streamRoomId{raw.streamRoomId};
        auto roomOpt = _streamRoomMap.get(streamRoomId);
        if (!roomOpt.has_value()) {
            LOG_ERROR("streamRoomReoffer: unknown streamRoomId '", streamRoomId, "'");
            return;
        }
        auto room = roomOpt.value();
        if (raw.jsep.has_value() && room->subscriberStream && room->subscriberStream->sessionId.has_value()) {
            std::string sdp = room->webRtc->createAnswerAndSetDescriptions(
                room->streamRoomId, raw.jsep.value().sdp, raw.jsep.value().type, "subscriber"
            );
            SdpWithTypeModel sdpModel = {.sdp = sdp, .type = "answer"};
            acceptOfferOnReconfigure(room->subscriberStream->sessionId.value(), sdpModel);
        }
    } else {
        LOG_ERROR("UNRESOLVED EVENT in CPP layer: '", type, "'");
    }
}

void StreamApiLowImpl::processConnectedEvent() {
    invalidateModuleKeysInCache(); // whatever changed while disconnected came with no event
}

void StreamApiLowImpl::processDisconnectedEvent() {
    LOG_TRACE("StreamApiLowImpl recived DisconnectedEvent");
    closeAllStreamRoomConnections();
}

void StreamApiLowImpl::closeAllStreamRoomConnections() {
    // closes the PeerConnections locally only - the server is not notified, so this is safe on a lost connection
    _streamRoomMap.forAllLockSave([&]([[maybe_unused]] const std::string& streamRoomId,
                                      const std::shared_ptr<StreamRoomData>& room) {
        {
            std::lock_guard<std::recursive_mutex> lock(room->mutex);
            room->left = true;
            if (room->publisherStream) {
                if (room->publisherStream->streamHandle.has_value()) {
                    _handleToRoomId.erase(room->publisherStream->streamHandle.value());
                }
                room->publisherStream.reset();
            }
            if (room->subscriberStream) {
                if (room->subscriberStream->streamHandle.has_value()) {
                    _handleToRoomId.erase(room->subscriberStream->streamHandle.value());
                }
                room->subscriberStream.reset();
            }
        }
        room->webRtc->closeAll(room->streamRoomId);
    });
    _streamRoomMap.clear();
}

std::shared_ptr<privmx::endpoint::stream::StreamApiLowImpl::StreamRoomData> StreamApiLowImpl::createEmptyStreamRoomData(
    const std::string& streamRoomId,
    std::shared_ptr<WebRTCInterface> webRtc
) {
    std::lock_guard<std::mutex> joining(_joinMutex);
    if (_streamRoomMap.has(streamRoomId)) {
        throw AlreadyJoinedStreamRoomException();
    }
    auto streamRoom = getRawStreamRoom(streamRoomId);
    if (isRekeyNeeded(streamRoom)) {
        // The data channel and the media send under the LOCAL key from the join on: never one a removed member
        // holds. A member the room does not let re-key (or a re-key that did nothing) joins to receive only: no
        // LOCAL key, so sending fails closed, and `publishStream` re-keys or is refused.
        try {
            autoRotateStreamRoomKeys(streamRoomId);
            invalidateModuleKeysInCache(streamRoomId);
            streamRoom = getRawStreamRoom(streamRoomId);
        } catch (const core::StaleKeyRekeyRequiredException& e) {
            LOG_WARN(
                "joinStreamRoom: the room's key is stale and could not be re-keyed, joining to receive only: ", e.what()
            )
        }
    }
    const bool sending = !isRekeyNeeded(streamRoom);
    std::shared_ptr<DataChannelMessageEncryptorV1> dataChannelMessageEncryptorV1;
    std::vector<stream::Key> keys = generateWebRTCKeysFromStreamRoomInfo(streamRoom, sending);
    dataChannelMessageEncryptorV1 = std::make_shared<DataChannelMessageEncryptorV1>(keys);
    webRtc->updateKeys(streamRoomId, keys);
    // setup event listener
    auto internalSubscriptionQuery{_subscriber.getInternalEventsSubscriptionQuery(streamRoomId)};
    auto updatedStreamRoom{
        _subscriber.buildQuery(EventType::STREAMROOM_UPDATE, EventSelectorType::STREAMROOM_ID, streamRoomId)
    };
    std::vector<std::string> subscriptionsIds = _subscriber.subscribeFor(
        {internalSubscriptionQuery, updatedStreamRoom}, true
    );
    _eventMiddleware->notificationEventListenerAddSubscriptionIds(_notificationListenerId, subscriptionsIds);
    std::shared_ptr<StreamRoomData> streamRoomData = std::make_shared<StreamRoomData>(
        dataChannelMessageEncryptorV1, streamRoomId, webRtc, subscriptionsIds
    );
    streamRoomData->resourceId = streamRoom.resourceId.value_or("");
    streamRoomData->contextId = streamRoom.contextId;
    streamRoomData->localKeyId = sending ? streamRoom.keyId : std::string();
    _streamRoomMap.set(streamRoomId, streamRoomData);
    return streamRoomData;
}

std::vector<StreamInfo> StreamApiLowImpl::listStreams(const std::string& streamRoomId) {
    server::StreamListModel model;
    model.streamRoomId = streamRoomId;
    auto streamList = _serverApi->streamList(model).list;

    std::vector<StreamInfo> result;
    for (auto& stream : streamList) {
        result.push_back(Mapper::mapToStreamInfo(stream));
    }
    return result;
}

std::vector<StreamSubscriber> StreamApiLowImpl::listStreamRoomParticipants(const std::string& streamRoomId) {
    server::StreamRoomListParticipantsModel model;
    model.streamRoomId = streamRoomId;
    auto list = _serverApi->streamRoomListParticipants(model).list;
    std::vector<StreamSubscriber> result;
    result.reserve(list.size());
    for (const auto& subscriber : list) {
        result.push_back(Mapper::mapToStreamSubscriber(subscriber));
    }
    return result;
}

void StreamApiLowImpl::joinStreamRoom(const std::string& streamRoomId, std::shared_ptr<WebRTCInterface> webRtc) {
    createEmptyStreamRoomData(streamRoomId, webRtc);
    server::StreamRoomJoinModel model;
    model.streamRoomId = streamRoomId;
    _serverApi->streamRoomJoin(model);
}

void StreamApiLowImpl::leaveStreamRoom(const std::string& streamRoomId) {
    auto room = getStreamRoomData(streamRoomId);
    _subscriber.unsubscribeFrom(room->subscriptionsIds);
    _eventMiddleware->notificationEventListenerRemoveSubscriptionIds(_notificationListenerId, room->subscriptionsIds);

    LOG_DEBUG("StreamApiLowImpl:leaveStreamRoom", "gently close of streams");
    std::unique_lock<std::recursive_mutex> lock(room->mutex);
    room->left = true;
    if (room->publisherStream) {
        if (room->publisherStream->streamHandle.has_value()) {
            _handleToRoomId.erase(room->publisherStream->streamHandle.value());
        }
        room->publisherStream.reset();
    }
    if (room->subscriberStream) {
        if (room->subscriberStream->streamHandle.has_value()) {
            _handleToRoomId.erase(room->subscriberStream->streamHandle.value());
        }
        room->subscriberStream.reset();
    }
    lock.unlock();
    room->webRtc->closeAll(room->streamRoomId);
    _streamRoomMap.erase(streamRoomId);
    server::StreamRoomLeaveModel model;
    model.streamRoomId = streamRoomId;
    _serverApi->streamRoomLeave(model);
}

StreamHandle StreamApiLowImpl::createStream(const std::string& streamRoomId) {
    auto streamHandle{nextId()};
    auto room = getStreamRoomData(streamRoomId);
    std::lock_guard<std::recursive_mutex> lock(room->mutex);
    if (room->publisherStream) {
        throw StreamAlreadyPublishedException();
    }
    _handleToRoomId.set(streamHandle, streamRoomId);
    room->publisherStream = std::make_shared<StreamData>(
        StreamData{.sessionId = std::nullopt, .streamHandle = streamHandle}
    );
    return streamHandle;
}

// Publishing stream
StreamPublishResult StreamApiLowImpl::publishStream(const StreamHandle& streamHandle) {
    auto room = getStreamRoomData(streamHandle);
    // Held to the end: a room update arriving meanwhile waits, then sees the live publication. One handled before
    // has stopped the handle (checked next) or left the room stale (ensureRoomKeyIsFresh, after the lock).
    std::lock_guard<std::recursive_mutex> lock(room->mutex);
    if (!room->publisherStream || room->publisherStream->streamHandle != streamHandle) {
        throw StreamHandleNotInitialized();
    }
    // Where this client starts encrypting outgoing media under the room key — the stream module's equivalent of
    // the item write the other modules guard. Receiving stays unguarded: decrypting what others publish is a read.
    //
    // No `withKeyRefresh` here: the Bridge does not epoch-check stream writes, so the client's own view of
    // `staleGroups` is the whole trigger, and the re-key has to happen before the room key is used.
    ensureRoomKeyIsFresh(*room);
    auto streamData = room->publisherStream;
    std::string sdp = room->webRtc->createOfferAndSetLocalDescription(room->streamRoomId, "publisher");
    server::SessionDescription sessionDescription;
    sessionDescription.sdp = sdp;
    sessionDescription.type = "offer";
    server::StreamPublishModel model;
    model.streamRoomId = room->streamRoomId;
    model.offer = sessionDescription;
    auto result = _serverApi->streamPublish(model);
    streamData->sessionId = result.sessionId;
    // update/set sessionId in webrtc (for Janus - trickle)
    room->webRtc->updateSessionId(room->streamRoomId, result.sessionId, std::string("publisher"));
    // Set remote description
    if (result.answer.has_value()) {
        room->webRtc->setAnswerAndSetRemoteDescription(
            room->streamRoomId, result.answer.value().sdp, result.answer.value().type, "publisher"
        );
    }
    if (result.publishedData.has_value()) {
        PublishedStreamData data = Mapper::mapToPublishedStreamData(result.publishedData.value());
        return StreamPublishResult{.published = true, .data = data};
    } else {
        return StreamPublishResult{.published = false, .data = std::nullopt};
    }
}

StreamPublishResult StreamApiLowImpl::updateStream(const StreamHandle& streamHandle) {
    auto room = getStreamRoomData(streamHandle);
    std::lock_guard<std::recursive_mutex> lock(room->mutex);
    if (!room->publisherStream || room->publisherStream->streamHandle != streamHandle) {
        throw StreamHandleNotInitialized();
    }
    if (!room->publisherStream->sessionId.has_value()) {
        throw StreamHandleNotPublishedException();
    }
    ensureRoomKeyIsFresh(*room);
    auto streamData = room->publisherStream;
    std::string sdp = room->webRtc->createOfferAndSetLocalDescription(room->streamRoomId, "publisher");
    server::SessionDescription sessionDescription;
    sessionDescription.sdp = sdp;
    sessionDescription.type = "offer";
    server::StreamUpdateModel model;
    model.streamRoomId = room->streamRoomId;
    model.offer = sessionDescription;
    auto result = _serverApi->streamUpdate(model);
    streamData->sessionId = result.sessionId;
    // update/set sessionId in webrtc (for Janus - trickle)
    room->webRtc->updateSessionId(room->streamRoomId, result.sessionId, std::string("publisher"));
    // Set remote description
    if (result.answer.has_value()) {
        room->webRtc->setAnswerAndSetRemoteDescription(
            room->streamRoomId, result.answer.value().sdp, result.answer.value().type, "publisher"
        );
    }
    if (result.publishedData.has_value()) {
        PublishedStreamData data = Mapper::mapToPublishedStreamData(result.publishedData.value());
        return StreamPublishResult{.published = true, .data = data};
    } else {
        return StreamPublishResult{.published = false, .data = std::nullopt};
    }
}

void StreamApiLowImpl::stopPublication(StreamRoomData& room) {
    std::lock_guard<std::recursive_mutex> lock(room.mutex);
    const auto streamData = room.publisherStream;
    if (!streamData) {
        return;
    }
    // Every step runs whatever the others do. The unpublish goes first: an honest Bridge then stops forwarding the
    // publication to every subscriber even if the local teardown fails.
    const auto attempt = []([[maybe_unused]] const char* step, const auto& run) {
        try {
            run();
        } catch (const std::exception& e) { LOG_ERROR("stopPublication: ", step, " failed: ", e.what()); } catch (...) {
            LOG_ERROR("stopPublication: ", step, " failed");
        }
    };
    if (streamData->sessionId.has_value()) {
        attempt("unpublish", [&] {
            server::StreamUnpublishModel model;
            model.sessionId = streamData->sessionId.value();
            _serverApi->streamUnpublish(model);
        });
    }
    attempt("closing the publisher connection", [&] { room.webRtc->close(room.streamRoomId, "publisher"); });
    if (streamData->streamHandle.has_value()) {
        attempt("dropping the handle", [&] { _handleToRoomId.erase(streamData->streamHandle.value()); });
    }
    room.publisherStream.reset();
}

void StreamApiLowImpl::removeStream(const StreamHandle& streamHandle) {
    auto room = getStreamRoomData(streamHandle);
    std::lock_guard<std::recursive_mutex> lock(room->mutex);
    if (!room->publisherStream) {
        throw StreamHandleNotInitialized();
    }
    auto streamData = room->publisherStream;
    if (streamData->sessionId.has_value()) {
        server::StreamUnpublishModel model;
        model.sessionId = streamData->sessionId.value();
        _serverApi->streamUnpublish(model);
    }
    room->webRtc->close(room->streamRoomId, "publisher");
    _handleToRoomId.erase(streamHandle);
    room->publisherStream.reset();
}

std::vector<privmx::endpoint::stream::server::StreamSubscription> StreamApiLowImpl::mapSubscriptions(
    const std::vector<StreamSubscription>& subscriptions
) {
    std::vector<server::StreamSubscription> items;
    for (size_t i = 0; i < subscriptions.size(); i++) {
        server::StreamSubscription item;
        item.streamId = subscriptions[i].streamId;
        if (subscriptions[i].streamTrackId) {
            item.streamTrackId = subscriptions[i].streamTrackId.value();
        }
        items.push_back(item);
    }
    return items;
}

SubscriberStreamHandle StreamApiLowImpl::createSubscriberStream(
    const std::string& streamRoomId,
    const std::vector<StreamSubscription>& subscriptions
) {
    auto streamHandle{nextId()};
    auto room = getStreamRoomData(streamRoomId);
    if (room->subscriberStream) {
        throw SubscriberStreamAlreadyCreatedException();
    }
    server::StreamUpdateRemoteSubscriptionsModel model;
    model.streamRoomId = streamRoomId;
    model.subscriptionsToAdd = mapSubscriptions(subscriptions);
    auto subscribeResult = _serverApi->streamsUpdateRemoteSubscriptions(model);

    // update/set sessionId in webrtc (for Janus - trickle)
    room->webRtc->updateSessionId(streamRoomId, subscribeResult.sessionId, std::string("subscriber"));

    room->subscriberStream = std::make_shared<SubscriptionData>(SubscriptionData{
        .sessionId = subscribeResult.sessionId, .streamHandle = streamHandle, .subscriptions = subscriptions
    });

    // !!! peerConnection re-negotiation is optional as not always we will get an offer from MediaServer when calling in joinStream()
    if (subscribeResult.offer.has_value()) {
        std::string sdp = room->webRtc->createAnswerAndSetDescriptions(
            streamRoomId, subscribeResult.offer.value().sdp, subscribeResult.offer.value().type, "subscriber"
        );

        SdpWithTypeModel sdpModel = {.sdp = sdp, .type = "answer"};
        acceptOfferOnReconfigure(subscribeResult.sessionId, sdpModel);
    }
    _handleToRoomId.set(streamHandle, streamRoomId);
    return streamHandle;
}

void StreamApiLowImpl::updateSubscriberStream(
    const SubscriberStreamHandle& subscriptionHandle,
    const std::vector<StreamSubscription>& subscriptionsToAdd,
    const std::vector<StreamSubscription>& subscriptionsToRemove
) {
    auto room = getStreamRoomData(subscriptionHandle);
    if (!room->subscriberStream) {
        throw SubscriberStreamHandleNotInitialized();
    }
    // Sending Request to Bridge
    server::StreamUpdateRemoteSubscriptionsModel model;
    model.streamRoomId = room->streamRoomId;
    model.subscriptionsToAdd = mapSubscriptions(subscriptionsToAdd);
    model.subscriptionsToRemove = mapSubscriptions(subscriptionsToRemove);

    auto result = _serverApi->streamsUpdateRemoteSubscriptions(model);

    // update/set sessionId in webrtc (for Janus - trickle)
    room->webRtc->updateSessionId(room->streamRoomId, result.sessionId, std::string("subscriber"));

    // recompute the effective subscription set: (current \ toRemove) + toAdd
    auto sameSubscription = [](const StreamSubscription& a, const StreamSubscription& b) {
        return a.streamId == b.streamId && a.streamTrackId == b.streamTrackId;
    };
    std::vector<StreamSubscription> subscriptions;
    for (const auto& current : room->subscriberStream->subscriptions) {
        bool removed = std::any_of(
            subscriptionsToRemove.begin(), subscriptionsToRemove.end(),
            [&](const StreamSubscription& r) { return sameSubscription(current, r); }
        );
        if (!removed) {
            subscriptions.push_back(current);
        }
    }
    subscriptions.insert(subscriptions.end(), subscriptionsToAdd.begin(), subscriptionsToAdd.end());

    room->subscriberStream = std::make_shared<SubscriptionData>(SubscriptionData{
        .sessionId = result.sessionId, .streamHandle = subscriptionHandle, .subscriptions = subscriptions
    });

    // !!! peerConnection re-negotiation is optional as not always we will get an offer from MediaServer when calling in joinStream()
    if (result.offer.has_value()) {
        std::string sdp = room->webRtc->createAnswerAndSetDescriptions(
            room->streamRoomId, result.offer.value().sdp, result.offer.value().type, "subscriber"
        );

        SdpWithTypeModel sdpModel = {.sdp = sdp, .type = "answer"};
        acceptOfferOnReconfigure(result.sessionId, sdpModel);
    }
}

void StreamApiLowImpl::removeSubscriberStream(const SubscriberStreamHandle& subscriptionHandle) {
    auto room = getStreamRoomData(subscriptionHandle);
    if (!room->subscriberStream) {
        throw SubscriberStreamHandleNotInitialized();
    }
    server::StreamUpdateRemoteSubscriptionsModel model;
    model.streamRoomId = room->streamRoomId;
    model.subscriptionsToRemove = mapSubscriptions(room->subscriberStream->subscriptions);
    _serverApi->streamsUpdateRemoteSubscriptions(model);

    room->webRtc->close(room->streamRoomId, "subscriber");
    _handleToRoomId.erase(subscriptionHandle);
    room->subscriberStream.reset();
}

std::string StreamApiLowImpl::createStreamRoom(
    const std::string& contextId,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const core::Buffer& publicMeta,
    const core::Buffer& privateMeta,
    const std::optional<core::ContainerPolicyWithoutItem>& policies,
    const std::optional<int64_t>& emptyRoomTtl,
    const std::string& type,
    const std::vector<core::GroupGrantWithKey>& groups
) {
    auto ctx = prepareContainerCreate(contextId, users, managers);
    core::ModuleDataToEncryptV5 streamRoomDataToEncrypt{
        .publicMeta = publicMeta,
        .privateMeta = privateMeta,
        .internalMeta = core::
            ModuleInternalMetaV5{.secret = ctx.secret, .resourceId = ctx.resourceId, .randomId = ctx.dio.randomId},
        .dio = ctx.dio
    };
    server::StreamRoomCreateModel createStreamRoomModel;
    fillContainerCreateModel(
        createStreamRoomModel, contextId, users, managers, ctx,
        _streamRoomDataSchemaMapper->encrypt(streamRoomDataToEncrypt, ctx.key.key), groups
    );
    createStreamRoomModel.type = type;
    if (policies.has_value()) {
        createStreamRoomModel.policy = privmx::endpoint::core::Factory::createPolicyServerObject(policies.value());
    }
    createStreamRoomModel.emptyRoomTtl = emptyRoomTtl;
    auto result = _serverApi->streamRoomCreate(createStreamRoomModel);
    return result.streamRoomId;
}

void StreamApiLowImpl::updateStreamRoom(
    const std::string& streamRoomId,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const core::Buffer& publicMeta,
    const core::Buffer& privateMeta,
    const int64_t version,
    const bool force,
    const bool forceGenerateNewKey,
    const std::optional<core::ContainerPolicyWithoutItem>& policies,
    const std::vector<core::GroupGrantWithKey>& groups
) {

    auto currentStreamRoom = getRawStreamRoom(streamRoomId);
    auto currentStreamRoomEntry = currentStreamRoom.data.back();
    auto currentStreamRoomResourceId = currentStreamRoom.resourceId.value_or(core::EndpointUtils::generateId());
    auto ctx = prepareContainerUpdate(
        currentStreamRoom, currentStreamRoomEntry, currentStreamRoomResourceId, users, managers,
        forceGenerateNewKey || doesGroupStateForceNewKey(currentStreamRoom, groups)
    );
    server::StreamRoomUpdateModel model;
    // The grant list is the caller's: this is the call that adds and removes group grantees, so an empty list
    // revokes every grant the StreamRoom had.
    fillContainerUpdateModel(
        model, streamRoomId, currentStreamRoomResourceId, users, managers, ctx, version, force, groups
    );
    if (policies.has_value()) {
        model.policy = privmx::endpoint::core::Factory::createPolicyServerObject(policies.value());
    }
    core::ModuleDataToEncryptV5 streamRoomDataToEncrypt{
        .publicMeta = publicMeta,
        .privateMeta = privateMeta,
        .internalMeta =
            core::ModuleInternalMetaV5{
                .secret = ctx.secret, .resourceId = currentStreamRoomResourceId, .randomId = ctx.dio.randomId
            },
        .dio = ctx.dio
    };
    model.data = _streamRoomDataSchemaMapper->encrypt(streamRoomDataToEncrypt, ctx.key.key);
    _serverApi->streamRoomUpdate(model);
    invalidateModuleKeysInCache(streamRoomId);
}

void StreamApiLowImpl::rotateStreamRoomKeys(
    const std::string& streamRoomId,
    const std::vector<core::UserWithPubKey>& users,
    const std::vector<core::UserWithPubKey>& managers,
    const int64_t version,
    const bool force,
    const std::vector<core::GroupGrantWithKey>& knownGroupKeys
) {
    auto currentStreamRoom = getRawStreamRoom(streamRoomId);
    rotateContainerKeys<server::StreamRoomRotateKeysModel>(
        streamRoomId, currentStreamRoom, users, managers, version, force, knownGroupKeys,
        [&](const server::StreamRoomRotateKeysModel& model) { _serverApi->streamRoomRotateKeys(model); }
    );
}

void StreamApiLowImpl::ensureRoomKeyIsFresh(StreamRoomData& room) {
    // Read, never cached: the module key cache has no expiry, so a lost re-key (or one missed while disconnected)
    // would leave the sender on the key it replaced for as long as the cache lives.
    auto keys = getNewModuleKeysAndUpdateCache(room.streamRoomId);
    if (isRekeyNeeded(keys)) {
        autoRotateStreamRoomKeys(room.streamRoomId);
        keys = getNewModuleKeysAndUpdateCache(room.streamRoomId);
    }
    // Backstop: a re-key that did not happen — a caller the room's `rotateKeys` policy refuses — has already
    // thrown by now, so reaching here still stale would mean the rotation silently did nothing.
    assertRekeyNotNeeded(keys);
    // The sender moves now: a streamRoomUpdated (ours, or another member's re-key) moves it only when it arrives, or
    // never if it is lost.
    if (room.localKeyId != keys.currentKeyId) {
        applyRoomKeys(room, getRawStreamRoom(room.streamRoomId));
    }
}

void StreamApiLowImpl::autoRotateStreamRoomKeys(const std::string& streamRoomId) {
    autoRotateContainerKeys<server::StreamRoomRotateKeysModel, server::StreamRoomInfo>(
        streamRoomId, [&] { return getRawStreamRoom(streamRoomId); },
        [&](const server::StreamRoomRotateKeysModel& model) { _serverApi->streamRoomRotateKeys(model); }
    );
}

core::PagingList<StreamRoom> StreamApiLowImpl::listStreamRooms(
    const std::string& contextId,
    const core::PagingQuery& query,
    const std::string& type
) {
    server::StreamRoomListModel model;
    model.contextId = contextId;
    model.type = type;
    core::ListQueryMapper::map(model, query);
    auto streamRoomsList = _serverApi->streamRoomList(model);
    auto streamRooms = _streamRoomDataSchemaMapper->validateDecryptAndConvertStreamRooms(
        streamRoomsList.list, _keyProvider, _groupPrivKeyResolver, contextId
    );
    return core::PagingList<StreamRoom>({.totalAvailable = streamRoomsList.count, .readItems = streamRooms});
}

StreamRoom StreamApiLowImpl::getStreamRoom(const std::string& streamRoomId, const std::string& type) {
    server::StreamRoomGetModel params;
    params.id = streamRoomId;
    params.type = type;
    auto streamRoom = _serverApi->streamRoomGet(params).streamRoom;
    auto result = _streamRoomDataSchemaMapper->validateDecryptAndConvertStreamRoom(
        streamRoom, _keyProvider, _groupPrivKeyResolver
    );
    return result;
}

void StreamApiLowImpl::deleteStreamRoom(const std::string& streamRoomId) {
    server::StreamRoomDeleteModel model;
    model.id = streamRoomId;
    _serverApi->streamRoomDelete(model);
}

stream::server::StreamRoomInfo StreamApiLowImpl::getRawStreamRoom(const std::string& streamRoomId) {
    server::StreamRoomGetModel model;
    model.id = streamRoomId;
    return _serverApi->streamRoomGet(model).streamRoom;
}

std::shared_ptr<StreamApiLowImpl::StreamRoomData> StreamApiLowImpl::getStreamRoomData(const std::string& streamRoomId) {
    auto room = _streamRoomMap.get(streamRoomId);
    if (!room.has_value()) {
        throw StreamRoomConnectionNotInitialized();
    }
    return room.value();
}

std::shared_ptr<StreamApiLowImpl::StreamRoomData> StreamApiLowImpl::getStreamRoomData(
    const StreamHandle& streamHandle
) {
    auto streamRoomId = _handleToRoomId.get(streamHandle);
    if (!streamRoomId.has_value()) {
        throw IncorrectStreamHandleException();
    }
    return getStreamRoomData(streamRoomId.value());
}

std::vector<std::string> StreamApiLowImpl::subscribeFor(const std::vector<std::string>& subscriptionQueries) {
    auto result = _subscriber.subscribeFor(subscriptionQueries);
    _eventMiddleware->notificationEventListenerAddSubscriptionIds(_notificationListenerId, result);
    return result;
}

void StreamApiLowImpl::unsubscribeFrom(const std::vector<std::string>& subscriptionIds) {
    _subscriber.unsubscribeFrom(subscriptionIds);
    _eventMiddleware->notificationEventListenerRemoveSubscriptionIds(_notificationListenerId, subscriptionIds);
}

std::string StreamApiLowImpl::buildSubscriptionQuery(
    EventType eventType,
    EventSelectorType selectorType,
    const std::string& selectorId
) {
    return SubscriberImpl::buildQuery(eventType, selectorType, selectorId);
}

std::pair<core::ModuleKeys, int64_t> StreamApiLowImpl::getModuleKeysAndVersionFromServer(std::string moduleId) {
    auto stream = getRawStreamRoom(moduleId);
    // validate stream Data before returning data
    _streamRoomDataSchemaMapper->assertDataIntegrity(stream);
    return std::make_pair(containerToModuleKeys(stream), stream.version);
}

void StreamApiLowImpl::assertTurnServerUri(const std::string& uri) {
    try {
        const Poco::URI parsed(uri);
        auto scheme = parsed.getScheme();
        if (scheme != "turn" && scheme != "turns") {
            throw InvalidTurnServerURIException{"Invalid TURN scheme"};
        }
    } catch (const Poco::SyntaxException& e) {
        std::throw_with_nested(InvalidTurnServerURIException{"Malformed TURN URI"});
    }
}

void StreamApiLowImpl::trickle(const int64_t sessionId, const std::string& candidateAsJson) {
    server::StreamTrickleModel model;
    model.sessionId = sessionId;
    model.rtcCandidate = privmx::utils::Utils::parseJson(candidateAsJson);
    _serverApi->trickle(model);
}

void StreamApiLowImpl::acceptOfferOnReconfigure(const int64_t sessionId, const SdpWithTypeModel& sdp) {
    server::SessionDescription sessionDescription;
    sessionDescription.sdp = sdp.sdp;
    sessionDescription.type = "answer";
    server::StreamAcceptOfferModel model;
    model.sessionId = sessionId;
    model.answer = sessionDescription;
    _serverApi->streamAcceptOffer(model);
}

void StreamApiLowImpl::restartSubscriberIce(const std::string& streamRoomId) {
    auto room = getStreamRoomData(streamRoomId);
    if (!room->subscriberStream) {
        throw SubscriberStreamHandleNotInitialized();
    }
    // the media server owns the subscriber's offer, so the restart is asked for rather than offered
    server::StreamRestartSubscriberIceModel model;
    model.streamRoomId = streamRoomId;
    auto result = _serverApi->streamRestartSubscriberIce(model);
    room->subscriberStream->sessionId = result.sessionId;
    room->webRtc->updateSessionId(streamRoomId, result.sessionId, "subscriber");
    if (!result.offer.has_value()) {
        // the offer did not come with the answer, so it arrives as a reoffer event and is handled there
        return;
    }
    std::string sdp = room->webRtc->createAnswerAndSetDescriptions(
        streamRoomId, result.offer.value().sdp, result.offer.value().type, "subscriber"
    );
    acceptOfferOnReconfigure(result.sessionId, SdpWithTypeModel{.sdp = sdp, .type = "answer"});
}

void StreamApiLowImpl::setNewOfferOnReconfigure(const int64_t sessionId, const SdpWithTypeModel& sdp) {
    server::SessionDescription sessionDescription;
    sessionDescription.sdp = sdp.sdp;
    sessionDescription.type = "offer";
    server::StreamSetNewOfferModel model;
    model.sessionId = sessionId;
    model.offer = sessionDescription;
    auto result = _serverApi->streamSetNewOffer(model);
    if (!result.answer.has_value()) {
        return;
    }
    auto connection = findConnectionBySessionId(sessionId);
    if (!connection.has_value()) {
        LOG_ERROR("StreamApiLowImpl::setNewOfferOnReconfigure", "no connection holds session ", sessionId)
        return;
    }
    auto room = getStreamRoomData(connection.value().first);
    room->webRtc->setAnswerAndSetRemoteDescription(
        room->streamRoomId, result.answer.value().sdp, result.answer.value().type, connection.value().second
    );
}

std::optional<std::pair<std::string, std::string>> StreamApiLowImpl::findConnectionBySessionId(
    const int64_t sessionId
) {
    std::optional<std::pair<std::string, std::string>> found;
    _streamRoomMap.forAll([&](const std::string& streamRoomId, const std::shared_ptr<StreamRoomData>& room) {
        if (found.has_value()) {
            return;
        }
        if (room->publisherStream && room->publisherStream->sessionId == sessionId) {
            found = std::make_pair(streamRoomId, std::string("publisher"));
        } else if (room->subscriberStream && room->subscriberStream->sessionId == sessionId) {
            found = std::make_pair(streamRoomId, std::string("subscriber"));
        }
    });
    return found;
}

void StreamApiLowImpl::applyRoomUpdate(StreamRoomData& room, const server::StreamRoomInfo& raw) {
    std::lock_guard<std::recursive_mutex> lock(room.mutex);
    if (room.left) {
        return; // left (perhaps joined again under the same id since): nothing of this room object is live
    }
    try {
        if (raw.keyId == room.localKeyId && !isRekeyNeeded(raw)) {
            applyRoomKeys(room, raw); // the key in use, at most with more keys to receive under
            return;
        }
        invalidateModuleKeysInCache(room.streamRoomId);
        // The Bridge sends this on a removal from a granted group too. A live publication writes nothing more,
        // so without a re-key here it would stay under the key the removed member holds.
        if (room.publisherStream) {
            ensureRoomKeyIsFresh(room);
        }
        applyRoomKeys(room, getRawStreamRoom(room.streamRoomId));
    } catch (const std::exception& e) {
        // Fail closed: no usable current key (V1 or unopenable), a failed re-key, or a state of another room. Left
        // running, the publication would keep sending media and data channel frames under the old key. Not
        // rethrown, so the app still gets its StreamRoomUpdatedEvent; the Bridge's streamUnpublished tells it.
        LOG_ERROR(
            "streamRoomUpdated: no usable fresh key to send under",
            room.publisherStream ? ", stopping the publication: " : ", receiving only: ", e.what()
        );
        stopPublication(room);
    } catch (...) {
        LOG_ERROR(
            "streamRoomUpdated: no usable fresh key to send under",
            room.publisherStream ? ", stopping the publication" : ""
        );
        stopPublication(room);
    }
}

void StreamApiLowImpl::applyRoomKeys(StreamRoomData& room, const server::StreamRoomInfo& streamRoomInfo) {
    if (streamRoomInfo.id != room.streamRoomId ||
        streamRoomInfo.resourceId.value_or("") != room.resourceId ||
        streamRoomInfo.contextId != room.contextId) {
        throw core::ContainerMismatchException("not the joined room " + room.streamRoomId);
    }
    // A stale room's current key is one a removed member may hold: nothing is sent under it (no LOCAL key), while
    // receiving goes on under every key that opens. Refused afterwards, so a live publication stops.
    const bool sending = !isRekeyNeeded(streamRoomInfo);
    std::vector<stream::Key> keys = generateWebRTCKeysFromStreamRoomInfo(streamRoomInfo, sending);
    {
        std::lock_guard<std::recursive_mutex> lock(room.mutex);
        room.webRtc->updateKeys(room.streamRoomId, keys);
        room.messageEncryptor->updateKey(keys);
        room.localKeyId = sending ? streamRoomInfo.keyId : std::string();
    }
    assertRekeyNotNeeded(streamRoomInfo);
}

std::vector<stream::Key> StreamApiLowImpl::generateWebRTCKeysFromStreamRoomInfo(
    server::StreamRoomInfo streamRoomInfo,
    bool withLocal
) {
    auto keys = extractStreamRoomKeys(streamRoomInfo);
    std::vector<stream::Key> webRTCKeys;
    for (const auto& key : keys) {
        if (key.second.statusCode() == 0) {
            webRTCKeys.push_back(
                stream::Key{key.second.id, core::Buffer::from(deriveStreamEncryptionKey(key.second)), KeyType::REMOTE}
            );
        }
    }
    if (!withLocal) {
        return webRTCKeys;
    }
    // The room's current key, not the newest data entry's: a re-key leaves that one under the key it replaced.
    auto currentStreamRoomKey = keys.at(streamRoomInfo.keyId);
    if (currentStreamRoomKey.error) {
        throw core::MalformedEncryptionKeyException(
            "current stream room key cannot be used", *currentStreamRoomKey.error
        );
    }
    assertWriteKey(currentStreamRoomKey); // the LOCAL key: what this client's media is encrypted under
    webRTCKeys.insert(
        webRTCKeys.begin(),
        stream::Key{
            currentStreamRoomKey.id, core::Buffer::from(deriveStreamEncryptionKey(currentStreamRoomKey)), KeyType::LOCAL
        }
    );
    return webRTCKeys;
}

void StreamApiLowImpl::refreshStreamRoomKeys(const std::string& streamRoomId) {
    applyRoomKeys(*getStreamRoomData(streamRoomId), getRawStreamRoom(streamRoomId));
}

std::unordered_map<std::string, privmx::endpoint::core::DecryptedEncKeyV2> StreamApiLowImpl::extractStreamRoomKeys(
    server::StreamRoomInfo streamRoomInfo
) {
    core::KeyDecryptionAndVerificationRequest keyProviderRequest;
    core::EncKeyLocation location{
        .contextId = streamRoomInfo.contextId, .resourceId = streamRoomInfo.resourceId.value_or("")
    };
    keyProviderRequest.addAll(streamRoomInfo.keys, location);
    keyProviderRequest.addGroupKeys(streamRoomInfo.groupKeys, location);
    return _keyProvider->getKeysAndVerify(keyProviderRequest, _groupPrivKeyResolver).at(location);
}

std::string StreamApiLowImpl::deriveStreamEncryptionKey(privmx::endpoint::core::DecryptedEncKeyV2 encKey) {
    return privmx::crypto::Crypto::sha256(encKey.key);
}

core::Buffer StreamApiLowImpl::encryptDataChannelMessage(
    const std::string& streamRoomId,
    const DataChannelMessage& plainMessage
) {
    auto room = getStreamRoomData(streamRoomId);
    return room->messageEncryptor->encryptMessage(plainMessage);
}
DecryptedDataChannelMessage StreamApiLowImpl::decryptDataChannelMessage(
    const std::string& streamRoomId,
    const std::string& remoteStreamId,
    const core::Buffer& encryptedData
) {
    auto room = getStreamRoomData(streamRoomId);
    return room->messageEncryptor->decryptMessage(remoteStreamId, encryptedData);
}
