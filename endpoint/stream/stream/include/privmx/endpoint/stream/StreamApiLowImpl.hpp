/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STREAM_STREAMAPILOWIMPL_HPP_
#define _PRIVMXLIB_ENDPOINT_STREAM_STREAMAPILOWIMPL_HPP_

#include <memory>
#include <mutex>
#include <optional>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/EventMiddleware.hpp>
#include <privmx/endpoint/core/KeyProvider.hpp>
#include <privmx/endpoint/core/Types.hpp>
#include <string>
#include <unordered_map>
#include <vector>

#include "privmx/endpoint/stream/Constants.hpp"
#include "privmx/endpoint/stream/ServerApi.hpp"
#include "privmx/endpoint/stream/SubscriberImpl.hpp"
#include "privmx/endpoint/stream/Types.hpp"
#include "privmx/endpoint/stream/WebRTCInterface.hpp"
#include "privmx/endpoint/stream/encryptors/dataChannel/DataChannelMessageEncryptorV1.hpp"
#include "privmx/endpoint/stream/encryptors/streamRoom/StreamRoomDataSchemaMapper.hpp"
#include <privmx/endpoint/group/GroupApi.hpp>
#include <privmx/endpoint/group/GroupAwareModuleApi.hpp>
namespace privmx {
namespace endpoint {
namespace stream {

class StreamApiLowImpl : protected group::GroupAwareModuleApi {
public:
    StreamApiLowImpl(
        const core::Connection& connection,
        const privfs::RpcGateway::Ptr& gateway,
        const privmx::crypto::PrivateKey& userPrivKey,
        const std::shared_ptr<core::KeyProvider>& keyProvider,
        const std::string& host,
        const std::shared_ptr<core::EventMiddleware>& eventMiddleware,
        const std::optional<group::GroupApi>& groupApi = std::nullopt
    );
    ~StreamApiLowImpl();

    std::vector<TurnCredentials> getTurnCredentials();

    std::string createStreamRoom(
        const std::string& contextId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const std::optional<core::ContainerPolicyWithoutItem>& policies,
        const std::optional<int64_t>& emptyRoomTtl,
        const std::string& type = STREAM_TYPE_FILTER_FLAG,
        const std::vector<core::GroupGrantWithKey>& groups = {}
    );

    void updateStreamRoom(
        const std::string& streamRoomId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const int64_t version,
        const bool force,
        const bool forceGenerateNewKey,
        const std::optional<core::ContainerPolicyWithoutItem>& policies,
        const std::vector<core::GroupGrantWithKey>& groups = {}
    );
    void rotateStreamRoomKeys(
        const std::string& streamRoomId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const int64_t version,
        const bool force,
        const std::vector<core::GroupGrantWithKey>& knownGroupKeys = {}
    );
    core::PagingList<StreamRoom> listStreamRooms(
        const std::string& contextId,
        const core::PagingQuery& query,
        const std::string& type = STREAM_TYPE_FILTER_FLAG
    );
    StreamRoom getStreamRoom(const std::string& streamRoomId, const std::string& type = STREAM_TYPE_FILTER_FLAG);

    void deleteStreamRoom(const std::string& streamRoomId);
    // Stream
    std::vector<StreamInfo> listStreams(const std::string& streamRoomId);
    void joinStreamRoom(
        const std::string& streamRoomId,
        std::shared_ptr<WebRTCInterface> webRtc
    ); // required before createStream and openStream
    void leaveStreamRoom(const std::string& streamRoomId);
    // Publisher stream part
    StreamHandle createStream(const std::string& streamRoomId);
    StreamPublishResult publishStream(const StreamHandle& streamHandle);
    StreamPublishResult updateStream(const StreamHandle& streamHandle);
    void removeStream(const StreamHandle& streamHandle);
    // Subscriber stream part
    SubscriberStreamHandle createSubscriberStream(
        const std::string& streamRoomId,
        const std::vector<StreamSubscription>& subscriptions
    );
    void updateSubscriberStream(
        const SubscriberStreamHandle& subscriptionHandle,
        const std::vector<StreamSubscription>& subscriptionsToAdd,
        const std::vector<StreamSubscription>& subscriptionsToRemove
    );
    void removeSubscriberStream(const SubscriberStreamHandle& subscriptionHandle);

    std::vector<StreamSubscriber> listStreamRoomParticipants(const std::string& streamRoomId);
    std::vector<std::string> subscribeFor(const std::vector<std::string>& subscriptionQueries);
    void unsubscribeFrom(const std::vector<std::string>& subscriptionIds);
    std::string buildSubscriptionQuery(
        EventType eventType,
        EventSelectorType selectorType,
        const std::string& selectorId
    );

    void trickle(const int64_t sessionId, const std::string& candidateAsJson);
    void setNewOfferOnReconfigure(const int64_t sessionId, const SdpWithTypeModel& sdp);
    void restartSubscriberIce(const std::string& streamRoomId);
    void refreshStreamRoomKeys(const std::string& streamRoomId);

    core::Buffer encryptDataChannelMessage(const std::string& streamRoomId, const DataChannelMessage& plainMessage);
    DecryptedDataChannelMessage decryptDataChannelMessage(
        const std::string& streamRoomId,
        const std::string& remoteStreamId,
        const core::Buffer& encryptedData
    );

    inline static const std::string STREAM_TYPE_FILTER_FLAG = "stream";

private:
    struct StreamData {
        std::optional<int64_t> sessionId;
        std::optional<StreamHandle> streamHandle;
    };
    struct SubscriptionData {
        std::optional<int64_t> sessionId;
        std::optional<SubscriberStreamHandle> streamHandle;
        std::vector<StreamSubscription> subscriptions;
    };
    struct StreamRoomData {
        StreamRoomData(
            std::shared_ptr<DataChannelMessageEncryptorV1> _messageEncryptor,
            const std::string _streamRoomId,
            std::shared_ptr<WebRTCInterface> _webRtc,
            const std::vector<std::string>& _subscriptionsIds
        )
            : messageEncryptor(_messageEncryptor), streamRoomId(_streamRoomId), webRtc(_webRtc),
              subscriptionsIds(_subscriptionsIds) {}
        std::shared_ptr<StreamData> publisherStream;
        std::shared_ptr<SubscriptionData> subscriberStream;
        std::shared_ptr<DataChannelMessageEncryptorV1> messageEncryptor;
        std::string streamRoomId;
        std::shared_ptr<WebRTCInterface> webRtc;
        std::vector<std::string> subscriptionsIds;
        // Bound at join: a later room state naming another resource or context is not this room's.
        std::string resourceId;
        std::string contextId;
        // The LOCAL key last handed to the media layer.
        std::string localKeyId;
        // Set by `leaveStreamRoom`: an update still pending for this room object neither re-keys nor stops anything,
        // so it cannot touch a room joined again under the same id.
        bool left = false;
        // Guards `publisherStream`, `localKeyId` and `left`, which the API thread (create/publish/update/remove/leave)
        // and the notification thread (applyRoomUpdate) both read and reset. Recursive: an update stops a publication
        // under it. Limit: held across the Bridge calls of a publish, an update and a re-key, so a slow Bridge holds
        // this room's updates back meanwhile; releasing it would mean re-checking the handle and key after each call.
        std::recursive_mutex mutex;
    };
    // if streamMap is empty after leave, unpublish StreamRoomData should, be removed.

    void onNotificationEvent(const std::string& type, const core::NotificationEvent& notification);
    void processNotificationEvent(const core::NotificationEvent& notification);
    void processConnectedEvent();
    void processDisconnectedEvent();
    void closeAllStreamRoomConnections();

    static std::vector<server::StreamSubscription> mapSubscriptions(
        const std::vector<StreamSubscription>& subscriptions
    );
    std::shared_ptr<StreamRoomData> createEmptyStreamRoomData(
        const std::string& streamRoomId,
        std::shared_ptr<WebRTCInterface> webRtc
    );

    /**
     * Re-keys the room if its key has gone stale, then refuses to go on if it somehow still is. The sender then
     * follows the room's current key, also when the update announcing it was lost.
     */
    void ensureRoomKeyIsFresh(StreamRoomData& room);
    // Unpublishes, closes the outgoing peer connection and drops the handle, each step whatever the others do (a
    // failure is logged); the publisher state is cleared afterwards.
    void stopPublication(StreamRoomData& room);

    /**
     * Re-keys a StreamRoom whose key has gone stale, without being asked to.
     *
     * The roster is the room's own — a re-key changes nothing but the key — so unlike `rotateStreamRoomKeys`
     * this takes no arguments beyond the id and looks the members' public keys up itself.
     */
    void autoRotateStreamRoomKeys(const std::string& streamRoomId);

    std::shared_ptr<StreamRoomData> getStreamRoomData(const std::string& streamRoomId);
    std::shared_ptr<StreamRoomData> getStreamRoomData(const StreamHandle& streamHandle);
    server::StreamRoomInfo getRawStreamRoom(const std::string& streamRoomId);
    // `streamRoomUpdated` for a joined room: the LOCAL key follows the room's current key; a live publication
    // in a room gone stale re-keys it, and stops when the re-key fails or the current key is unusable.
    // A snapshot naming another key than the one in use, or a stale one, is not applied: the keys come from a fresh
    // read, so a delayed or replayed pre-rotation update cannot bring the old key back (M2).
    void applyRoomUpdate(StreamRoomData& room, const server::StreamRoomInfo& raw);
    // Hands the room's key set to the media layer and the data channel encryptor; refuses a state of another room.
    // One whose current key needs a re-key gets its REMOTE keys only (receiving goes on, sending has no key), then is
    // refused.
    void applyRoomKeys(StreamRoomData& room, const server::StreamRoomInfo& streamRoomInfo);
    // LOCAL (with `withLocal`): the room's current key (`keyId`), what this client encrypts under. REMOTE: every key
    // that opens.
    std::vector<stream::Key> generateWebRTCKeysFromStreamRoomInfo(
        server::StreamRoomInfo streamRoomInfo,
        bool withLocal = true
    );
    std::unordered_map<std::string, privmx::endpoint::core::DecryptedEncKeyV2> extractStreamRoomKeys(
        server::StreamRoomInfo streamRoomInfo
    );
    std::string deriveStreamEncryptionKey(privmx::endpoint::core::DecryptedEncKeyV2 EncKey);

    virtual std::pair<core::ModuleKeys, int64_t> getModuleKeysAndVersionFromServer(std::string moduleId) override;
    void assertTurnServerUri(const std::string& uri);
    void acceptOfferOnReconfigure(const int64_t sessionId, const SdpWithTypeModel& sdp);
    // resolves a media server session to the Stream Room and the connection type ("publisher" or
    // "subscriber") which hold it
    std::optional<std::pair<std::string, std::string>> findConnectionBySessionId(const int64_t sessionId);

    static int32_t nextIdCounter;
    static int32_t nextId() { return nextIdCounter++; }

    std::shared_ptr<ServerApi> _serverApi;
    stream::SubscriberImpl _subscriber;
    std::shared_ptr<StreamRoomDataSchemaMapper> _streamRoomDataSchemaMapper;

    // v3 webrtc
    privmx::utils::ThreadSaveMap<std::string, std::shared_ptr<StreamRoomData>> _streamRoomMap;
    // Held across a join, from the "already joined" check to the room's insertion: two joins of one room otherwise both
    // subscribed, and the one stored second dropped the other's subscriptions with no way to remove them.
    // Limit: one join at a time per API, Bridge calls included; a per-room reservation would lift it if joins get hot.
    std::mutex _joinMutex;
    privmx::utils::ThreadSaveMap<Handle, std::string> _handleToRoomId;
    int _notificationListenerId, _connectedListenerId, _disconnectedListenerId;
    friend struct StreamApiLowImplTestAccess; // tests drive stopPublication over a fake WebRTC and gateway
};

} // namespace stream
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STREAM_STREAMAPILOWIMPL_HPP_
