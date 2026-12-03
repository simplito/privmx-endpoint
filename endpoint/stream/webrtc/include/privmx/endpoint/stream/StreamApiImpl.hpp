/*
PrivMX Endpoint.
Copyright © 2024 Simplito sp. z o.o.

This file is part of the PrivMX Platform (https://privmx.dev).
This software is Licensed under the PrivMX Free License.

See the License for the specific language governing permissions and
limitations under the License.
*/

#ifndef _PRIVMXLIB_ENDPOINT_STREAM_STREAMAPIIMPL_HPP_
#define _PRIVMXLIB_ENDPOINT_STREAM_STREAMAPIIMPL_HPP_

#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "privmx/endpoint/stream/ConnectionStateTracker.hpp"
#include "privmx/endpoint/stream/KeyRefreshScheduler.hpp"
#include "privmx/endpoint/stream/PeerConnectionManager.hpp"
#include "privmx/endpoint/stream/PmxPeerConnectionObserver.hpp"
#include "privmx/endpoint/stream/StreamApiLow.hpp"
#include "privmx/endpoint/stream/Types.hpp"
#include "privmx/endpoint/stream/WebRTCImpl.hpp"
#include "privmx/endpoint/stream/webrtc/OnTrackInterface.hpp"
#include <base/portable.h>
#include <libwebrtc.h>
#include <pmx_frame_cryptor.h>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/EventMiddleware.hpp>
#include <privmx/endpoint/core/KeyProvider.hpp>
#include <privmx/endpoint/core/Types.hpp>
#include <privmx/endpoint/group/GroupApi.hpp>
#include <rtc_audio_device.h>
#include <rtc_desktop_capturer.h>
#include <rtc_desktop_device.h>
#include <rtc_desktop_media_list.h>
#include <rtc_mediaconstraints.h>
#include <rtc_peerconnection.h>

namespace privmx {
namespace endpoint {
namespace stream {

class StreamApiImpl {
public:
    StreamApiImpl(core::Connection& connection, const std::optional<group::GroupApi>& groupApi = std::nullopt);
    ~StreamApiImpl();

    std::string createStreamRoom(
        const std::string& contextId,
        const std::vector<core::UserWithPubKey>& users,
        const std::vector<core::UserWithPubKey>& managers,
        const core::Buffer& publicMeta,
        const core::Buffer& privateMeta,
        const std::optional<core::ContainerPolicyWithoutItem>& policies,
        const std::optional<int64_t>& emptyRoomTtl,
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
        const std::vector<core::GroupGrantWithKey>& groups = {}
    );

    core::PagingList<StreamRoom> listStreamRooms(const std::string& contextId, const core::PagingQuery& query);

    StreamRoom getStreamRoom(const std::string& streamRoomId);

    void deleteStreamRoom(const std::string& streamRoomId);

    // Subscribing
    std::vector<std::string> subscribeFor(const std::vector<std::string>& subscriptionQueries);
    void unsubscribeFrom(const std::vector<std::string>& subscriptionIds);
    std::string buildSubscriptionQuery(
        EventType eventType,
        EventSelectorType selectorType,
        const std::string& selectorId
    );
    static std::string buildConnectionStateSubscriptionQuery(const std::string& streamRoomId);
    void setConnectionState(
        const std::string& streamRoomId,
        const std::string& connectionType,
        PeerConnectionState state
    );

    // Stream
    std::vector<StreamInfo> listStreams(const std::string& streamRoomId);
    std::vector<StreamSubscriber> listStreamRoomParticipants(const std::string& streamRoomId);
    void joinStreamRoom(const std::string& streamRoomId); // required before createStream and openStream
    void leaveStreamRoom(const std::string& streamRoomId);
    StreamHandle createStream(const std::string& streamRoomId);
    std::vector<AudioDevice> getAudioDevices();
    std::vector<VideoDevice> getVideoDevices();
    std::vector<DesktopDevice> getDesktopDevices(DesktopType desktopType);
    MediaTrack addTrack(
        const StreamHandle& streamHandle,
        const MediaDevice& mediaDevice,
        const MediaTrackConstrains& mediaTrackConstrains
    );
    MediaTrack addFakeVideoTrack(const StreamHandle& streamHandle);
    void removeTrack(const StreamHandle& streamHandle, const MediaDevice& mediaDevice);
    StreamPublishResult publishStream(const StreamHandle& streamHandle);
    StreamPublishResult updateStream(const StreamHandle& streamHandle);
    void removeStream(const StreamHandle& streamHandle);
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
    void dropBrokenFrames(const std::string& streamRoomId, bool enable);
    void refreshStreamRoomKeys(const std::string& streamRoomId);
    void addRemoteStreamListener(
        const std::string& streamRoomId,
        std::optional<int64_t> streamId,
        std::shared_ptr<OnTrackInterface> onTrack
    );
    void sendData(const StreamHandle& streamHandle, core::Buffer data);

    // test-only: drops the PeerConnection of the Stream Room the way a lost network connection would
    void simulateConnectionLossForTest(const std::string& streamRoomId, const std::string& connectionType);
    // test-only: reports the connection as failed while leaving it in place, so the library runs a real
    void reportConnectionFailedForTest(const std::string& streamRoomId, const std::string& connectionType);

private:
    void processDisconnectedEvent();

    enum StreamStatus {
        Offline = 0,
        Online = 1
    };

    enum TrackStatus {
        ToAdd = 0,
        ToRemove = 1,
        Published = 2,
    };

    struct StreamAudioTrackInfo {
        StreamAudioTrackInfo(
            const libwebrtc::scoped_refptr<libwebrtc::RTCAudioDevice>& _device,
            const std::string& _deviceName,
            const std::string& _deviceId,
            const libwebrtc::scoped_refptr<libwebrtc::RTCAudioSource>& _source,
            const libwebrtc::scoped_refptr<libwebrtc::RTCAudioTrack>& _track,
            const TrackStatus& _status
        )
            : device(_device), deviceName(_deviceName), deviceId(_deviceId), source(_source), track(_track),
              status(_status) {}
        libwebrtc::scoped_refptr<libwebrtc::RTCAudioDevice> device;
        std::string deviceName;
        std::string deviceId;
        libwebrtc::scoped_refptr<libwebrtc::RTCAudioSource> source;
        libwebrtc::scoped_refptr<libwebrtc::RTCAudioTrack> track;
        TrackStatus status;
    };

    struct StreamVideoTrackInfo {
        StreamVideoTrackInfo(
            const libwebrtc::scoped_refptr<libwebrtc::RTCVideoDevice>& _device,
            const std::string& _deviceName,
            const std::string& _deviceId,
            const libwebrtc::scoped_refptr<libwebrtc::RTCVideoCapturer>& _capturer,
            const libwebrtc::scoped_refptr<libwebrtc::RTCVideoSource>& _source,
            const libwebrtc::scoped_refptr<libwebrtc::RTCVideoTrack>& _track,
            const TrackStatus& _status
        )
            : device(_device), deviceName(_deviceName), deviceId(_deviceId), capturer(_capturer), source(_source),
              track(_track), status(_status) {}
        libwebrtc::scoped_refptr<libwebrtc::RTCVideoDevice> device;
        std::string deviceName;
        std::string deviceId;
        libwebrtc::scoped_refptr<libwebrtc::RTCVideoCapturer> capturer;
        libwebrtc::scoped_refptr<libwebrtc::RTCVideoSource> source;
        libwebrtc::scoped_refptr<libwebrtc::RTCVideoTrack> track;
        TrackStatus status;
    };
    struct StreamDesktopTrackInfo {
        StreamDesktopTrackInfo(
            const libwebrtc::scoped_refptr<libwebrtc::RTCDesktopDevice>& _device,
            const std::string& _deviceName,
            const std::string& _deviceId,
            const libwebrtc::scoped_refptr<libwebrtc::RTCDesktopCapturer>& _capturer,
            const libwebrtc::scoped_refptr<libwebrtc::RTCVideoSource>& _source,
            const libwebrtc::scoped_refptr<libwebrtc::RTCVideoTrack>& _track,
            const TrackStatus& _status,
            const size_t& _fps
        )
            : device(_device), deviceName(_deviceName), deviceId(_deviceId), capturer(_capturer), source(_source),
              track(_track), status(_status), fps(_fps) {}
        libwebrtc::scoped_refptr<libwebrtc::RTCDesktopDevice> device;
        std::string deviceName;
        std::string deviceId;
        libwebrtc::scoped_refptr<libwebrtc::RTCDesktopCapturer> capturer;
        libwebrtc::scoped_refptr<libwebrtc::RTCVideoSource> source;
        libwebrtc::scoped_refptr<libwebrtc::RTCVideoTrack> track;
        TrackStatus status;
        size_t fps;
    };
    struct StreamDataTrackInfo {
        StreamDataTrackInfo(const TrackStatus& _status, std::function<void(std::string)> _sendData)
            : status(_status), sendData(_sendData) {}
        std::string label = "JanusDataChannel";
        TrackStatus status;
        std::function<void(std::string)> sendData;
        std::atomic<uint32_t> seq{1};
    };

    using AudioTrackList = std::vector<std::pair<std::string, libwebrtc::scoped_refptr<libwebrtc::RTCAudioTrack>>>;
    using VideoTrackList = std::vector<std::pair<std::string, libwebrtc::scoped_refptr<libwebrtc::RTCVideoTrack>>>;
    using DataChannelUpdate = std::optional<std::pair<std::string, std::function<void(std::string)>*>>;

    // The tracks staged by addTrack and removeTrack, as sent to the WebRTC layer. It is applied to the local
    // Stream state by applyTracksUpdate only after the server accepts the publication.
    struct StreamTracksUpdate {
        AudioTrackList audioTracksToAdd;
        AudioTrackList audioTracksToRemove;
        VideoTrackList videoTracksToAdd;
        VideoTrackList videoTracksToRemove;
        VideoTrackList desktopTracksToAdd;
        VideoTrackList desktopTracksToRemove;
        DataChannelUpdate dataChannel;
        DataChannelUpdate dataChannelBeforeUpdate;
    };

    struct StreamData {
        StreamData(
            utils::ThreadSaveMap<std::string, std::shared_ptr<StreamAudioTrackInfo>> _audioTracks,
            utils::ThreadSaveMap<std::string, std::shared_ptr<StreamVideoTrackInfo>> _videoTracks,
            StreamStatus _status,
            std::string _streamRoomId
        )
            : audioTracks(_audioTracks), videoTracks(_videoTracks), status(_status), streamRoomId(_streamRoomId) {}
        utils::ThreadSaveMap<std::string, std::shared_ptr<StreamAudioTrackInfo>> audioTracks;
        utils::ThreadSaveMap<std::string, std::shared_ptr<StreamVideoTrackInfo>> videoTracks;
        utils::ThreadSaveMap<std::string, std::shared_ptr<StreamDesktopTrackInfo>> desktopTracks;
        std::shared_ptr<StreamDataTrackInfo> dataTrack;
        StreamStatus status;
        std::string streamRoomId;
        std::mutex streamMutex;
    };
    inline std::string getTrimmedString(std::string s) {
        s.erase(std::find(s.begin(), s.end(), '\0'), s.end());
        return s;
    }

    std::shared_ptr<StreamData> getStreamData(const StreamHandle& streamHandle);
    void stopCapturerOfReplacedTrack(const std::shared_ptr<StreamData>& streamData, const std::string& trackId);
    StreamTracksUpdate collectTracksUpdate(const std::shared_ptr<StreamData>& streamData);
    void sendTracksUpdateToPeerConnection(const std::string& streamRoomId, const StreamTracksUpdate& update);
    void revertTracksUpdateOnPeerConnection(const std::string& streamRoomId, const StreamTracksUpdate& update);
    void applyTracksUpdate(const std::shared_ptr<StreamData>& streamData, const StreamTracksUpdate& update);
    static VideoTrackList joinVideoTracks(const VideoTrackList& videoTracks, const VideoTrackList& desktopTracks);

    // v3 webrtc
    libwebrtc::scoped_refptr<libwebrtc::RTCPeerConnectionFactory> _peerConnectionFactory;
    privmx::utils::ThreadSaveMap<StreamHandle, std::shared_ptr<StreamData>> _streamDataMap;
    libwebrtc::scoped_refptr<libwebrtc::RTCMediaConstraints> _constraints;
    libwebrtc::RTCConfiguration _configuration;
    privmx::webrtc::FrameCryptorOptions _frameCryptorOptions;
    int _connectedListenerId, _disconnectedListenerId;
    std::shared_ptr<core::EventMiddleware> _eventMiddleware;
    std::shared_ptr<StreamApiLow> _api;
    std::shared_ptr<WebRTCImpl> _webRTC;
    // subscriptions for the events this API raises itself, which the Bridge knows nothing about
    privmx::utils::ThreadSaveMap<std::string, std::string> _localSubscriptions;
    // Stream Rooms mapped to the IDs of the Streams whose remote tracks the media server took away while
    // they were still subscribed, which is what a republication looks like from here
    privmx::utils::ThreadSaveMap<std::string, std::set<int64_t>> _staleStreams;
    // Streams whose tracks the media server is about to take away because the application unsubscribed
    // from them; a Stream appears once per track, so the same ID can be awaited several times
    privmx::utils::ThreadSaveMap<std::string, std::multiset<int64_t>> _expectedRemovals;
    // guards the read-modify-write on _staleStreams and _expectedRemovals: markStreamsAsStale runs on the
    // signalling thread, updateSubscriberStream on the caller's
    std::mutex _staleStreamsMutex;
    privmx::utils::ThreadSaveMap<SubscriberStreamHandle, std::string> _subscriberHandleToRoomId;
    std::atomic_int64_t _nextLocalSubscriptionId{1};
    // both reset first in the destructor, so the threads they use are joined before anything they reach is gone
    std::shared_ptr<ConnectionStateTracker> _connectionStateTracker;
    std::shared_ptr<KeyRefreshScheduler> _keyRefreshScheduler;

    static constexpr std::string_view CONNECTION_STATE_CHANNEL = "streamroom/connectionState";

    static bool isConnectionStateSubscriptionQuery(const std::string& subscriptionQuery);
    void markStreamsAsStale(const std::string& streamRoomId, const std::vector<std::string>& streamIds);
    void expectStreamRemovals(
        const std::string& streamRoomId,
        const std::vector<StreamSubscription>& subscriptionsToRemove
    );
    // throws unless every stale Stream the call touches is being redone, which means appearing in both
    // the added and the removed subscriptions
    void assertStaleStreamsAreRedone(
        const std::string& streamRoomId,
        const std::vector<StreamSubscription>& subscriptionsToAdd,
        const std::vector<StreamSubscription>& subscriptionsToRemove
    );
    void emitConnectionStateChangedEvent(const std::string& streamRoomId, StreamConnectionState state);
    // runs on the tracker's thread, so it is kept short; returns whether a recovery was started
    bool recoverConnection(const std::string& streamRoomId, const std::string& connectionType);
    void recoverPublisherConnection(const std::string& streamRoomId);
};

} // namespace stream
} // namespace endpoint
} // namespace privmx

#endif // _PRIVMXLIB_ENDPOINT_STREAM_STREAMAPIIMPL_HPP_
