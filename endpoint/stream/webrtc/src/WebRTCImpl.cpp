#include "privmx/endpoint/stream/WebRTCImpl.hpp"
#include "privmx/endpoint/stream/DataChannelImpl.hpp"
#include "privmx/endpoint/stream/PeerConnectionManager.hpp"
#include "privmx/endpoint/stream/StreamException.hpp"
#include <future>
#include <privmx/utils/Logger.hpp>
#include <privmx/utils/Utils.hpp>

using namespace privmx::endpoint::stream;

WebRTCImpl::WebRTCImpl(
    libwebrtc::scoped_refptr<libwebrtc::RTCPeerConnectionFactory> peerConnectionFactory,
    libwebrtc::scoped_refptr<libwebrtc::RTCMediaConstraints> constraints,
    libwebrtc::RTCConfiguration configuration,
    std::function<void(const int64_t, const std::string&)> onTrickle,
    std::function<void(const std::string&, const std::string&, PeerConnectionState)> onConnectionState,
    std::function<void(const std::string&, const std::vector<std::string>&)> onRemoteStreamsGone,
    std::function<void(const std::string&)> onKeysOutdated,
    privmx::webrtc::FrameCryptorOptions frameCryptorOptions,
    std::shared_ptr<StreamApiLow> apiLow
)
    : _peerConnectionFactory(peerConnectionFactory), _constraints(constraints), _configuration(configuration),
      _frameCryptorOptions(frameCryptorOptions), _onConnectionState(onConnectionState),
      _onRemoteStreamsGone(onRemoteStreamsGone), _onKeysOutdated(onKeysOutdated), _apiLow(apiLow) {
    _peerConnectionManager = std::make_shared<PeerConnectionManager>(
        std::bind(&WebRTCImpl::createPeerConnection, this, std::placeholders::_1), onTrickle
    );
}

WebRTCImpl::~WebRTCImpl() {}

std::string WebRTCImpl::createOfferAndSetLocalDescription(
    const std::string& streamRoomId,
    const std::string& connectionType
) {
    ConnectionType connectionTypeEnum = (connectionType == "publisher") ? ConnectionType::Publisher :
                                                                          ConnectionType::Subscriber;
    auto peerConnection = _peerConnectionManager->getConnectionWithSession(streamRoomId, connectionTypeEnum)
                              ->peerConnection;
    std::promise<std::string> t_spd = std::promise<std::string>();
    peerConnection->pc->CreateOffer(
        [&](const libwebrtc::string sdp, [[maybe_unused]] const libwebrtc::string type) {
            LOG_DEBUG("WebRTCImpl::createOfferAndSetLocalDescription", "CreateOffer success")
            t_spd.set_value(sdp.std_string());
        },
        [&](const char* error) {
            LOG_ERROR("WebRTCImpl::createOfferAndSetLocalDescription SdpCreateFailure: ", std::string(error))
            throw stream::WebRTCException("SdpCreateFailure " + std::string(error));
        },
        _constraints
    );
    auto future = t_spd.get_future();
    if (future.wait_for(std::chrono::seconds(15)) == std::future_status::timeout) {
        throw stream::WebRTCException("CreateOfferTimeout");
    }
    std::string sdp = future.get();
    peerConnection->pc->SetLocalDescription(
        sdp, "offer", []() {},
        [](const char* error) { throw stream::WebRTCException("OnSetSdpFailure " + std::string(error)); }
    );
    return sdp;
}
std::string WebRTCImpl::createAnswerAndSetDescriptions(
    const std::string& streamRoomId,
    const std::string& sdp,
    const std::string& type,
    const std::string& connectionType
) {
    ConnectionType connectionTypeEnum = (connectionType == "publisher") ? ConnectionType::Publisher :
                                                                          ConnectionType::Subscriber;
    auto peerConnection = _peerConnectionManager->getConnectionWithSession(streamRoomId, connectionTypeEnum)
                              ->peerConnection;
    // Set remote description
    std::promise<bool> tmp = std::promise<bool>();
    peerConnection->pc->SetRemoteDescription(
        sdp, type, [&]() { tmp.set_value(true); },
        [&](const char* error) {
            tmp.set_value(false);
            LOG_ERROR("OnSetSdpFailure: ", std::string(error))
            throw stream::WebRTCException("OnSetSdpFailure " + std::string(error));
        }
    );
    if (tmp.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::timeout) {
        throw stream::WebRTCException("SetRemoteDescriptionFailed");
    }
    // Create answer
    std::promise<std::string> answer_spd = std::promise<std::string>();
    _bootstrapDataChannel = peerConnection->pc->CreateDataChannel(
        "JanusDataChannel", new libwebrtc::RTCDataChannelInit()
    );
    peerConnection->pc->CreateAnswer(
        [&](const libwebrtc::string sdp, [[maybe_unused]] const libwebrtc::string type) {
            answer_spd.set_value(sdp.std_string());
        },
        [&](const char* error) {
            LOG_ERROR("SdpCreateFailure: ", std::string(error))
            throw stream::WebRTCException("SdpCreateFailure " + std::string(error));
        },
        _constraints
    );
    std::string result_sdp = answer_spd.get_future().get();
    peerConnection->pc->SetLocalDescription(
        result_sdp, "answer", [&]() {},
        [&](const char* error) {
            LOG_ERROR("OnSetSdpFailure: ", std::string(error))
            throw stream::WebRTCException("OnSetSdpFailure " + std::string(error));
        }
    );
    return result_sdp;
}

void WebRTCImpl::updateSessionId(
    const std::string& streamRoomId,
    const int64_t sessionId,
    const std::string& connectionType
) {
    if (connectionType == "subscriber") {
        _peerConnectionManager->updateSessionForConnection(streamRoomId, ConnectionType::Subscriber, sessionId);
    } else if (connectionType == "publisher") {
        _peerConnectionManager->updateSessionForConnection(streamRoomId, ConnectionType::Publisher, sessionId);
    }
}

void WebRTCImpl::setAnswerAndSetRemoteDescription(
    const std::string& streamRoomId,
    const std::string& sdp,
    const std::string& type,
    const std::string& connectionType
) {
    ConnectionType connectionTypeEnum = (connectionType == "publisher") ? ConnectionType::Publisher :
                                                                          ConnectionType::Subscriber;
    auto peerConnection = _peerConnectionManager->getConnectionWithSession(streamRoomId, connectionTypeEnum)
                              ->peerConnection;
    peerConnection->pc->SetRemoteDescription(
        sdp, type, [&]() {},
        [&](const char* error) { throw stream::WebRTCException("OnSetSdpFailure " + std::string(error)); }
    );
}

void WebRTCImpl::restartIce(const std::string& streamRoomId, const std::string& connectionType) {
    LOG_DEBUG("WebRTCImpl::restartIce()", connectionType);
    ConnectionType ct = (connectionType == "publisher") ? ConnectionType::Publisher : ConnectionType::Subscriber;
    // getConnectionWithSession would build a fresh, empty connection for a closed one, which is never
    // what a restart means
    if (!_peerConnectionManager->hasConnection(streamRoomId, ct)) {
        throw stream::WebRTCException("RestartIceOnClosedConnection");
    }
    auto peerConnection = _peerConnectionManager->getConnectionWithSession(streamRoomId, ct)->peerConnection;
    if (!peerConnection->pc) {
        throw stream::WebRTCException("RestartIceOnClosedConnection");
    }
    // the offer which carries the new ICE credentials is created by the caller right after this
    peerConnection->pc->RestartIce();
}

void WebRTCImpl::closeAll(const std::string& streamRoomId) {
    LOG_DEBUG("WebRTCImpl::closeAll()");
    _peerConnectionManager->closeConnection(streamRoomId, ConnectionType::Publisher);
    reportConnectionClosed(streamRoomId, "publisher");
    _peerConnectionManager->closeConnection(streamRoomId, ConnectionType::Subscriber);
    reportConnectionClosed(streamRoomId, "subscriber");
    _peerConnectionManager->closeSession(streamRoomId);
}

void WebRTCImpl::close(const std::string& streamRoomId, const std::string& connectionType) {
    LOG_DEBUG("WebRTCImpl::close()");
    ConnectionType ct = (connectionType == "publisher") ? ConnectionType::Publisher : ConnectionType::Subscriber;
    _peerConnectionManager->closeConnection(streamRoomId, ct);
    reportConnectionClosed(streamRoomId, connectionType);
}

void WebRTCImpl::closeSingleConnection(const std::string& streamRoomId, ConnectionType connectionType) {
    LOG_DEBUG("WebRTCImpl::closeSingleConnection()");
    _peerConnectionManager->closeConnection(streamRoomId, connectionType);
    reportConnectionClosed(streamRoomId, connectionType == ConnectionType::Publisher ? "publisher" : "subscriber");
}

void WebRTCImpl::reportConnectionClosed(const std::string& streamRoomId, const std::string& connectionType) {
    // the observer is deregistered before the connection closes, so this state never arrives on its own
    if (!_onConnectionState) {
        return;
    }
    try {
        _onConnectionState(streamRoomId, connectionType, PeerConnectionState::PeerConnectionClosed);
    } catch (...) { LOG_ERROR("WebRTCImpl::reportConnectionClosed", "reporting the closed connection failed") }
}

std::optional<int64_t> WebRTCImpl::getSessionId(const std::string& streamRoomId, const std::string& connectionType) {
    ConnectionType ct = (connectionType == "publisher") ? ConnectionType::Publisher : ConnectionType::Subscriber;
    if (!_peerConnectionManager->hasConnection(streamRoomId, ct)) {
        return std::nullopt;
    }
    auto sessionId = _peerConnectionManager->getConnectionWithSession(streamRoomId, ct)->sessionId;
    if (sessionId < 0) {
        return std::nullopt;
    }
    return sessionId;
}

void WebRTCImpl::updateKeys(const std::string& streamRoomId, const std::vector<Key>& keys) {
    _roomKeys.set(streamRoomId, keys);
    auto peerConnection_p = _peerConnectionManager->getConnectionWithSession(streamRoomId, ConnectionType::Publisher)
                                ->peerConnection;
    auto peerConnection_s = _peerConnectionManager->getConnectionWithSession(streamRoomId, ConnectionType::Subscriber)
                                ->peerConnection;
    std::string keysIds;
    for (auto k : keys)
        keysIds += (k.keyId + ", ");
    LOG_DEBUG("STREAMS:WebRTC ", "updateKeys createWebRtcKeyStore");
    {
        std::unique_lock<std::shared_mutex> lock1(peerConnection_p->trackMutex);
        std::unique_lock<std::shared_mutex> lock2(peerConnection_s->trackMutex);
        std::shared_ptr<privmx::webrtc::KeyStore> keyStore = createWebRtcKeyStore(keys);

        peerConnection_s->cpp_keys = keys;
        peerConnection_p->cpp_keys = keys;
        peerConnection_s->keys = keyStore;
        peerConnection_p->keys = keyStore;
        LOG_DEBUG("STREAMS:WebRTC ", "updateKeys _peerConnectionObserver->UpdateCurrentKeys");
        // update input data keys
        if (peerConnection_p->observer)
            peerConnection_p->observer->UpdateCurrentKeys(peerConnection_p->keys);
        if (peerConnection_s->observer)
            peerConnection_s->observer->UpdateCurrentKeys(peerConnection_s->keys);
    }
    LOG_DEBUG("STREAMS:WebRTC ", "updateKeys for_each->_audioTracks");
    {
        std::unique_lock<std::shared_mutex> lock1(peerConnection_p->trackMutex);
        std::unique_lock<std::shared_mutex> lock2(peerConnection_s->trackMutex);
        // update out data keys
        std::for_each(peerConnection_p->audioTracks.begin(), peerConnection_p->audioTracks.end(), [&](const auto& p) {
            p.second.frameCryptor->setKeyStore(peerConnection_p->keys);
        });
        std::for_each(peerConnection_s->audioTracks.begin(), peerConnection_s->audioTracks.end(), [&](const auto& p) {
            p.second.frameCryptor->setKeyStore(peerConnection_s->keys);
        });
        LOG_DEBUG("STREAMS:WebRTC ", "updateKeys for_each->_videoTracks");
        std::for_each(peerConnection_p->videoTracks.begin(), peerConnection_p->videoTracks.end(), [&](const auto& p) {
            p.second.frameCryptor->setKeyStore(peerConnection_p->keys);
        });
        std::for_each(peerConnection_s->videoTracks.begin(), peerConnection_s->videoTracks.end(), [&](const auto& p) {
            p.second.frameCryptor->setKeyStore(peerConnection_s->keys);
        });
    }
}

std::shared_ptr<privmx::webrtc::KeyStore> WebRTCImpl::createWebRtcKeyStore(
    const std::vector<privmx::endpoint::stream::Key>& keys
) {
    std::vector<privmx::webrtc::Key> webRtcKeys;
    for (size_t i = 0; i < keys.size(); i++) {
        webRtcKeys.push_back(
            privmx::webrtc::Key{
                .keyId = keys[i].keyId,
                .key = keys[i].key.stdString(),
                .type = keys[i].type == privmx::endpoint::stream::KeyType::REMOTE ? privmx::webrtc::KeyType::REMOTE :
                                                                                    privmx::webrtc::KeyType::LOCAL
            }
        );
    }
    return privmx::webrtc::KeyStore::Create(webRtcKeys);
}

std::shared_ptr<PeerConnection> WebRTCImpl::createPeerConnection(const std::string& streamRoomId) {
    LOG_DEBUG("WebRTCImpl::createPeerConnection", streamRoomId)
    auto peerConnection = std::make_shared<PeerConnection>();
    peerConnection->pc = _peerConnectionFactory->Create(_configuration, _constraints);
    std::string streamId = streamRoomId + "-" + privmx::utils::Utils::getNowTimestampStr(); // TMP
    peerConnection->mediaStream = _peerConnectionFactory->CreateStream(streamId);
    peerConnection->pc->CreateLocalMediaStream(streamId);
    peerConnection->observer = std::make_shared<PmxPeerConnectionObserver>(
        _peerConnectionFactory, streamRoomId, privmx::webrtc::KeyStore::Create(std::vector<privmx::webrtc::Key>()),
        _frameCryptorOptions, _apiLow, _onConnectionState, _onRemoteStreamsGone, _onKeysOutdated
    );
    peerConnection->pc->RegisterRTCPeerConnectionObserver(peerConnection->observer.get());
    return peerConnection;
}

void WebRTCImpl::setFrameCryptorOptions(
    const std::string& streamRoomId,
    const privmx::webrtc::FrameCryptorOptions& frameCryptorOptions
) {
    auto connection = _peerConnectionManager->getConnectionWithSession(streamRoomId, ConnectionType::Subscriber);
    connection->peerConnection->observer->SetFrameCryptorOptions(frameCryptorOptions);
}

void WebRTCImpl::setOnTrackInterface(
    const std::string& streamRoomId,
    const std::optional<std::string>& streamId,
    std::shared_ptr<OnTrackInterface> onTrackInterface
) {
    auto connection = _peerConnectionManager->getConnectionWithSession(streamRoomId, ConnectionType::Subscriber);
    if (streamId.has_value()) {
        connection->peerConnection->observer->addOnTrackInterfaceForSingleStream(streamId.value(), onTrackInterface);
    } else {
        connection->peerConnection->observer->setOnTrackInterface(onTrackInterface);
    }
}

void WebRTCImpl::createPeerConnectionWithLocalStream(
    const std::string& streamRoomId,
    const std::vector<std::pair<std::string, libwebrtc::scoped_refptr<libwebrtc::RTCAudioTrack>>>& audioTracks,
    const std::vector<std::pair<std::string, libwebrtc::scoped_refptr<libwebrtc::RTCVideoTrack>>>& videoTracks,
    const std::optional<std::pair<std::string, std::function<void(std::string)>*>>& dataChannel
) {
    auto jc = _peerConnectionManager->getConnectionWithSession(streamRoomId, ConnectionType::Publisher);
    if (!jc->peerConnection->keys) {
        auto cachedKeys = _roomKeys.get(streamRoomId);
        if (cachedKeys.has_value()) {
            std::unique_lock<std::shared_mutex> lock(jc->peerConnection->trackMutex);
            jc->peerConnection->cpp_keys = cachedKeys.value();
            jc->peerConnection->keys = createWebRtcKeyStore(cachedKeys.value());
            if (jc->peerConnection->observer) {
                jc->peerConnection->observer->UpdateCurrentKeys(jc->peerConnection->keys);
            }
        }
    }

    for (auto audioTrack : audioTracks) {
        AddAudioTrack(jc, audioTrack.second, privmx::utils::Hex::from(audioTrack.first));
    }
    for (auto videoTrack : videoTracks) {
        AddVideoTrack(jc, videoTrack.second, privmx::utils::Hex::from(videoTrack.first));
    }
    if (dataChannel.has_value()) {
        AddDataChannel(jc, dataChannel.value(), streamRoomId);
    }
}

void WebRTCImpl::updatePeerConnectionWithLocalStream(
    const std::string& streamRoomId,
    const std::vector<std::pair<std::string, libwebrtc::scoped_refptr<libwebrtc::RTCAudioTrack>>>& audioTracksToAdd,
    const std::vector<std::pair<std::string, libwebrtc::scoped_refptr<libwebrtc::RTCVideoTrack>>>& videoTracksToAdd,
    const std::vector<std::pair<std::string, libwebrtc::scoped_refptr<libwebrtc::RTCAudioTrack>>>& audioTracksToRemove,
    const std::vector<std::pair<std::string, libwebrtc::scoped_refptr<libwebrtc::RTCVideoTrack>>>& videoTracksToRemove,
    const std::optional<std::pair<std::string, std::function<void(std::string)>*>>& dataChannel
) {
    _peerConnectionManager->initialize(streamRoomId, ConnectionType::Publisher);
    auto jc = _peerConnectionManager->getConnectionWithSession(streamRoomId, ConnectionType::Publisher);
    LOG_DEBUG("updatePeerConnectionWithLocalStream")
    for (auto audioTrack : audioTracksToRemove) {
        LOG_DEBUG("updatePeerConnectionWithLocalStream:audioTracksToRemove - ", audioTrack.first)
        RemoveAudioTrack(jc, privmx::utils::Hex::from(audioTrack.first));
    }
    for (auto videoTrack : videoTracksToRemove) {
        LOG_DEBUG("updatePeerConnectionWithLocalStream:videoTracksToRemove - ", videoTrack.first)
        RemoveVideoTrack(jc, privmx::utils::Hex::from(videoTrack.first));
    }
    for (auto audioTrack : audioTracksToAdd) {
        LOG_DEBUG("updatePeerConnectionWithLocalStream:audioTracksToAdd - ", audioTrack.first)
        AddAudioTrack(jc, audioTrack.second, privmx::utils::Hex::from(audioTrack.first));
    }
    for (auto videoTrack : videoTracksToAdd) {
        LOG_DEBUG("updatePeerConnectionWithLocalStream:videoTracksToAdd - ", videoTrack.first)
        AddVideoTrack(jc, videoTrack.second, privmx::utils::Hex::from(videoTrack.first));
    }
    if (jc->peerConnection->dataChannel.has_value() && !dataChannel.has_value()) {
        LOG_DEBUG("updatePeerConnectionWithLocalStream:RemoveDataChannel")
        RemoveDataChannel(jc);
    } else if (!jc->peerConnection->dataChannel.has_value() && dataChannel.has_value()) {
        LOG_DEBUG("updatePeerConnectionWithLocalStream:AddDataChannel")
        AddDataChannel(jc, dataChannel.value(), streamRoomId);
    }
    LOG_DEBUG("updatePeerConnectionWithLocalStream:pc->audioTracks -", jc->peerConnection->audioTracks.size());
    LOG_DEBUG("updatePeerConnectionWithLocalStream:pc->videoTracks -", jc->peerConnection->videoTracks.size());
}

void WebRTCImpl::AddAudioTrack(
    std::shared_ptr<privmx::endpoint::stream::JanusConnection> jc,
    libwebrtc::scoped_refptr<libwebrtc::RTCAudioTrack> audioTrack,
    std::string id
) {
    {
        std::unique_lock<std::shared_mutex> lock(jc->peerConnection->trackMutex);
        auto it = jc->peerConnection->audioTracks.find(id);
        if (it != jc->peerConnection->audioTracks.end()) {
            if (it->second.sender->set_track(audioTrack)) {
                jc->peerConnection->mediaStream->RemoveTrack(it->second.track);
                jc->peerConnection->mediaStream->AddTrack(audioTrack);
                it->second.track = audioTrack;
                return;
            }
            jc->peerConnection->mediaStream->RemoveTrack(it->second.track);
            jc->peerConnection->pc->RemoveTrack(it->second.sender);
            jc->peerConnection->audioTracks.erase(it);
        }
    }
    jc->peerConnection->mediaStream->AddTrack(audioTrack);
    auto sender = jc->peerConnection->pc->AddTrack(
        audioTrack,
        libwebrtc::vector<libwebrtc::string>{std::vector<libwebrtc::string>{jc->peerConnection->mediaStream->id()}}
    );
    std::shared_ptr<privmx::webrtc::FrameCryptor> frameCryptor;
    {
        std::shared_lock<std::shared_mutex> lock(jc->peerConnection->trackMutex);
        frameCryptor = privmx::webrtc::FrameCryptorFactory::frameCryptorFromRtpSender(
            _peerConnectionFactory, sender, jc->peerConnection->keys, _frameCryptorOptions
        );
    }
    {
        std::unique_lock<std::shared_mutex> lock(jc->peerConnection->trackMutex);
        jc->peerConnection->audioTracks.insert_or_assign(
            id, AudioTrackInfo{.track = audioTrack, .sender = sender, .frameCryptor = frameCryptor}
        );
    }
}

void WebRTCImpl::AddVideoTrack(
    std::shared_ptr<privmx::endpoint::stream::JanusConnection> jc,
    libwebrtc::scoped_refptr<libwebrtc::RTCVideoTrack> videoTrack,
    std::string id
) {
    {
        std::unique_lock<std::shared_mutex> lock(jc->peerConnection->trackMutex);
        auto it = jc->peerConnection->videoTracks.find(id);
        if (it != jc->peerConnection->videoTracks.end()) {
            // the same device added again swaps the track on its sender, so the connection negotiates no
            // second m-line for it and the sender keeps its frame cryptor
            if (it->second.sender->set_track(videoTrack)) {
                jc->peerConnection->mediaStream->RemoveTrack(it->second.track);
                jc->peerConnection->mediaStream->AddTrack(videoTrack);
                it->second.track = videoTrack;
                return;
            }
            jc->peerConnection->mediaStream->RemoveTrack(it->second.track);
            jc->peerConnection->pc->RemoveTrack(it->second.sender);
            jc->peerConnection->videoTracks.erase(it);
        }
    }
    jc->peerConnection->mediaStream->AddTrack(videoTrack);
    auto sender = jc->peerConnection->pc->AddTrack(
        videoTrack,
        libwebrtc::vector<libwebrtc::string>{std::vector<libwebrtc::string>{jc->peerConnection->mediaStream->id()}}
    );
    std::shared_ptr<privmx::webrtc::FrameCryptor> frameCryptor;
    {
        std::shared_lock<std::shared_mutex> lock(jc->peerConnection->trackMutex);
        frameCryptor = privmx::webrtc::FrameCryptorFactory::frameCryptorFromRtpSender(
            _peerConnectionFactory, sender, jc->peerConnection->keys, _frameCryptorOptions
        );
    }
    {
        std::unique_lock<std::shared_mutex> lock(jc->peerConnection->trackMutex);
        jc->peerConnection->videoTracks.insert_or_assign(
            id, VideoTrackInfo{.track = videoTrack, .sender = sender, .frameCryptor = frameCryptor}
        );
    }
}

void WebRTCImpl::AddDataChannel(
    std::shared_ptr<privmx::endpoint::stream::JanusConnection> jc,
    const std::pair<std::string, std::function<void(std::string)>*>& dataChannelInfo,
    const std::string& streamRoomId
) {
    std::shared_ptr<libwebrtc::RTCDataChannelInit>
        rtcDataChannelInit = std::make_shared<libwebrtc::RTCDataChannelInit>();
    auto dataChannel = jc->peerConnection->pc->CreateDataChannel(dataChannelInfo.first, rtcDataChannelInit.get());
    auto observer = std::make_shared<PmxDataChannelObserver>(
        nullptr, _apiLow, dataChannelInfo.first, streamRoomId, _onKeysOutdated
    );
    dataChannel->RegisterObserver(observer.get());
    jc->peerConnection->dataChannel = DataChannelInfo{rtcDataChannelInit, dataChannel, observer};
    dataChannelInfo.second->operator=([jc](std::string data) { jc->peerConnection->sendData(data); });
}

void WebRTCImpl::RemoveAudioTrack(std::shared_ptr<privmx::endpoint::stream::JanusConnection> jc, std::string id) {
    std::unique_lock<std::shared_mutex> lock(jc->peerConnection->trackMutex);
    auto it = jc->peerConnection->audioTracks.find(id);
    if (it != jc->peerConnection->audioTracks.end()) {
        jc->peerConnection->mediaStream->RemoveTrack(it->second.track);
        jc->peerConnection->pc->RemoveTrack(it->second.sender);
        jc->peerConnection->audioTracks.erase(it);
    } else {
        throw IncorrectTrackIdException();
    }
}

void WebRTCImpl::RemoveVideoTrack(std::shared_ptr<privmx::endpoint::stream::JanusConnection> jc, std::string id) {
    std::unique_lock<std::shared_mutex> lock(jc->peerConnection->trackMutex);
    auto it = jc->peerConnection->videoTracks.find(id);
    if (it != jc->peerConnection->videoTracks.end()) {
        jc->peerConnection->mediaStream->RemoveTrack(it->second.track);
        jc->peerConnection->pc->RemoveTrack(it->second.sender);
        jc->peerConnection->videoTracks.erase(it);
    } else {
        throw IncorrectTrackIdException();
    }
}

void WebRTCImpl::RemoveDataChannel(std::shared_ptr<privmx::endpoint::stream::JanusConnection> jc) {
    if (jc->peerConnection->dataChannel.has_value()) {
        jc->peerConnection->dataChannel.value().channel->Close();
        jc->peerConnection->dataChannel = std::nullopt;
    }
}
