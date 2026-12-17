#include <chrono>
#include <iostream>
#include <optional>
#include <privmx/endpoint/core/Buffer.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/event/EventApi.hpp>
#include <privmx/endpoint/stream/StreamApi.hpp>
#include <thread>
#include <vector>

using namespace privmx::endpoint;
int main() {
    // the values below should be replaced by the ones corresponding to your Brigde Server instance.
    auto platformUrl{"<YOUR_BRIDGE_URL_HERE>"};
    auto solutionId{"<YOUR_SOLUTION_ID_HERE>"};
    auto contextId{"<YOUR_CONTEXT_ID_HERE>"};

    auto userId{"<YOUR_USER_ID_HERE>"};
    auto userPubKey{"<YOUR_USER_PUB_KEY_HERE>"};
    auto userPrivKey{"<YOUR_USER_PRIV_KEY_HERE>"};

    std::vector<core::UserWithPubKey> streamRoomUsers;
    streamRoomUsers.push_back({.userId = userId, .pubKey = userPubKey});

    // initialize Endpoint connection and Streams API
    auto connection{core::Connection::connect(userPrivKey, solutionId, platformUrl)};
    auto eventApi{event::EventApi::create(connection)};
    auto streamApi{stream::StreamApi::create(connection, eventApi)};

    // create a Stream Room - managing the Room itself works without joining it
    auto streamRoomId{streamApi.createStreamRoom(
        contextId, streamRoomUsers, streamRoomUsers, core::Buffer::from("some stream room's public meta-data"),
        core::Buffer::from("some stream room's private meta-data"), std::nullopt
    )};

    // joining the Room is required before creating a Stream in it
    streamApi.joinStreamRoom(streamRoomId);
    auto streamHandle{streamApi.createStream(streamRoomId)};

    // this example sends audio only, so the Stream gets a single track from a microphone
    auto audioDevices{streamApi.getAudioDevices()};
    if (audioDevices.empty()) {
        std::cout << "No audio recording device available" << std::endl;
        streamApi.leaveStreamRoom(streamRoomId);
        return 1;
    }
    std::cout << "Capturing from: " << audioDevices[0].name << std::endl;
    streamApi.addTrack(streamHandle, audioDevices[0], stream::MediaTrackConstrains{});

    // the Stream stays local until it is published
    streamApi.publishStream(streamHandle);

    // receive the audio the other participants publish in the Room
    std::vector<stream::StreamSubscription> subscriptions;
    for (auto publishedStream : streamApi.listStreams(streamRoomId)) {
        for (auto track : publishedStream.tracks) {
            if (track.type == "audio") {
                subscriptions.push_back({.streamId = publishedStream.id, .streamTrackId = track.mid});
            }
        }
    }
    if (!subscriptions.empty()) {
        streamApi.createSubscriberStream(streamRoomId, subscriptions);
    }

    // keep streaming for a while before tearing the Room down
    std::this_thread::sleep_for(std::chrono::seconds(10));

    streamApi.removeStream(streamHandle);
    streamApi.leaveStreamRoom(streamRoomId);
    return 0;
}
