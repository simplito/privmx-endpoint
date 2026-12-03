// Owns stream-room coverage for both stream APIs: StreamApiImpl forwards every room call to StreamApiLow,
// so a copy of these tests against StreamApi would run the same code behind a WebRTC-only build.
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <gtest/gtest.h>
#include "BaseTest.hpp"
#include "FalseUserVerifierInterface.hpp"
#include <privmx/endpoint/core/Exception.hpp>
#include <Poco/Util/IniFileConfiguration.h>
#include <privmx/endpoint/core/EventQueueImpl.hpp>
#include <privmx/crypto/Crypto.hpp>
#include <privmx/utils/Utils.hpp>
#include <privmx/endpoint/core/VarSerializer.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/stream/StreamApiLow.hpp>
#include <privmx/endpoint/stream/StreamVarSerializer.hpp>
#include <privmx/endpoint/core/CoreException.hpp>
#include <privmx/endpoint/stream/WebRTCInterface.hpp>

using namespace privmx::endpoint;

enum ConnectionType {
    User1,
    User2,
    Public
};

class FakeWebRTC : public privmx::endpoint::stream::WebRTCInterface 
{
public:
    FakeWebRTC() {}
    ~FakeWebRTC() {}
    std::string createOfferAndSetLocalDescription(
        const std::string& streamRoomId,
        const std::string& connectionType
    ) override final {return "";};
    virtual std::string createAnswerAndSetDescriptions(
        const std::string& streamRoomId,
        const std::string& sdp,
        const std::string& type,
        const std::string& connectionType
    ) override final {return "";};
    void setAnswerAndSetRemoteDescription(
        const std::string& streamRoomId,
        const std::string& sdp,
        const std::string& type,
        const std::string& connectionType
    ) override final {return;};
    void updateSessionId(
        const std::string& streamRoomId,
        const int64_t sessionId,
        const std::string& connectionType
    ) override final {return;};
    void closeAll(const std::string& streamRoomId) override final {return;};
    void close(const std::string& streamRoomId, const std::string& connectionType) override final {return;};
    void updateKeys(const std::string& streamRoomId, const std::vector<stream::Key>& keys) override final {return;};

};

// Records what StreamApiLow asks the WebRTC layer to close, so the teardown can be asserted.
class RecordingWebRTC : public privmx::endpoint::stream::WebRTCInterface
{
public:
    std::string createOfferAndSetLocalDescription(const std::string&, const std::string&) override {return "";};
    std::string createAnswerAndSetDescriptions(
        const std::string&,
        const std::string&,
        const std::string&,
        const std::string&
    ) override {return "";};
    void setAnswerAndSetRemoteDescription(
        const std::string&,
        const std::string&,
        const std::string&,
        const std::string&
    ) override {return;};
    void updateSessionId(const std::string&, const int64_t, const std::string&) override {return;};
    void closeAll(const std::string& streamRoomId) override {
        {
            std::lock_guard<std::mutex> lock(_mutex);
            _closedStreamRooms.push_back(streamRoomId);
        }
        _condition.notify_all();
    };
    void close(const std::string&, const std::string& connectionType) override {
        std::lock_guard<std::mutex> lock(_mutex);
        _closedConnections.push_back(connectionType);
    };
    void updateKeys(const std::string&, const std::vector<stream::Key>&) override {return;};

    bool waitForCloseAll(size_t expectedCount, const std::chrono::milliseconds& timeout) {
        std::unique_lock<std::mutex> lock(_mutex);
        return _condition.wait_for(lock, timeout, [this, expectedCount]() {
            return _closedStreamRooms.size() >= expectedCount;
        });
    }
    std::vector<std::string> closedStreamRooms() {
        std::lock_guard<std::mutex> lock(_mutex);
        return _closedStreamRooms;
    }
    std::vector<std::string> closedConnections() {
        std::lock_guard<std::mutex> lock(_mutex);
        return _closedConnections;
    }
    size_t closeAllCount() {
        std::lock_guard<std::mutex> lock(_mutex);
        return _closedStreamRooms.size();
    }

private:
    std::mutex _mutex;
    std::condition_variable _condition;
    std::vector<std::string> _closedStreamRooms;
    std::vector<std::string> _closedConnections;
};

class StreamLowTest : public privmx::test::BaseTest {
protected:
    StreamLowTest() : BaseTest(privmx::test::BaseTestMode::online) {}
    void connectAs(ConnectionType type) {
        if(type == ConnectionType::User1) {
            connection = std::make_shared<core::Connection>(
                core::Connection::connect(
                    reader->getString("Login.user_1_privKey"),
                    reader->getString("Login.solutionId"),
                    getPlatformUrl(reader->getString("Login.instanceUrl"))
                )
            );
        } else if(type == ConnectionType::User2) {
            connection = std::make_shared<core::Connection>(
                core::Connection::connect(
                    reader->getString("Login.user_2_privKey"),
                    reader->getString("Login.solutionId"),
                    getPlatformUrl(reader->getString("Login.instanceUrl"))
                )
            );
        } else if(type == ConnectionType::Public) {
            connection = std::make_shared<core::Connection>(
                core::Connection::connectPublic(
                    reader->getString("Login.solutionId"),
                    getPlatformUrl(reader->getString("Login.instanceUrl"))
                )
            );
        }
        streamApiLow = std::make_shared<stream::StreamApiLow>(
            stream::StreamApiLow::create(
                *connection
            )
        );
    }
    void disconnect() {
        connection->disconnect();
        connection.reset();
        streamApiLow.reset();
    }
    void customSetUp() override {
        reader = new Poco::Util::IniFileConfiguration(INI_FILE_PATH);
        connection = std::make_shared<core::Connection>(
            core::Connection::connect(
                reader->getString("Login.user_1_privKey"),
                reader->getString("Login.solutionId"),
                getPlatformUrl(reader->getString("Login.instanceUrl"))
            )
        );
        streamApiLow = std::make_shared<stream::StreamApiLow>(
            stream::StreamApiLow::create(
                *connection
            )
        );
    }
    void customTearDown() override { // tmp segfault fix
        connection.reset();
        streamApiLow.reset();
        reader.reset();
        core::EventQueueImpl::getInstance()->clear();
    }
    std::string fastStreamRoom(const std::string& contextId) {
        return streamApiLow->createStreamRoom(
            contextId,
            std::vector<core::UserWithPubKey>{
                core::UserWithPubKey{.userId=reader->getString("Login.user_1_id"),.pubKey=reader->getString("Login.user_1_pubKey")},
                core::UserWithPubKey{.userId=reader->getString("Login.user_2_id"), .pubKey=reader->getString("Login.user_2_pubKey")}
            },
            std::vector<core::UserWithPubKey>{
                core::UserWithPubKey{.userId=reader->getString("Login.user_1_id"),.pubKey=reader->getString("Login.user_1_pubKey")},
                core::UserWithPubKey{.userId=reader->getString("Login.user_2_id"), .pubKey=reader->getString("Login.user_2_pubKey")}
            },
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            std::nullopt
        );
    }
    std::shared_ptr<core::Connection> connection;
    std::shared_ptr<stream::StreamApiLow> streamApiLow;
    Poco::Util::IniFileConfiguration::Ptr reader;
    core::VarSerializer _serializer = core::VarSerializer({});
};

TEST_F(StreamLowTest, createStream) {
    // different users and managers
    std::string streamRoomId;
    stream::StreamRoom streamRoom;
    EXPECT_NO_THROW({
        streamRoomId = streamApiLow->createStreamRoom(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_2_id"),
                .pubKey=reader->getString("Login.user_2_pubKey")
            }},
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            core::ContainerPolicyWithoutItem{
                .get="all",
                .update="all",
                .delete_="all",
                .updatePolicy="all",
                .updaterCanBeRemovedFromManagers="yes",
                .ownerCanBeRemovedFromManagers="yes"
            }
        );
    });
    if(streamRoomId.empty()) {
        FAIL();
    }
    EXPECT_NO_THROW({
        streamRoom = streamApiLow->getStreamRoom(
            streamRoomId
        );
    });
    EXPECT_EQ(streamRoom.statusCode, 0);
    EXPECT_EQ(streamRoom.contextId, reader->getString("Context_1.contextId"));
    EXPECT_EQ(streamRoom.publicMeta.stdString(), "public");
    EXPECT_EQ(streamRoom.privateMeta.stdString(), "private");
    EXPECT_EQ(streamRoom.users.size(), 1);
    if(streamRoom.users.size() == 1) {
        EXPECT_EQ(streamRoom.users[0], reader->getString("Login.user_2_id"));
    }
    EXPECT_EQ(streamRoom.managers.size(), 1);
    if(streamRoom.managers.size() == 1) {
        EXPECT_EQ(streamRoom.managers[0], reader->getString("Login.user_1_id"));
    }
    EXPECT_EQ(streamRoom.policy.get, std::optional<std::string>("all"));
    EXPECT_EQ(streamRoom.policy.update, std::optional<std::string>("all"));
    EXPECT_EQ(streamRoom.policy.delete_, std::optional<std::string>("all"));
    EXPECT_EQ(streamRoom.policy.updatePolicy, std::optional<std::string>("all"));
    EXPECT_EQ(streamRoom.policy.updaterCanBeRemovedFromManagers, std::optional<std::string>("yes"));
    EXPECT_EQ(streamRoom.policy.ownerCanBeRemovedFromManagers, std::optional<std::string>("yes"));
    // same users and managers
    EXPECT_NO_THROW({
        streamRoomId = streamApiLow->createStreamRoom(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            std::nullopt
        );
    });
    if(streamRoomId.empty()) {
        FAIL();
    }
    EXPECT_NO_THROW({
        streamRoom = streamApiLow->getStreamRoom(
            streamRoomId
        );
    });
    EXPECT_EQ(streamRoom.statusCode, 0);
    EXPECT_EQ(streamRoom.contextId, reader->getString("Context_1.contextId"));
    EXPECT_EQ(streamRoom.publicMeta.stdString(), "public");
    EXPECT_EQ(streamRoom.privateMeta.stdString(), "private");
    EXPECT_EQ(streamRoom.users.size(), 1);
    if(streamRoom.users.size() == 1) {
        EXPECT_EQ(streamRoom.users[0], reader->getString("Login.user_1_id"));
    }
    EXPECT_EQ(streamRoom.managers.size(), 1);
    if(streamRoom.managers.size() == 1) {
        EXPECT_EQ(streamRoom.managers[0], reader->getString("Login.user_1_id"));
    }
}

TEST_F(StreamLowTest, listStreamRooms) {
    // incorrect contextId
    EXPECT_THROW({
        streamApiLow->listStreamRooms(
            "invalid_context_id",
            {
                .skip=0,
                .limit=1,
                .sortOrder="desc"
            }
        );
    }, core::Exception);
    // limit < 0
    EXPECT_THROW({
        streamApiLow->listStreamRooms(
            reader->getString("Context_1.contextId"),
            {
                .skip=0,
                .limit=-1,
                .sortOrder="desc"
            }
        );
    }, core::Exception);
    // limit == 0
    EXPECT_THROW({
        streamApiLow->listStreamRooms(
            reader->getString("Context_1.contextId"),
            {
                .skip=0,
                .limit=0,
                .sortOrder="desc"
            }
        );
    }, core::Exception);
    // incorrect sortOrder
    EXPECT_THROW({
        streamApiLow->listStreamRooms(
            reader->getString("Context_1.contextId"),
            {
                .skip=0,
                .limit=1,
                .sortOrder="BLACH"
            }
        );
    }, core::Exception);
    // incorrect lastId
    EXPECT_THROW({
        streamApiLow->listStreamRooms(
            reader->getString("Context_1.contextId"),
            {
                .skip=0,
                .limit=1,
                .sortOrder="desc",
                .lastId=reader->getString("Context_1.contextId")
            }
        );
    }, core::Exception);
    // incorrect queryAsJson
    EXPECT_THROW({
        streamApiLow->listStreamRooms(
            reader->getString("Context_1.contextId"),
            {
                .skip=0,
                .limit=1,
                .sortOrder="desc",
                .lastId=std::nullopt,
                .queryAsJson="{BLACH,}"
            }
        );
    }, core::InvalidParamsException);
    // incorrect sortBy
    EXPECT_THROW({
        streamApiLow->listStreamRooms(
            reader->getString("Context_1.contextId"),
            core::PagingQuery{
                .skip=0,
                .limit=1,
                .sortOrder="desc",
                .lastId=std::nullopt,
                .sortBy="blach",
                .queryAsJson=std::nullopt
            }
        );
    }, core::InvalidParamsException);

    auto streamRoomId_1 = fastStreamRoom(reader->getString("Context_1.contextId"));
    auto streamRoomId_2 = fastStreamRoom(reader->getString("Context_1.contextId"));
    auto streamRoomId_3 = fastStreamRoom(reader->getString("Context_1.contextId"));

    core::PagingList<stream::StreamRoom> listStreamRooms;
    EXPECT_NO_THROW({
        listStreamRooms = streamApiLow->listStreamRooms(
            reader->getString("Context_1.contextId"),
            {
                .skip=4,
                .limit=1,
                .sortOrder="desc"
            }
        );
    });
    EXPECT_EQ(listStreamRooms.totalAvailable, 3);
    EXPECT_EQ(listStreamRooms.readItems.size(), 0);
    EXPECT_NO_THROW({
        listStreamRooms = streamApiLow->listStreamRooms(
            reader->getString("Context_1.contextId"),
            {
                .skip=0,
                .limit=1,
                .sortOrder="desc"
            }
        );
    });
    EXPECT_EQ(listStreamRooms.totalAvailable, 3);
    EXPECT_EQ(listStreamRooms.readItems.size(), 1);
    if(listStreamRooms.readItems.size() >= 1) {
        auto stream = listStreamRooms.readItems[0];
        EXPECT_EQ(stream.streamRoomId, streamRoomId_3);
        EXPECT_EQ(stream.statusCode, 0);
    }
    EXPECT_NO_THROW({
        listStreamRooms = streamApiLow->listStreamRooms(
            reader->getString("Context_1.contextId"),
            {
                .skip=1,
                .limit=3,
                .sortOrder="asc"
            }
        );
    });
    EXPECT_EQ(listStreamRooms.totalAvailable, 3);
    EXPECT_EQ(listStreamRooms.readItems.size(), 2);
    if(listStreamRooms.readItems.size() >= 1) {
        auto stream = listStreamRooms.readItems[0];
        EXPECT_EQ(stream.streamRoomId, streamRoomId_2);
        EXPECT_EQ(stream.statusCode, 0);
    }
    if(listStreamRooms.readItems.size() >= 2) {
        auto stream = listStreamRooms.readItems[1];
        EXPECT_EQ(stream.streamRoomId, streamRoomId_3);
        EXPECT_EQ(stream.statusCode, 0);
    }

}

TEST_F(StreamLowTest, updateStreamRoom) {
    auto streamRoomId_1 = fastStreamRoom(reader->getString("Context_1.contextId"));
    // incorrect streamRoomId
    EXPECT_THROW({
        streamApiLow->updateStreamRoom(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            1,
            false,
            false,
            std::nullopt
        );
    }, core::Exception);
    // incorrect users
    EXPECT_THROW({
        streamApiLow->updateStreamRoom(
            streamRoomId_1,
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_2_pubKey")
            }},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            1,
            false,
            false,
            std::nullopt
        );
    }, core::Exception);
    // incorrect managers
    EXPECT_THROW({
        streamApiLow->updateStreamRoom(
            streamRoomId_1,
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_2_pubKey")
            }},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            1,
            false,
            false,
            std::nullopt
        );
    }, core::Exception);
    // no managers
    EXPECT_THROW({
        streamApiLow->updateStreamRoom(
            streamRoomId_1,
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            std::vector<core::UserWithPubKey>{},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            1,
            false,
            false,
            std::nullopt
        );
    }, core::Exception);
    // incorrect version force false
    EXPECT_THROW({
        streamApiLow->updateStreamRoom(
            streamRoomId_1,
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            99,
            false,
            false,
            std::nullopt
        );
    }, core::Exception);

    // every update above was refused, so streamRoomId_1 is still at version 1 and the accepted ones can use it
    auto streamRoomId_2 = fastStreamRoom(reader->getString("Context_1.contextId"));
    stream::StreamRoom streamRoom;
    // less users
    EXPECT_NO_THROW({
        streamApiLow->updateStreamRoom(
            streamRoomId_1,
            std::vector<core::UserWithPubKey>{
                core::UserWithPubKey{
                    .userId=reader->getString("Login.user_1_id"),
                    .pubKey=reader->getString("Login.user_1_pubKey")
                }
            },
            std::vector<core::UserWithPubKey>{
                core::UserWithPubKey{
                    .userId=reader->getString("Login.user_1_id"),
                    .pubKey=reader->getString("Login.user_1_pubKey")
                },
                core::UserWithPubKey{
                    .userId=reader->getString("Login.user_2_id"),
                    .pubKey=reader->getString("Login.user_2_pubKey")
                }
            },
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            1,
            false,
            false,
            core::ContainerPolicyWithoutItem{
                .get="all",
                .update="all",
                .delete_="all",
                .updatePolicy="all",
                .updaterCanBeRemovedFromManagers="yes",
                .ownerCanBeRemovedFromManagers="yes"
            }
        );
    });
    EXPECT_NO_THROW({
        streamRoom = streamApiLow->getStreamRoom(
            streamRoomId_1
        );
    });
    EXPECT_EQ(streamRoom.statusCode, 0);
    EXPECT_EQ(streamRoom.contextId, reader->getString("Context_1.contextId"));
    EXPECT_EQ(streamRoom.version, 2);
    EXPECT_EQ(streamRoom.publicMeta.stdString(), "public");
    EXPECT_EQ(streamRoom.privateMeta.stdString(), "private");
    EXPECT_EQ(streamRoom.users.size(), 1);
    if(streamRoom.users.size() == 1) {
        EXPECT_EQ(streamRoom.users[0], reader->getString("Login.user_1_id"));
    }
    EXPECT_EQ(streamRoom.managers.size(), 2);
    if(streamRoom.managers.size() == 2) {
        EXPECT_EQ(streamRoom.managers[0], reader->getString("Login.user_1_id"));
        EXPECT_EQ(streamRoom.managers[1], reader->getString("Login.user_2_id"));
    }
    EXPECT_EQ(streamRoom.policy.get, std::optional<std::string>("all"));
    EXPECT_EQ(streamRoom.policy.update, std::optional<std::string>("all"));
    EXPECT_EQ(streamRoom.policy.delete_, std::optional<std::string>("all"));
    EXPECT_EQ(streamRoom.policy.updatePolicy, std::optional<std::string>("all"));
    EXPECT_EQ(streamRoom.policy.updaterCanBeRemovedFromManagers, std::optional<std::string>("yes"));
    EXPECT_EQ(streamRoom.policy.ownerCanBeRemovedFromManagers, std::optional<std::string>("yes"));
    // less managers
    EXPECT_NO_THROW({
        streamApiLow->updateStreamRoom(
            streamRoomId_1,
            std::vector<core::UserWithPubKey>{
                core::UserWithPubKey{
                    .userId=reader->getString("Login.user_1_id"),
                    .pubKey=reader->getString("Login.user_1_pubKey")
                }
            },
            std::vector<core::UserWithPubKey>{
                core::UserWithPubKey{
                    .userId=reader->getString("Login.user_1_id"),
                    .pubKey=reader->getString("Login.user_1_pubKey")
                }
            },
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            2,
            false,
            false,
            std::nullopt
        );
    });
    EXPECT_NO_THROW({
        streamRoom = streamApiLow->getStreamRoom(
            streamRoomId_1
        );
    });
    EXPECT_EQ(streamRoom.statusCode, 0);
    EXPECT_EQ(streamRoom.contextId, reader->getString("Context_1.contextId"));
    EXPECT_EQ(streamRoom.version, 3);
    EXPECT_EQ(streamRoom.publicMeta.stdString(), "public");
    EXPECT_EQ(streamRoom.privateMeta.stdString(), "private");
    EXPECT_EQ(streamRoom.users.size(), 1);
    if(streamRoom.users.size() == 1) {
        EXPECT_EQ(streamRoom.users[0], reader->getString("Login.user_1_id"));
    }
    EXPECT_EQ(streamRoom.managers.size(), 1);
    if(streamRoom.managers.size() == 1) {
        EXPECT_EQ(streamRoom.managers[0], reader->getString("Login.user_1_id"));
    }
    // incorrect version force true
    EXPECT_NO_THROW({
        streamApiLow->updateStreamRoom(
            streamRoomId_2,
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            99,
            true,
            false,
            std::nullopt
        );
    });
    EXPECT_NO_THROW({
        streamRoom = streamApiLow->getStreamRoom(
            streamRoomId_2
        );
    });
    EXPECT_EQ(streamRoom.statusCode, 0);
    EXPECT_EQ(streamRoom.contextId, reader->getString("Context_1.contextId"));
    EXPECT_EQ(streamRoom.version, 2);
    EXPECT_EQ(streamRoom.publicMeta.stdString(), "public");
    EXPECT_EQ(streamRoom.privateMeta.stdString(), "private");
    EXPECT_EQ(streamRoom.users.size(), 1);
    if(streamRoom.users.size() == 1) {
        EXPECT_EQ(streamRoom.users[0], reader->getString("Login.user_1_id"));
    }
    EXPECT_EQ(streamRoom.managers.size(), 1);
    if(streamRoom.managers.size() == 1) {
        EXPECT_EQ(streamRoom.managers[0], reader->getString("Login.user_1_id"));
    }
}

TEST_F(StreamLowTest, deleteStreamRoom) {
    auto streamRoomId_1 = fastStreamRoom(reader->getString("Context_1.contextId"));
    // incorrect streamRoomId
    EXPECT_THROW({
        streamApiLow->deleteStreamRoom(
            reader->getString("Context_1.contextId")
        );
    }, core::Exception);
    // as manager
     EXPECT_NO_THROW({
        streamApiLow->deleteStreamRoom(
            streamRoomId_1
        );
    });
    EXPECT_THROW({
        streamApiLow->getStreamRoom(
            streamRoomId_1
        );
    }, core::Exception);
}

TEST_F(StreamLowTest, userValidator_false) {
    auto streamRoomId_1 = fastStreamRoom(reader->getString("Context_1.contextId"));
    auto streamRoomId_2 = fastStreamRoom(reader->getString("Context_1.contextId"));
    auto verifier = std::make_shared<core::FalseUserVerifierInterface>();
    connection->setUserVerifier(verifier);
    EXPECT_NO_THROW({
        auto Stream = streamApiLow->getStreamRoom(
            streamRoomId_1
        );
        EXPECT_FALSE(Stream.statusCode == 0);
    });
    EXPECT_NO_THROW({
        auto Streams = streamApiLow->listStreamRooms(
            reader->getString("Context_1.contextId"),
            {
                .skip=0,
                .limit=1,
                .sortOrder="desc"
            }
        );
        EXPECT_FALSE(Streams.readItems[0].statusCode == 0);
    });
    EXPECT_THROW({
        streamApiLow->createStreamRoom(
            reader->getString("Context_1.contextId"),
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            std::nullopt
        );
    }, core::Exception);
    EXPECT_THROW({
        streamApiLow->updateStreamRoom(
            streamRoomId_1,
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            std::vector<core::UserWithPubKey>{core::UserWithPubKey{
                .userId=reader->getString("Login.user_1_id"),
                .pubKey=reader->getString("Login.user_1_pubKey")
            }},
            core::Buffer::from("public"),
            core::Buffer::from("private"),
            1,
            true,
            true,
            std::nullopt
        );
    }, core::Exception);
    EXPECT_NO_THROW({
        streamApiLow->deleteStreamRoom(
            streamRoomId_2
        );
    });

    // the same rejection, asserted on the exact failure code rather than just "not zero"
    core::PagingList<stream::StreamRoom> streamListResult;
    EXPECT_NO_THROW({
        streamListResult = streamApiLow->listStreamRooms(reader->getString("Context_1.contextId"),{.skip=0, .limit=1, .sortOrder="desc"});
    });
    if(streamListResult.readItems.size() == 1) {
        EXPECT_EQ(streamListResult.readItems[0].statusCode, core::UserVerificationFailureException().getCode());
    } else {
        FAIL();
    }
}

TEST_F(StreamLowTest, SECURITY_a_key_the_verifier_refuses_is_never_wrapped_to) {
    // user_2's listed key is one the application's verifier refuses (a substituted key, as far as the client can
    // tell). Create, update (an added user and a new key) and rotate all refuse before the key is wrapped to it.
    const std::string contextId = reader->getString("Context_1.contextId");
    auto u = [&](std::initializer_list<int> indexes) {
        std::vector<core::UserWithPubKey> result;
        for (int i : indexes) {
            result.push_back({.userId = reader->getString("Login.user_" + std::to_string(i) + "_id"),
                              .pubKey = reader->getString("Login.user_" + std::to_string(i) + "_pubKey")});
        }
        return result;
    };
    const std::string withBoth = streamApiLow->createStreamRoom(contextId, u({1, 2}), u({1}), core::Buffer::from("public"), core::Buffer::from("private"), std::nullopt);
    const std::string withOne = streamApiLow->createStreamRoom(contextId, u({1}), u({1}), core::Buffer::from("public"), core::Buffer::from("private"), std::nullopt);
    const auto listed = [&] { return streamApiLow->listStreamRooms(contextId, {.skip=0, .limit=1, .sortOrder="desc"}).totalAvailable; };
    const auto before = listed();
    connection->setUserVerifier(
        std::make_shared<core::RefusingKeyVerifier>(std::set<std::string>{u({2})[0].pubKey})
    );
    core::expectVerificationFailure([&] { streamApiLow->createStreamRoom(contextId, u({1, 2}), u({1}), core::Buffer::from("public"), core::Buffer::from("private"), std::nullopt); });
    core::expectVerificationFailure([&] { streamApiLow->updateStreamRoom(withOne, u({1, 2}), u({1}), core::Buffer::from("public"), core::Buffer::from("private"), 1, false, false, std::nullopt); });
    core::expectVerificationFailure([&] { streamApiLow->updateStreamRoom(withBoth, u({1, 2}), u({1}), core::Buffer::from("public"), core::Buffer::from("private"), 1, false, true, std::nullopt); });
    core::expectVerificationFailure([&] { streamApiLow->rotateStreamRoomKeys(withBoth, u({1, 2}), u({1}), 1, false); });
    EXPECT_EQ(listed(), before);
    EXPECT_EQ(streamApiLow->getStreamRoom(withBoth).version, 1);
    EXPECT_EQ(streamApiLow->getStreamRoom(withOne).version, 1);
    // Without user_2 nothing is refused.
    EXPECT_NO_THROW({ streamApiLow->updateStreamRoom(withBoth, u({1}), u({1}), core::Buffer::from("public"), core::Buffer::from("private"), 1, false, true, std::nullopt); });
}

TEST_F(StreamLowTest, disconnect_closesWebRtcConnectionsOfJoinedStreamRoom) {
    auto webRtc = std::make_shared<RecordingWebRTC>();
    std::string streamRoomId = fastStreamRoom(reader->getString("Context_1.contextId"));
    ASSERT_FALSE(streamRoomId.empty());
    EXPECT_NO_THROW({
        streamApiLow->joinStreamRoom(streamRoomId, webRtc);
    });
    // the joined Stream Room stays open as long as the connection lives
    EXPECT_EQ(webRtc->closeAllCount(), 0);

    connection->disconnect();

    EXPECT_TRUE(webRtc->waitForCloseAll(1, std::chrono::seconds(5)))
        << "the WebRTC layer was not asked to close the Stream Room after the disconnect";
    EXPECT_EQ(webRtc->closedStreamRooms(), std::vector<std::string>{streamRoomId});
}

TEST_F(StreamLowTest, disconnect_closesEveryJoinedStreamRoom) {
    auto webRtc = std::make_shared<RecordingWebRTC>();
    std::string firstStreamRoomId = fastStreamRoom(reader->getString("Context_1.contextId"));
    std::string secondStreamRoomId = fastStreamRoom(reader->getString("Context_1.contextId"));
    ASSERT_FALSE(firstStreamRoomId.empty());
    ASSERT_FALSE(secondStreamRoomId.empty());
    EXPECT_NO_THROW({
        streamApiLow->joinStreamRoom(firstStreamRoomId, webRtc);
        streamApiLow->joinStreamRoom(secondStreamRoomId, webRtc);
    });

    connection->disconnect();

    ASSERT_TRUE(webRtc->waitForCloseAll(2, std::chrono::seconds(5)))
        << "not every joined Stream Room was closed after the disconnect";
    std::vector<std::string> closedStreamRooms = webRtc->closedStreamRooms();
    std::vector<std::string> expectedStreamRooms{firstStreamRoomId, secondStreamRoomId};
    std::sort(closedStreamRooms.begin(), closedStreamRooms.end());
    std::sort(expectedStreamRooms.begin(), expectedStreamRooms.end());
    EXPECT_EQ(closedStreamRooms, expectedStreamRooms);
}

TEST_F(StreamLowTest, disconnect_afterLeaveStreamRoom_doesNotCloseTwice) {
    auto webRtc = std::make_shared<RecordingWebRTC>();
    std::string streamRoomId = fastStreamRoom(reader->getString("Context_1.contextId"));
    ASSERT_FALSE(streamRoomId.empty());
    EXPECT_NO_THROW({
        streamApiLow->joinStreamRoom(streamRoomId, webRtc);
        streamApiLow->leaveStreamRoom(streamRoomId);
    });
    ASSERT_EQ(webRtc->closeAllCount(), 1);

    connection->disconnect();
    std::this_thread::sleep_for(std::chrono::seconds(2));

    EXPECT_EQ(webRtc->closeAllCount(), 1);
}
