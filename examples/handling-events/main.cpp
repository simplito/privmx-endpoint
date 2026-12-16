#include <chrono>
#include <iostream>
#include <optional>
#include <privmx/endpoint/core/Buffer.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/EventQueue.hpp>
#include <privmx/endpoint/core/Events.hpp>
#include <privmx/endpoint/thread/Events.hpp>
#include <privmx/endpoint/thread/ThreadApi.hpp>
#include <thread>
#include <vector>

using namespace privmx::endpoint;

int main(int argc, char* argv[]) {
    // the values below should be replaced by the ones corresponding to your Brigde Server instance.
    auto BRIDGE_URL{"<YOUR_BRIDGE_URL_HERE>"};
    auto SOLUTION_ID{"<YOUR_SOLUTION_ID_HERE>"};
    auto CONTEXT_ID{"<YOUR_CONTEXT_ID_HERE>"};

    auto USER1_ID{"<YOUR_USER_ID_HERE>"};
    auto USER1_PUBLIC_KEY{"<YOUR_USER_PUB_KEY_HERE>"};
    auto USER1_PRIVATE_KEY{"<YOUR_USER_PRIV_KEY_HERE>"};

    core::EventQueue eventQueue{core::EventQueue::getInstance()};

    // waitEvent() blocks until an event arrives, so the loop is left only when one of the three events
    // saying that no further event is coming shows up - never by polling a flag of your own
    std::thread t([&]() {
        while (true) {
            core::EventHolder event = eventQueue.waitEvent();

            // put on the queue by emitBreakEvent(): the application asking its own loop to stop
            if (core::Events::isLibBreakEvent(event)) {
                std::cout << "Break event - leaving the event loop" << std::endl;
                break;
            }

            // put on the queue by Connection::disconnect()
            if (core::Events::isLibDisconnectedEvent(event)) {
                std::cout << "Disconnected - leaving the event loop" << std::endl;
                break;
            }

            // the connection to the Bridge dropped on its own, so no subscription delivers anything anymore
            if (core::Events::isLibPlatformDisconnectedEvent(event)) {
                std::cout << "Connection to the Bridge lost - leaving the event loop" << std::endl;
                break;
            }

            if (thread::Events::isThreadNewMessageEvent(event)) {
                auto msgEvent = thread::Events::extractThreadNewMessageEvent(event);
                auto message = msgEvent.data;
                std::cout << "Message: " << message.data.stdString() << std::endl;
                std::cout << "Author: " << message.info.author << std::endl;
            }
        }
    });

    // initialize Endpoint connection and Threads API
    auto connection{core::Connection::connect(USER1_PRIVATE_KEY, SOLUTION_ID, BRIDGE_URL)};
    auto threadApi{thread::ThreadApi::create(connection)};
    core::PagingQuery defaultListQuery = {.skip = 0, .limit = 100, .sortOrder = "desc"};

    // Get a Thread to work with
    auto currentThread{threadApi.listThreads(CONTEXT_ID, defaultListQuery).readItems[0]};

    // Subscribe for the Thread's new message events
    threadApi.subscribeFor({threadApi.buildSubscriptionQuery(
        thread::EventType::MESSAGE_CREATE, thread::EventSelectorType::THREAD_ID, currentThread.threadId
    )});

    // Send a sample message
    threadApi.sendMessage(
        currentThread.threadId, core::Buffer::from(""), core::Buffer::from(""), core::Buffer::from("some message")
    );

    // give the subscription a moment to deliver the message sent above
    std::this_thread::sleep_for(std::chrono::seconds(2));

    // stop the loop while keeping the connection usable; swapping this line for connection.disconnect()
    // ends the loop just as well, through the libDisconnected event handled above
    eventQueue.emitBreakEvent();
    t.join();

    connection.disconnect();
    return 0;
}
