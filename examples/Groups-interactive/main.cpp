/*
An interactive chat whose messages never reach PrivMX Bridge: they are sealed with GroupApi and appended to a
text file of the application's own. The Bridge still holds the identities and the Group keys - what it does
not hold is the content. See README.md for what that does and does not protect.
*/

#include <chrono>
#include <csignal>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <privmx/endpoint/core/Buffer.hpp>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/core/Exception.hpp>
#include <privmx/endpoint/core/Utils.hpp>
#include <privmx/endpoint/group/GroupApi.hpp>

#include <ncurses.h>

#include "MessageLog.hpp"
#include "SilentUserVerifier.hpp"
#include "utils.hpp"

using namespace privmx::endpoint;
using namespace utils;

struct ChatState {
    std::string contextId;
    std::string logDir;
    std::string currentGroup;
    std::string currentInput;
    std::unique_ptr<MessageLog> currentLog;
    size_t renderedLines = 0;
};

group::Path chatLocation(const std::string& groupId);
void renderNewMessages(group::GroupApi& groupApi, ChatState& state);
void processKeyPress(group::GroupApi& groupApi, ChatState& state, int keyCode);

void sigint_handler(int s) {
    endwin();
    std::cout << "Exiting.." << std::endl;
    exit(1);
}

int main(int argc, char* argv[]) {
    signal(SIGINT, sigint_handler);

    const std::string configPath = argc > 1 ? std::string(argv[1]) : ".env";
    const int userIndex = argc > 3 ? std::stoi(argv[3]) : 1;
    auto settings{loadAppSettings(configPath, userIndex)};
    if (argc > 2) {
        settings.logDir = argv[2];
    }

    ChatState state;
    state.contextId = settings.contextId;
    state.logDir = settings.logDir;
    std::filesystem::create_directories(state.logDir);

    TSQueue<ConsoleItem> consoleQueue;

    setupNCurses();
    clearScreen();
    printMenu();
    refresh();

    std::thread userInput([&]() {
        while (true) {
            auto ch = getch();
            if (ch > 0) {
                ConsoleItem item = {.type = 0, .stringValue = "", .keyValue = ch};
                consoleQueue.push(item);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    });

    // the Bridge is still needed, for the Group keys and for verifying who the members are
    auto connection{core::Connection::connect(settings.userPrivKey, settings.solutionId, settings.bridgeUrl)};

    // set before any module API is created; without it the default verifier warns on std::cerr and the
    // ncurses screen is ruined
    connection.setUserVerifier(std::make_shared<SilentUserVerifier>());

    auto groupApi{group::GroupApi::create(connection)};

    // there is no event queue here: nothing on the Bridge knows about these messages, so new ones are
    // noticed by re-reading the log instead of by a subscription
    auto lastPoll{std::chrono::steady_clock::now()};

    while (true) {
        while (consoleQueue.size() > 0) {
            auto item{consoleQueue.pop()};
            if (item.type == 0) {
                processKeyPress(groupApi, state, item.keyValue);
            }
        }
        auto now{std::chrono::steady_clock::now()};
        if (now - lastPoll > std::chrono::milliseconds(300)) {
            renderNewMessages(groupApi, state);
            lastPoll = now;
        }
        printPrompt(state.currentGroup, state.currentInput);
        refresh();
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    return 0;
}

// Every message of one chat is sealed for its Group's log. An envelope taken from another Group's file is
// refused on read; where it sits inside this file is not bound - see README.md.
group::Path chatLocation(const std::string& groupId) {
    return {
        {.isId = false, .value = core::Buffer::from("chat")},
        {.isId = true, .value = group::GroupApi::idFromString(groupId)}
    };
}

void renderNewMessages(group::GroupApi& groupApi, ChatState& state) {
    if (!state.currentLog) {
        return;
    }
    auto lines{state.currentLog->readAll()};
    if (lines.size() <= state.renderedLines) {
        return;
    }

    group::DecryptOptions anyAuthor{.expectedAuthor = "", .anyAuthor = true, .currentEpochOnly = false};
    std::vector<group::DecryptItem> items;
    for (size_t i = state.renderedLines; i < lines.size(); ++i) {
        if (!core::Base64::is(lines[i])) {
            continue;
        }
        items.push_back(
            {.envelope = core::Base64::decode(lines[i]),
             .location = chatLocation(state.currentGroup),
             .options = anyAuthor}
        );
    }
    state.renderedLines = lines.size();

    // decryptMany reports a bad item instead of throwing, so one tampered line does not hide the rest
    auto results{groupApi.decryptMany(state.currentGroup, items)};
    for (const auto& result : results) {
        if (result.error.has_value()) {
            printMsg("?", "<unreadable line: " + result.error.value().name + ">");
        } else {
            // the author is signed into the envelope, so it holds even though anybody can write to the file
            printMsg(result.envelope.author.userId, result.envelope.data.stdString());
        }
    }
    refresh();
}

void processKeyPress(group::GroupApi& groupApi, ChatState& state, int keyCode) {
    if (keyCode == KEY_BACKSPACE || keyCode == KEY_DC || keyCode == 127) {
        if (state.currentInput.size() > 0) {
            state.currentInput = state.currentInput.substr(0, state.currentInput.size() - 1);
        }
    } else if (keyCode == 13 || keyCode == 10) {
        if (state.currentInput.rfind(":G", 0) == 0) {
            clear();
            core::PagingQuery query = {.skip = 0, .limit = 30, .sortOrder = "desc"};
            auto groups{groupApi.listGroups(state.contextId, query)};
            for (auto group : groups.readItems) {
                printOption(group.groupId, group.creator);
            }
        } else if (state.currentInput.rfind(":USE", 0) == 0) {
            clear();
            auto groupId{state.currentInput.substr(state.currentInput.find(" ") + 1, state.currentInput.length())};
            if (groupId.length() > 0) {
                try {
                    // fails here, and not on the first message, when this user is not a member of the Group
                    groupApi.getGroup(groupId);
                    state.currentGroup = groupId;
                    state.currentLog = std::make_unique<MessageLog>(state.logDir + "/" + groupId + ".log");
                    state.renderedLines = 0;
                    renderNewMessages(groupApi, state);
                } catch (const core::Exception& e) {
                    printw("!! cannot use group %s: %s\n", groupId.c_str(), e.getMessage().c_str());
                }
            }
        } else if (state.currentInput.rfind(":C", 0) == 0) {
            clearScreen();
            refresh();
        } else if (state.currentInput.rfind(":H", 0) == 0) {
            printMenu();
            refresh();
        } else if (state.currentInput.size() > 0) {
            if (state.currentGroup.size() == 0) {
                printw("!! you have to select a Group first. Use option :USE <group id>\n");
            } else {
                // sealed for the Group, then handed to the application's own storage as an opaque line
                auto envelope{groupApi.encrypt(
                    state.currentGroup, chatLocation(state.currentGroup), core::Buffer::from(state.currentInput)
                )};
                state.currentLog->append(core::Base64::encode(envelope));
            }
        }
        state.currentInput = "";
    } else if (keyCode >= 32 && keyCode <= 126) {
        state.currentInput += char(keyCode);
    }
}
