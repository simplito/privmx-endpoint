#include "utils.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <ncurses.h>

std::map<std::string, std::string> utils::loadSettings(const std::string& filePath) {
    const std::filesystem::path f{filePath};
    if (!std::filesystem::exists(f)) {
        std::cerr << "Error: no configuration file at location: " << filePath << ". Exiting.." << std::endl;
        exit(-1);
    }
    auto trim = [](const std::string& text) {
        const auto first = text.find_first_not_of(" \t\r");
        if (first == std::string::npos) {
            return std::string();
        }
        return text.substr(first, text.find_last_not_of(" \t\r") - first + 1);
    };
    auto unquote = [](const std::string& text) {
        const bool quoted =
            text.size() >= 2 && (text.front() == '"' || text.front() == '\'') && text.back() == text.front();
        return quoted ? text.substr(1, text.size() - 2) : text;
    };

    std::map<std::string, std::string> map;
    std::ifstream fin(filePath);
    std::string line;
    std::string section;

    // One parser for both accepted formats: a .env file has no sections and its keys stay as they are, while
    // a dataset's ServerData.ini has them, and there a key is stored under "Section.key".
    while (std::getline(fin, line)) {
        const std::string entry = trim(line);
        if (entry.empty() || entry.front() == '#' || entry.front() == ';') {
            continue;
        }
        if (entry.front() == '[' && entry.back() == ']') {
            section = entry.substr(1, entry.size() - 2);
            continue;
        }
        const auto pos = entry.find('=');
        if (pos == std::string::npos) {
            continue;
        }
        const std::string key = trim(entry.substr(0, pos));
        const std::string value = unquote(trim(entry.substr(pos + 1)));
        if (!key.empty() && !value.empty()) {
            map[section.empty() ? key : section + "." + key] = value;
        }
    }
    fin.close();
    return map;
}

std::string utils::getSetting(const std::map<std::string, std::string>& values, const std::string& key) {
    std::string ret;
    try {
        ret = values.at(key);
    } catch (const std::out_of_range&) {
        std::cerr << "Key \"" << key.c_str() << "\" not found" << std::endl;
    }
    return ret;
}

std::string utils::getSettingOr(
    const std::map<std::string, std::string>& values,
    const std::string& key,
    const std::string& fallback
) {
    const auto found = values.find(key);
    return found == values.end() ? fallback : found->second;
}

utils::AppSettings utils::loadAppSettings(const std::string& configPath, int userIndex) {
    return resolveSettings(loadSettings(configPath), userIndex);
}

// The format is told apart by a key only a dataset has; everything a .env file brings is read under its own name.
utils::AppSettings utils::resolveSettings(const std::map<std::string, std::string>& values, int userIndex) {
    AppSettings settings;
    if (values.count("Login.solutionId") > 0) {
        const std::string user = "Login.user_" + std::to_string(userIndex);
        settings.solutionId = getSetting(values, "Login.solutionId");
        settings.contextId = getSetting(values, "Context_1.contextId");
        settings.userPrivKey = getSetting(values, user + "_privKey");
        settings.bridgeUrl = bridgeUrlOf(getSettingOr(values, "Login.instanceUrl", ""));
    } else {
        settings.solutionId = getSetting(values, "SOLUTION_ID");
        settings.contextId = getSetting(values, "CONTEXT_ID");
        settings.userPrivKey = getSetting(values, "USER_PRIV");
        settings.bridgeUrl = getSetting(values, "BRIDGE_URL");
    }
    settings.logDir = getSettingOr(values, "LOG_DIR", "./chat-logs");
    return settings;
}

// A dataset's instanceUrl names the host without a port on purpose: one dataset serves several Bridges, each
// published on its own port, so the port is picked here. BRIDGE_URL in the environment overrides everything.
std::string utils::bridgeUrlOf(const std::string& instanceUrl) {
    const char* fromEnvironment = std::getenv("BRIDGE_URL");
    if (fromEnvironment != nullptr && std::string(fromEnvironment).size() > 0) {
        return std::string(fromEnvironment);
    }
    const auto schemeEnd = instanceUrl.find("://");
    if (schemeEnd == std::string::npos) {
        return "http://localhost:" + std::to_string(DEFAULT_BRIDGE_PORT);
    }
    const auto hostStart = schemeEnd + 3;
    const auto hostEnd = instanceUrl.find('/', hostStart);
    const std::string host = instanceUrl.substr(hostStart, hostEnd - hostStart);
    if (host.find(':') != std::string::npos) {
        return instanceUrl.substr(0, hostEnd);
    }
    return instanceUrl.substr(0, hostStart) + host + ":" + std::to_string(DEFAULT_BRIDGE_PORT);
}

void utils::printOption(const std::string& selector, const std::string& option) {
    printw("%s\t%s\n", selector.c_str(), option.c_str());
}

void utils::printOption(const std::string& selector, const std::string& option, const std::string& option2) {
    printw("%s\t%s\t%s\n", selector.c_str(), option.c_str(), option2.c_str());
}

void utils::printMsg(const std::string& userId, const std::string& msg) {
    printw("<%s>: %s\n", userId.c_str(), msg.c_str());
}

void utils::printMenu() {
    printw("\n");
    printOption(":H", "List of options");
    printOption(":C", "clear screen");
    printOption(":G", "List groups");
    printOption(":USE <group id>", "use selected group");
    printOption("(CTRL+C)", "Exit");
    printw("\n");
    printOption("(write any text not starting with ':' and press ENTER to send a message - if on a group)", "");
}

void utils::clearScreen() {
    clear();
}

void utils::printPrompt(const std::string& groupId, const std::string& input) {
    int y, x;
    getyx(stdscr, y, x);
    move(y, 0);
    clrtoeol();
    printw("%s >> %s", groupId.c_str(), input.c_str());
}

void utils::setupNCurses() {
    initscr();
    noecho();
    cbreak();
    scrollok(stdscr, TRUE);
    timeout(-1);
    keypad(stdscr, TRUE);
}

void utils::printQueueStringItem(const ConsoleItem& item) {
    int y, x;
    getyx(stdscr, y, x);
    move(y, 0);
    clrtoeol();
    printw("%s", item.stringValue.c_str());
    refresh();
}
