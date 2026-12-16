#ifndef _UTILS_HPP_
#define _UTILS_HPP_

#include <condition_variable>
#include <map>
#include <mutex>
#include <queue>
#include <string>

namespace utils {
    // Default port of the Bridge that ./scripts/bridge.sh starts at index 0; worker N takes the Nth port after it.
    inline constexpr int DEFAULT_BRIDGE_PORT = 3001;

    struct ConsoleItem {
        int type;
        std::string stringValue;
        int keyValue;
    };

    struct AppSettings {
        std::string solutionId;
        std::string contextId;
        std::string bridgeUrl;
        std::string userPrivKey;
        std::string logDir;
    };

    template <typename T>
    class TSQueue {
    private:
        std::queue<T> m_queue;
        std::mutex m_mutex;
        std::condition_variable m_cond;

    public:
        void push(T item) {
            std::unique_lock<std::mutex> lock(m_mutex);
            m_queue.push(item);
            m_cond.notify_one();
        }

        size_t size() {
            std::unique_lock<std::mutex> lock(m_mutex);
            size_t size = m_queue.size();
            m_cond.notify_one();
            return size;
        }

        T pop() {
            std::unique_lock<std::mutex> lock(m_mutex);
            m_cond.wait(lock, [this]() { return !m_queue.empty(); });

            T item = m_queue.front();
            m_queue.pop();
            return item;
        }
    };

    std::map<std::string, std::string> loadSettings(const std::string& filePath);
    std::string getSetting(const std::map<std::string, std::string>& values, const std::string& key);
    std::string getSettingOr(
        const std::map<std::string, std::string>& values,
        const std::string& key,
        const std::string& fallback
    );

    // Reads either the example's own .env or the ServerData.ini of a test dataset, the file ./scripts/bridge.sh
    // seeds a local Bridge from, so a running dataset needs no second config file. userIndex picks user_N there.
    AppSettings loadAppSettings(const std::string& configPath, int userIndex);
    AppSettings resolveSettings(const std::map<std::string, std::string>& values, int userIndex);
    std::string bridgeUrlOf(const std::string& instanceUrl);

    void printOption(const std::string& selector, const std::string& option);
    void printOption(const std::string& selector, const std::string& option, const std::string& option2);
    void printMsg(const std::string& userId, const std::string& msg);
    void printMenu();
    void clearScreen();
    void printPrompt(const std::string& groupId, const std::string& input);
    void setupNCurses();
    void printQueueStringItem(const ConsoleItem& item);
}

#endif
