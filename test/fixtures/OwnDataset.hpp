#ifndef _PRIVMXLIB_TEST_OWNDATASET_HPP_
#define _PRIVMXLIB_TEST_OWNDATASET_HPP_

#include <algorithm>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <Poco/AutoPtr.h>
#include <Poco/JSON/Object.h>
#include <Poco/Util/AbstractConfiguration.h>
#include <Poco/Util/IniFileConfiguration.h>
#include <privmx/crypto/ecc/PrivateKey.hpp>
#include <privmx/endpoint/core/BackendRequester.hpp>
#include <privmx/endpoint/core/EventQueueImpl.hpp>
#include "../env/create_dataset/DatasetBuilder.hpp"

/**
 * The dataset a test reads, as a configuration with the keys of ServerData.ini.
 *
 * Without --own_context (OWN_CONTEXT) it is ServerData.ini itself: the data the runner seeded into a fresh Bridge.
 *
 * With --own_context it is built for this test alone on a long-lived shared Bridge: two new Contexts in the
 * dataset's Solution, user_1..user_3 registered in both under freshly generated keys, and the containers of the
 * requested chunks created through the Endpoint API by the same code that generates ServerData.ini
 * (DatasetBuilder.hpp). Tests keep reading `Thread_1.threadId` etc. and get this test's own objects.
 *
 * Chunks are built up front, before the test opens its own sessions: the builder connects as user_1, and one
 * process holds one session per user key. Reading a chunk that was not requested throws, so a missing entry in a
 * fixture's chunk list shows up as an error rather than as data from somewhere else.
 */

namespace privmx {
namespace test {

using DatasetPtr = Poco::AutoPtr<Poco::Util::AbstractConfiguration>;
using DatasetChunk = dataset::Chunk;

class OwnDataset : public Poco::Util::AbstractConfiguration {
public:
    explicit OwnDataset(const std::vector<DatasetChunk>& chunks) : _base(new Poco::Util::IniFileConfiguration(INI_FILE_PATH)) {
        const std::string solution = _base->getString("Login.solutionId");
        std::ostringstream ini;
        ini << "[Login]\n";
        dataset::Users users;
        std::vector<privmx::crypto::PrivateKey> keys;
        for (int i = 1; i <= 3; ++i) {
            const std::string n = std::to_string(i);
            keys.push_back(privmx::crypto::PrivateKey::generateRandom());
            const std::string id = _base->getString("Login.user_" + n + "_id");
            const std::string pubKey = keys.back().getPublicKey().toBase58DER();
            ini << "user_" << n << "_privKey = " << keys.back().toWIF() << "\n";
            ini << "user_" << n << "_pubKey = " << pubKey << "\n";
            ini << "user_" << n << "_id = " << id << "\n";
            const endpoint::core::UserWithPubKey user{.userId = id, .pubKey = pubKey};
            if (i <= 1) users.users_1.push_back(user);
            if (i <= 2) users.users_1_2.push_back(user);
            users.users_1_2_3.push_back(user);
            if (i == 3) users.user_3_Id = id;
        }
        ini << "solutionId = " << solution << "\n";
        ini << "instanceUrl = " << _base->getString("Login.instanceUrl") << "\n";
        std::string contextIds[2];
        for (int c = 0; c < 2; ++c) {
            Poco::JSON::Object::Ptr context = new Poco::JSON::Object();
            context->set("solution", solution);
            context->set("name", "e2e-own-context-" + std::to_string(c + 1));
            context->set("description", "Context of one e2e test");
            context->set("scope", "private");
            const auto created = privmx::utils::Utils::parseJsonObject(management("context/createContext", context));
            contextIds[c] = created->getObject("result")->getValue<std::string>("contextId");
            for (const auto& user : users.users_1_2_3) {
                Poco::JSON::Object::Ptr params = new Poco::JSON::Object();
                params->set("contextId", contextIds[c]);
                params->set("userId", user.userId);
                params->set("userPubKey", user.pubKey);
                management("context/addUserToContext", params);
            }
            ini << "[Context_" << c + 1 << "]\ncontextId = " << contextIds[c] << "\n";
        }
        if (!chunks.empty()) {
            dataset::Session session(endpoint::core::Connection::connect(
                keys[0].toWIF(), solution, "http://" + BRIDGE_URL
            ));
            dataset::DatasetWriter out;
            for (const DatasetChunk chunk : dataset::ALL_CHUNKS) {
                if (std::find(chunks.begin(), chunks.end(), chunk) != chunks.end()) {
                    dataset::buildChunk(chunk, out, session, users, contextIds[0], contextIds[1]);
                    _built.insert(chunk);
                }
            }
            session.connection.disconnect();
            // The builder's own session must not show up in the test: its libDisconnected lands in the one
            // process-wide queue the event tests read.
            privmx::endpoint::core::EventQueueImpl::getInstance()->clear();
            ini << out.ini.str();
        }
        std::istringstream stream(ini.str());
        _own = new Poco::Util::IniFileConfiguration(stream);
    }

protected:
    bool getRaw(const std::string& key, std::string& value) const override {
        const std::string section = key.substr(0, key.find('.'));
        if (section == "Api") {
            if (!_base->has(key)) return false;
            value = _base->getRawString(key);
            return true;
        }
        if (section != "Login" && section != "Context_1" && section != "Context_2" && !_built.count(chunkOf(section))) {
            throw std::logic_error("e2e dataset chunk holding '" + key + "' was not requested by the fixture");
        }
        if (!_own->has(key)) return false;
        value = _own->getRawString(key);
        return true;
    }
    void setRaw(const std::string& key, const std::string&) override {
        throw std::logic_error("the e2e dataset is read-only: " + key);
    }
    void enumerate(const std::string&, Keys&) const override {}

private:
    // Where DatasetBuilder puts each section: Context_2's containers are all reached through Groups 4-7.
    static DatasetChunk chunkOf(const std::string& section) {
        const auto underscore = section.rfind('_');
        const std::string kind = section.substr(0, underscore);
        const int n = underscore == std::string::npos ? 0 : std::atoi(section.c_str() + underscore + 1);
        static const std::map<std::string, std::pair<DatasetChunk, int>> context1 = {
            {"Thread", {DatasetChunk::THREADS, 3}}, {"Message", {DatasetChunk::THREADS, 2}},
            {"Store", {DatasetChunk::STORES, 3}}, {"File", {DatasetChunk::STORES, 2}},
            {"Inbox", {DatasetChunk::INBOXES, 3}}, {"Entry", {DatasetChunk::INBOXES, 2}},
            {"Kvdb", {DatasetChunk::KVDBS, 3}}, {"KvdbEntry", {DatasetChunk::KVDBS, 2}},
            {"SearchIndex", {DatasetChunk::SEARCH_INDEXES, 3}}, {"Group", {DatasetChunk::GROUPS, 3}},
        };
        const auto found = context1.find(kind);
        if (found != context1.end() && n <= found->second.second) {
            return found->second.first;
        }
        return DatasetChunk::CONTEXT_2;
    }

    std::string management(const std::string& method, Poco::JSON::Object::Ptr params) {
        const std::string response = privmx::endpoint::core::BackendRequester::backendRequest(
            "http://" + BRIDGE_URL, _base->getString("Api.apiKeyId"), _base->getString("Api.apiKeySecret"), 0,
            method, privmx::utils::Utils::stringify(params)
        );
        if (response.find("\"error\"") != std::string::npos) {
            throw std::runtime_error(method + " failed: " + response);
        }
        return response;
    }

    Poco::AutoPtr<Poco::Util::IniFileConfiguration> _base;
    Poco::AutoPtr<Poco::Util::IniFileConfiguration> _own;
    std::set<DatasetChunk> _built;
};

// The dataset for one test: ServerData.ini, or with --own_context a fresh one holding `chunks`.
inline DatasetPtr openDataset(const std::vector<DatasetChunk>& chunks = {}) {
    if (OWN_CONTEXT) {
        return new OwnDataset(chunks);
    }
    return new Poco::Util::IniFileConfiguration(INI_FILE_PATH);
}

} // test
} // privmx

#endif // _PRIVMXLIB_TEST_OWNDATASET_HPP_
