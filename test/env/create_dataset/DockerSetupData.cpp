#include "DatasetBuilder.hpp"

using namespace std;
using namespace privmx;
using namespace privmx::endpoint;
using namespace privmx::test::dataset;

int main() {
    char * envVal = getenv("DOCKER_BRIDGE_PORT");
    std::string dockerPort = "";
    if (envVal != NULL) {
        dockerPort = std::string(envVal);
    } else {
        std::cout << "system variable DOCKER_BRIDGE_PORT not set" << std::endl;
        return -1;
    }

    auto iniFilePath = "ServerData.ini";
    auto iniFileJSONPath = "ServerData.json";
    try {
        Poco::Util::IniFileConfiguration::Ptr reader = new Poco::Util::IniFileConfiguration("ServerData.ini");

        const string user_1_PrivKey = reader->getString("Login.user_1_privKey");
        const string user_1_PubKey = reader->getString("Login.user_1_pubKey");
        const string user_1_Id = reader->getString("Login.user_1_id");
        const string user_2_PrivKey = reader->getString("Login.user_2_privKey");
        const string user_2_PubKey = reader->getString("Login.user_2_pubKey");
        const string user_2_Id = reader->getString("Login.user_2_id");
        const string user_3_PrivKey = reader->getString("Login.user_3_privKey");
        const string user_3_PubKey = reader->getString("Login.user_3_pubKey");
        const string user_3_Id = reader->getString("Login.user_3_id");
        const string solution = reader->getString("Login.solutionId");
        const string platformUrl = reader->getString("Login.instanceUrl");
        Poco::URI tmp = Poco::URI(platformUrl);
        std::string url = "http://" + tmp.getHost() + ":" + dockerPort + tmp.getPath();

        const string context_1_Id = reader->getString("Context_1.contextId");
        const string context_2_Id = reader->getString("Context_2.contextId");

        Session session(endpoint::core::Connection::connect(user_1_PrivKey, solution, url));
        Users users;
        users.user_3_Id = user_3_Id;
        users.users_1 = {
            endpoint::core::UserWithPubKey{.userId=user_1_Id, .pubKey=user_1_PubKey}
        };
        users.users_1_2 = {
            endpoint::core::UserWithPubKey{.userId=user_1_Id, .pubKey=user_1_PubKey},
            endpoint::core::UserWithPubKey{.userId=user_2_Id, .pubKey=user_2_PubKey}
        };
        users.users_1_2_3 = {
            endpoint::core::UserWithPubKey{.userId=user_1_Id, .pubKey=user_1_PubKey},
            endpoint::core::UserWithPubKey{.userId=user_2_Id, .pubKey=user_2_PubKey},
            endpoint::core::UserWithPubKey{.userId=user_3_Id, .pubKey=user_3_PubKey}
        };
        DatasetWriter out;
        for (const Chunk chunk : ALL_CHUNKS) {
            buildChunk(chunk, out, session, users, context_1_Id, context_2_Id);
        }

        // Write data
        Poco::JSON::Object::Ptr data_login = new Poco::JSON::Object();
        data_login->set("user_1_privKey", user_1_PrivKey);
        data_login->set("user_1_pubKey", user_1_PubKey);
        data_login->set("user_1_id", user_1_Id);
        data_login->set("user_2_privKey", user_2_PrivKey);
        data_login->set("user_2_pubKey", user_2_PubKey);
        data_login->set("user_2_id", user_2_Id);
        data_login->set("user_3_privKey", user_3_PrivKey);
        data_login->set("user_3_pubKey", user_3_PubKey);
        data_login->set("user_3_id", user_3_Id);
        data_login->set("solutionId", solution);
        data_login->set("instanceUrl", platformUrl);
        out.json->set("Login", data_login);
        Poco::JSON::Object::Ptr data_context_1 = new Poco::JSON::Object();
        data_context_1->set("contextId", context_1_Id);
        out.json->set("Context_1", data_context_1);
        Poco::JSON::Object::Ptr data_context_2 = new Poco::JSON::Object();
        data_context_2->set("contextId", context_2_Id);
        out.json->set("Context_2", data_context_2);

        LOG_INFO("Writing data to ini and json files")
        saveDataset(out, iniFilePath, iniFileJSONPath);

    } catch (const endpoint::core::Exception& e) {
        cerr << e.getFull() << endl;
        return -1;
    } catch (const exception& e) {
        cerr << e.what() << endl;
        return -1;
    } catch (...) {
        cerr << "Error" << endl;
        return -1;
    }
}