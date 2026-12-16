#include <iostream>
#include <privmx/endpoint/core/Connection.hpp>
#include <privmx/endpoint/lock/LockApi.hpp>
#include <string>

using namespace privmx::endpoint;
int main() {
    // the values below should be replaced by the ones corresponding to your Brigde Server instance.
    auto platformUrl{"<YOUR_BRIDGE_URL_HERE>"};
    auto solutionId{"<YOUR_SOLUTION_ID_HERE>"};

    auto userPrivKey{"<YOUR_USER_PRIV_KEY_HERE>"};

    // initialize Endpoint connection and Locks API
    auto connection{core::Connection::connect(userPrivKey, solutionId, platformUrl)};
    auto lockApi{lock::LockApi::create(connection)};

    // any string identifies the resource; every holder of a lock on it has to use the same one
    std::string resourceId{"some-shared-resource"};

    // identifies this caller among the holders of the lock, so it has to be unique per client instance
    std::string uuid{"<THIS_CLIENT_UUID_HERE>"};

    // take a reader lock - other callers can hold a SHARED lock at the same time
    auto shared{lockApi.lock(resourceId, uuid, lock::LockLevel::SHARED)};
    std::cout << "SHARED acquired: " << shared.success << " / current level: " << shared.currentLevel << std::endl;

    // escalate to a writer lock - it succeeds only when no one else holds the resource
    auto exclusive{lockApi.lock(resourceId, uuid, lock::LockLevel::EXCLUSIVE)};
    std::cout << "EXCLUSIVE acquired: " << exclusive.success << " / current level: " << exclusive.currentLevel
              << std::endl;

    // check whether anybody (this caller included) signalled an intent to write
    std::cout << "reserved lock present: " << lockApi.checkReservedLock(resourceId, uuid) << std::endl;

    // step back down to a reader lock, then release the resource completely
    lockApi.unlock(resourceId, uuid, lock::LockLevel::SHARED);
    auto released{lockApi.unlock(resourceId, uuid, lock::LockLevel::NONE)};
    std::cout << "released: " << released.success << " / current level: " << released.currentLevel << std::endl;
    return 0;
}
