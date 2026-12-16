#ifndef _USING_VERIFICATION_FILEPINSTORE_HPP_
#define _USING_VERIFICATION_FILEPINSTORE_HPP_

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <cctype>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <string>

#include <privmx/endpoint/core/PinStoreInterface.hpp>

// One file per slot under a directory of the application's own: the state that lets a Group this device has already
// verified never be read on trust again, across restarts. Without a store every new GroupApi is a first contact.
// save() is the compare-and-swap the interface asks for. It takes an flock on a lock file of the slot's own, compares
// what is stored against `expected`, writes a temporary file and renames it over the slot, so two processes writing
// one slot cannot lose each other's write. The lock is held for the whole compare-and-write and never across a call
// back into the endpoint.
// The directory has to be local to the device and must not be writable by the Bridge: a Bridge that can delete a slot
// takes this device back to first contact, and one that can restore an older slot takes it back to an older state.
// POSIX only, and a network share breaks both the lock and the rename.
class FilePinStore : public privmx::endpoint::core::PinStoreInterface {
public:
    explicit FilePinStore(const std::string& directory)
        : _slots(directory + "/slots"), _locks(directory + "/locks") {
        std::filesystem::create_directories(_slots);
        std::filesystem::create_directories(_locks);
    }

    privmx::endpoint::core::Buffer load(const std::string& key) override {
        std::lock_guard<std::mutex> guard(_mutex);
        return privmx::endpoint::core::Buffer::from(readSlot(slotPath(key)));
    }

    bool save(
        const std::string& key,
        const privmx::endpoint::core::Buffer& blob,
        const privmx::endpoint::core::Buffer& expected
    ) override {
        std::lock_guard<std::mutex> guard(_mutex);
        const std::string path{slotPath(key)};
        SlotLock lock(lockPath(key));
        if (readSlot(path) != expected.stdString()) {
            return false;
        }
        const std::string temporary{path + ".new"};
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        out.write(blob.data(), static_cast<std::streamsize>(blob.size()));
        out.close();
        if (!out) {
            std::filesystem::remove(temporary);
            return false;
        }
        std::filesystem::rename(temporary, path);
        return true;
    }

    bool isEmpty() const { return std::filesystem::is_empty(_slots); }

private:
    // Holds the lock for as long as it lives, and gives it up however the save is left, a thrown exception included.
    class SlotLock {
    public:
        explicit SlotLock(const std::string& path) : _descriptor(::open(path.c_str(), O_RDWR | O_CREAT, 0600)) {
            if (_descriptor >= 0) {
                ::flock(_descriptor, LOCK_EX);
            }
        }

        ~SlotLock() {
            if (_descriptor >= 0) {
                ::flock(_descriptor, LOCK_UN);
                ::close(_descriptor);
            }
        }

        SlotLock(const SlotLock&) = delete;
        SlotLock& operator=(const SlotLock&) = delete;

    private:
        int _descriptor;
    };

    std::string slotPath(const std::string& key) const { return _slots + "/" + nameOf(key); }

    std::string lockPath(const std::string& key) const { return _locks + "/" + nameOf(key); }

    // A slot key carries '/' and is not a file name. Percent-encoding makes it one and stays reversible, so two keys
    // can never land on one file; nothing but a letter or a digit survives, which keeps ".new" below unambiguous.
    std::string nameOf(const std::string& key) const {
        static const char* hex = "0123456789ABCDEF";
        std::string name;
        for (unsigned char character : key) {
            if (std::isalnum(character) != 0) {
                name += static_cast<char>(character);
            } else {
                name += '%';
                name += hex[character >> 4];
                name += hex[character & 0x0F];
            }
        }
        return name;
    }

    std::string readSlot(const std::string& path) const {
        std::ifstream in(path, std::ios::binary);
        if (!in) {
            return {};
        }
        return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }

    std::string _slots;
    std::string _locks;
    std::mutex _mutex;
};

#endif // _USING_VERIFICATION_FILEPINSTORE_HPP_
