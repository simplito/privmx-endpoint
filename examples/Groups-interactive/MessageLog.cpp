#include "MessageLog.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <fstream>
#include <stdexcept>

MessageLog::MessageLog(const std::string& path) : _path(path) {}

void MessageLog::append(const std::string& line) {
    // O_APPEND makes the seek and the write one step, so a concurrent append cannot land in the middle of
    // this one; std::ofstream is not used here because it may split the line across several write() calls
    int fd = ::open(_path.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) {
        throw std::runtime_error("cannot open the message log for writing: " + _path);
    }
    const std::string record = line + "\n";
    const ssize_t written = ::write(fd, record.data(), record.size());
    ::close(fd);
    if (written != static_cast<ssize_t>(record.size())) {
        throw std::runtime_error("short write to the message log: " + _path);
    }
}

std::vector<std::string> MessageLog::readAll() const {
    std::vector<std::string> lines;
    std::ifstream fin(_path);
    std::string line;
    while (std::getline(fin, line)) {
        if (!line.empty()) {
            lines.push_back(line);
        }
    }
    return lines;
}
