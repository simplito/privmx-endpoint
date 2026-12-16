#ifndef _GROUPS_INTERACTIVE_MESSAGELOG_HPP_
#define _GROUPS_INTERACTIVE_MESSAGELOG_HPP_

#include <string>
#include <vector>

// The example's own storage, and the only place that knows where the messages live: a plain text file with
// one sealed message per line. Nothing here is PrivMX - what the library hands over is an opaque blob, and
// keeping it is the application's business.
// Swapping this class for a database leaves the rest of the example untouched: give the replacement the same
// two operations and main.cpp does not change. The log is append-only, so there is no update and no delete.
class MessageLog {
public:
    explicit MessageLog(const std::string& path);

    // appends the line in one write, so appends from several processes cannot interleave
    void append(const std::string& line);

    std::vector<std::string> readAll() const;

private:
    std::string _path;
};

#endif // _GROUPS_INTERACTIVE_MESSAGELOG_HPP_
