#ifndef _PRIVMXLIB_TEST_MAIN_HPP_
#define _PRIVMXLIB_TEST_MAIN_HPP_

#include <gtest/gtest.h>
#include <string>

std::string BRIDGE_URL;
std::string INI_FILE_PATH;
// Set by the runner, whose tests share a long-lived bridge: openDataset() then builds the dataset in Contexts of
// the test's own (OwnDataset.hpp), so tests neither see nor disturb each other's data.
bool OWN_CONTEXT = false;


int main(int argc, char** argv) {
    testing::InitGoogleTest(&argc, argv);

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "--bridge_url" || arg == "-b") && i + 1 < argc) {
            BRIDGE_URL = argv[++i];
        } else if ((arg == "--ini_file_path" || arg == "-i") && i + 1 < argc) {
            INI_FILE_PATH = argv[++i];
        } else if (arg == "--own_context") {
            OWN_CONTEXT = true;
        }
    }

    return RUN_ALL_TESTS();
}

#endif // _PRIVMXLIB_TEST_MAIN_HPP_
