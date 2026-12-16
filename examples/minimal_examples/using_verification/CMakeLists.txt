cmake_minimum_required(VERSION 3.15)
project(using_verification)
set(CMAKE_CXX_STANDARD 17)

find_package(privmxendpoint REQUIRED)

set(SOURCES main.cpp AppServerUserVerifier.hpp FilePinStore.hpp)

add_executable(${PROJECT_NAME} ${SOURCES})
target_link_libraries(${PROJECT_NAME} PUBLIC
		privmxendpoint::privmxendpointcore
		privmxendpoint::privmxendpointgroup
)
