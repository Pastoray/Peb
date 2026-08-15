cmake_minimum_required(VERSION 3.20)
project(Peb LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT UNIX AND NOT APPLE)
  message(FATAL_ERROR "Peb requires a Unix-like environment (Linux or macOS) to compile due to epoll, io_uring, and standard path structures.")
endif()

enable_testing()

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

find_path(LIBURING_INCLUDE_DIR liburing.h REQUIRED)
find_library(LIBURING_LIBRARY uring REQUIRED)

include(FetchContent)
FetchContent_Declare(
  gtest
  URL https://github.com/google/googletest/releases/download/v1.17.0/googletest-1.17.0.tar.gz
)

FetchContent_Declare(
  gbench
  URL https://github.com/google/benchmark/archive/refs/tags/v1.9.5.tar.gz
)

set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(gtest gbench)

add_library(
  peb_core STATIC
  src/async_file_reader.cpp
  src/backend_pool.cpp
  src/connection.cpp
  src/hpack.cpp
  src/http2_connection.cpp
  src/proxy_server.cpp
  src/reactor.cpp
  src/router.cpp
  src/server.cpp
  src/tls_context.cpp
  src/websocket.cpp
  src/websocket_connection.cpp
)

target_include_directories(peb_core PUBLIC include ${LIBURING_INCLUDE_DIR})
target_link_libraries(peb_core PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads ${LIBURING_LIBRARY})

add_executable(peb src/main.cpp)
target_link_libraries(peb PRIVATE peb_core)

add_executable(peb_epoll src/main_epoll.cpp)
target_link_libraries(peb_epoll PRIVATE peb_core)

add_executable(peb_proxy src/main_proxy.cpp)
target_link_libraries(peb_proxy PRIVATE peb_core)

add_subdirectory(tests)
add_subdirectory(bench)
