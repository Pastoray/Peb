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

file(GLOB PEB_TESTS tests/*.cpp)
add_executable(
  peb_tests
  ${PEB_TESTS}
)

target_include_directories(peb_tests PRIVATE include ${LIBURING_INCLUDE_DIR})
target_link_libraries(
  peb_tests PRIVATE
  gtest_main
  OpenSSL::SSL 
  OpenSSL::Crypto
  Threads::Threads
  ${LIBURING_LIBRARY}
)

target_sources(
  peb_tests PRIVATE 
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

include(GoogleTest)
gtest_discover_tests(peb_tests)

add_executable(
  peb 
  src/main.cpp
  src/server.cpp
  src/router.cpp
  src/tls_context.cpp
)
target_include_directories(peb PRIVATE include)
target_link_libraries(peb PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

add_executable(
  peb_epoll
  src/main_epoll.cpp
  src/reactor.cpp
  src/connection.cpp
  src/router.cpp
  src/tls_context.cpp
  src/hpack.cpp
  src/http2_connection.cpp
  src/websocket.cpp
  src/websocket_connection.cpp
  src/async_file_reader.cpp
)
target_include_directories(peb_epoll PRIVATE include ${LIBURING_INCLUDE_DIR})
target_link_libraries(peb_epoll PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads ${LIBURING_LIBRARY})

add_executable(
  peb_proxy
  src/main_proxy.cpp
  src/proxy_server.cpp
  src/backend_pool.cpp
  src/tls_context.cpp
)
target_include_directories(peb_proxy PRIVATE include)
target_link_libraries(peb_proxy PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

add_executable(
  peb_benchmarks
  bench/benchmarks.cpp
  src/hpack.cpp
  src/router.cpp
  src/backend_pool.cpp
)
target_include_directories(peb_benchmarks PRIVATE include)
target_link_libraries(peb_benchmarks PRIVATE benchmark::benchmark OpenSSL::SSL OpenSSL::Crypto Threads::Threads)

