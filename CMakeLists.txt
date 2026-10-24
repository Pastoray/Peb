cmake_minimum_required(VERSION 3.20)
project(Peb LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT UNIX AND NOT APPLE)
  message(FATAL_ERROR "Peb requires a Unix-like environment (Linux or macOS) to compile due to epoll, io_uring, and standard path structures.")
endif()

include(cmake/CPM.cmake)
set(PICOQUIC_FETCH_PTLS ON CACHE BOOL "Force picoquic to fetch picotls" FORCE)

CPMAddPackage(
  NAME picoquic
  GITHUB_REPOSITORY private-octopus/picoquic
  GIT_TAG v2026.09.24.61fcd56
  GIT_SHALLOW TRUE
)

enable_testing()

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

find_path(LIBURING_INCLUDE_DIR liburing.h REQUIRED)
find_library(LIBURING_LIBRARY uring REQUIRED)

set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
CPMAddPackage("gh:google/googletest@1.17.0")
CPMAddPackage("gh:google/benchmark@1.9.5")

add_library(
  peb_core STATIC
  src/async_file_reader.cpp
  src/backend_pool.cpp
  src/buffer_budget.cpp
  src/connection.cpp
  src/hpack.cpp
  src/http2_connection.cpp
  src/http3_connection.cpp
  src/metrics.cpp
  src/picoquic_http3_transport.cpp
  src/qpack.cpp
  src/proxy_server.cpp
  src/proxy_router.cpp
  src/reactor.cpp
  src/quic_reactor.cpp
  src/router.cpp
  src/server.cpp
  src/tls_context.cpp
  src/websocket.cpp
  src/websocket_connection.cpp
)

target_include_directories(
  peb_core PUBLIC
  include
  ${LIBURING_INCLUDE_DIR}
  ${picoquic_SOURCE_DIR}/picoquic
)

target_link_libraries(
  peb_core PUBLIC
  OpenSSL::SSL
  OpenSSL::Crypto
  Threads::Threads
  ${LIBURING_LIBRARY}
  picoquic-core
  picoquic-log
)

add_executable(peb src/main.cpp)
target_link_libraries(peb PRIVATE peb_core)

add_executable(peb_epoll src/main_epoll.cpp)
target_link_libraries(peb_epoll PRIVATE peb_core)

add_executable(peb_proxy src/main_proxy.cpp)
target_link_libraries(peb_proxy PRIVATE peb_core)

add_subdirectory(tests)
add_subdirectory(bench)
