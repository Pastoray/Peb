#pragma once
#include "router.hpp"
#include "thread_pool.hpp"
#include "tls_context.hpp"
#include <atomic>
#include <chrono>
#include <memory>
#include <string>

// The original thread-per-connection server model: one worker thread
// (from a fixed-size pool) handles one connection start-to-finish using
// ordinary blocking reads/writes. Simple to reason about; doesn't scale
// past a few thousand concurrent connections due to per-thread memory
// and context-switch overhead. Compare against ReactorServer (reactor.hpp)
// for the non-blocking epoll-based alternative.
class Server
{
public:
  Server(int port, Router& router, std::size_t num_threads,
    TlsContext* tls_context = nullptr);
  ~Server();

  void run(); // blocks forever, accepting connections
  void stop();

  std::size_t active_connections() const { return active_connections_.load(); }

  bool wait_for_drain(const std::chrono::duration<long int> timeout_ms)
  {
    auto start = std::chrono::steady_clock::now();
    while (active_connections_.load() > 0)
    {
      auto now = std::chrono::steady_clock::now();
      auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(now - start)
          .count();
      if (elapsed >= timeout_ms.count())
      {
        return false; // Timed out before reaching 0 connections
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return true;
  }

private:
  void accept_loop();
  void handle_client(int client_fd);
  bool send_response(class SocketStream& stream, class HttpResponse& res);

  int port_;
  int server_fd_ = -1;
  Router& router_;
  std::unique_ptr<ThreadPool> pool_;
  TlsContext* tls_context_; // not owned -- caller keeps it alive
  bool running_ = false;
  std::atomic<std::size_t> active_connections_{ 0 };
};
