#pragma once
#include "backend_pool.hpp"
#include "http_request.hpp"
#include "http_response.hpp"
#include "thread_pool.hpp"
#include "tls_context.hpp"
#include <chrono>
#include <memory>
#include <string>

struct ProxyConfig
{
  std::size_t worker_count = 16;
  std::size_t max_queued_connections = 32;
  std::size_t max_idle_backend_connections = 8;
  std::chrono::seconds client_io_timeout{ 5 };
  std::chrono::seconds backend_io_timeout{ 5 };
  std::chrono::seconds backend_connect_timeout{ 5 };
  std::chrono::seconds request_deadline{ 120 };
  bool log_requests = true;
};

// A reverse proxy: accepts client connections exactly like the thread-pool
// Server does (blocking I/O, one worker thread per connection, reusing the
// same building blocks), but instead of routing requests to local handlers
// via a Router, it forwards each request to a backend chosen from a
// BackendPool, waits for that backend's response, and relays it back.
//
// The client-facing side supports keep-alive (many requests over one
// client connection); the backend-facing side checks out one persistent
// connection per request from each backend's bounded idle connection pool.
class ProxyServer
{
public:
  ProxyServer(int port, BackendPool& backend_pool, std::size_t num_threads,
    TlsContext* client_tls_context = nullptr, bool log_requests = true);
  ProxyServer(int port, BackendPool& backend_pool, ProxyConfig config,
    TlsContext* client_tls_context = nullptr);
  ~ProxyServer();

  void run();
  void stop();

  int active_connections() const { return pool_->active_count(); }
  bool wait_for_drain(std::chrono::milliseconds timeout)
  {
    return pool_->wait_for_drain(timeout);
  }

private:
  void accept_loop();
  void handle_client(int client_fd);
  bool proxy_exchange(ConnectionReader& client_reader,
    class SocketStream& client_stream, const HttpRequest& request,
    const std::string& client_ip, bool client_is_tls, bool& keep_alive,
    int& status_code, std::chrono::steady_clock::time_point deadline);
  bool send_response(class SocketStream& stream, HttpResponse& res);

  int port_;
  int server_fd_ = -1;
  BackendPool& backend_pool_;
  ProxyConfig config_;
  std::unique_ptr<ThreadPool> pool_;
  TlsContext* client_tls_context_; // TLS on the CLIENT-facing side only (TLS
                                   // termination)
  bool running_ = false;
};
