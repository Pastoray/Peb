#pragma once
#include "backend_pool.hpp"
#include "http_request.hpp"
#include "http_response.hpp"
#include "thread_pool.hpp"
#include "tls_context.hpp"
#include <chrono>
#include <memory>
#include <string>

// A reverse proxy: accepts client connections exactly like the thread-pool
// Server does (blocking I/O, one worker thread per connection, reusing the
// same building blocks), but instead of routing requests to local handlers
// via a Router, it forwards each request to a backend chosen from a
// BackendPool, waits for that backend's response, and relays it back.
//
// The client-facing side supports keep-alive (many requests over one
// client connection); the backend-facing side opens a fresh connection
// per request. Pooling/reusing backend connections would reduce TCP
// handshake overhead under load -- noted here as a deliberate scope
// simplification rather than something this implementation gets wrong.
class ProxyServer
{
public:
  ProxyServer(int port, BackendPool& backend_pool, std::size_t num_threads,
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
  HttpResponse proxy_request(
    const HttpRequest& req, const std::string& client_ip, bool client_is_tls);
  bool send_response(class SocketStream& stream, HttpResponse& res);

  int port_;
  int server_fd_ = -1;
  BackendPool& backend_pool_;
  std::unique_ptr<ThreadPool> pool_;
  TlsContext* client_tls_context_; // TLS on the CLIENT-facing side only (TLS
                                   // termination)
  bool running_ = false;
};
