#include "peb/server.hpp"
#include "peb/connection_reader.hpp"
#include "peb/logger.hpp"
#include "peb/plain_socket_stream.hpp"
#include "peb/socket_stream.hpp"
#include "peb/tls_socket_stream.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <poll.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace
{

  // HTTP/1.1 defaults to persistent (keep-alive) connections unless the
  // client explicitly asks to close. HTTP/1.0 is the opposite: closed by
  // default unless the client explicitly asks to keep it alive.
  bool should_keep_alive(const HttpRequest& req)
  {
    std::string connection_header = req.get_header("Connection");
    if (strcasecmp(connection_header.c_str(), "close") == 0)
      return false;
    if (strcasecmp(connection_header.c_str(), "keep-alive") == 0)
      return true;
    return req.version == "HTTP/1.1";
  }

} // namespace

Server::Server(
  int port, Router& router, std::size_t num_threads, TlsContext* tls_context)
    : port_(port), router_(router),
      pool_(std::make_unique<ThreadPool>(
        num_threads, (num_threads == 0 ? 1 : num_threads) * 64)),
      tls_context_(tls_context)
{
}

Server::~Server() { stop(); }

void Server::run()
{
  server_fd_ = socket(AF_INET, SOCK_STREAM, 0);
  if (server_fd_ < 0)
  {
    Logger::error("server", "Failed to create socket");
    return;
  }

  int reuse_opt = 1;
  setsockopt(
    server_fd_, SOL_SOCKET, SO_REUSEADDR, &reuse_opt, sizeof(reuse_opt));

  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = INADDR_ANY;
  address.sin_port = htons(port_);

  if (bind(server_fd_, (sockaddr*)&address, sizeof(address)) < 0)
  {
    Logger::error("server",
      "Bind failed on port " + std::to_string(port_) + ": " + strerror(errno));
    return;
  }

  if (listen(server_fd_, 128) < 0)
  {
    Logger::error("server", "Listen failed: " + std::string(strerror(errno)));
    return;
  }

  running_ = true;
  const char* scheme = tls_context_ ? "https" : "http";
  Logger::info("server",
    std::string("Listening on ") + scheme +
      "://0.0.0.0:" + std::to_string(port_));

  accept_loop();
}

void Server::stop()
{
  if (server_fd_ != -1)
  {
    running_ = false;
    close(server_fd_);
    server_fd_ = -1;
  }
}

void Server::accept_loop()
{
  while (running_)
  {
    // Closing server_fd_ from another thread (which stop() does) does
    // NOT reliably unblock a thread already inside accept() on Linux --
    // the blocked syscall holds its own kernel-side reference to the
    // socket independent of our fd table entry. So instead of
    // depending on that race, poll() with a short timeout and
    // re-check running_ periodically ourselves; this is what actually
    // makes graceful shutdown's http_thread.join() return promptly
    // instead of hanging forever.
    pollfd poll_fd{ server_fd_, POLLIN, 0 };
    int poll_result = poll(&poll_fd, 1, 500); // 500ms
    if (poll_result <= 0)
      continue; // timeout, or interrupted -- recheck running_

    sockaddr_in client_addr{};
    socklen_t client_len = sizeof(client_addr);

    int client_fd = accept(server_fd_, (sockaddr*)&client_addr, &client_len);
    if (client_fd < 0)
    {
      if (running_)
        Logger::warn(
          "server", "Accept failed: " + std::string(strerror(errno)));
      continue;
    }

    // TLS handshakes are latency/CPU work, so they happen inside the
    // worker thread, not here -- a slow handshake must never block new
    // connections from being accepted.
    // Bound queued sockets as well as running workers. When both are full,
    // close the accepted fd immediately; this keeps overload from turning
    // into unbounded descriptors, memory, and wait time.
    active_connections_++;
    ServerMetrics::instance().connection_opened();
    if (!pool_->enqueue([this, client_fd] { handle_client(client_fd); }))
    {
      active_connections_--;
      ServerMetrics::instance().connection_closed();
      ServerMetrics::instance().connection_rejected();
      close(client_fd);
    }
  }
}

void Server::handle_client(int client_fd)
{
  // Idle timeout: with keep-alive, a connection can sit open waiting for
  // the client's next request. Without a timeout, a client that never
  // sends anything (or disappears without closing cleanly) would tie up
  // a worker thread forever. 15s is a reasonable default idle window.
  timeval idle_timeout{ 15, 0 };
  setsockopt(
    client_fd, SOL_SOCKET, SO_RCVTIMEO, &idle_timeout, sizeof(idle_timeout));
  setsockopt(
    client_fd, SOL_SOCKET, SO_SNDTIMEO, &idle_timeout, sizeof(idle_timeout));

  std::unique_ptr<SocketStream> stream;
  if (tls_context_ && tls_context_->is_valid())
  {
    stream =
      std::make_unique<TlsSocketStream>(client_fd, tls_context_->raw_ctx());
  }
  else
  {
    stream = std::make_unique<PlainSocketStream>(client_fd);
  }

  if (!stream->handshake())
  {
    active_connections_--;
    ServerMetrics::instance().connection_closed();
    return; // handshake failures are routine (scanners, mismatches) -- not
            // logged as errors
  }

  ConnectionReader reader(*stream);

  // Cap requests per connection as a defensive limit against a client
  // trying to hold one connection open forever via endless keep-alive.
  constexpr int max_requests_per_connection = 1000;
  int requests_served = 0;

  while (requests_served < max_requests_per_connection)
  {
    auto parsed_request = HttpRequest::parse(reader);
    if (!parsed_request)
      break; // client closed, idle timeout, or malformed request

    HttpRequest& req = *parsed_request;
    req.client_cert_subject = stream->client_cert_subject();

    bool keep_alive = should_keep_alive(req);

    Logger::info("server",
      std::string("[") + stream->security_info() + "] " + req.method + " " +
        req.path + (keep_alive ? " (keep-alive)" : " (close)"));

    HttpResponse res = router_.route(req);
    res.headers["Connection"] = keep_alive ? "keep-alive" : "close";

    if (!send_response(*stream, res))
      break; // write failed -- client gone

    requests_served++;
    if (!keep_alive)
      break;
  }
  active_connections_--;
  ServerMetrics::instance().connection_closed();
}

bool Server::send_response(SocketStream& stream, HttpResponse& res)
{
  BufferReservation body_reservation;
  if (!res.body_reservation && !res.use_chunked_encoding && !res.body.empty() &&
      !body_reservation.grow(res.body.size())) {
    res = HttpResponse{};
    res.set_status(503, "Service Unavailable");
  }
  if (!res.use_chunked_encoding)
  {
    std::string response_str = res.to_string();
    BufferReservation wire_reservation;
    if (!wire_reservation.grow(response_str.size())) {
      body_reservation = BufferReservation{};
      res = HttpResponse{};
      res.set_status(503, "Service Unavailable");
      response_str = res.to_string();
      if (!wire_reservation.grow(response_str.size())) return false;
    }
    return stream.write(response_str.c_str(), response_str.size());
  }

  // Chunked mode: send headers first, then stream body chunks each
  // wrapped as "<hex length>\r\n<data>\r\n", ending with the standard
  // zero-length terminator chunk "0\r\n\r\n".
  std::string header_str = res.headers_only_to_string();
  BufferReservation header_reservation;
  if (!header_reservation.grow(header_str.size())) return false;
  if (!stream.write(header_str.c_str(), header_str.size()))
    return false;

  while (auto chunk = res.next_chunk())
  {
    BufferReservation chunk_reservation;
    if (!chunk_reservation.grow(chunk->size())) return false;
    std::ostringstream chunk_frame;
    chunk_frame << std::hex << chunk->size() << "\r\n" << *chunk << "\r\n";
    std::string frame_str = chunk_frame.str();
    BufferReservation frame_reservation;
    if (!frame_reservation.grow(frame_str.size())) return false;
    if (!stream.write(frame_str.c_str(), frame_str.size()))
      return false;
  }

  static const std::string terminator = "0\r\n\r\n";
  return stream.write(terminator.c_str(), terminator.size());
}
