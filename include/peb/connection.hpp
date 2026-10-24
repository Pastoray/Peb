#pragma once
#include "buffer_budget.hpp"
#include "async_file_reader.hpp"
#include "http2_connection.hpp"
#include "http_parser.hpp"
#include "http_response.hpp"
#include "router.hpp"
#include "websocket.hpp"
#include "websocket_connection.hpp"
#include <chrono>
#include <functional>
#include <memory>
#include <openssl/ssl.h>
#include <optional>
#include <string>

using Clock = std::chrono::steady_clock;

// Represents one client connection under the epoll reactor model. Unlike
// the thread-pool model where one thread blocks on this one connection,
// here a single reactor thread juggles many Connection objects at once --
// so nothing in here is allowed to block. Every I/O attempt either
// completes immediately, or tells the caller "not ready yet, wait for the
// next epoll event", and every method returns quickly.
class Connection
{
public:
  // ssl == nullptr means a plain (non-TLS) connection.
  // async_file_reader == nullptr disables async static-file serving for
  // this connection (falls back to Router's synchronous read_file()).
  Connection(int fd, SSL* ssl, const Router* router,
    AsyncFileReader* async_file_reader = nullptr);
  ~Connection();

  Connection(const Connection&) = delete;
  Connection& operator=(const Connection&) = delete;

  int fd() const { return fd_; }

  // Called by the reactor when epoll reports this fd is readable.
  // Returns false if the connection should be torn down.
  bool on_readable();

  // Called by the reactor when epoll reports this fd is writable.
  // Returns false if the connection should be torn down.
  bool on_writable();

  // Called by the reactor when this connection's scheduled deadline
  // (used for paced chunked-response streaming, HTTP/2 stream pacing,
  // or a WebSocket handler's schedule_repeating()) has passed.
  // Returns false if the connection should be torn down.
  bool on_timer();

  bool should_close() const { return closing_; }

  // What epoll events the reactor should currently be watching this fd for.
  bool wants_read_event() const { return want_read_event_; }
  bool wants_write_event() const
  {
    return want_write_event_ || !write_buffer_.empty();
  }

  std::optional<Clock::time_point> next_deadline() const
  {
    std::optional<Clock::time_point> deadline = idle_deadline_;
    if (!handshake_done_)
      deadline = earlier(deadline, accepted_at_ + std::chrono::seconds(10));
    deadline = earlier(deadline, request_deadline_);
    if (is_http2_)
      return earlier(deadline, http2_->next_deadline());
    if (is_websocket_)
      return earlier(deadline, ws_next_deadline_);
    return earlier(deadline, next_deadline_);
  }

  // --- Called by WebSocketConnection on behalf of a user handler ---
  void send_websocket_frame(
    websocket::Opcode opcode, const std::string& payload);
  void request_close_after_write();
  void schedule_websocket_timer(
    std::chrono::milliseconds interval, std::function<void()> callback);

private:
  static std::optional<Clock::time_point> earlier(
    std::optional<Clock::time_point> a,
    std::optional<Clock::time_point> b)
  {
    if (!a) return b;
    if (!b) return a;
    return *a < *b ? a : b;
  }
  enum class IoStatus
  {
    ok,
    would_block_read,
    would_block_write,
    closed,
    error
  };
  struct IoOutcome
  {
    IoStatus status;
    int bytes = 0;
  };

  IoOutcome raw_read(char* buf, std::size_t len);
  IoOutcome raw_write(const char* buf, std::size_t len);

  // Drives the TLS handshake (or, for plain connections, is a no-op that
  // immediately succeeds). Returns false only on a fatal failure.
  bool do_handshake();

  // After a successful TLS handshake, checks what ALPN picked and, if
  // it was "h2", switches this connection into HTTP/2 mode for the rest
  // of its lifetime -- everything from here on is binary frames instead
  // of an HTTP/1.1 request line.
  void check_alpn_and_maybe_switch_to_http2();

  void send_bytes(const std::string& data);
  bool flush_write_buffer();

  void process_available_requests();
  void produce_next_chunk();

  // Submits req's static-file GET to the io_uring async reader instead
  // of calling Router::route() synchronously. Returns false if it
  // couldn't be submitted (caller should fall back to the normal
  // synchronous path).
  bool try_serve_static_file_async(const HttpRequest& req, bool keep_alive);
  void handle_async_file_result(std::optional<std::string> contents,
    const std::string& full_path, bool keep_alive);

  // Sends the 101 Switching Protocols response and switches this
  // connection into WebSocket mode for the rest of its lifetime.
  void upgrade_to_websocket(
    const WebSocketHandlers& handlers, const std::string& client_key);
  void process_websocket_messages();

  int fd_;
  SSL* ssl_ = nullptr;
  bool handshake_done_ = false;
  bool closing_ = false;
  bool close_after_write_ = false;

  HttpRequestParser parser_;
  const Router* router_;

  AsyncFileReader* async_file_reader_;
  bool async_request_pending_ = false;
  // Points back to this Connection, shared with any in-flight io_uring
  // callback. The destructor nulls out the pointee (NOT the shared_ptr
  // itself) so a completion arriving after this Connection is already
  // destroyed can detect that safely instead of touching freed memory.
  std::shared_ptr<Connection*> self_cell_;

  bool is_http2_ = false;
  std::unique_ptr<Http2Connection> http2_;

  bool is_websocket_ = false;
  websocket::FrameParser ws_parser_;
  std::unique_ptr<WebSocketConnection> ws_conn_;
  const WebSocketHandlers* ws_handlers_ = nullptr;
  std::function<void()> ws_timer_callback_;
  std::optional<Clock::time_point> ws_next_deadline_;
  Clock::time_point accepted_at_ = Clock::now();
  Clock::time_point last_io_at_ = accepted_at_;
  std::optional<Clock::time_point> idle_deadline_ =
    accepted_at_ + std::chrono::seconds(60);
  std::optional<Clock::time_point> request_deadline_;

  std::string write_buffer_;
  BufferReservation write_buffer_reservation_;
  bool want_read_event_ = true;
  bool want_write_event_ = false;

  // Paced chunked-response streaming state (e.g. /api/stream): rather
  // than sleeping the thread between chunks -- which would freeze every
  // other connection this reactor thread owns -- we generate one chunk,
  // schedule a wakeup, and let the reactor's timer mechanism call us
  // back for the next one.
  std::function<std::optional<std::string>()> pending_chunk_generator_;
  bool chunk_stream_active_ = false;
  std::optional<Clock::time_point> next_deadline_;

  std::string client_cert_subject_;
};
