#include "peb/connection.hpp"
#include "peb/file_utils.hpp"
#include <cerrno>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <sstream>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

namespace
{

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

Connection::Connection(
  int fd, SSL* ssl, const Router* router, AsyncFileReader* async_file_reader)
    : fd_(fd), ssl_(ssl), router_(router),
      async_file_reader_(async_file_reader),
      self_cell_(std::make_shared<Connection*>(this))
{
  if (router_)
    parser_.set_streaming_factory([this](const HttpRequest& request) {
      return router_->create_streaming_session(request);
    });
}

Connection::~Connection()
{
  // Any io_uring read submitted on behalf of this connection may still
  // be in flight -- its completion callback holds a copy of self_cell_
  // and checks the pointee before touching `this`, so clearing it here
  // (rather than just letting the Connection object's memory become
  // invalid) is what makes that check meaningful instead of undefined
  // behavior.
  *self_cell_ = nullptr;

  if (ssl_)
  {
    SSL_shutdown(ssl_);
    SSL_free(ssl_);
  }
  if (fd_ != -1)
  {
    close(fd_);
  }
}

Connection::IoOutcome Connection::raw_read(char* buf, std::size_t len)
{
  if (ssl_)
  {
    int n = SSL_read(ssl_, buf, static_cast<int>(len));
    if (n > 0)
    {
      last_io_at_ = Clock::now();
      idle_deadline_ = last_io_at_ + std::chrono::seconds(60);
      if (!is_http2_ && !is_websocket_ && !request_deadline_)
        request_deadline_ = last_io_at_ + std::chrono::seconds(120);
      return { IoStatus::ok, n };
    }
    int err = SSL_get_error(ssl_, n);
    if (err == SSL_ERROR_WANT_READ)
      return { IoStatus::would_block_read, 0 };
    if (err == SSL_ERROR_WANT_WRITE)
      return { IoStatus::would_block_write, 0 };
    if (err == SSL_ERROR_ZERO_RETURN)
      return { IoStatus::closed, 0 };
    return { IoStatus::error, 0 };
  }

  ssize_t n = ::recv(fd_, buf, len, 0);
  if (n > 0)
  {
    last_io_at_ = Clock::now();
    idle_deadline_ = last_io_at_ + std::chrono::seconds(60);
    if (!is_http2_ && !is_websocket_ && !request_deadline_)
      request_deadline_ = last_io_at_ + std::chrono::seconds(120);
    return { IoStatus::ok, static_cast<int>(n) };
  }
  if (n == 0)
    return { IoStatus::closed, 0 };
  if (errno == EAGAIN || errno == EWOULDBLOCK)
    return { IoStatus::would_block_read, 0 };
  return { IoStatus::error, 0 };
}

Connection::IoOutcome Connection::raw_write(const char* buf, std::size_t len)
{
  if (ssl_)
  {
    int n = SSL_write(ssl_, buf, static_cast<int>(len));
    if (n > 0)
    {
      last_io_at_ = Clock::now();
      idle_deadline_ = last_io_at_ + std::chrono::seconds(60);
      return { IoStatus::ok, n };
    }
    int err = SSL_get_error(ssl_, n);
    if (err == SSL_ERROR_WANT_READ)
      return { IoStatus::would_block_read, 0 };
    if (err == SSL_ERROR_WANT_WRITE)
      return { IoStatus::would_block_write, 0 };
    if (err == SSL_ERROR_ZERO_RETURN)
      return { IoStatus::closed, 0 };
    return { IoStatus::error, 0 };
  }

  ssize_t n = ::send(fd_, buf, len, MSG_NOSIGNAL);
  if (n > 0)
  {
    last_io_at_ = Clock::now();
    idle_deadline_ = last_io_at_ + std::chrono::seconds(60);
    return { IoStatus::ok, static_cast<int>(n) };
  }
  if (errno == EAGAIN || errno == EWOULDBLOCK)
    return { IoStatus::would_block_write, 0 };
  return { IoStatus::error, 0 };
}

bool Connection::do_handshake()
{
  if (!ssl_)
  {
    handshake_done_ = true;
    return true;
  }

  int result = SSL_accept(ssl_);
  if (result == 1)
  {
    handshake_done_ = true;
    want_read_event_ = true;
    want_write_event_ = false;

    // If the client presented a certificate (mTLS) and it verified
    // successfully -- SSL_accept() itself already enforced that as
    // part of the handshake above -- capture its identity.
    X509* peer_cert = SSL_get_peer_certificate(ssl_);
    if (peer_cert)
    {
      char subject_buf[256];
      X509_NAME_oneline(
        X509_get_subject_name(peer_cert), subject_buf, sizeof(subject_buf));
      client_cert_subject_ = subject_buf;
      X509_free(peer_cert);
    }
    check_alpn_and_maybe_switch_to_http2();
    return true;
  }

  int err = SSL_get_error(ssl_, result);
  if (err == SSL_ERROR_WANT_READ)
  {
    want_read_event_ = true;
    want_write_event_ = false;
    return true; // handshake still in progress, wait for more data
  }
  if (err == SSL_ERROR_WANT_WRITE)
  {
    want_read_event_ = false;
    want_write_event_ = true;
    return true; // handshake needs to send more, wait until writable
  }
  return false; // fatal handshake failure
}

void Connection::check_alpn_and_maybe_switch_to_http2()
{
  if (!ssl_)
    return; // no ALPN over plaintext; h2 requires TLS in this implementation

  const unsigned char* proto = nullptr;
  unsigned int proto_len = 0;
  SSL_get0_alpn_selected(ssl_, &proto, &proto_len);

  if (proto && proto_len == 2 && proto[0] == 'h' && proto[1] == '2')
  {
    is_http2_ = true;
    request_deadline_.reset();
    http2_ = std::make_unique<Http2Connection>(
      *router_, [this](const std::string& data) { send_bytes(data); });
    http2_->set_client_cert_subject(client_cert_subject_);
  }
}

bool Connection::on_readable()
{
  if (!handshake_done_)
  {
    if (!do_handshake())
    {
      ServerMetrics::instance().error();
      return false;
    }
    if (!handshake_done_)
      return true; // still handshaking
  }

  char buf[16384];
  // Edge-triggered epoll: we must drain the socket until EAGAIN, or we
  // won't get notified again even though more data is sitting there.
  while (true)
  {
    IoOutcome outcome = raw_read(buf, sizeof(buf));

    if (outcome.status == IoStatus::ok)
    {
      if (is_http2_)
      {
        if (!http2_->feed(buf, static_cast<std::size_t>(outcome.bytes)))
        {
          ServerMetrics::instance().error();
          return false; // HTTP/2 connection-level protocol error
        }
      }
      else if (is_websocket_)
      {
        if (!ws_parser_.feed(buf, static_cast<std::size_t>(outcome.bytes)))
        {
          ServerMetrics::instance().error();
          return false; // WebSocket protocol error
        }
        process_websocket_messages();
      }
      else
      {
        if (!parser_.feed(buf, static_cast<std::size_t>(outcome.bytes)))
        {
          ServerMetrics::instance().error();
          return false; // malformed HTTP/1.1 request
        }
        process_available_requests();
      }
      if (closing_)
        return false;
      continue;
    }
    if (outcome.status == IoStatus::would_block_read)
    {
      want_read_event_ = true;
      return true;
    }
    if (outcome.status == IoStatus::would_block_write)
    {
      // Rare, but TLS can want to write during what looks like a
      // read operation (e.g. post-handshake renegotiation).
      want_write_event_ = true;
      return true;
    }
    return false; // closed or error
  }
}

bool Connection::on_writable()
{
  if (!handshake_done_)
  {
    if (!do_handshake())
      return false;
    if (!handshake_done_)
      return true;
  }
  if (!flush_write_buffer())
    return false;
  return true;
}

bool Connection::on_timer()
{
  auto now = Clock::now();
  if ((!handshake_done_ && now >= accepted_at_ + std::chrono::seconds(10)) ||
      (idle_deadline_ && now >= *idle_deadline_) ||
      (request_deadline_ && now >= *request_deadline_))
    return false;
  if (is_http2_)
  {
    http2_->fire_due_timers();
    return !closing_;
  }
  if (is_websocket_)
  {
    if (ws_next_deadline_ && Clock::now() >= *ws_next_deadline_)
    {
      ws_next_deadline_.reset();
      auto callback = std::move(ws_timer_callback_);
      ws_timer_callback_ = nullptr;
      if (callback)
        callback(); // schedule_repeating's callback re-arms itself
    }
    return !closing_;
  }
  if (chunk_stream_active_)
  {
    produce_next_chunk();
  }
  if (!chunk_stream_active_)
  {
    // The stream just finished (or wasn't running) -- flush any
    // requests that arrived and were parsed while we were busy
    // streaming, so they don't sit stuck in the queue.
    process_available_requests();
  }
  return !closing_;
}

bool Connection::flush_write_buffer()
{
  while (!write_buffer_.empty())
  {
    IoOutcome outcome = raw_write(write_buffer_.data(), write_buffer_.size());
    if (outcome.status == IoStatus::ok)
    {
      write_buffer_.erase(0, static_cast<std::size_t>(outcome.bytes));
      continue;
    }
    if (outcome.status == IoStatus::would_block_write)
    {
      want_write_event_ = true;
      return true;
    }
    if (outcome.status == IoStatus::would_block_read)
    {
      want_read_event_ = true;
      return true;
    }
    return false; // error/closed
  }
  want_write_event_ = false;
  if (write_buffer_.empty()) {
    std::string().swap(write_buffer_);
    write_buffer_reservation_.shrink(write_buffer_reservation_.bytes());
  }
  else if (write_buffer_.capacity() > write_buffer_.size() * 2 + 4096)
    write_buffer_.shrink_to_fit();
  // Only honor close_after_write_ once we're not mid-stream: the buffer
  // legitimately drains to empty *between* chunks while waiting for the
  // next timer tick, and that must not be mistaken for "response fully
  // sent, safe to close now."
  if (close_after_write_ && !chunk_stream_active_ && !async_request_pending_)
    closing_ = true;
  return true;
}

void Connection::send_bytes(const std::string& data)
{
  if (!write_buffer_reservation_.grow(data.size())) {
    closing_ = true;
    return;
  }
  write_buffer_ += data;
  flush_write_buffer(); // try immediately; anything left over stays buffered
                        // for EPOLLOUT
}

void Connection::process_available_requests()
{
  // Don't start a new request while a chunked response is still
  // streaming out, or while an async file read is in flight -- either
  // would reorder responses on this connection.
  if (chunk_stream_active_ || async_request_pending_)
    return;

  while (parser_.has_request())
  {
    HttpRequest req = parser_.pop_request();
    if (!parser_.has_partial_request())
      request_deadline_.reset();
    req.client_cert_subject = client_cert_subject_;

    // Check for a WebSocket upgrade request BEFORE normal routing --
    // once upgraded, this connection stops speaking HTTP/1.1 entirely
    // for the rest of its life.
    std::string upgrade_header = req.get_header("Upgrade");
    std::string ws_key = req.get_header("Sec-WebSocket-Key");
    if (strcasecmp(upgrade_header.c_str(), "websocket") == 0 && !ws_key.empty())
    {
      const WebSocketHandlers* handlers =
        router_->find_websocket_handler(req.path);
      if (handlers)
      {
        upgrade_to_websocket(*handlers, ws_key);
        return; // do not process any further HTTP requests on this connection
      }
    }

    bool keep_alive = should_keep_alive(req);

    // GET requests for paths with no registered handler fall through
    // to static file serving -- for those (and only those), try the
    // async io_uring path first so a disk read never blocks this
    // reactor thread. Routes with real handlers (in-memory
    // computation, like /api/health) stay on the synchronous path;
    // there's no blocking I/O there to avoid.
    if (async_file_reader_ && req.method == "GET" &&
        !router_->has_custom_get_handler(req.path))
    {
      if (try_serve_static_file_async(req, keep_alive))
      {
        break; // wait for the async read to resolve before processing more
               // requests
      }
    }

    HttpResponse res = router_->route(req);
    BufferReservation response_body_reservation;
    if (!res.body_reservation && !res.use_chunked_encoding && !res.body.empty() &&
        !response_body_reservation.grow(res.body.size())) {
      res = HttpResponse{};
      res.set_status(503, "Service Unavailable");
    }
    res.headers["Connection"] = keep_alive ? "keep-alive" : "close";

    if (!res.use_chunked_encoding)
    {
      send_bytes(res.to_string());
    }
    else
    {
      send_bytes(res.headers_only_to_string());
      pending_chunk_generator_ = res.next_chunk;
      chunk_stream_active_ = true;
      produce_next_chunk();
    }

    if (!keep_alive)
      close_after_write_ = true;

    if (chunk_stream_active_)
      break; // wait for the stream to finish before continuing
  }

  if (!chunk_stream_active_ && !async_request_pending_ && close_after_write_ &&
      write_buffer_.empty())
  {
    closing_ = true;
  }
}

void Connection::produce_next_chunk()
{
  auto chunk = pending_chunk_generator_();
  if (!chunk)
  {
    send_bytes("0\r\n\r\n");
    chunk_stream_active_ = false;
    pending_chunk_generator_ = nullptr;
    next_deadline_.reset();
    if (close_after_write_ && write_buffer_.empty())
      closing_ = true;
    return;
  }

  BufferReservation chunk_reservation;
  if (!chunk_reservation.grow(chunk->size())) {
    closing_ = true;
    return;
  }

  std::ostringstream frame;
  frame << std::hex << chunk->size() << "\r\n" << *chunk << "\r\n";
  send_bytes(frame.str());

  // Schedule the next chunk 300ms from now. Crucially, this does NOT
  // sleep this thread -- the reactor's epoll_wait() timeout is what
  // actually waits, while this thread keeps servicing every other
  // connection in the meantime.
  next_deadline_ = Clock::now() + std::chrono::milliseconds(300);
}

bool Connection::try_serve_static_file_async(
  const HttpRequest& req, bool keep_alive)
{
  if (!FileUtils::is_path_safe(req.path))
  {
    return false; // fall through to the synchronous path, which will 404 it
  }

  std::string full_path = router_->resolve_static_path(req.path);

  // Captures a copy of self_cell_, NOT `this` directly -- by the time
  // this callback runs (from the reactor's epoll loop, once the
  // io_uring read completes), the client may already have disconnected
  // and this Connection object destroyed. Checking the cell's pointee
  // is what makes that safe instead of undefined behavior.
  auto cell = self_cell_;
  bool submitted = async_file_reader_->submit_read(full_path,
    [cell, full_path, keep_alive](std::optional<std::string> contents)
    {
      Connection* conn = *cell;
      if (!conn)
        return; // connection is already gone; nothing to do
      conn->handle_async_file_result(
        std::move(contents), full_path, keep_alive);
    });

  if (submitted)
  {
    async_request_pending_ = true;
  }
  return submitted;
}

void Connection::handle_async_file_result(std::optional<std::string> contents,
  const std::string& full_path, bool keep_alive)
{
  HttpResponse res;
  if (contents)
  {
    res.set_body(std::move(*contents), FileUtils::get_mime_type(full_path));
  }
  else
  {
    res = HttpResponse::make_404();
  }
  res.headers["Connection"] = keep_alive ? "keep-alive" : "close";
  send_bytes(res.to_string());

  async_request_pending_ = false;
  if (!keep_alive)
    close_after_write_ = true;

  if (close_after_write_ && write_buffer_.empty())
  {
    closing_ = true;
  }
  else
  {
    process_available_requests(); // continue any requests that piled up while
                                  // we waited
  }
}

void Connection::upgrade_to_websocket(
  const WebSocketHandlers& handlers, const std::string& client_key)
{
  std::string accept_key = websocket::compute_accept_key(client_key);

  std::ostringstream response;
  response << "HTTP/1.1 101 Switching Protocols\r\n"
           << "Upgrade: websocket\r\n"
           << "Connection: Upgrade\r\n"
           << "Sec-WebSocket-Accept: " << accept_key << "\r\n"
           << "\r\n";
  send_bytes(response.str());

  is_websocket_ = true;
  request_deadline_.reset();
  ws_handlers_ = &handlers;
  ws_conn_ = std::make_unique<WebSocketConnection>(*this);

  if (ws_handlers_->on_open)
    ws_handlers_->on_open(*ws_conn_);
}

void Connection::process_websocket_messages()
{
  while (ws_parser_.has_ping())
  {
    std::string payload = ws_parser_.pop_ping();
    send_websocket_frame(websocket::Opcode::pong, payload);
  }

  while (ws_parser_.has_message())
  {
    auto msg = ws_parser_.pop_message();
    if (ws_handlers_ && ws_handlers_->on_message)
    {
      ws_handlers_->on_message(
        *ws_conn_, msg.data, msg.opcode == websocket::Opcode::binary);
    }
  }

  if (ws_parser_.close_received())
  {
    send_websocket_frame(websocket::Opcode::close, "");
    if (ws_handlers_ && ws_handlers_->on_close)
      ws_handlers_->on_close(*ws_conn_);
    closing_ = true;
  }
}

void Connection::send_websocket_frame(
  websocket::Opcode opcode, const std::string& payload)
{
  send_bytes(websocket::build_frame(opcode, payload));
}

void Connection::request_close_after_write()
{
  close_after_write_ = true;
  if (write_buffer_.empty())
    closing_ = true;
}

void Connection::schedule_websocket_timer(
  std::chrono::milliseconds interval, std::function<void()> callback)
{
  ws_timer_callback_ = std::move(callback);
  ws_next_deadline_ = Clock::now() + interval;
}
