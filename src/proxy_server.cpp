#include "peb/proxy_server.hpp"
#include "peb/connection_reader.hpp"
#include "peb/logger.hpp"
#include "peb/metrics.hpp"
#include "peb/plain_socket_stream.hpp"
#include "peb/socket_stream.hpp"
#include "peb/tls_socket_stream.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <csignal>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace
{
  using IoDeadline = std::chrono::steady_clock::time_point;

  bool read_request_head(ConnectionReader& reader, HttpRequest& req)
  {
    auto line = reader.read_line();
    if (!line)
      return false;
    std::istringstream request_line(*line);
    if (!(request_line >> req.method >> req.path >> req.version))
      return false;
    std::size_t header_bytes = line->size() + 2;
    while (true)
    {
      auto header = reader.read_line();
      if (!header ||
          header->size() + 2 >
            64 * 1024 - std::min<std::size_t>(header_bytes, 64 * 1024))
        return false;
      header_bytes += header->size() + 2;
      if (header->empty())
        return true;
      auto colon = header->find(':');
      if (colon == std::string::npos)
        return false;
      std::string key = header->substr(0, colon);
      std::string value = header->substr(colon + 1);
      auto start = value.find_first_not_of(" \t");
      if (start != std::string::npos)
        value.erase(0, start);
      req.headers[key] = std::move(value);
    }
  }

  bool write_all(
    SocketStream& stream, std::string_view bytes, IoDeadline deadline)
  {
    return std::chrono::steady_clock::now() < deadline &&
           (bytes.empty() || stream.write(bytes.data(), bytes.size()));
  }

  bool is_hop_by_hop_header(const std::string& name)
  {
    static const char* names[] = { "Connection",
      "Keep-Alive",
      "Proxy-Connection",
      "Proxy-Authenticate",
      "Proxy-Authorization",
      "TE",
      "Trailer",
      "Transfer-Encoding",
      "Upgrade" };
    for (const char* hop_name : names)
      if (strcasecmp(name.c_str(), hop_name) == 0)
        return true;
    return false;
  }

  bool named_by_connection_header(
    const std::map<std::string, std::string>& headers, const std::string& name)
  {
    for (const auto& [key, value] : headers)
    {
      if (strcasecmp(key.c_str(), "Connection") != 0)
        continue;
      std::size_t start = 0;
      while (start < value.size())
      {
        std::size_t end = value.find(',', start);
        if (end == std::string::npos)
          end = value.size();
        std::size_t left = value.find_first_not_of(" \t", start);
        std::size_t right = value.find_last_not_of(" \t", end ? end - 1 : 0);
        if (left != std::string::npos && left < end && right >= left &&
            right - left + 1 == name.size() &&
            strncasecmp(value.data() + left, name.c_str(), name.size()) == 0)
          return true;
        start = end + 1;
      }
    }
    return false;
  }

  bool forward_chunked_body(ConnectionReader& reader, SocketStream& to,
    std::size_t& total, IoDeadline deadline,
    std::size_t max_body_size = 20 * 1024 * 1024)
  {
    while (true)
    {
      auto size_line = reader.read_line(8192);
      if (!size_line)
        return false;
      std::string size_text = *size_line;
      auto extension = size_text.find(';');
      if (extension != std::string::npos)
        size_text.resize(extension);
      std::size_t chunk_size = 0;
      try
      {
        if (size_text.empty() || size_text[0] == '-' || size_text[0] == '+')
          return false;
        std::size_t parsed = 0;
        chunk_size = std::stoull(size_text, &parsed, 16);
        if (parsed != size_text.size())
          return false;
      }
      catch (...)
      {
        return false;
      }
      if (chunk_size > max_body_size - total)
        return false;
      if (chunk_size == 0)
      {
        if (!write_all(to, "0\r\n", deadline))
          return false;
        while (true)
        {
          auto trailer = reader.read_line();
          if (!trailer)
            return false;
          if (!trailer->empty() && trailer->find(':') == std::string::npos)
            return false;
          if (!write_all(to, *trailer, deadline) ||
              !write_all(to, "\r\n", deadline))
            return false;
          if (trailer->empty())
            return true;
        }
      }
      total += chunk_size;
      std::ostringstream frame_start;
      frame_start << std::hex << chunk_size << "\r\n";
      if (!write_all(to, frame_start.str(), deadline))
        return false;
      if (!reader.stream_exact(chunk_size,
            [&](std::string_view bytes)
            { return write_all(to, bytes, deadline); }))
        return false;
      if (!write_all(to, "\r\n", deadline))
        return false;
      auto crlf = reader.read_line(2);
      if (!crlf || !crlf->empty())
        return false;
    }
  }

  bool discard_request_body(ConnectionReader& reader, const HttpRequest& req)
  {
    std::string transfer = req.get_header("Transfer-Encoding");
    std::string length = req.get_header("Content-Length");
    if (!transfer.empty() && !length.empty())
      return false;
    if (strcasecmp(transfer.c_str(), "chunked") == 0)
    {
      std::size_t discarded = 0;
      // Decode and validate the framing while discarding the data.
      while (true)
      {
        auto line = reader.read_line(8192);
        if (!line)
          return false;
        std::string size = *line;
        auto ext = size.find(';');
        if (ext != std::string::npos)
          size.resize(ext);
        std::size_t count = 0;
        try
        {
          std::size_t parsed = 0;
          count = std::stoull(size, &parsed, 16);
          if (size.empty() || parsed != size.size())
            return false;
        }
        catch (...)
        {
          return false;
        }
        if (count > 20 * 1024 * 1024 - discarded)
          return false;
        if (!count)
        {
          while (true)
          {
            auto trailer = reader.read_line();
            if (!trailer)
              return false;
            if (trailer->empty())
              return true;
            if (trailer->find(':') == std::string::npos)
              return false;
          }
        }
        discarded += count;
        if (!reader.stream_exact(count, [](std::string_view) { return true; }))
          return false;
        auto crlf = reader.read_line(2);
        if (!crlf || !crlf->empty())
          return false;
      }
    }
    if (!transfer.empty())
      return false;
    if (length.empty())
      return true;
    std::size_t count = 0;
    try
    {
      std::size_t parsed = 0;
      count = std::stoull(length, &parsed);
      if (parsed != length.size() || count > 20 * 1024 * 1024)
        return false;
    }
    catch (...)
    {
      return false;
    }
    return reader.stream_exact(count, [](std::string_view) { return true; });
  }

  bool stream_backend_response(ConnectionReader& backend_reader,
    SocketStream& client, const HttpRequest& request, bool& keep_alive,
    int& status_code, const std::string& upstream, IoDeadline deadline,
    bool& upstream_reusable)
  {
    std::optional<std::string> status_line;
    int code = 0;
    std::string reason;
    std::string response_version;
    std::map<std::string, std::string> headers;
    // Consume interim responses (for example 100 Continue) before the final
    // response. The proxy itself terminates Expect on the client side.
    while (true)
    {
      status_line = backend_reader.read_line();
      if (!status_line)
        return false;
      std::istringstream parsed(*status_line);
      if (!(parsed >> response_version >> code))
        return false;
      std::getline(parsed, reason);
      auto start = reason.find_first_not_of(" \t");
      reason = start == std::string::npos ? "" : reason.substr(start);
      headers.clear();
      std::size_t bytes = status_line->size() + 2;
      while (true)
      {
        auto line = backend_reader.read_line();
        if (!line || line->size() + 2 >
                       64 * 1024 - std::min<std::size_t>(bytes, 64 * 1024))
          return false;
        bytes += line->size() + 2;
        if (line->empty())
          break;
        auto colon = line->find(':');
        if (colon == std::string::npos)
          continue;
        std::string key = line->substr(0, colon);
        std::string value = line->substr(colon + 1);
        auto first = value.find_first_not_of(" \t");
        if (first != std::string::npos)
          value.erase(0, first);
        headers[key] = std::move(value);
      }
      if (code < 100 || code >= 200 || code == 101)
        break;
    }
    status_code = code;
    auto get = [&](const char* name)
    {
      for (const auto& [key, value] : headers)
        if (strcasecmp(key.c_str(), name) == 0)
          return value;
      return std::string{};
    };
    const bool no_body =
      request.method == "HEAD" || code == 204 || code == 304 || code == 101;
    std::string transfer = get("Transfer-Encoding");
    std::string content_length = get("Content-Length");
    bool chunked = strcasecmp(transfer.c_str(), "chunked") == 0;
    bool close_delimited = !no_body && !chunked && content_length.empty();
    bool upstream_close = named_by_connection_header(headers, "close");
    bool upstream_keep_alive =
      named_by_connection_header(headers, "keep-alive");
    upstream_reusable =
      !close_delimited && code != 101 &&
      ((response_version == "HTTP/1.1" && !upstream_close) ||
        (response_version == "HTTP/1.0" && upstream_keep_alive));
    if (close_delimited || code == 101)
      keep_alive = false;
    std::ostringstream out;
    out << "HTTP/1.1 " << code << " " << reason << "\r\n";
    for (const auto& [key, value] : headers)
    {
      if (is_hop_by_hop_header(key) ||
          named_by_connection_header(headers, key) ||
          (chunked && strcasecmp(key.c_str(), "Content-Length") == 0))
        continue;
      out << key << ": " << value << "\r\n";
    }
    if (chunked)
      out << "Transfer-Encoding: chunked\r\n";
    out << "X-Upstream-Server: " << upstream << "\r\n";
    out << "Connection: "
        << (keep_alive && !close_delimited ? "keep-alive" : "close")
        << "\r\n\r\n";
    std::string response_headers = out.str();
    if (!write_all(client, response_headers, deadline))
      return false;
    if (no_body)
      return true;
    if (chunked)
    {
      std::size_t total = 0;
      return forward_chunked_body(
        backend_reader, client, total, deadline, 50 * 1024 * 1024);
    }
    if (!content_length.empty())
    {
      std::size_t length = 0;
      try
      {
        std::size_t parsed = 0;
        length = std::stoull(content_length, &parsed);
        if (parsed != content_length.size() || length > 50 * 1024 * 1024)
          return false;
      }
      catch (...)
      {
        return false;
      }
      return backend_reader.stream_exact(length,
        [&](std::string_view bytes)
        { return write_all(client, bytes, deadline); });
    }
    // A close-delimited upstream response also closes the client connection.
    std::size_t total = 0;
    return backend_reader.stream_until_close(
      [&](std::string_view bytes)
      {
        if (bytes.size() > 50 * 1024 * 1024 - total)
          return false;
        total += bytes.size();
        return write_all(client, bytes, deadline);
      });
  }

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

ProxyServer::ProxyServer(int port, BackendPool& backend_pool,
  std::size_t num_threads, TlsContext* client_tls_context, bool log_requests)
    : ProxyServer(port,
        backend_pool,
        ProxyConfig{ num_threads,
          std::max<std::size_t>(1, num_threads * 2), 8, std::chrono::seconds(5),
          std::chrono::seconds(5), std::chrono::seconds(5),
          std::chrono::seconds(120), log_requests },
        client_tls_context)
{
}

ProxyServer::ProxyServer(int port, BackendPool& backend_pool, ProxyConfig config,
  TlsContext* client_tls_context)
    : port_(port), backend_pool_(backend_pool), config_(std::move(config)),
      pool_(std::make_unique<ThreadPool>(config_.worker_count,
        std::max<std::size_t>(1, config_.max_queued_connections))),
      client_tls_context_(client_tls_context)
{
}

ProxyServer::~ProxyServer() { stop(); }

void ProxyServer::run()
{
  // OpenSSL's socket BIO may issue write(2) while sending close_notify;
  // ignore SIGPIPE process-wide so a peer reset only fails that connection.
  std::signal(SIGPIPE, SIG_IGN);
  server_fd_ = socket(AF_INET, SOCK_STREAM, 0);
  if (server_fd_ < 0)
  {
    Logger::error("proxy", "Failed to create socket");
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
    Logger::error("proxy",
      "Bind failed on port " + std::to_string(port_) + ": " + strerror(errno));
    return;
  }

  if (listen(server_fd_, 128) < 0)
  {
    Logger::error("proxy", "Listen failed: " + std::string(strerror(errno)));
    return;
  }

  running_ = true;
  const char* scheme = client_tls_context_ ? "https" : "http";
  Logger::info("proxy",
    std::string("Listening on ") + scheme +
      "://0.0.0.0:" + std::to_string(port_) + " -> " +
      std::to_string(backend_pool_.backend_count()) + " backend(s)");

  accept_loop();
}

void ProxyServer::stop()
{
  if (server_fd_ != -1)
  {
    running_ = false;
    close(server_fd_);
    server_fd_ = -1;
  }
}

void ProxyServer::accept_loop()
{
  while (running_)
  {
    // See Server::accept_loop's comment (server.cpp) for why this is
    // poll()-with-timeout rather than a bare blocking accept(): closing
    // server_fd_ from another thread doesn't reliably unblock a thread
    // already inside accept() on Linux, which would otherwise make
    // graceful shutdown hang forever waiting for this thread to return.
    pollfd poll_fd{ server_fd_, POLLIN, 0 };
    int poll_result = poll(&poll_fd, 1, 500);
    if (poll_result <= 0)
      continue;

    sockaddr_in client_addr{};
    socklen_t client_len = sizeof(client_addr);

    int client_fd = accept(server_fd_, (sockaddr*)&client_addr, &client_len);
    if (client_fd < 0)
    {
      if (running_)
        Logger::warn("proxy", "Accept failed: " + std::string(strerror(errno)));
      continue;
    }

    ServerMetrics::instance().connection_opened();
    if (!pool_->enqueue([this, client_fd] { handle_client(client_fd); }))
    {
      ServerMetrics::instance().connection_closed();
      ServerMetrics::instance().connection_rejected();
      close(client_fd);
    }
  }
}

void ProxyServer::handle_client(int client_fd)
{
  struct ConnectionMetricGuard
  {
    ~ConnectionMetricGuard() { ServerMetrics::instance().connection_closed(); }
  } connection_metric_guard;
  timeval idle_timeout{
    static_cast<time_t>(std::max<int64_t>(1, config_.client_io_timeout.count())), 0
  };
  setsockopt(
    client_fd, SOL_SOCKET, SO_RCVTIMEO, &idle_timeout, sizeof(idle_timeout));
  setsockopt(
    client_fd, SOL_SOCKET, SO_SNDTIMEO, &idle_timeout, sizeof(idle_timeout));

  sockaddr_in peer_addr{};
  socklen_t peer_len = sizeof(peer_addr);
  std::string client_ip = "unknown";
  if (getpeername(client_fd, (sockaddr*)&peer_addr, &peer_len) == 0)
  {
    char ip_buf[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &peer_addr.sin_addr, ip_buf, sizeof(ip_buf)))
    {
      client_ip = ip_buf;
    }
  }

  bool client_is_tls = (client_tls_context_ && client_tls_context_->is_valid());
  std::unique_ptr<SocketStream> stream;
  if (client_is_tls)
  {
    stream = std::make_unique<TlsSocketStream>(
      client_fd, client_tls_context_->raw_ctx());
  }
  else
  {
    stream = std::make_unique<PlainSocketStream>(client_fd);
  }

  if (!stream->handshake())
  {
    ServerMetrics::instance().error();
    return;
  }

  ConnectionReader reader(*stream);
  constexpr int max_requests_per_connection = 1000;
  int requests_served = 0;

  while (requests_served < max_requests_per_connection)
  {
    const auto deadline =
      std::chrono::steady_clock::now() + config_.request_deadline;
    reader.set_deadline(deadline);
    HttpRequest req;
    if (!read_request_head(reader, req))
      break;

    bool keep_alive = should_keep_alive(req);

    if (config_.log_requests)
      Logger::info("proxy",
        req.method + " " + req.path +
          (keep_alive ? " (keep-alive)" : " (close)"));

    auto started = std::chrono::steady_clock::now();
    int status_code = 502;
    bool response_sent = false;
    if (req.method == "GET" && req.path == "/metrics")
    {
      if (!discard_request_body(reader, req))
        break;
      HttpResponse res;
      res.set_body(
        ServerMetrics::instance().prometheus(), "text/plain; version=0.0.4");
      res.headers["Connection"] = keep_alive ? "keep-alive" : "close";
      status_code = res.status_code;
      response_sent = send_response(*stream, res);
    }
    else
    {
      try
      {
        response_sent = proxy_exchange(reader,
          *stream,
          req,
          client_ip,
          client_is_tls,
          keep_alive,
          status_code,
          deadline);
      }
      catch (...)
      {
        ServerMetrics::instance().error();
        HttpResponse res;
        res.set_status(502, "Bad Gateway");
        res.set_body("<h1>502 Bad Gateway</h1>", "text/html");
        res.headers["Connection"] = "close";
        response_sent = send_response(*stream, res);
        keep_alive = false;
      }
    }
    ServerMetrics::instance().request_finished(
      std::chrono::steady_clock::now() - started, status_code);

    if (!response_sent)
      break;

    requests_served++;
    if (!keep_alive)
      break;
  }
}

bool ProxyServer::proxy_exchange(ConnectionReader& client_reader,
  SocketStream& client_stream, const HttpRequest& req,
  const std::string& client_ip, bool client_is_tls, bool& keep_alive,
  int& status_code, std::chrono::steady_clock::time_point deadline)
{
  auto send_gateway_error = [&]()
  {
    keep_alive = false;
    HttpResponse res;
    res.set_status(502, "Bad Gateway");
    res.set_body(
      "<h1>502 Bad Gateway</h1><p>Backend exchange failed.</p>", "text/html");
    res.headers["Connection"] = "close";
    status_code = res.status_code;
    return send_response(client_stream, res);
  };
  Backend* backend = backend_pool_.pick_backend();
  if (!backend)
    return send_gateway_error();
  int fd = backend->acquire_idle_connection();
  if (fd < 0)
    fd = connect_with_timeout(backend->host,
      backend->port,
      static_cast<int>(std::max<int64_t>(
        1, config_.backend_connect_timeout.count())));
  if (fd < 0)
    return send_gateway_error();
  timeval io_timeout{
    static_cast<time_t>(std::max<int64_t>(1, config_.backend_io_timeout.count())),
    0
  };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &io_timeout, sizeof(io_timeout));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &io_timeout, sizeof(io_timeout));
  PlainSocketStream backend_stream(fd);

  std::string transfer = req.get_header("Transfer-Encoding");
  std::string length = req.get_header("Content-Length");
  const bool request_chunked = strcasecmp(transfer.c_str(), "chunked") == 0;
  if ((!transfer.empty() && !request_chunked) ||
      (request_chunked && !length.empty()))
    return send_gateway_error();

  std::ostringstream request_headers;
  request_headers << req.method << " " << req.path << " HTTP/1.1\r\n";
  request_headers << "Host: " << backend->host << ":" << backend->port
                  << "\r\n";
  for (const auto& [key, value] : req.headers)
  {
    if (strcasecmp(key.c_str(), "Host") == 0 ||
        strcasecmp(key.c_str(), "Expect") == 0 || is_hop_by_hop_header(key) ||
        named_by_connection_header(req.headers, key))
      continue;
    request_headers << key << ": " << value << "\r\n";
  }
  if (request_chunked)
    request_headers << "Transfer-Encoding: chunked\r\n";
  request_headers << "X-Forwarded-For: " << client_ip << "\r\n"
                  << "X-Forwarded-Proto: " << (client_is_tls ? "https" : "http")
                  << "\r\n"
                  << "Connection: keep-alive\r\n\r\n";
  std::string head = request_headers.str();
  if (!write_all(backend_stream, head, deadline))
    return send_gateway_error();

  std::string expect = req.get_header("Expect");
  if (strcasecmp(expect.c_str(), "100-continue") == 0 &&
      !write_all(client_stream, "HTTP/1.1 100 Continue\r\n\r\n", deadline))
    return false;
  std::size_t body_total = 0;
  if (request_chunked)
  {
    if (!forward_chunked_body(
          client_reader, backend_stream, body_total, deadline))
      return send_gateway_error();
  }
  else if (!length.empty())
  {
    std::size_t body_length = 0;
    try
    {
      std::size_t parsed = 0;
      body_length = std::stoull(length, &parsed);
      if (parsed != length.size() || body_length > 20 * 1024 * 1024)
        return send_gateway_error();
    }
    catch (...)
    {
      return send_gateway_error();
    }
    if (!client_reader.stream_exact(body_length,
          [&](std::string_view bytes)
          { return write_all(backend_stream, bytes, deadline); }))
      return send_gateway_error();
  }
  else if (!transfer.empty())
    return send_gateway_error();

  ConnectionReader backend_reader(backend_stream);
  backend_reader.set_deadline(deadline);
  bool upstream_reusable = false;
  if (!stream_backend_response(backend_reader,
        client_stream,
        req,
        keep_alive,
        status_code,
        backend->host + ":" + std::to_string(backend->port),
        deadline,
        upstream_reusable))
    return false;
  if (upstream_reusable)
    backend->release_connection(backend_stream.release_socket());
  if (status_code == 101 || (!keep_alive && status_code >= 100))
    return true;
  return true;
}

bool ProxyServer::send_response(SocketStream& stream, HttpResponse& res)
{
  BufferReservation body_reservation;
  if (!res.body_reservation && !res.use_chunked_encoding && !res.body.empty() &&
      !body_reservation.grow(res.body.size()))
  {
    res = HttpResponse{};
    res.set_status(503, "Service Unavailable");
  }
  if (!res.use_chunked_encoding)
  {
    std::string response_str = res.to_string();
    BufferReservation wire_reservation;
    if (!wire_reservation.grow(response_str.size()))
    {
      body_reservation = BufferReservation{};
      res = HttpResponse{};
      res.set_status(503, "Service Unavailable");
      response_str = res.to_string();
      if (!wire_reservation.grow(response_str.size()))
        return false;
    }
    return stream.write(response_str.c_str(), response_str.size());
  }

  std::string header_str = res.headers_only_to_string();
  BufferReservation header_reservation;
  if (!header_reservation.grow(header_str.size()))
    return false;
  if (!stream.write(header_str.c_str(), header_str.size()))
    return false;

  while (auto chunk = res.next_chunk())
  {
    BufferReservation chunk_reservation;
    if (!chunk_reservation.grow(chunk->size()))
      return false;
    std::ostringstream chunk_frame;
    chunk_frame << std::hex << chunk->size() << "\r\n" << *chunk << "\r\n";
    std::string frame_str = chunk_frame.str();
    BufferReservation frame_reservation;
    if (!frame_reservation.grow(frame_str.size()))
      return false;
    if (!stream.write(frame_str.c_str(), frame_str.size()))
      return false;
  }

  static const std::string terminator = "0\r\n\r\n";
  return stream.write(terminator.c_str(), terminator.size());
}
