#include "peb/proxy_server.hpp"
#include "peb/backend_response.hpp"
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
#include <sstream>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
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

ProxyServer::ProxyServer(int port, BackendPool& backend_pool,
  std::size_t num_threads, TlsContext* client_tls_context)
    : port_(port), backend_pool_(backend_pool),
      pool_(std::make_unique<ThreadPool>(num_threads)),
      client_tls_context_(client_tls_context)
{
}

ProxyServer::~ProxyServer() { stop(); }

void ProxyServer::run()
{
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

    pool_->enqueue([this, client_fd] { handle_client(client_fd); });
  }
}

void ProxyServer::handle_client(int client_fd)
{
  timeval idle_timeout{ 15, 0 };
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
    return;

  ConnectionReader reader(*stream);
  constexpr int max_requests_per_connection = 1000;
  int requests_served = 0;

  while (requests_served < max_requests_per_connection)
  {
    auto parsed_request = HttpRequest::parse(reader);
    if (!parsed_request)
      break;

    HttpRequest& req = *parsed_request;
    bool keep_alive = should_keep_alive(req);

    Logger::info("proxy",
      req.method + " " + req.path +
        (keep_alive ? " (keep-alive)" : " (close)"));

    HttpResponse res = proxy_request(req, client_ip, client_is_tls);
    res.headers["Connection"] = keep_alive ? "keep-alive" : "close";

    if (!send_response(*stream, res))
      break;

    requests_served++;
    if (!keep_alive)
      break;
  }
}

HttpResponse ProxyServer::proxy_request(
  const HttpRequest& req, const std::string& client_ip, bool client_is_tls)
{
  Backend* backend = backend_pool_.pick_backend();
  if (!backend)
  {
    HttpResponse res;
    res.set_status(502, "Bad Gateway");
    res.set_body(
      "<h1>502 Bad Gateway</h1><p>No healthy backend servers available.</p>",
      "text/html");
    return res;
  }

  int backend_fd = connect_with_timeout(backend->host, backend->port, 5);
  if (backend_fd < 0)
  {
    HttpResponse res;
    res.set_status(502, "Bad Gateway");
    res.set_body("<h1>502 Bad Gateway</h1><p>Could not connect to backend " +
                   backend->host + ":" + std::to_string(backend->port) + "</p>",
      "text/html");
    return res;
  }

  // Build the forwarded request: same method/path/body, but Host now
  // points at the backend, and X-Forwarded-* preserve the original
  // client's identity/protocol for the backend to see -- the standard
  // reverse-proxy convention so backends know who's really asking.
  std::ostringstream forwarded;
  forwarded << req.method << " " << req.path << " HTTP/1.1\r\n";
  forwarded << "Host: " << backend->host << ":" << backend->port << "\r\n";
  for (const auto& [key, value] : req.headers)
  {
    if (strcasecmp(key.c_str(), "Host") == 0)
      continue; // replaced above
    if (strcasecmp(key.c_str(), "Connection") == 0)
      continue; // we manage backend connection lifetime ourselves
    forwarded << key << ": " << value << "\r\n";
  }
  forwarded << "X-Forwarded-For: " << client_ip << "\r\n";
  forwarded << "X-Forwarded-Proto: " << (client_is_tls ? "https" : "http")
            << "\r\n";
  forwarded << "Content-Length: " << req.body.size() << "\r\n";
  forwarded << "Connection: close\r\n"; // one fresh backend connection per
                                        // request, kept simple
  forwarded << "\r\n" << req.body;

  std::string forwarded_str = forwarded.str();
  PlainSocketStream backend_stream(
    backend_fd); // backend connections are plaintext HTTP -- TLS terminates
                 // at the proxy
  if (!backend_stream.write(forwarded_str.c_str(), forwarded_str.size()))
  {
    HttpResponse res;
    res.set_status(502, "Bad Gateway");
    res.set_body(
      "<h1>502 Bad Gateway</h1><p>Failed writing request to backend.</p>",
      "text/html");
    return res;
  }

  ConnectionReader backend_reader(backend_stream);
  auto backend_response = read_backend_response(backend_reader);
  if (!backend_response)
  {
    HttpResponse res;
    res.set_status(502, "Bad Gateway");
    res.set_body("<h1>502 Bad Gateway</h1><p>Invalid or truncated response "
                 "from backend.</p>",
      "text/html");
    return res;
  }

  HttpResponse res;
  res.set_status(backend_response->status_code, backend_response->status_text);
  for (const auto& [key, value] : backend_response->headers)
  {
    if (strcasecmp(key.c_str(), "Connection") == 0)
      continue;
    if (strcasecmp(key.c_str(), "Transfer-Encoding") == 0)
      continue; // already de-chunked into res.body
    res.headers[key] = value;
  }
  res.body = backend_response->body;
  res.headers["Content-Length"] = std::to_string(res.body.size());
  res.headers["X-Upstream-Server"] =
    backend->host + ":" + std::to_string(backend->port);
  return res;
}

bool ProxyServer::send_response(SocketStream& stream, HttpResponse& res)
{
  if (!res.use_chunked_encoding)
  {
    std::string response_str = res.to_string();
    return stream.write(response_str.c_str(), response_str.size());
  }

  std::string header_str = res.headers_only_to_string();
  if (!stream.write(header_str.c_str(), header_str.size()))
    return false;

  while (auto chunk = res.next_chunk())
  {
    std::ostringstream chunk_frame;
    chunk_frame << std::hex << chunk->size() << "\r\n" << *chunk << "\r\n";
    std::string frame_str = chunk_frame.str();
    if (!stream.write(frame_str.c_str(), frame_str.size()))
      return false;
  }

  static const std::string terminator = "0\r\n\r\n";
  return stream.write(terminator.c_str(), terminator.size());
}
