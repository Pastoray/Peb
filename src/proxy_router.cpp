#include "peb/proxy_router.hpp"
#include "peb/backend_response.hpp"
#include "peb/connection_reader.hpp"
#include "peb/plain_socket_stream.hpp"
#include <algorithm>
#include <sstream>
#include <strings.h>

namespace
{
  bool hop_by_hop(const std::string& key)
  {
    static const char* names[] = { "Connection",
      "Keep-Alive",
      "Proxy-Connection",
      "Proxy-Authenticate",
      "Proxy-Authorization",
      "TE",
      "Trailer",
      "Transfer-Encoding",
      "Upgrade",
      "Expect" };
    for (const char* name : names)
      if (strcasecmp(key.c_str(), name) == 0)
        return true;
    return false;
  }

  bool write_all(PlainSocketStream& stream, std::string_view bytes)
  {
    return bytes.empty() || stream.write(bytes.data(), bytes.size());
  }

  HttpResponse bad_gateway()
  {
    HttpResponse response;
    response.set_status(502, "Bad Gateway");
    response.set_body("<h1>502 Bad Gateway</h1>", "text/html");
    return response;
  }
} // namespace

HttpResponse proxy_buffered_request(const HttpRequest& request,
  BackendPool& backend_pool, std::chrono::seconds connect_timeout,
  std::chrono::seconds io_timeout, std::chrono::seconds request_timeout)
{
  Backend* backend = backend_pool.pick_backend();
  if (!backend)
    return bad_gateway();
  int fd = backend->acquire_idle_connection();
  if (fd < 0)
    fd = connect_with_timeout(backend->host,
      backend->port,
      static_cast<int>(std::max<int64_t>(1, connect_timeout.count())));
  if (fd < 0)
    return bad_gateway();

  timeval timeout{
    static_cast<time_t>(std::max<int64_t>(1, io_timeout.count())), 0
  };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
  PlainSocketStream stream(fd);

  std::ostringstream head;
  head << request.method << " " << request.path << " HTTP/1.1\r\n"
       << "Host: " << backend->host << ":" << backend->port << "\r\n";
  for (const auto& [key, value] : request.headers)
  {
    if (strcasecmp(key.c_str(), "Host") == 0 ||
        strcasecmp(key.c_str(), "Content-Length") == 0 || hop_by_hop(key))
      continue;
    head << key << ": " << value << "\r\n";
  }
  head << "Content-Length: " << request.body.size() << "\r\n"
       << "X-Forwarded-For: "
       << (request.get_header("X-Forwarded-For").empty()
              ? "unknown"
              : request.get_header("X-Forwarded-For"))
       << "\r\nX-Forwarded-Proto: "
       << ((request.version == "HTTP/2" || request.version == "HTTP/3")
              ? "https"
              : "http")
       << "\r\nConnection: keep-alive\r\n\r\n";
  std::string headers = head.str();
  if (!write_all(stream, headers) || !write_all(stream, request.body))
    return bad_gateway();

  ConnectionReader reader(stream);
  reader.set_deadline(std::chrono::steady_clock::now() + request_timeout);
  auto upstream = read_backend_response(reader, request.method == "HEAD");
  if (!upstream)
    return bad_gateway();

  HttpResponse response;
  response.set_status(upstream->status_code, upstream->status_text);
  for (const auto& [key, value] : upstream->headers)
    if (!hop_by_hop(key) && strcasecmp(key.c_str(), "Content-Length") != 0)
      response.headers[key] = value;
  const std::string upstream_length = upstream->get_header("Content-Length");
  response.set_body(std::move(upstream->body),
    response.headers.count("Content-Type") ? response.headers["Content-Type"]
                                           : "application/octet-stream");
  if ((request.method == "HEAD" || response.status_code == 304) &&
      !upstream_length.empty())
    response.headers["Content-Length"] = upstream_length;
  if (response.status_code == 204)
    response.headers.erase("Content-Length");
  response.body_reservation =
    std::make_shared<BufferReservation>(std::move(upstream->body_reservation));
  response.headers["X-Upstream-Server"] =
    backend->host + ":" + std::to_string(backend->port);
  if (upstream->reusable)
    backend->release_connection(stream.release_socket());
  return response;
}
