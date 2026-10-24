#pragma once
#include "buffer_budget.hpp"
#include <functional>
#include <memory>
#include <map>
#include <optional>
#include <sstream>
#include <string>

struct HttpResponse
{
  int status_code = 200;
  std::string status_text = "OK";
  std::map<std::string, std::string> headers;
  std::string body;
  std::shared_ptr<BufferReservation> body_reservation;

  // When set, the response is sent using Transfer-Encoding: chunked
  // instead of a fixed Content-Length -- useful when the full body size
  // isn't known upfront (e.g. streaming generated or proxied content).
  // next_chunk() should return the next piece of data, or std::nullopt
  // when there's no more data (which triggers the terminating 0-chunk).
  bool use_chunked_encoding = false;
  std::function<std::optional<std::string>()> next_chunk;

  HttpResponse()
  {
    headers["Server"] = "MiniCppServer/3.0";
    headers["Connection"] =
      "close"; // server overwrites this based on keep-alive logic
  }

  void set_status(int code, const std::string& text)
  {
    status_code = code;
    status_text = text;
  }

  void set_body(const std::string& content, const std::string& content_type)
  {
    body = content;
    headers["Content-Type"] = content_type;
    headers["Content-Length"] = std::to_string(body.size());
  }

  void set_body(std::string&& content, const std::string& content_type)
  {
    body = std::move(content);
    headers["Content-Type"] = content_type;
    headers["Content-Length"] = std::to_string(body.size());
  }

  // Switches this response into chunked-streaming mode. content_type is
  // set upfront since HTTP headers must precede any body bytes; the
  // actual body length is unknown until generator returns std::nullopt.
  void enable_chunked_encoding(const std::string& content_type,
    std::function<std::optional<std::string>()> generator)
  {
    use_chunked_encoding = true;
    next_chunk = std::move(generator);
    headers["Content-Type"] = content_type;
    headers["Transfer-Encoding"] = "chunked";
    headers.erase("Content-Length"); // mutually exclusive with chunked
  }

  // Full response (status line + headers + body) -- used for the
  // non-chunked case where the whole thing can be sent in one write.
  std::string to_string() const
  {
    std::ostringstream out;
    out << "HTTP/1.1 " << status_code << " " << status_text << "\r\n";
    for (const auto& [key, value] : headers)
    {
      out << key << ": " << value << "\r\n";
    }
    out << "\r\n" << body;
    return out.str();
  }

  // Status line + headers only, no body -- used for the chunked case,
  // where the body is streamed separately, one chunk-frame at a time.
  std::string headers_only_to_string() const
  {
    std::ostringstream out;
    out << "HTTP/1.1 " << status_code << " " << status_text << "\r\n";
    for (const auto& [key, value] : headers)
    {
      out << key << ": " << value << "\r\n";
    }
    out << "\r\n";
    return out.str();
  }

  static HttpResponse make_404()
  {
    HttpResponse res;
    res.set_status(404, "Not Found");
    res.set_body("<h1>404 Not Found</h1>", "text/html");
    return res;
  }

  static HttpResponse make_500()
  {
    HttpResponse res;
    res.set_status(500, "Internal Server Error");
    res.set_body("<h1>500 Internal Server Error</h1>", "text/html");
    return res;
  }
};
