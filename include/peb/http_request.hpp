#pragma once
#include "buffer_budget.hpp"
#include "connection_reader.hpp"
#include <map>
#include <functional>
#include <optional>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <strings.h> // strcasecmp

struct HttpResponse;
struct HttpRequest;
struct StreamingRequestSession
{
  std::function<void(std::string_view)> on_body;
  std::function<HttpResponse(const HttpRequest&)> on_complete;
};

struct HttpRequest
{
  std::string method;  // GET, POST, etc.
  std::string path;    // /index.html, /api/users, ...
  std::string version; // HTTP/1.1
  std::map<std::string, std::string> headers;
  std::string body;
  std::shared_ptr<BufferReservation> body_reservation;
  std::shared_ptr<BufferReservation> header_reservation;
  // Present only for routes registered with Router::post_streaming(). The
  // body callback receives ephemeral views while the transport parses input.
  std::shared_ptr<StreamingRequestSession> streaming_session;

  // Populated by the server after a successful mTLS handshake if the
  // client presented a certificate; empty otherwise.
  std::string client_cert_subject;

  // Case-insensitive header lookup -- HTTP header names are
  // case-insensitive per RFC 7230, but clients send them in all sorts
  // of casings ("Content-Length", "content-length", "CONTENT-LENGTH").
  std::string get_header(const std::string& name) const
  {
    for (const auto& [key, value] : headers)
    {
      if (strcasecmp(key.c_str(), name.c_str()) == 0)
        return value;
    }
    return "";
  }

  // Parses one full HTTP request (request line, headers, and body) off
  // a ConnectionReader. Unlike a one-shot parse of a raw buffer, this
  // correctly handles:
  //   - a request arriving split across multiple socket reads
  //   - Content-Length bodies
  //   - Transfer-Encoding: chunked bodies
  //   - a persistent (keep-alive) connection where more requests follow
  // Returns std::nullopt on connection close, idle timeout, or a
  // malformed request line.
  static std::optional<HttpRequest> parse(ConnectionReader& reader)
  {
    HttpRequest req;

    auto request_line = reader.read_line();
    if (!request_line)
      return std::nullopt;
    req.header_reservation = std::make_shared<BufferReservation>();
    if (request_line->size() > 64 * 1024 ||
        !req.header_reservation->grow(request_line->size()))
      return std::nullopt;

    std::istringstream line_stream(*request_line);
    if (!(line_stream >> req.method >> req.path >> req.version))
      return std::nullopt;

    // --- Headers ---
    while (true)
    {
      auto header_line = reader.read_line();
      if (!header_line)
        return std::nullopt;
      if (header_line->size() + 2 > 64 * 1024 ||
          req.header_reservation->bytes() + header_line->size() + 2 > 64 * 1024 ||
          !req.header_reservation->grow(header_line->size() + 2))
        return std::nullopt;
      if (header_line->empty())
        break; // blank line = end of headers

      auto colon_pos = header_line->find(':');
      if (colon_pos == std::string::npos)
        continue;

      std::string key = header_line->substr(0, colon_pos);
      std::string value = header_line->substr(colon_pos + 1);

      std::size_t start = value.find_first_not_of(" \t");
      if (start != std::string::npos)
        value = value.substr(start);

      req.headers[key] = value;
    }

    // --- Body ---
    std::string transfer_encoding = req.get_header("Transfer-Encoding");
    if (strcasecmp(transfer_encoding.c_str(), "chunked") == 0)
    {
      req.body_reservation = std::make_shared<BufferReservation>();
      if (!read_chunked_body(reader, req.body, *req.body_reservation))
        return std::nullopt;
    }
    else
    {
      std::string content_length_str = req.get_header("Content-Length");
      if (!content_length_str.empty())
      {
        std::size_t content_length = 0;
        try
        {
          content_length = std::stoul(content_length_str);
        }
        catch (...)
        {
          return std::nullopt;
        }

        // Guard against a client claiming a multi-gigabyte body and
        // exhausting server memory.
        constexpr std::size_t max_body_size = 20 * 1024 * 1024; // 20 MB
        if (content_length > max_body_size)
          return std::nullopt;

        req.body_reservation = std::make_shared<BufferReservation>();
        if (!req.body_reservation->grow(content_length))
          return std::nullopt;

        auto body_data = reader.read_exact(content_length);
        if (!body_data)
          return std::nullopt;
        req.body = std::move(*body_data);
      }
    }

    return req;
  }

private:
  // Parses an HTTP chunked-encoded body:
  //   <hex chunk size>[;extensions]\r\n
  //   <chunk data>\r\n
  //   ... repeated ...
  //   0\r\n
  //   [trailer headers]\r\n
  //   \r\n
  static bool read_chunked_body(ConnectionReader& reader, std::string& out,
                                BufferReservation& reservation)
  {
    constexpr std::size_t max_body_size = 20 * 1024 * 1024; // 20 MB total

    while (true)
    {
      auto size_line = reader.read_line();
      if (!size_line)
        return false;

      // Strip chunk extensions ("1a;name=value") -- we don't use them.
      std::string size_str = *size_line;
      auto semicolon_pos = size_str.find(';');
      if (semicolon_pos != std::string::npos)
        size_str = size_str.substr(0, semicolon_pos);

      std::size_t chunk_size = 0;
      try
      {
        chunk_size = std::stoul(size_str, nullptr, 16); // hex
      }
      catch (...)
      {
        return false;
      }

      if (chunk_size == 0)
      {
        // Final chunk. Consume any trailer headers up to the blank line.
        while (true)
        {
          auto trailer_line = reader.read_line();
          if (!trailer_line)
            return false;
          if (trailer_line->empty())
            break;
        }
        break;
      }

      if (chunk_size > max_body_size - out.size())
        return false;
      if (!reservation.grow(chunk_size))
        return false;
      BufferReservation chunk_copy_reservation;
      if (!chunk_copy_reservation.grow(chunk_size))
        return false;

      auto chunk_data = reader.read_exact(chunk_size);
      if (!chunk_data)
        return false;
      out += *chunk_data;

      // Each chunk's data is followed by a CRLF before the next
      // chunk-size line.
      auto trailing_crlf = reader.read_line();
      if (!trailing_crlf)
        return false;
    }
    return true;
  }
};
