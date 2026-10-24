#pragma once
#include "connection_reader.hpp"
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <strings.h>

// What we get back from a backend server -- deliberately similar in shape
// to HttpRequest's parsing, but for the response side, since the proxy
// needs to read a full HTTP response off the backend connection before it
// can relay it to the client.
struct BackendResponse
{
  int status_code = 0;
  std::string version;
  std::string status_text;
  std::map<std::string, std::string> headers;
  std::string body;
  BufferReservation body_reservation;
  bool reusable = false;

  std::string get_header(const std::string& name) const
  {
    for (const auto& [key, value] : headers)
    {
      if (strcasecmp(key.c_str(), name.c_str()) == 0)
        return value;
    }
    return "";
  }
};

namespace detail
{

  inline bool read_chunked_backend_body(
    ConnectionReader& reader, std::string& out, BufferReservation& reservation)
  {
    constexpr std::size_t max_body_size =
      50 * 1024 * 1024; // proxied bodies can be larger than API responses

    while (true)
    {
      auto size_line = reader.read_line();
      if (!size_line)
        return false;

      std::string size_str = *size_line;
      auto semicolon_pos = size_str.find(';');
      if (semicolon_pos != std::string::npos)
        size_str = size_str.substr(0, semicolon_pos);

      std::size_t chunk_size = 0;
      try
      {
        chunk_size = std::stoul(size_str, nullptr, 16);
      }
      catch (...)
      {
        return false;
      }

      if (chunk_size == 0)
      {
        while (true)
        { // consume trailer headers up to the blank line
          auto trailer_line = reader.read_line();
          if (!trailer_line)
            return false;
          if (trailer_line->empty())
            break;
        }
        break;
      }

      if (chunk_size > max_body_size - out.size() ||
          !reservation.grow(chunk_size))
        return false;
      BufferReservation copy_reservation;
      if (!copy_reservation.grow(chunk_size))
        return false;
      auto chunk_data = reader.read_exact(chunk_size);
      if (!chunk_data)
        return false;
      out += *chunk_data;

      auto trailing_crlf = reader.read_line();
      if (!trailing_crlf)
        return false;
    }
    return true;
  }

} // namespace detail

// Reads one full HTTP response (status line, headers, and body) off a
// backend connection. Handles Content-Length, Transfer-Encoding: chunked,
// and the "no length given at all, body runs until the connection closes"
// case (RFC 7230 Section 3.3.3 case 7) -- the last of which only really
// shows up with older/simpler backends, but a proxy has to handle it or
// risk hanging forever waiting for a Content-Length that's never coming.
inline std::optional<BackendResponse> read_backend_response(
  ConnectionReader& reader, bool request_was_head = false)
{
  auto status_line = reader.read_line();
  if (!status_line)
    return std::nullopt;

  std::istringstream status_stream(*status_line);
  BackendResponse res;
  if (!(status_stream >> res.version >> res.status_code))
    return std::nullopt;
  std::getline(status_stream, res.status_text);
  std::size_t start = res.status_text.find_first_not_of(" \t");
  res.status_text =
    (start != std::string::npos) ? res.status_text.substr(start) : "";

  while (true)
  {
    auto header_line = reader.read_line();
    if (!header_line)
      return std::nullopt;
    if (header_line->empty())
      break;

    auto colon_pos = header_line->find(':');
    if (colon_pos == std::string::npos)
      continue;
    std::string key = header_line->substr(0, colon_pos);
    std::string value = header_line->substr(colon_pos + 1);
    std::size_t value_start = value.find_first_not_of(" \t");
    if (value_start != std::string::npos)
      value = value.substr(value_start);
    res.headers[key] = value;
  }

  std::string transfer_encoding = res.get_header("Transfer-Encoding");
  std::string content_length_str = res.get_header("Content-Length");
  std::string connection = res.get_header("Connection");
  bool chunked = strcasecmp(transfer_encoding.c_str(), "chunked") == 0;
  bool close_delimited = !chunked && content_length_str.empty() &&
                         !request_was_head && res.status_code != 204 &&
                         res.status_code != 304;
  res.reusable =
    !close_delimited && ((res.version == "HTTP/1.1" &&
                           strcasecmp(connection.c_str(), "close") != 0) ||
                          (res.version == "HTTP/1.0" &&
                            strcasecmp(connection.c_str(), "keep-alive") == 0));

  if (request_was_head || res.status_code == 204 || res.status_code == 304)
  {
    // These response forms carry no message body even if representation
    // metadata advertises a Content-Length.
  }
  else if (chunked)
  {
    if (!detail::read_chunked_backend_body(
          reader, res.body, res.body_reservation))
      return std::nullopt;
  }
  else if (!content_length_str.empty())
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
    if (!res.body_reservation.grow(content_length))
      return std::nullopt;
    auto body_data = reader.read_exact(content_length);
    if (!body_data)
      return std::nullopt;
    res.body = std::move(*body_data);
  }
  else if (res.status_code != 204 && res.status_code != 304)
  {
    // No length given at all -- read until the backend closes the
    // connection. (204/304 are defined to never have a body.)
    auto body = reader.read_until_close(res.body_reservation);
    if (!body)
      return std::nullopt;
    res.body = std::move(*body);
  }

  return std::move(res);
}
