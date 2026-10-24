#pragma once
#include "buffer_budget.hpp"
#include <algorithm>
#include <chrono>
#include "socket_stream.hpp"
#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

// A raw recv()/SSL_read() call can return an arbitrary number of bytes:
// half a header, three pipelined requests back to back, whatever the
// kernel/TLS record layer happened to hand back. ConnectionReader hides
// that by keeping an internal buffer and letting callers ask for
// exactly what they need: "give me the next line" or "give me exactly
// N bytes" -- which is what both HTTP header parsing and chunked-body
// parsing need.
class ConnectionReader
{
public:
  explicit ConnectionReader(SocketStream& stream) : stream_(stream) {}

  void set_deadline(std::chrono::steady_clock::time_point deadline)
  {
    deadline_ = deadline;
  }

  // Reads one CRLF-terminated line, with the CRLF stripped.
  // Returns std::nullopt on connection close, error, or idle timeout.
  std::optional<std::string> read_line(std::size_t max_length = 64 * 1024)
  {
    while (true)
    {
      auto newline_pos = buffer_.find('\n', search_from_);
      if (newline_pos != std::string::npos)
      {
        if (newline_pos > max_length) return std::nullopt;
        std::string line = buffer_.substr(0, newline_pos);
        if (!line.empty() && line.back() == '\r')
          line.pop_back();
        buffer_.erase(0, newline_pos + 1);
        buffer_reservation_.shrink(newline_pos + 1);
        search_from_ = 0;
        return line;
      }
      // Remember how far we already searched so re-scanning after
      // topping up the buffer doesn't re-check bytes we already know
      // don't contain a newline.
      search_from_ = buffer_.size();
      if (buffer_.size() > max_length) return std::nullopt;
      if (!fill_buffer())
        return std::nullopt;
    }
  }

  // Reads exactly byte_count bytes (used for fixed Content-Length bodies
  // and for chunk payloads in chunked transfer encoding).
  std::optional<std::string> read_exact(std::size_t byte_count)
  {
    while (buffer_.size() < byte_count)
    {
      if (!fill_buffer())
        return std::nullopt;
    }
    std::string out = buffer_.substr(0, byte_count);
    buffer_.erase(0, byte_count);
    buffer_reservation_.shrink(byte_count);
    search_from_ = 0;
    return out;
  }

  // Streams exactly byte_count bytes to a consumer in bounded views. The
  // callback must consume/copy the view before returning.
  bool stream_exact(std::size_t byte_count,
    const std::function<bool(std::string_view)>& consume)
  {
    while (byte_count)
    {
      if (buffer_.empty() && !fill_buffer()) return false;
      std::size_t count = std::min(byte_count, buffer_.size());
      if (!consume(std::string_view(buffer_.data(), count))) return false;
      buffer_.erase(0, count);
      buffer_reservation_.shrink(count);
      byte_count -= count;
      search_from_ = 0;
    }
    return true;
  }

  bool stream_until_close(const std::function<bool(std::string_view)>& consume)
  {
    if (!buffer_.empty())
    {
      if (!consume(std::string_view(buffer_.data(), buffer_.size()))) return false;
      buffer_reservation_.shrink(buffer_.size());
      buffer_.clear();
      search_from_ = 0;
    }
    char temp[8192];
    while (true)
    {
      if (deadline_ && std::chrono::steady_clock::now() >= *deadline_)
        return false;
      int n = stream_.read(temp, sizeof(temp));
      if (n <= 0) return true;
      if (!consume(std::string_view(temp, static_cast<std::size_t>(n))))
        return false;
    }
  }

  std::optional<std::string> read_until_close(BufferReservation& result_reservation)
  {
    std::string result;
    // Flush anything left over in your internal read buffer first
    if (!buffer_.empty())
    { // Replace 'buffer_' with whatever your internal buffer string/vector is
      // named
      if (!result_reservation.grow(buffer_.size())) return std::nullopt;
      result.append(buffer_.data(), buffer_.size());
      buffer_reservation_.shrink(buffer_.size());
      buffer_.clear();
    }

    char chunk[4096];
    while (true)
    {
      // Replace 'stream_' and 'read' with your actual SocketStream reference
      // and its read method
      int bytes_read = stream_.read(chunk, sizeof(chunk));
      if (bytes_read <= 0)
      {
        break; // Socket closed or error occurred
      }
      if (!result_reservation.grow(static_cast<std::size_t>(bytes_read)))
        return std::nullopt;
      result.append(chunk, bytes_read);
    }
    return result;
  }

private:
  bool fill_buffer()
  {
    if (deadline_ && std::chrono::steady_clock::now() >= *deadline_)
      return false;
    char temp[8192];
    int bytes_read = stream_.read(temp, sizeof(temp));
    if (bytes_read <= 0)
      return false; // closed, error, or timed out
    if (!buffer_reservation_.grow(static_cast<std::size_t>(bytes_read)))
      return false;
    buffer_.append(temp, static_cast<std::size_t>(bytes_read));
    return true;
  }

  SocketStream& stream_;
  std::string buffer_;
  BufferReservation buffer_reservation_;
  std::size_t search_from_ = 0;
  std::optional<std::chrono::steady_clock::time_point> deadline_;
};
