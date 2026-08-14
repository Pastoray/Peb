#pragma once
#include "socket_stream.hpp"
#include <cstddef>
#include <optional>
#include <string>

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

  // Reads one CRLF-terminated line, with the CRLF stripped.
  // Returns std::nullopt on connection close, error, or idle timeout.
  std::optional<std::string> read_line()
  {
    while (true)
    {
      auto newline_pos = buffer_.find('\n', search_from_);
      if (newline_pos != std::string::npos)
      {
        std::string line = buffer_.substr(0, newline_pos);
        if (!line.empty() && line.back() == '\r')
          line.pop_back();
        buffer_.erase(0, newline_pos + 1);
        search_from_ = 0;
        return line;
      }
      // Remember how far we already searched so re-scanning after
      // topping up the buffer doesn't re-check bytes we already know
      // don't contain a newline.
      search_from_ = buffer_.size();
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
    search_from_ = 0;
    return out;
  }

  std::string read_until_close()
  {
    std::string result;
    // Flush anything left over in your internal read buffer first
    if (!buffer_.empty())
    { // Replace 'buffer_' with whatever your internal buffer string/vector is
      // named
      result.append(buffer_.data(), buffer_.size());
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
      result.append(chunk, bytes_read);
    }
    return result;
  }

private:
  bool fill_buffer()
  {
    char temp[8192];
    int bytes_read = stream_.read(temp, sizeof(temp));
    if (bytes_read <= 0)
      return false; // closed, error, or timed out
    buffer_.append(temp, static_cast<std::size_t>(bytes_read));
    return true;
  }

  SocketStream& stream_;
  std::string buffer_;
  std::size_t search_from_ = 0;
};
