#pragma once
#include "http_request.hpp"
#include <algorithm>
#include <deque>
#include <functional>
#include <optional>
#include <sstream>
#include <string>
#include <strings.h>

// With blocking I/O, HttpRequest::parse() could just call read_line()/
// read_exact() and trust that they'd block until enough data existed.
// That doesn't work in an event loop: feed() is called with whatever
// bytes happened to arrive on THIS wakeup -- could be 3 bytes, could be
// 4 pipelined requests -- and must never block. So this parser is a
// state machine that remembers exactly where it left off between calls.
class HttpRequestParser
{
public:
  using StreamingFactory =
    std::function<std::optional<StreamingRequestSession>(const HttpRequest&)>;
  void set_streaming_factory(StreamingFactory factory)
  {
    streaming_factory_ = std::move(factory);
  }
  // Appends newly-arrived bytes and makes as much parsing progress as
  // possible. Any fully-parsed requests land in an internal queue
  // (check has_request()/pop_request()). Returns false only if the
  // stream is unrecoverably malformed -- caller should close the
  // connection in that case.
  bool feed(const char* data, std::size_t len)
  {
    if (!buffer_reservation_.grow(len)) return false;
    buffer_.append(data, len);
    bool ok = parse_available();
    std::size_t retained = buffer_.size() + current_.body.size();
    if (buffer_reservation_.bytes() > retained)
      buffer_reservation_.shrink(buffer_reservation_.bytes() - retained);
    if (buffer_.empty()) std::string().swap(buffer_);
    else if (buffer_.capacity() > buffer_.size() * 2 + 4096)
      buffer_.shrink_to_fit();
    return ok;
  }

  bool has_request() const { return !completed_.empty(); }
  bool has_partial_request() const
  {
    return state_ != State::request_line || !buffer_.empty();
  }

  HttpRequest pop_request()
  {
    HttpRequest req = std::move(completed_.front());
    completed_.pop_front();
    return req;
  }

private:
  enum class State
  {
    request_line,
    headers,
    body_content_length,
    body_chunk_size,
    body_chunk_data,
    body_chunk_data_crlf,
    body_chunk_trailer,
  };

  static constexpr std::size_t max_body_size = 20 * 1024 * 1024; // 20 MB
  static constexpr std::size_t max_header_size = 64 * 1024;

  bool parse_available()
  {
    while (true)
    {
      switch (state_)
      {
        case State::request_line:
        {
          auto line = extract_line();
          if (!line)
            return true; // need more bytes
          if (line->size() + 2 > max_header_size ||
              !current_header_reservation_.grow(line->size() + 2))
            return false;
          current_header_bytes_ += line->size() + 2;
          std::istringstream line_stream(*line);
          if (!(line_stream >> current_.method >> current_.path >>
                current_.version))
          {
            return false;
          }
          state_ = State::headers;
          break;
        }

        case State::headers:
        {
          auto line = extract_line();
          if (!line)
            return true;

          if (current_header_bytes_ > max_header_size - 2 ||
              line->size() + 2 > max_header_size - current_header_bytes_ ||
              !current_header_reservation_.grow(line->size() + 2))
            return false;
          current_header_bytes_ += line->size() + 2;

          if (line->empty())
          {
            // Blank line ends the headers -- decide how (or
            // whether) a body follows.
            std::string transfer_encoding =
              current_.get_header("Transfer-Encoding");
            std::string content_length_str =
              current_.get_header("Content-Length");

            if (strcasecmp(transfer_encoding.c_str(), "chunked") == 0)
            {
              initialize_streaming_request();
              state_ = State::body_chunk_size;
            }
            else if (!content_length_str.empty())
            {
              try
              {
                remaining_ = std::stoul(content_length_str);
              }
              catch (...)
              {
                return false;
              }
              if (remaining_ > max_body_size)
                return false;
              initialize_streaming_request();
              state_ = (remaining_ == 0) ? finish_and(State::request_line)
                                         : State::body_content_length;
            }
            else
            {
              state_ = finish_and(State::request_line);
            }
            break;
          }

          auto colon_pos = line->find(':');
          if (colon_pos == std::string::npos)
            break; // skip malformed header line
          std::string key = line->substr(0, colon_pos);
          std::string value = line->substr(colon_pos + 1);
          std::size_t start = value.find_first_not_of(" \t");
          if (start != std::string::npos)
            value = value.substr(start);
          current_.headers[key] = value;
          break;
        }

        case State::body_content_length:
        {
          if (buffer_.empty()) return true;
          std::size_t consumed = std::min(buffer_.size(), remaining_);
          if (current_.streaming_session && current_.streaming_session->on_body)
            current_.streaming_session->on_body(
              std::string_view(buffer_.data(), consumed));
          else
          {
            BufferReservation body_copy_reservation;
            if (!body_copy_reservation.grow(consumed)) return false;
            current_.body.append(buffer_.data(), consumed);
          }
          buffer_.erase(0, consumed);
          search_from_ = 0;
          remaining_ -= consumed;
          if (remaining_ == 0) state_ = finish_and(State::request_line);
          break;
        }

        case State::body_chunk_size:
        {
          auto line = extract_line();
          if (!line)
            return true;
          std::string size_str = *line;
          auto semicolon_pos = size_str.find(';'); // strip chunk extensions
          if (semicolon_pos != std::string::npos)
            size_str = size_str.substr(0, semicolon_pos);
          try
          {
            remaining_ = std::stoul(size_str, nullptr, 16);
          }
          catch (...)
          {
            return false;
          }
          state_ = (remaining_ == 0) ? State::body_chunk_trailer
                                     : State::body_chunk_data;
          break;
        }

        case State::body_chunk_data:
        {
          if (buffer_.empty()) return true;
          std::size_t consumed = std::min(buffer_.size(), remaining_);
          if (body_received_ > max_body_size - consumed) return false;
          body_received_ += consumed;
          if (current_.streaming_session && current_.streaming_session->on_body)
            current_.streaming_session->on_body(
              std::string_view(buffer_.data(), consumed));
          else
          {
            BufferReservation body_copy_reservation;
            if (!body_copy_reservation.grow(consumed)) return false;
            current_.body.append(buffer_.data(), consumed);
          }
          buffer_.erase(0, consumed);
          search_from_ = 0;
          remaining_ -= consumed;
          if (remaining_ == 0) state_ = State::body_chunk_data_crlf;
          break;
        }

        case State::body_chunk_data_crlf:
        {
          auto line = extract_line(); // just the trailing CRLF after chunk data
          if (!line)
            return true;
          state_ = State::body_chunk_size;
          break;
        }

        case State::body_chunk_trailer:
        {
          auto line = extract_line();
          if (!line)
            return true;
          if (line->empty())
          {
            state_ = finish_and(State::request_line);
          }
          break; // else: more trailer headers, keep consuming
        }
      }
    }
  }

  // Moves current_ into the completed queue, resets it for the next
  // request on this connection (keep-alive / pipelining), and returns
  // the state the parser should continue in (always request_line).
  State finish_and(State next_state)
  {
    if (!current_.body.empty()) {
      auto body_bytes = current_.body.size();
      current_.body_reservation = std::make_shared<BufferReservation>(
        buffer_reservation_.split(body_bytes));
    }
    current_.header_reservation = std::make_shared<BufferReservation>(
      std::move(current_header_reservation_));
    current_header_bytes_ = 0;
    body_received_ = 0;
    completed_.push_back(std::move(current_));
    current_ = HttpRequest{};
    return next_state;
  }

  void initialize_streaming_request()
  {
    if (streaming_factory_)
      if (auto session = streaming_factory_(current_))
        current_.streaming_session =
          std::make_shared<StreamingRequestSession>(std::move(*session));
  }

  std::optional<std::string> extract_line()
  {
    auto newline_pos = buffer_.find('\n', search_from_);
    if (newline_pos == std::string::npos)
    {
      search_from_ = buffer_.size();
      return std::nullopt;
    }
    std::string line = buffer_.substr(0, newline_pos);
    if (!line.empty() && line.back() == '\r')
      line.pop_back();
    buffer_.erase(0, newline_pos + 1);
    search_from_ = 0;
    return line;
  }

  std::string buffer_;
  BufferReservation buffer_reservation_;
  BufferReservation current_header_reservation_;
  std::size_t current_header_bytes_ = 0;
  std::size_t search_from_ = 0;
  State state_ = State::request_line;
  HttpRequest current_;
  std::size_t remaining_ = 0;
  std::size_t body_received_ = 0;
  StreamingFactory streaming_factory_;
  std::deque<HttpRequest> completed_;
};
