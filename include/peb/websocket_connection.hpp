#pragma once
#include <chrono>
#include <functional>
#include <string>

class Connection; // full definition only needed in the .cpp -- avoids a header
                  // cycle with connection.hpp

// The object handed to user WebSocket handlers (on_open/on_message/
// on_close). A small facade over Connection exposing only what a
// WebSocket application actually needs -- handlers never see raw
// sockets, frames, or masking, just send_text()/send_binary()/close().
class WebSocketConnection
{
public:
  explicit WebSocketConnection(Connection& connection) : connection_(connection)
  {
  }

  void send_text(const std::string& data);
  void send_binary(const std::string& data);
  void close(const std::string& reason = "");

  // Schedules callback to run repeatedly every `interval` until this
  // connection closes. Built on the same timer mechanism that paces
  // chunked HTTP responses and HTTP/2 streams -- this is what lets a
  // handler push data to the client on a schedule without ever
  // blocking a reactor thread with sleep().
  void schedule_repeating(std::chrono::milliseconds interval,
    std::function<void(WebSocketConnection&)> callback);

private:
  Connection& connection_;
};
