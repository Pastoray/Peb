#include "peb/websocket_connection.hpp"
#include "peb/connection.hpp"

void WebSocketConnection::send_text(const std::string& data)
{
  connection_.send_websocket_frame(websocket::Opcode::text, data);
}

void WebSocketConnection::send_binary(const std::string& data)
{
  connection_.send_websocket_frame(websocket::Opcode::binary, data);
}

void WebSocketConnection::close(const std::string& reason)
{
  connection_.send_websocket_frame(websocket::Opcode::close, reason);
  connection_.request_close_after_write();
}

void WebSocketConnection::schedule_repeating(std::chrono::milliseconds interval,
  std::function<void(WebSocketConnection&)> callback)
{
  connection_.schedule_websocket_timer(interval,
    [this, interval, callback]()
    {
      callback(*this);
      schedule_repeating(interval, callback); // re-arm for the next tick
    });
}
