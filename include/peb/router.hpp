#pragma once
#include "http_request.hpp"
#include "http_response.hpp"
#include "websocket_connection.hpp"
#include <functional>
#include <map>
#include <string>

using Handler = std::function<HttpResponse(const HttpRequest&)>;

// Callbacks a WebSocket route implements. Event-driven, matching the
// non-blocking reactor model everything else here uses -- no handler
// blocks waiting for the next message; Connection calls on_message()
// whenever a complete message has actually arrived.
struct WebSocketHandlers
{
  std::function<void(WebSocketConnection&)> on_open;
  std::function<void(
    WebSocketConnection&, const std::string& message, bool is_binary)>
    on_message;
  std::function<void(WebSocketConnection&)> on_close;
};

// Router holds the path -> handler mappings and static-file serving logic.
// It's intentionally decoupled from any particular I/O model: both the
// thread-pool server and the epoll reactor server share this exact same
// class, since routing a request to a response doesn't care whether the
// bytes arrived via a blocking socket or a non-blocking epoll event.
//
// Route registration (get()/post()/websocket()) happens once at startup,
// single-threaded. After that, route()/find_websocket_handler() are
// called concurrently from many threads -- safe because they only ever
// read the maps, never mutate them, once setup is done.
class Router
{
public:
  explicit Router(std::string static_root)
      : static_root_(std::move(static_root))
  {
  }

  void get(const std::string& path, Handler handler)
  {
    get_routes_[path] = std::move(handler);
  }
  void post(const std::string& path, Handler handler)
  {
    post_routes_[path] = std::move(handler);
  }
  void websocket(const std::string& path, WebSocketHandlers handlers)
  {
    ws_routes_[path] = std::move(handlers);
  }

  HttpResponse route(const HttpRequest& req) const;

  const WebSocketHandlers* find_websocket_handler(const std::string& path) const
  {
    auto it = ws_routes_.find(path);
    return it != ws_routes_.end() ? &it->second : nullptr;
  }

  // Used by Connection to decide whether a GET request should go
  // through async (io_uring) file serving instead of calling route()
  // synchronously: true means a real handler owns this path (an
  // in-memory computation, not a disk read), so the normal synchronous
  // route() is fine as-is.
  bool has_custom_get_handler(const std::string& path) const
  {
    return get_routes_.find(path) != get_routes_.end();
  }

  // Same "/" -> "/index.html" + static-root-prefixing logic
  // serve_static_file uses internally, exposed so the async path can
  // resolve a filesystem path without duplicating that logic.
  std::string resolve_static_path(const std::string& path) const
  {
    std::string request_path = (path == "/") ? "/index.html" : path;
    return static_root_ + request_path;
  }

private:
  HttpResponse serve_static_file(const std::string& path) const;

  std::string static_root_;
  std::map<std::string, Handler> get_routes_;
  std::map<std::string, Handler> post_routes_;
  std::map<std::string, WebSocketHandlers> ws_routes_;
};
