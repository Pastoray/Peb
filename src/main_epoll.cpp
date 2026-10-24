#include "peb/logger.hpp"
#include "peb/reactor.hpp"
#include "peb/router.hpp"
#include "peb/tls_context.hpp"
#include <chrono>
#include <algorithm>
#include <csignal>
#include <ctime>
#include <iostream>
#include <memory>
#include <thread>
#include <vector>

namespace
{
  void register_common_routes(Router& router)
  {
    router.get("/api/health",
      [](const HttpRequest&)
      {
        HttpResponse res;
        res.set_body(R"({"status":"ok"})", "application/json");
        return res;
      });

    router.get("/api/time",
      [](const HttpRequest&)
      {
        HttpResponse res;
        time_t now = time(nullptr);
        res.set_body(
          "{\"unix_time\":" + std::to_string(now) + "}", "application/json");
        return res;
      });

    // Same chunked-streaming demo as the thread-pool version, but here
    // the 300ms pacing between chunks comes from the reactor's timer
    // mechanism (see Connection::produce_next_chunk / Reactor::fire_due_timers)
    // rather than sleeping a thread -- this reactor thread keeps servicing
    // every other connection while this stream is "waiting".
    router.get("/api/stream",
      [](const HttpRequest&)
      {
        HttpResponse res;
        auto chunks_sent = std::make_shared<int>(0);
        res.enable_chunked_encoding("text/plain",
          [chunks_sent]() -> std::optional<std::string>
          {
            constexpr int total_chunks = 5;
            if (*chunks_sent >= total_chunks)
              return std::nullopt;
            (*chunks_sent)++;
            return "chunk " + std::to_string(*chunks_sent) + " of " +
                   std::to_string(total_chunks) + "\n";
          });
        return res;
      });

    router.post("/api/echo",
      [](const HttpRequest& req)
      {
        HttpResponse res;
        res.set_body(req.body, "text/plain");
        return res;
      });

    router.get("/api/whoami",
      [](const HttpRequest& req)
      {
        HttpResponse res;
        std::string subject = req.client_cert_subject.empty()
                                ? "no client certificate presented"
                                : req.client_cert_subject;
        std::string escaped;
        for (char c : subject)
        {
          if (c == '"' || c == '\\')
            escaped += '\\';
          escaped += c;
        }
        res.set_body(
          "{\"client_cert_subject\":\"" + escaped + "\"}", "application/json");
        return res;
      });

    // Demonstrates a plain bidirectional WebSocket: echoes back whatever
    // the client sends, text or binary.
    WebSocketHandlers echo_handlers;
    echo_handlers.on_open = [](WebSocketConnection& ws)
    { ws.send_text("connected to /ws/echo -- send me anything"); };
    echo_handlers.on_message =
      [](WebSocketConnection& ws, const std::string& message, bool is_binary)
    {
      if (is_binary)
      {
        ws.send_binary(message);
      }
      else
      {
        ws.send_text("echo: " + message);
      }
    };
    echo_handlers.on_close = [](WebSocketConnection&)
    { Logger::info("websocket", "/ws/echo connection closed"); };
    router.websocket("/ws/echo", echo_handlers);

    // Demonstrates genuine SERVER-initiated push: no message from the
    // client is required at all -- the server pushes the time every
    // second using the same non-blocking timer mechanism that paces
    // chunked HTTP responses and HTTP/2 streams.
    WebSocketHandlers clock_handlers;
    clock_handlers.on_open = [](WebSocketConnection& ws)
    {
      ws.send_text("connected to /ws/clock -- expect a message every second");
      ws.schedule_repeating(std::chrono::seconds(1),
        [](WebSocketConnection& ws)
        {
          time_t now = time(nullptr);
          ws.send_text("server time: " + std::to_string(now));
        });
    };
    clock_handlers.on_close = [](WebSocketConnection&)
    { Logger::info("websocket", "/ws/clock connection closed"); };
    router.websocket("/ws/clock", clock_handlers);
  }
} // namespace

int main(int argc, char* argv[])
{
  // Writing to a socket the peer already reset raises SIGPIPE by default,
  // which kills the whole process. MSG_NOSIGNAL on send() handles the
  // plain-TCP case; ignoring SIGPIPE globally covers OpenSSL internals
  // too, which don't offer an equivalent per-call flag.
  signal(SIGPIPE, SIG_IGN);

  int http_port = 8080;
  int https_port = 8443;
  std::string static_root = "./public";
  std::string cert_path = "./certs/server.crt";
  std::string key_path = "./certs/server.key";
  std::string client_ca_path = "";
  bool require_client_cert = false;
  unsigned int num_reactor_threads = std::thread::hardware_concurrency();
  if (num_reactor_threads == 0)
    num_reactor_threads = 4;

  if (argc > 1)
    http_port = std::stoi(argv[1]);
  if (argc > 2)
    https_port = std::stoi(argv[2]);
  if (argc > 3)
    static_root = argv[3];
  if (argc > 4)
    cert_path = argv[4];
  if (argc > 5)
    key_path = argv[5];
  if (argc > 6)
    client_ca_path = argv[6];
  if (argc > 7)
    require_client_cert = (std::string(argv[7]) == "true");
  if (argc > 8)
    num_reactor_threads = static_cast<unsigned int>(std::stoi(argv[8]));
  std::size_t max_connections_per_worker = 4096;
  if (argc > 9)
    max_connections_per_worker = static_cast<std::size_t>(std::stoull(argv[9]));
  num_reactor_threads = std::clamp(num_reactor_threads, 1u, 64u);
  max_connections_per_worker = std::clamp<std::size_t>(
    max_connections_per_worker, 1, 65536);

  TlsContext tls_context(
    cert_path, key_path, client_ca_path, require_client_cert, true);
  bool tls_ok = tls_context.is_valid();
  if (!tls_ok)
  {
    Logger::warn("main",
      "TLS context failed to initialize -- "
      "HTTPS reactors will not start; HTTP will still run.");
  }

  // One Router per port, shared read-only across all reactor threads for
  // that port once route registration (single-threaded, right here) is done.
  Router http_router(static_root);
  register_common_routes(http_router);

  Router https_router(static_root);
  register_common_routes(https_router);

  Logger::info("main",
    "Starting epoll reactor server: " + std::to_string(num_reactor_threads) +
      " reactor thread(s) per port (SO_REUSEPORT)");

  // Reactor objects live on the heap in main(), NOT inside each thread's
  // lambda -- so that after a shutdown signal, this scope can still
  // reach every one of them to call request_stop().
  std::vector<std::unique_ptr<Reactor>> http_reactors;
  std::vector<std::unique_ptr<Reactor>> https_reactors;
  for (unsigned int i = 0; i < num_reactor_threads; i++)
  {
    http_reactors.push_back(
      std::make_unique<Reactor>(http_port, http_router, nullptr,
                                max_connections_per_worker));
  }
  if (tls_ok)
  {
    for (unsigned int i = 0; i < num_reactor_threads; i++)
    {
      https_reactors.push_back(
        std::make_unique<Reactor>(https_port, https_router, &tls_context,
                                  max_connections_per_worker));
    }
  }

  // Block SIGTERM/SIGINT here, before spawning any reactor threads --
  // the mask is inherited, so the signal can only ever land on this
  // thread's sigwait() below, never on a reactor thread.
  sigset_t signal_set;
  sigemptyset(&signal_set);
  sigaddset(&signal_set, SIGTERM);
  sigaddset(&signal_set, SIGINT);
  pthread_sigmask(SIG_BLOCK, &signal_set, nullptr);

  std::vector<std::thread> threads;
  for (auto& reactor : http_reactors)
  {
    threads.emplace_back([r = reactor.get()] { r->run(); });
  }
  for (auto& reactor : https_reactors)
  {
    threads.emplace_back([r = reactor.get()] { r->run(); });
  }

  Logger::info("main", "HTTP  on http://0.0.0.0:" + std::to_string(http_port));
  if (tls_ok)
    Logger::info(
      "main", "HTTPS on https://0.0.0.0:" + std::to_string(https_port));

  int received_signal = 0;
  sigwait(&signal_set, &received_signal);
  Logger::info("main",
    "Received signal " + std::to_string(received_signal) +
      " -- beginning graceful shutdown");

  for (auto& reactor : http_reactors)
    reactor->request_stop();
  for (auto& reactor : https_reactors)
    reactor->request_stop();

  for (auto& t : threads)
    t.join(); // each reactor drains its own connections, bounded, before
              // returning

  Logger::info("main", "Shutdown complete");
  return 0;
}
