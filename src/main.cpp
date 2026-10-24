#include "peb/logger.hpp"
#include "peb/router.hpp"
#include "peb/server.hpp"
#include "peb/quic_reactor.hpp"
#include "peb/tls_context.hpp"
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <memory>
#include <thread>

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

    // Demonstrates chunked transfer encoding: five chunks, sent 300ms
    // apart, with no Content-Length known ahead of time.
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
            std::this_thread::sleep_for(std::chrono::milliseconds(300));
            return "chunk " + std::to_string(*chunks_sent) + " of " +
                   std::to_string(total_chunks) + "\n";
          });
        return res;
      });

    // Demonstrates request-body parsing: works whether the client sends
    // Content-Length or Transfer-Encoding: chunked -- HttpRequest::parse
    // handles both transparently before the handler ever sees it.
    router.post("/api/echo",
      [](const HttpRequest& req)
      {
        HttpResponse res;
        res.set_body(req.body, "text/plain");
        return res;
      });

    // Demonstrates mTLS: reports the subject of the client certificate,
    // if one was presented and verified during the TLS handshake.
    router.get("/api/whoami",
      [](const HttpRequest& req)
      {
        HttpResponse res;
        std::string subject = req.client_cert_subject.empty()
                                ? "no client certificate presented"
                                : req.client_cert_subject;
        // Minimal JSON string escaping (backslash/quote) since the
        // subject can contain arbitrary characters from the cert.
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
  }
} // namespace

int main(int argc, char* argv[])
{
  int http_port = 8080;
  int https_port = 8443;
  int quic_port = 4433;
  std::string static_root = "./public";
  std::string cert_path = "./certs/server.crt";
  std::string key_path = "./certs/server.key";
  std::string client_ca_path = "";  // empty = mTLS disabled
  bool require_client_cert = false; // only relevant if client_ca_path is set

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
    quic_port = std::stoi(argv[8]);

  // The thread-pool server never implemented an HTTP/2 frame layer, so
  // it must not advertise "h2" via ALPN -- a real client would then try
  // to speak binary frames to a server that only understands HTTP/1.1
  // request lines.
  TlsContext tls_context(
    cert_path, key_path, client_ca_path, require_client_cert, false);
  bool tls_ok = tls_context.is_valid();
  if (!tls_ok)
  {
    Logger::warn("main",
      "TLS context failed to initialize -- HTTPS server will not start; "
      "HTTP will still run.");
  }

  Router http_router(static_root);
  register_common_routes(http_router);
  Server http_server(http_port, http_router, 8);

  Router https_router(static_root);
  register_common_routes(https_router);
  std::unique_ptr<Server> https_server;
  std::unique_ptr<QuicReactor> quic_server;
  if (tls_ok)
  {
    https_server =
      std::make_unique<Server>(https_port, https_router, 8, &tls_context);
    quic_server = std::make_unique<QuicReactor>(
      static_cast<uint16_t>(quic_port), https_router, key_path, cert_path);
  }

  // Block SIGTERM/SIGINT in this thread BEFORE spawning any others --
  // the mask is inherited, so every worker/reactor/health-check thread
  // spawned after this point also has them blocked. That means the
  // signal can only ever be delivered to whichever thread is blocked in
  // sigwait() below (this one), which sidesteps the usual headaches of
  // writing an async-signal-safe handler entirely: sigwait() is a normal
  // blocking call, so everything after it runs in an ordinary thread
  // context where logging, mutexes, and any other C++ code are all fine.
  sigset_t signal_set;
  sigemptyset(&signal_set);
  sigaddset(&signal_set, SIGTERM);
  sigaddset(&signal_set, SIGINT);
  pthread_sigmask(SIG_BLOCK, &signal_set, nullptr);

  std::thread http_thread([&http_server] { http_server.run(); });
  std::thread https_thread;
  std::thread quic_thread;
  if (https_server)
  {
    https_thread = std::thread([&https_server] { https_server->run(); });
    quic_thread = std::thread([&quic_server] { quic_server->run(); });
    Logger::info("main", "HTTP/3 over QUIC on UDP 0.0.0.0:" +
      std::to_string(quic_port));
  }

  int received_signal = 0;
  sigwait(&signal_set, &received_signal);
  Logger::info("main",
    "Received signal " + std::to_string(received_signal) +
      " -- beginning graceful shutdown");

  // Stop accepting NEW connections immediately (closes the listening
  // sockets); connections already in flight keep running.
  http_server.stop();
  if (https_server)
    https_server->stop();
  if (quic_server)
    quic_server->stop();

  constexpr auto grace_period = std::chrono::seconds(10);
  Logger::info("main",
    "Waiting up to " + std::to_string(grace_period.count()) +
      "s for in-flight connections to drain "
      "(http: " +
      std::to_string(http_server.active_connections()) + " active" +
      (https_server
          ? ", https: " + std::to_string(https_server->active_connections()) +
              " active"
          : "") +
      ")");

  bool http_drained = http_server.wait_for_drain(grace_period);
  bool https_drained =
    !https_server || https_server->wait_for_drain(grace_period);

  if (http_drained && https_drained)
  {
    Logger::info("main", "All connections drained cleanly");
  }
  else
  {
    // A small number of stubborn connections can genuinely hold a
    // thread-pool worker thread forever (e.g. std::thread has no
    // built-in cancellation) -- rather than let a handful of clients
    // block the entire process from ever exiting, we accept an
    // unclean-but-bounded exit here. This is the same tradeoff real
    // servers make with a configurable "shutdown timeout".
    Logger::warn("main",
      "Grace period expired with connections still active "
      "(http: " +
        std::to_string(http_server.active_connections()) +
        (https_server
            ? ", https: " + std::to_string(https_server->active_connections())
            : "") +
        ") -- forcing exit");
    std::_Exit(0); // skip further destructors/joins; we've already done the
                   // graceful part
  }

  http_thread.join();
  if (https_thread.joinable())
    https_thread.join();
  if (quic_thread.joinable())
    quic_thread.join();

  Logger::info("main", "Shutdown complete");
  return 0;
}
