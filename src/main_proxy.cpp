#include "peb/backend_pool.hpp"
#include "peb/logger.hpp"
#include "peb/proxy_router.hpp"
#include "peb/proxy_server.hpp"
#include "peb/quic_reactor.hpp"
#include "peb/reactor.hpp"
#include "peb/router.hpp"
#include "peb/tls_context.hpp"
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <thread>
#include <vector>

namespace
{
  std::vector<std::string> split_comma_separated(const std::string& value)
  {
    std::vector<std::string> parts;
    std::stringstream ss(value);
    std::string part;
    while (std::getline(ss, part, ','))
    {
      if (!part.empty())
        parts.push_back(part);
    }
    return parts;
  }
} // namespace

int main(int argc, char* argv[])
{
  // Usage:
  //   webserver_proxy <listen_port> <backend1:port,backend2:port,...>
  //                    [health_check_path] [health_check_interval_seconds]
  //                    [tls_cert_path] [tls_key_path] [options]
  //
  // TLS is optional and only ever applies to the CLIENT-facing side
  // (TLS termination at the proxy) -- backend connections are always
  // plaintext HTTP in this implementation, which is the common setup
  // when backends live on a trusted internal network.
  if (argc < 3)
  {
    std::cerr << "Usage: " << argv[0]
              << " <listen_port> <backend1:port,backend2:port,...> "
                 "[health_check_path] [health_check_interval_seconds] "
                 "[tls_cert_path] [tls_key_path] [--workers N] "
                 "[--queue-limit N] [--backend-pool-size N] "
                 "[--client-timeout N] [--backend-timeout N] "
                 "[--connect-timeout N] [--request-deadline N] "
                 "[--https-port N] [--http3-port N]\n";
    std::cerr << "Example: " << argv[0]
              << " 8888 127.0.0.1:9001,127.0.0.1:9002 /api/health 5\n";
    return 1;
  }

  int listen_port = std::stoi(argv[1]);
  std::vector<std::string> backend_specs = split_comma_separated(argv[2]);
  std::string health_check_path = "/";
  int health_check_interval_seconds = 5;
  std::string cert_path;
  std::string key_path;
  ProxyConfig config;
  int https_port = 0;
  int http3_port = 0;
  int i = 3;
  auto is_option = [&](int index)
  { return index < argc && std::string(argv[index]).rfind("--", 0) == 0; };
  if (i < argc && !is_option(i))
    health_check_path = argv[i++];
  if (i < argc && !is_option(i))
    health_check_interval_seconds = std::stoi(argv[i++]);
  if (i < argc && !is_option(i))
  {
    if (i + 1 >= argc || is_option(i + 1))
    {
      Logger::error(
        "main", "TLS certificate and key paths must be supplied together");
      return 1;
    }
    cert_path = argv[i++];
    key_path = argv[i++];
  }
  for (; i < argc; i += 2)
  {
    if (i + 1 >= argc)
    {
      Logger::error("main", "Missing value for option " + std::string(argv[i]));
      return 1;
    }
    std::string option = argv[i];
    long long value = std::stoll(argv[i + 1]);
    if (value < 0)
    {
      Logger::error("main", "Negative value is invalid for " + option);
      return 1;
    }
    if (option == "--workers")
      config.worker_count = static_cast<std::size_t>(value);
    else if (option == "--queue-limit")
      config.max_queued_connections = static_cast<std::size_t>(value);
    else if (option == "--backend-pool-size")
      config.max_idle_backend_connections = static_cast<std::size_t>(value);
    else if (option == "--client-timeout")
      config.client_io_timeout = std::chrono::seconds(value);
    else if (option == "--backend-timeout")
      config.backend_io_timeout = std::chrono::seconds(value);
    else if (option == "--connect-timeout")
      config.backend_connect_timeout = std::chrono::seconds(value);
    else if (option == "--request-deadline")
      config.request_deadline = std::chrono::seconds(value);
    else if (option == "--https-port")
      https_port = static_cast<int>(value);
    else if (option == "--http3-port")
      http3_port = static_cast<int>(value);
    else
    {
      Logger::error("main", "Unknown option " + option);
      return 1;
    }
  }

  if (backend_specs.empty())
  {
    Logger::error("main", "No backends specified.");
    return 1;
  }
  auto valid_port = [](int port) { return port >= 1 && port <= 65535; };
  if (!valid_port(listen_port) || (https_port && !valid_port(https_port)) ||
      (http3_port && !valid_port(http3_port)))
  {
    Logger::error("main", "Listener ports must be in the range 1..65535");
    return 1;
  }

  // Block SIGTERM/SIGINT in this thread BEFORE constructing anything that
  // spawns a thread (BackendPool's health-check thread, ProxyServer's
  // ThreadPool workers) -- the mask is inherited, so none of those
  // threads can end up being the one the signal lands on. Only this
  // thread's later sigwait() call will ever actually consume it.
  sigset_t signal_set;
  sigemptyset(&signal_set);
  sigaddset(&signal_set, SIGTERM);
  sigaddset(&signal_set, SIGINT);
  pthread_sigmask(SIG_BLOCK, &signal_set, nullptr);

  const bool has_cert = !cert_path.empty() && !key_path.empty();
  if ((https_port || http3_port) && !has_cert)
  {
    Logger::error(
      "main", "--https-port and --http3-port require TLS cert/key arguments");
    return 1;
  }
  BackendPool backend_pool(backend_specs,
    health_check_path,
    std::chrono::seconds(health_check_interval_seconds),
    config.max_idle_backend_connections);

  std::unique_ptr<TlsContext> primary_tls_context;
  std::unique_ptr<TlsContext> protocol_tls_context;
  if (has_cert && !https_port && !http3_port)
  {
    // ProxyServer is built on the blocking thread-pool model and has no
    // HTTP/2 frame layer -- advertising "h2" via ALPN here would let a
    // client negotiate a protocol this server can't actually speak.
    primary_tls_context =
      std::make_unique<TlsContext>(cert_path, key_path, "", false, false);
    if (!primary_tls_context->is_valid())
    {
      Logger::warn("main",
        "TLS context failed to initialize -- "
        "falling back to plaintext HTTP on the client-facing side.");
      primary_tls_context.reset();
    }
  }
  if (has_cert && (https_port || http3_port))
  {
    protocol_tls_context =
      std::make_unique<TlsContext>(cert_path, key_path, "", false, true);
    if (!protocol_tls_context->is_valid())
    {
      Logger::error("main",
        "TLS context failed to initialize; protocol listeners disabled");
      return 1;
    }
  }

  ProxyServer proxy(
    listen_port, backend_pool, config, primary_tls_context.get());
  Router protocol_router("");
  protocol_router.set_fallback_handler(
    [&](const HttpRequest& request)
    {
      return proxy_buffered_request(request,
        backend_pool,
        config.backend_connect_timeout,
        config.backend_io_timeout,
        config.request_deadline);
    });
  std::unique_ptr<Reactor> https_reactor;
  std::unique_ptr<QuicReactor> http3_reactor;
  if (https_port)
    https_reactor = std::make_unique<Reactor>(
      https_port, protocol_router, protocol_tls_context.get());
  if (http3_port)
    http3_reactor = std::make_unique<QuicReactor>(
      static_cast<uint16_t>(http3_port), protocol_router, key_path, cert_path);
  std::thread proxy_thread([&proxy] { proxy.run(); });
  std::thread https_thread;
  std::thread http3_thread;
  if (https_reactor)
    https_thread = std::thread([&] { https_reactor->run(); });
  if (http3_reactor)
    http3_thread = std::thread([&] { http3_reactor->run(); });

  int received_signal = 0;
  sigwait(&signal_set, &received_signal);
  Logger::info("main",
    "Received signal " + std::to_string(received_signal) +
      " -- beginning graceful shutdown");

  proxy.stop();
  if (https_reactor)
    https_reactor->request_stop();
  if (http3_reactor)
    http3_reactor->stop();

  constexpr auto grace_period = std::chrono::seconds(10);
  Logger::info("main",
    "Waiting up to " + std::to_string(grace_period.count()) +
      "s for in-flight connections to drain (" +
      std::to_string(proxy.active_connections()) + " active)");

  if (proxy.wait_for_drain(grace_period))
  {
    Logger::info("main", "All connections drained cleanly");
  }
  else
  {
    Logger::warn("main",
      "Grace period expired with " +
        std::to_string(proxy.active_connections()) +
        " connection(s) still active -- forcing exit");
    std::_Exit(0);
  }

  proxy_thread.join();
  if (https_thread.joinable())
    https_thread.join();
  if (http3_thread.joinable())
    http3_thread.join();
  Logger::info("main", "Shutdown complete");
  return 0;
}
