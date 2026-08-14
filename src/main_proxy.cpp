#include "peb/backend_pool.hpp"
#include "peb/logger.hpp"
#include "peb/proxy_server.hpp"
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
  //                    [tls_cert_path] [tls_key_path]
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
                 "[tls_cert_path] [tls_key_path]\n";
    std::cerr << "Example: " << argv[0]
              << " 8888 127.0.0.1:9001,127.0.0.1:9002 /api/health 5\n";
    return 1;
  }

  int listen_port = std::stoi(argv[1]);
  std::vector<std::string> backend_specs = split_comma_separated(argv[2]);
  std::string health_check_path = (argc > 3) ? argv[3] : "/";
  int health_check_interval_seconds = (argc > 4) ? std::stoi(argv[4]) : 5;

  if (backend_specs.empty())
  {
    Logger::error("main", "No backends specified.");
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

  BackendPool backend_pool(backend_specs,
    health_check_path,
    std::chrono::seconds(health_check_interval_seconds));

  std::unique_ptr<TlsContext> tls_context;
  if (argc > 6)
  {
    // ProxyServer is built on the blocking thread-pool model and has no
    // HTTP/2 frame layer -- advertising "h2" via ALPN here would let a
    // client negotiate a protocol this server can't actually speak.
    tls_context =
      std::make_unique<TlsContext>(argv[5], argv[6], "", false, false);
    if (!tls_context->is_valid())
    {
      Logger::warn("main",
        "TLS context failed to initialize -- "
        "falling back to plaintext HTTP on the client-facing side.");
      tls_context.reset();
    }
  }

  ProxyServer proxy(listen_port, backend_pool, 16, tls_context.get());
  std::thread proxy_thread([&proxy] { proxy.run(); });

  int received_signal = 0;
  sigwait(&signal_set, &received_signal);
  Logger::info("main",
    "Received signal " + std::to_string(received_signal) +
      " -- beginning graceful shutdown");

  proxy.stop();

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
  Logger::info("main", "Shutdown complete");
  return 0;
}
