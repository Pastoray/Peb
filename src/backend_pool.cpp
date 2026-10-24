#include "peb/backend_pool.hpp"
#include "peb/logger.hpp"
#include <cstring>
#include <iostream>
#include <netdb.h>
#include <netinet/in.h>
#include <sstream>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace
{

  std::pair<std::string, int> parse_host_port(const std::string& spec)
  {
    auto colon_pos = spec.find(':');
    if (colon_pos == std::string::npos)
    {
      throw std::invalid_argument("backend spec missing port: " + spec);
    }
    std::string host = spec.substr(0, colon_pos);
    std::string port_str = spec.substr(colon_pos + 1);
    int port = std::stoi(port_str);
    if (host.empty() || port_str.empty())
      throw std::invalid_argument(
        "backend spec has empty host or port: " + spec);

    return { host, port };
  }

} // namespace

int connect_with_timeout(const std::string& host, int port, int timeout_seconds)
{
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* result = nullptr;

  if (getaddrinfo(
        host.c_str(), std::to_string(port).c_str(), &hints, &result) != 0)
  {
    return -1;
  }

  int sock_fd = -1;
  for (addrinfo* rp = result; rp != nullptr; rp = rp->ai_next)
  {
    sock_fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (sock_fd < 0)
      continue;

    timeval timeout{ timeout_seconds, 0 };
    setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(sock_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    if (connect(sock_fd, rp->ai_addr, rp->ai_addrlen) == 0)
      break;

    close(sock_fd);
    sock_fd = -1;
  }
  freeaddrinfo(result);
  return sock_fd;
}

BackendPool::BackendPool(const std::vector<std::string>& backend_specs,
  std::string health_check_path, std::chrono::seconds health_check_interval,
  std::size_t max_idle_connections)
    : health_check_path_(std::move(health_check_path)),
      health_check_interval_(health_check_interval),
      max_idle_connections_(max_idle_connections)
{
  for (const auto& spec : backend_specs)
  {
    try
    {
      auto [host, port] = parse_host_port(spec);
      backends_.push_back(std::make_unique<Backend>(
        host, port, max_idle_connections_));
      Logger::info("backend_pool",
        "Backend registered: " + host + ":" + std::to_string(port));
    }
    catch (const std::exception& e)
    {
      // Log the warning but let the pool finish construction safely
      Logger::warn(
        "backend_pool", "Skipping invalid backend specification: " + spec);
    }
  }
  health_check_thread_ = std::thread([this] { health_check_loop(); });
}

BackendPool::~BackendPool()
{
  stopping_ = true;
  if (health_check_thread_.joinable())
    health_check_thread_.join();
}

Backend* BackendPool::pick_backend()
{
  if (backends_.empty())
    return nullptr;

  // Try each backend once, starting from the next round-robin position --
  // this guarantees we check every backend exactly once per call even
  // under concurrent access, without needing a lock (the fetch_add gives
  // each caller a distinct starting offset).
  std::size_t start =
    round_robin_index_.fetch_add(1, std::memory_order_relaxed);
  for (std::size_t i = 0; i < backends_.size(); i++)
  {
    Backend* candidate = backends_[(start + i) % backends_.size()].get();
    if (candidate->healthy.load(std::memory_order_relaxed))
      return candidate;
  }
  return nullptr; // every backend is currently unhealthy
}

bool BackendPool::probe_backend(const Backend& backend) const
{
  int sock_fd = connect_with_timeout(backend.host, backend.port, 2);
  if (sock_fd < 0)
    return false;

  std::string request = "GET " + health_check_path_ +
                        " HTTP/1.1\r\n"
                        "Host: " +
                        backend.host +
                        "\r\n"
                        "Connection: close\r\n\r\n";
  if (send(sock_fd, request.data(), request.size(), MSG_NOSIGNAL) < 0)
  {
    Logger::warn("backend_pool", "2");
    close(sock_fd);
    return false;
  }

  // We don't need to parse the response at all for a health check --
  // just confirm the backend accepted the connection and sent SOMETHING
  // back starting with "HTTP/", proving it's alive and speaking HTTP.
  char buf[16];
  ssize_t n = recv(sock_fd, buf, sizeof(buf) - 1, 0);
  close(sock_fd);

  if (n <= 0)
  {
    Logger::warn("backend_pool", "3");
    return false;
  }
  buf[n] = '\0';
  return std::strncmp(buf, "HTTP/", 5) == 0;
}

void BackendPool::health_check_loop()
{
  while (!stopping_)
  {
    for (auto& backend : backends_)
    {
      bool was_healthy = backend->healthy.load(std::memory_order_relaxed);
      bool is_healthy = probe_backend(*backend);
      backend->healthy.store(is_healthy, std::memory_order_relaxed);

      if (was_healthy != is_healthy)
      {
        Logger::warn("backend_pool",
          "Backend " + backend->host + ":" + std::to_string(backend->port) +
            " is now " + (is_healthy ? "HEALTHY" : "UNHEALTHY"));
      }
    }

    // Sleep in small increments so destruction doesn't have to wait
    // out a potentially long health_check_interval_ before stopping_
    // is noticed.
    for (int elapsed = 0;
      elapsed < health_check_interval_.count() && !stopping_;
      elapsed++)
    {
      std::this_thread::sleep_for(std::chrono::seconds(1));
    }
  }
}
