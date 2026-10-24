#include "peb/backend_pool.hpp"
#include "peb/hpack.hpp"
#include "peb/http3_connection.hpp"
#include "peb/metrics.hpp"
#include "peb/proxy_router.hpp"
#include "peb/proxy_server.hpp"
#include "peb/qpack.hpp"
#include "peb/quic_transport.hpp"
#include "peb/reactor.hpp"
#include "peb/router.hpp"
#include "peb/tls_context.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstring>
#include <gtest/gtest.h>
#include <iostream>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <numeric>
#include <openssl/ssl.h>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace
{
  using namespace std::chrono_literals;

  int reserve_port()
  {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
      return -1;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
    {
      close(fd);
      return -1;
    }
    socklen_t length = sizeof(address);
    getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length);
    int port = ntohs(address.sin_port);
    close(fd);
    return port;
  }

  bool send_all(int fd, std::string_view data)
  {
    std::size_t offset = 0;
    while (offset < data.size())
    {
      auto n =
        send(fd, data.data() + offset, data.size() - offset, MSG_NOSIGNAL);
      if (n <= 0)
        return false;
      offset += static_cast<std::size_t>(n);
    }
    return true;
  }

  std::string read_until(int fd, const std::string& delimiter)
  {
    std::string data;
    char ch;
    while (data.size() < 64 * 1024)
    {
      auto n = recv(fd, &ch, 1, 0);
      if (n <= 0)
        return {};
      data.push_back(ch);
      if (data.size() >= delimiter.size() &&
          data.compare(
            data.size() - delimiter.size(), delimiter.size(), delimiter) == 0)
        return data;
    }
    return {};
  }

  std::string header_value(const std::string& headers, const std::string& name)
  {
    std::istringstream input(headers);
    std::string line;
    std::getline(input, line);
    while (std::getline(input, line))
    {
      if (!line.empty() && line.back() == '\r')
        line.pop_back();
      auto colon = line.find(':');
      if (colon == std::string::npos)
        continue;
      std::string key = line.substr(0, colon);
      for (char& c : key)
        c = static_cast<char>(std::tolower(c));
      std::string wanted = name;
      for (char& c : wanted)
        c = static_cast<char>(std::tolower(c));
      if (key != wanted)
        continue;
      auto start = line.find_first_not_of(" \t", colon + 1);
      return start == std::string::npos ? "" : line.substr(start);
    }
    return {};
  }

  class MockBackend
  {
  public:
    MockBackend()
    {
      listener_ = socket(AF_INET, SOCK_STREAM, 0);
      int reuse = 1;
      setsockopt(listener_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
      sockaddr_in address{};
      address.sin_family = AF_INET;
      address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      address.sin_port = 0;
      if (listener_ < 0 ||
          bind(listener_,
            reinterpret_cast<sockaddr*>(&address),
            sizeof(address)) != 0 ||
          listen(listener_, 64) != 0)
        throw std::runtime_error("failed to start mock backend");
      socklen_t length = sizeof(address);
      getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &length);
      port_ = ntohs(address.sin_port);
      accept_thread_ = std::thread([this] { accept_loop(); });
    }

    ~MockBackend()
    {
      running_ = false;
      if (listener_ >= 0)
        close(listener_);
      if (accept_thread_.joinable())
        accept_thread_.join();
      for (auto& worker : workers_)
        if (worker.joinable())
          worker.join();
    }

    int port() const { return port_; }
    bool upload_disconnected() const { return upload_disconnected_.load(); }
    bool chunked_trailer_seen() const { return chunked_trailer_seen_.load(); }
    bool response_disconnected() const { return response_disconnected_.load(); }
    uint64_t accepted_connections() const
    {
      return accepted_connections_.load();
    }

  private:
    void accept_loop()
    {
      while (running_)
      {
        pollfd event{ listener_, POLLIN, 0 };
        if (poll(&event, 1, 100) <= 0)
          continue;
        int fd = accept(listener_, nullptr, nullptr);
        if (fd >= 0)
        {
          ++accepted_connections_;
          workers_.emplace_back([this, fd] { handle(fd); });
        }
      }
    }

    void handle(int fd)
    {
      timeval timeout{ 3, 0 };
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
      while (true)
      {
        std::string headers = read_until(fd, "\r\n\r\n");
        if (headers.empty())
          break;
        std::istringstream first(headers);
        std::string method, path, version;
        first >> method >> path >> version;
        bool request_close = header_value(headers, "Connection") == "close";
        if (path == "/health")
        {
          send_all(fd,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: "
            "close\r\n\r\nok");
          break;
        }
        if (path == "/fast")
        {
          std::string response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                                 "Connection: keep-alive\r\n\r\nok";
          if (!send_all(fd, response))
            break;
          continue;
        }
        if (path == "/truncated")
        {
          send_all(fd,
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: "
            "close\r\n\r\nshort");
          break;
        }
        if (path == "/slow-download" || path == "/disconnect-download")
        {
          const std::size_t size =
            path == "/slow-download" ? 2 * 1024 * 1024 : 32 * 1024 * 1024;
          std::string response =
            "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(size) +
            "\r\nConnection: close\r\n\r\n";
          bool ok = send_all(fd, response);
          std::string block(8192, 'd');
          std::size_t sent = 0;
          while (ok && sent < size)
          {
            std::size_t n = std::min(block.size(), size - sent);
            ok = send_all(fd, std::string_view(block.data(), n));
            sent += n;
            if (path == "/slow-download")
              std::this_thread::sleep_for(1ms);
          }
          if (!ok)
            response_disconnected_ = true;
          break;
        }
        if (method == "POST")
        {
          std::string transfer = header_value(headers, "Transfer-Encoding");
          std::string length = header_value(headers, "Content-Length");
          std::size_t received = 0;
          if (transfer == "chunked")
          {
            while (true)
            {
              std::string line = read_until_line(fd);
              if (line.empty())
              {
                close(fd);
                return;
              }
              auto semicolon = line.find(';');
              if (semicolon != std::string::npos)
                line.resize(semicolon);
              std::size_t chunk = 0;
              try
              {
                chunk = std::stoul(line, nullptr, 16);
              }
              catch (...)
              {
                close(fd);
                return;
              }
              if (!chunk)
              {
                while (true)
                {
                  auto trailer = read_until_line(fd);
                  if (trailer.empty())
                    break;
                  if (trailer.find("X-Proof: intact") != std::string::npos)
                    chunked_trailer_seen_ = true;
                }
                break;
              }
              if (!discard_exact(fd, chunk) || !discard_exact(fd, 2))
              {
                close(fd);
                return;
              }
              received += chunk;
            }
          }
          else
          {
            std::size_t expected = 0;
            try
            {
              expected = length.empty() ? 0 : std::stoull(length);
            }
            catch (...)
            {
              close(fd);
              return;
            }
            while (received < expected)
            {
              char buf[8192];
              std::size_t want = std::min(sizeof(buf), expected - received);
              auto n = recv(fd, buf, want, 0);
              if (n <= 0)
              {
                upload_disconnected_ = true;
                close(fd);
                return;
              }
              received += static_cast<std::size_t>(n);
            }
          }
          std::string body = std::to_string(received);
          std::string response =
            "HTTP/1.1 200 OK\r\nContent-Length: " +
            std::to_string(body.size()) + "\r\nX-Trailer-Seen: " +
            std::string(chunked_trailer_seen_ ? "yes" : "no") +
            "\r\nConnection: keep-alive\r\n\r\n" + body;
          if (!send_all(fd, response) || request_close)
            break;
          continue;
        }
        send_all(fd,
          "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: "
          "close\r\n\r\n");
        break;
      }
      close(fd);
    }

    static std::string read_until_line(int fd)
    {
      std::string line;
      char c;
      while (line.size() < 8192)
      {
        auto n = recv(fd, &c, 1, 0);
        if (n <= 0)
          return {};
        line.push_back(c);
        if (c == '\n')
          break;
      }
      if (line.size() >= 2 && line.substr(line.size() - 2) == "\r\n")
        line.resize(line.size() - 2);
      return line;
    }

    static bool discard_exact(int fd, std::size_t length)
    {
      char buffer[8192];
      while (length)
      {
        auto n = recv(fd, buffer, std::min(length, sizeof(buffer)), 0);
        if (n <= 0)
          return false;
        length -= static_cast<std::size_t>(n);
      }
      return true;
    }

    int listener_ = -1;
    int port_ = 0;
    std::atomic<bool> running_{ true };
    std::thread accept_thread_;
    std::atomic<bool> upload_disconnected_{ false };
    std::atomic<bool> chunked_trailer_seen_{ false };
    std::atomic<bool> response_disconnected_{ false };
    std::atomic<uint64_t> accepted_connections_{ 0 };
    std::vector<std::thread> workers_;
  };

  class RunningProxy
  {
  public:
    explicit RunningProxy(
      std::size_t workers = 4, bool tls = false, bool log_requests = false)
        : backend_(),
          backend_pool_(
            { "127.0.0.1:" + std::to_string(backend_.port()) }, "/health", 1h),
          tls_context_(tls ? std::make_unique<TlsContext>("certs/server.crt",
                               "certs/server.key", "", false, false)
                           : nullptr),
          proxy_port_(reserve_port()),
          proxy_(proxy_port_, backend_pool_, workers, tls_context_.get(),
            log_requests)
    {
      if (tls && (!tls_context_ || !tls_context_->is_valid()))
        throw std::runtime_error("test TLS context failed to load");
      thread_ = std::thread([this] { proxy_.run(); });
      wait_until_listening(tls);
    }

    ~RunningProxy()
    {
      proxy_.stop();
      proxy_.wait_for_drain(8s);
      if (thread_.joinable())
        thread_.join();
    }

    int port() const { return proxy_port_; }
    MockBackend& backend() { return backend_; }
    ProxyServer& proxy() { return proxy_; }
    BackendPool& backend_pool() { return backend_pool_; }

  private:
    void wait_until_listening(bool tls)
    {
      auto deadline = std::chrono::steady_clock::now() + 5s;
      while (std::chrono::steady_clock::now() < deadline)
      {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(proxy_port_);
        if (connect(
              fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0)
        {
          if (tls)
          {
            SSL_CTX* client_context = SSL_CTX_new(TLS_client_method());
            SSL_CTX_set_verify(client_context, SSL_VERIFY_NONE, nullptr);
            SSL* ssl = SSL_new(client_context);
            SSL_set_fd(ssl, fd);
            if (SSL_connect(ssl) == 1)
              SSL_shutdown(ssl);
            SSL_free(ssl);
            SSL_CTX_free(client_context);
          }
          close(fd);
          return;
        }
        close(fd);
        std::this_thread::sleep_for(10ms);
      }
      throw std::runtime_error("test proxy failed to listen");
    }

    MockBackend backend_;
    BackendPool backend_pool_;
    std::unique_ptr<TlsContext> tls_context_;
    int proxy_port_;
    ProxyServer proxy_;
    std::thread thread_;
  };

  int connect_local(int port)
  {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    timeval timeout{ 10, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) !=
        0)
    {
      close(fd);
      return -1;
    }
    return fd;
  }

  std::string read_response(int fd)
  {
    std::string response;
    char buffer[65536];
    while (true)
    {
      auto n = recv(fd, buffer, sizeof(buffer), 0);
      if (n <= 0)
        break;
      response.append(buffer, static_cast<std::size_t>(n));
    }
    return response;
  }

  bool ssl_read_exact(SSL* ssl, void* output, std::size_t length)
  {
    auto* data = static_cast<char*>(output);
    std::size_t offset = 0;
    while (offset < length)
    {
      int n = SSL_read(ssl,
        data + offset,
        static_cast<int>(std::min<std::size_t>(length - offset, 16384)));
      if (n <= 0)
        return false;
      offset += static_cast<std::size_t>(n);
    }
    return true;
  }

  class RunningH2Frontend
  {
  public:
    RunningH2Frontend()
        : backend_(),
          backend_pool_(
            { "127.0.0.1:" + std::to_string(backend_.port()) }, "/health", 1h),
          router_(""),
          tls_context_("certs/server.crt", "certs/server.key", "", false, true),
          port_(reserve_port()), reactor_(port_, router_, &tls_context_)
    {
      router_.set_fallback_handler(
        [this](const HttpRequest& request)
        {
          return proxy_buffered_request(request, backend_pool_, 5s, 5s, 10s);
        });
      thread_ = std::thread([this] { reactor_.run(); });
      auto deadline = std::chrono::steady_clock::now() + 5s;
      SSL_CTX* probe_context = SSL_CTX_new(TLS_client_method());
      SSL_CTX_set_verify(probe_context, SSL_VERIFY_NONE, nullptr);
      while (std::chrono::steady_clock::now() < deadline)
      {
        int fd = connect_local(port_);
        if (fd >= 0)
        {
          SSL* ssl = SSL_new(probe_context);
          SSL_set_fd(ssl, fd);
          bool ready = SSL_connect(ssl) == 1;
          SSL_free(ssl);
          close(fd);
          if (ready)
            break;
        }
        std::this_thread::sleep_for(10ms);
      }
      SSL_CTX_free(probe_context);
    }

    ~RunningH2Frontend()
    {
      reactor_.request_stop();
      if (thread_.joinable())
        thread_.join();
    }
    int port() const { return port_; }

  private:
    MockBackend backend_;
    BackendPool backend_pool_;
    Router router_;
    TlsContext tls_context_;
    int port_;
    Reactor reactor_;
    std::thread thread_;
  };

  uint64_t metric_value(const std::string& name)
  {
    std::istringstream input(ServerMetrics::instance().prometheus());
    std::string line;
    while (std::getline(input, line))
    {
      if (line.rfind(name + " ", 0) == 0)
        return static_cast<uint64_t>(std::stoull(line.substr(name.size() + 1)));
    }
    return 0;
  }
} // namespace

TEST(ProxyIntegrationTest, StreamsSlowDownloadAndPreservesChunkedTrailers)
{
  RunningProxy proxy;
  int fd = connect_local(proxy.port());
  ASSERT_GE(fd, 0);
  ASSERT_TRUE(send_all(fd,
    "POST /chunked HTTP/1.1\r\nHost: localhost\r\n"
    "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    "4\r\ntest\r\n0\r\nX-Proof: intact\r\n\r\n"));
  std::string response = read_response(fd);
  close(fd);
  EXPECT_NE(response.find("200 OK"), std::string::npos);
  EXPECT_NE(response.find("X-Trailer-Seen: yes"), std::string::npos);
  EXPECT_NE(response.find("\r\n\r\n4"), std::string::npos);
  EXPECT_TRUE(proxy.backend().chunked_trailer_seen());

  fd = connect_local(proxy.port());
  ASSERT_GE(fd, 0);
  ASSERT_TRUE(send_all(fd,
    "GET /slow-download HTTP/1.1\r\nHost: localhost\r\n"
    "Connection: close\r\n\r\n"));
  response = read_response(fd);
  close(fd);
  EXPECT_NE(response.find("200 OK"), std::string::npos);
  EXPECT_EQ(response.size(), 2 * 1024 * 1024 + response.find("\r\n\r\n") + 4);
}

TEST(ProxyIntegrationTest, StreamsLargeUploadAndPropagatesClientDisconnect)
{
  RunningProxy proxy;
  int fd = connect_local(proxy.port());
  ASSERT_GE(fd, 0);
  constexpr std::size_t body_size = 2 * 1024 * 1024;
  ASSERT_TRUE(send_all(fd,
    "POST /upload HTTP/1.1\r\nHost: localhost\r\n"
    "Content-Length: 2097152\r\nConnection: close\r\n\r\n"));
  std::string block(8192, 'u');
  for (std::size_t sent = 0; sent < body_size; sent += block.size())
  {
    ASSERT_TRUE(send_all(fd, block));
    std::this_thread::sleep_for(1ms);
  }
  std::string response = read_response(fd);
  close(fd);
  EXPECT_NE(response.find("200 OK"), std::string::npos);
  EXPECT_NE(response.find("\r\n\r\n2097152"), std::string::npos);

  fd = connect_local(proxy.port());
  ASSERT_GE(fd, 0);
  ASSERT_TRUE(send_all(fd,
    "POST /upload HTTP/1.1\r\nHost: localhost\r\n"
    "Content-Length: 1048576\r\nConnection: close\r\n\r\n"));
  ASSERT_TRUE(send_all(fd, std::string(4096, 'x')));
  shutdown(fd, SHUT_RDWR);
  close(fd);
  auto deadline = std::chrono::steady_clock::now() + 5s;
  while (!proxy.backend().upload_disconnected() &&
         std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(10ms);
  EXPECT_TRUE(proxy.backend().upload_disconnected());
}

TEST(ProxyIntegrationTest, StopsUpstreamReadWhenDownstreamClientDisconnects)
{
  RunningProxy proxy;
  int fd = connect_local(proxy.port());
  ASSERT_GE(fd, 0);
  ASSERT_TRUE(send_all(fd,
    "GET /disconnect-download HTTP/1.1\r\nHost: localhost\r\n"
    "Connection: close\r\n\r\n"));
  std::string headers = read_until(fd, "\r\n\r\n");
  ASSERT_NE(headers.find("200 OK"), std::string::npos);
  shutdown(fd, SHUT_RDWR);
  close(fd);
  auto deadline = std::chrono::steady_clock::now() + 8s;
  while (!proxy.backend().response_disconnected() &&
         std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(10ms);
  EXPECT_TRUE(proxy.backend().response_disconnected());
}

TEST(ProxyIntegrationTest, ReturnsTruncatedUpstreamBodyAsIncomplete)
{
  RunningProxy proxy;
  int fd = connect_local(proxy.port());
  ASSERT_GE(fd, 0);
  ASSERT_TRUE(send_all(fd,
    "GET /truncated HTTP/1.1\r\nHost: localhost\r\n"
    "Connection: close\r\n\r\n"));
  std::string response = read_response(fd);
  close(fd);
  EXPECT_NE(response.find("Content-Length: 100"), std::string::npos);
  EXPECT_NE(response.find("\r\n\r\nshort"), std::string::npos);
  EXPECT_LT(response.size(), 100 + response.find("\r\n\r\n") + 4);
}

TEST(ProxyIntegrationTest, InactivityTimeoutReleasesStalledUploadWorker)
{
  RunningProxy proxy(1);
  int fd = connect_local(proxy.port());
  ASSERT_GE(fd, 0);
  ASSERT_TRUE(send_all(fd,
    "POST /upload HTTP/1.1\r\nHost: localhost\r\n"
    "Content-Length: 1000000\r\nConnection: close\r\n\r\n"));
  auto started = std::chrono::steady_clock::now();
  std::string response = read_response(fd);
  auto elapsed = std::chrono::steady_clock::now() - started;
  close(fd);
  EXPECT_NE(response.find("502 Bad Gateway"), std::string::npos);
  EXPECT_GE(elapsed, 4s);
  EXPECT_LT(elapsed, 8s);
}

TEST(ProxyIntegrationTest, RejectsConnectionsWhenWorkerAndQueueAreFull)
{
  RunningProxy proxy(1);
  uint64_t baseline = metric_value("peb_rejected_connections_total");
  std::vector<int> clients;
  int active = connect_local(proxy.port());
  ASSERT_GE(active, 0);
  ASSERT_TRUE(send_all(active,
    "POST /upload HTTP/1.1\r\nHost: localhost\r\n"
    "Content-Length: 1000000\r\n\r\n"));
  clients.push_back(active);
  auto deadline = std::chrono::steady_clock::now() + 2s;
  while (proxy.proxy().active_connections() == 0 &&
         std::chrono::steady_clock::now() < deadline)
    std::this_thread::sleep_for(10ms);
  ASSERT_EQ(proxy.proxy().active_connections(), 1);
  for (int i = 0; i < 3; ++i)
    clients.push_back(connect_local(proxy.port()));
  std::this_thread::sleep_for(300ms);
  EXPECT_GT(metric_value("peb_rejected_connections_total"), baseline);
  for (int client : clients)
    if (client >= 0)
      close(client);
}

TEST(ProxyIntegrationTest, ServesTlsClientConnections)
{
  RunningProxy proxy(2, true);
  SSL_CTX* context = SSL_CTX_new(TLS_client_method());
  ASSERT_NE(context, nullptr);
  SSL_CTX_set_verify(context, SSL_VERIFY_NONE, nullptr);
  int fd = connect_local(proxy.port());
  ASSERT_GE(fd, 0);
  SSL* ssl = SSL_new(context);
  ASSERT_NE(ssl, nullptr);
  SSL_set_fd(ssl, fd);
  ASSERT_EQ(SSL_connect(ssl), 1);
  const std::string request =
    "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
  ASSERT_EQ(SSL_write(ssl, request.data(), static_cast<int>(request.size())),
    static_cast<int>(request.size()));
  std::string response;
  char buffer[4096];
  int n;
  while ((n = SSL_read(ssl, buffer, sizeof(buffer))) > 0)
    response.append(buffer, static_cast<std::size_t>(n));
  EXPECT_NE(response.find("200 OK"), std::string::npos);
  EXPECT_NE(response.find("\r\n\r\nok"), std::string::npos);
  SSL_free(ssl);
  SSL_CTX_free(context);
  close(fd);
}

TEST(ProxyIntegrationTest, ReusesPersistentBackendConnection)
{
  RunningProxy proxy;
  std::this_thread::sleep_for(50ms); // let the initial health probe finish
  const auto baseline = proxy.backend().accepted_connections();
  for (int i = 0; i < 2; ++i)
  {
    int fd = connect_local(proxy.port());
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(send_all(fd,
      "GET /fast HTTP/1.1\r\nHost: localhost\r\n"
      "Connection: close\r\n\r\n"));
    std::string response = read_response(fd);
    close(fd);
    EXPECT_NE(response.find("200 OK"), std::string::npos);
    EXPECT_NE(response.find("\r\n\r\nok"), std::string::npos);
  }
  EXPECT_EQ(proxy.backend().accepted_connections(), baseline + 1);
}

TEST(ProxyLoadTest, SustainedConcurrentRequestsReportThroughputAndTailLatency)
{
  RunningProxy proxy(8);
  constexpr std::size_t worker_count = 8;
  constexpr auto load_duration = 2s;
  std::atomic<bool> start{ false };
  std::atomic<uint64_t> completed{ 0 };
  std::atomic<uint64_t> errors{ 0 };
  std::mutex latency_mutex;
  std::vector<double> latency_ms;
  latency_ms.reserve(16000);
  std::vector<std::thread> workers;
  auto load_start = std::chrono::steady_clock::now();
  auto load_end = load_start + load_duration;

  for (std::size_t worker = 0; worker < worker_count; ++worker)
  {
    workers.emplace_back(
      [&]
      {
        while (!start.load(std::memory_order_acquire))
          std::this_thread::yield();
        while (std::chrono::steady_clock::now() < load_end)
        {
          auto request_start = std::chrono::steady_clock::now();
          int fd = connect_local(proxy.port());
          if (fd < 0)
          {
            ++errors;
            continue;
          }
          bool sent = send_all(fd,
            "GET /fast HTTP/1.1\r\nHost: localhost\r\n"
            "Connection: close\r\n\r\n");
          std::string response = sent ? read_response(fd) : std::string{};
          close(fd);
          auto elapsed = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - request_start)
                           .count();
          if (response.find("200 OK") == std::string::npos ||
              response.find("\r\n\r\nok") == std::string::npos)
          {
            ++errors;
            continue;
          }
          ++completed;
          std::lock_guard<std::mutex> lock(latency_mutex);
          latency_ms.push_back(elapsed);
        }
      });
  }

  load_start = std::chrono::steady_clock::now();
  load_end = load_start + load_duration;
  start.store(true, std::memory_order_release);
  for (auto& worker : workers)
    worker.join();
  const double duration_seconds =
    std::chrono::duration<double>(std::chrono::steady_clock::now() - load_start)
      .count();

  ASSERT_EQ(errors.load(), 0u);
  ASSERT_GT(completed.load(), 100u);
  ASSERT_FALSE(latency_ms.empty());
  std::sort(latency_ms.begin(), latency_ms.end());
  auto percentile = [&](double p)
  {
    const auto index = static_cast<std::size_t>(
      std::ceil(p * static_cast<double>(latency_ms.size())) - 1.0);
    return latency_ms[std::min(index, latency_ms.size() - 1)];
  };
  const double throughput = completed / duration_seconds;
  const double p50 = percentile(0.50);
  const double p95 = percentile(0.95);
  const double p99 = percentile(0.99);
  std::cout << "Proxy load: " << completed << " requests in "
            << duration_seconds << " s; " << throughput
            << " requests/s; latency p50/p95/p99 = " << p50 << "/" << p95 << "/"
            << p99 << " ms\n";
  RecordProperty("throughput_requests_per_second", throughput);
  RecordProperty("latency_p50_ms", p50);
  RecordProperty("latency_p95_ms", p95);
  RecordProperty("latency_p99_ms", p99);
}

TEST(ProxyProtocolTest, Http2TlsReactorForwardsRequestsToBackend)
{
  RunningH2Frontend frontend;
  int fd = connect_local(frontend.port());
  ASSERT_GE(fd, 0);
  SSL_CTX* context = SSL_CTX_new(TLS_client_method());
  ASSERT_NE(context, nullptr);
  SSL_CTX_set_verify(context, SSL_VERIFY_NONE, nullptr);
  SSL* ssl = SSL_new(context);
  ASSERT_NE(ssl, nullptr);
  SSL_set_fd(ssl, fd);
  const unsigned char alpn[] = { 2, 'h', '2' };
  ASSERT_EQ(SSL_set_alpn_protos(ssl, alpn, sizeof(alpn)), 0);
  ASSERT_EQ(SSL_connect(ssl), 1);
  const unsigned char* selected = nullptr;
  unsigned int selected_length = 0;
  SSL_get0_alpn_selected(ssl, &selected, &selected_length);
  ASSERT_EQ(
    std::string(reinterpret_cast<const char*>(selected), selected_length),
    "h2");

  const std::string preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  ASSERT_EQ(SSL_write(ssl, preface.data(), static_cast<int>(preface.size())),
    static_cast<int>(preface.size()));
  const char settings[9] = { 0, 0, 0, 4, 0, 0, 0, 0, 0 };
  ASSERT_EQ(SSL_write(ssl, settings, sizeof(settings)), sizeof(settings));

  hpack::Encoder encoder;
  auto block = encoder.encode({ { ":method", "GET" },
    { ":scheme", "https" },
    { ":authority", "localhost" },
    { ":path", "/fast" } });
  std::string frame;
  frame.push_back(static_cast<char>((block.size() >> 16) & 0xff));
  frame.push_back(static_cast<char>((block.size() >> 8) & 0xff));
  frame.push_back(static_cast<char>(block.size() & 0xff));
  frame.push_back(1);
  frame.push_back(0x5); // HEADERS, END_HEADERS | END_STREAM
  frame.append("\0\0\0\1", 4);
  frame.append(reinterpret_cast<const char*>(block.data()), block.size());
  ASSERT_EQ(SSL_write(ssl, frame.data(), static_cast<int>(frame.size())),
    static_cast<int>(frame.size()));

  hpack::Decoder decoder;
  bool got_status = false;
  bool complete = false;
  std::string body;
  for (int i = 0; i < 20 && !complete; ++i)
  {
    unsigned char header[9];
    ASSERT_TRUE(ssl_read_exact(ssl, header, sizeof(header)));
    std::size_t length = (static_cast<std::size_t>(header[0]) << 16) |
                         (static_cast<std::size_t>(header[1]) << 8) | header[2];
    std::vector<uint8_t> payload(length);
    if (length)
      ASSERT_TRUE(ssl_read_exact(ssl, payload.data(), length));
    uint8_t type = header[3];
    uint8_t flags = header[4];
    uint32_t stream_id =
      ((static_cast<uint32_t>(header[5]) << 24) |
        (static_cast<uint32_t>(header[6]) << 16) |
        (static_cast<uint32_t>(header[7]) << 8) | header[8]) &
      0x7fffffff;
    if (stream_id != 1)
      continue;
    if (type == 1)
    {
      auto fields = decoder.decode(payload.data(), payload.size());
      ASSERT_TRUE(fields.has_value());
      for (const auto& field : *fields)
        if (field.name == ":status" && field.value == "200")
          got_status = true;
    }
    else if (type == 0)
      body.append(
        reinterpret_cast<const char*>(payload.data()), payload.size());
    if (flags & 0x1)
      complete = true;
  }
  EXPECT_TRUE(got_status);
  EXPECT_EQ(body, "ok");
  SSL_free(ssl);
  SSL_CTX_free(context);
  close(fd);
}

TEST(ProxyProtocolTest, Http3RequestUsesBufferedBackendAdapter)
{
  RunningProxy proxy;
  Router router("");
  router.set_fallback_handler(
    [&](const HttpRequest& request)
    {
      return proxy_buffered_request(request, proxy.backend_pool(), 5s, 5s, 10s);
    });
  class CaptureTransport final : public QuicTransport
  {
  public:
    bool stream_send(
      uint64_t id, const uint8_t* data, std::size_t length, bool fin) override
    {
      sent[id].append(reinterpret_cast<const char*>(data), length);
      fins[id] = fin;
      return true;
    }
    void stream_reset(uint64_t, uint64_t) override {}
    void stream_stop(uint64_t, uint64_t) override {}
    void connection_close(uint64_t error) override { errors.push_back(error); }
    uint64_t open_uni_stream() override
    {
      auto id = next_uni;
      next_uni += 4;
      return id;
    }
    uint64_t open_bidi_stream() override { return 0; }
    std::map<uint64_t, std::string> sent;
    std::map<uint64_t, bool> fins;
    std::vector<uint64_t> errors;
    uint64_t next_uni = 3;
  } transport;
  Http3Connection connection(router, transport);
  auto varint = [](std::string& output, uint64_t value)
  {
    if (value < 64)
      output.push_back(static_cast<char>(value));
    else if (value < 16384)
    {
      output.push_back(static_cast<char>(0x40 | (value >> 8)));
      output.push_back(static_cast<char>(value));
    }
  };
  auto frame = [&](
                 std::string& output, uint64_t type, const std::string& payload)
  {
    varint(output, type);
    varint(output, payload.size());
    output += payload;
  };
  std::string settings_payload;
  varint(settings_payload, 1);
  varint(settings_payload, 0);
  varint(settings_payload, 7);
  varint(settings_payload, 0);
  std::string control(1, '\0');
  frame(control, 4, settings_payload);
  connection.on_stream_data(
    2, reinterpret_cast<const uint8_t*>(control.data()), control.size(), false);

  qpack::Encoder encoder;
  auto section = encoder.encode({ { ":method", "GET" },
    { ":scheme", "https" },
    { ":authority", "localhost" },
    { ":path", "/fast" } });
  std::string headers;
  frame(headers,
    1,
    std::string(reinterpret_cast<const char*>(section.data()), section.size()));
  connection.on_stream_data(
    0, reinterpret_cast<const uint8_t*>(headers.data()), headers.size(), true);
  EXPECT_FALSE(transport.sent[0].empty());
  EXPECT_TRUE(transport.fins[0]);
  EXPECT_TRUE(transport.errors.empty());
}
