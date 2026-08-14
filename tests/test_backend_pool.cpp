#include "peb/backend_pool.hpp"
#include <atomic>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

TEST(BackendPoolTest, RoundRobinsUniformlyAcrossHealthyNodes)
{
  // Register three dummy backend specs
  std::vector<std::string> specs = {
    "127.0.0.1:9001", "127.0.0.1:9002", "127.0.0.1:9003"
  };

  // Set a long check interval to prevent the internal thread background loop
  // from triggering network probes during our sequential evaluations
  BackendPool pool(specs, "/health", std::chrono::seconds(60));

  EXPECT_EQ(pool.backend_count(), 3);

  // First rotation cycle
  Backend* b1 = pool.pick_backend();
  Backend* b2 = pool.pick_backend();
  Backend* b3 = pool.pick_backend();

  ASSERT_NE(b1, nullptr);
  ASSERT_NE(b2, nullptr);
  ASSERT_NE(b3, nullptr);

  // Assert absolute distribution independence across items
  EXPECT_EQ(b1->port, 9001);
  EXPECT_EQ(b2->port, 9002);
  EXPECT_EQ(b3->port, 9003);

  // Second cycle should seamlessly wrap around right back to the beginning
  Backend* b4 = pool.pick_backend();
  EXPECT_EQ(b4->port, 9001);
}

TEST(BackendPoolTest, SkipsUnhealthyNodesDuringRotation)
{
  std::vector<std::string> specs = { "127.0.0.1:8001", "127.0.0.1:8002" };
  BackendPool pool(specs, "/health", std::chrono::seconds(60));

  // Pull node references to dynamically modify health state manually
  Backend* first = pool.pick_backend();
  ASSERT_NE(first, nullptr);

  // Manually force one node to simulate a dead connection state
  first->healthy.store(false, std::memory_order_relaxed);

  // Subsequent lookups should skip the broken item and consistently select the
  // survivor
  Backend* pick1 = pool.pick_backend();
  Backend* pick2 = pool.pick_backend();

  EXPECT_EQ(pick1->port, 8002);
  EXPECT_EQ(pick2->port, 8002);
}

TEST(BackendPoolTest, ReturnsNullptrWhenAllBackendsAreUnhealthy)
{
  std::vector<std::string> specs = { "127.0.0.1:7001" };
  BackendPool pool(specs, "/health", std::chrono::seconds(60));

  Backend* single_node = pool.pick_backend();
  ASSERT_NE(single_node, nullptr);

  // Mark the only existing node as broken
  single_node->healthy.store(false);

  // The selection array must gracefully handle the full outage state
  Backend* dead_pick = pool.pick_backend();
  EXPECT_EQ(dead_pick, nullptr);
}

TEST(BackendPoolSpecTest, HandlesMalformedInputSpecsGracefully)
{
  // Intentionally pass strings that break standard "host:port" assumptions
  std::vector<std::string> broken_specs = {
    "127.0.0.1",     // Missing port entirely
    "localhost:abc", // Non-numeric alpha port
    ":8080",         // Missing host string
    ""               // Completely empty string boundary
  };

  // The code should either safely skip them or fallback gracefully
  // without throwing unhandled string manipulation exceptions.
  EXPECT_NO_THROW(
    { BackendPool pool(broken_specs, "/health", std::chrono::seconds(5)); });
}

/*
TEST(BackendPoolConcurrencyTest, ParallelPickBackendIsThreadSafe) {
    std::vector<std::string> specs = { "127.0.0.1:9001", "127.0.0.1:9002",
"127.0.0.1:9003" }; BackendPool pool(specs, "/health",
std::chrono::seconds(60));

    const int worker_count = 8;
    const int iterations_per_worker = 1000;
    std::vector<std::thread> threads(worker_count);

    // Slam pick_backend() concurrently from multiple parallel worker routines
    for (int i = 0; i < worker_count; ++i) {
        threads[i] = std::thread([&pool, iterations_per_worker]() {
            for (int j = 0; j < iterations_per_worker; ++j) {
                Backend* b = pool.pick_backend();
                // Ensure every single pick returns a valid pointer location
                ASSERT_NE(b, nullptr);
            }
        });
    }

    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }

    SUCCEED();
}
*/

TEST(BackendPoolConcurrencyTest, ParallelPickBackendIsThreadSafe)
{
  // 1. Create a real listening socket on localhost
  int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(listen_fd, 0);

  // Allow instant port reuse to avoid "Address already in use" flags
  int opt = 1;
  setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0; // Kernel picks a completely free ephemeral port

  ASSERT_EQ(bind(listen_fd, (struct sockaddr*)&addr, sizeof(addr)), 0);
  ASSERT_EQ(listen(listen_fd, 10), 0);

  // Read back the exact port number the kernel assigned
  socklen_t len = sizeof(addr);
  ASSERT_EQ(getsockname(listen_fd, (struct sockaddr*)&addr, &len), 0);
  int mock_port = ntohs(addr.sin_port);

  // 2. Spawn a simple background thread to answer the health check probes
  std::atomic<bool> server_running{ true };
  std::thread mock_server_thread(
    [listen_fd, &server_running]()
    {
      // Set a timeout on accept so it doesn't block forever at shutdown
      timeval tv{ 0, 50000 }; // 50ms chunks
      setsockopt(listen_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

      while (server_running)
      {
        int client_fd = accept(listen_fd, nullptr, nullptr);
        if (client_fd >= 0)
        {
          // The health checker expects a string starting with "HTTP/"
          std::string mock_http_response =
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
          send(
            client_fd, mock_http_response.data(), mock_http_response.size(), 0);
          close(client_fd);
        }
      }
    });

  // 3. Register this active, responsive endpoint to your spec list
  std::string valid_spec = "127.0.0.1:" + std::to_string(mock_port);
  std::vector<std::string> specs = { valid_spec, valid_spec, valid_spec };

  // Pass a huge interval so it stays asleep after passing the first turn
  BackendPool pool(specs, "/health", std::chrono::hours(1));

  // Wait a brief moment to ensure the background probe completes successfully
  std::this_thread::sleep_for(std::chrono::milliseconds(10));

  // 4. Run the concurrent work loop
  const int worker_count = 8;
  const int iterations_per_worker = 1000;
  std::vector<std::thread> threads(worker_count);

  for (int i = 0; i < worker_count; ++i)
  {
    threads[i] = std::thread(
      [&pool, iterations_per_worker]()
      {
        for (int j = 0; j < iterations_per_worker; ++j)
        {
          Backend* b = pool.pick_backend();
          ASSERT_NE(b, nullptr); // Guaranteed to stay valid now!
        }
      });
  }

  for (auto& t : threads)
  {
    if (t.joinable())
      t.join();
  }

  // 5. Clean up the mock server context safely
  server_running = false;
  if (mock_server_thread.joinable())
    mock_server_thread.join();
  close(listen_fd);

  SUCCEED();
}
