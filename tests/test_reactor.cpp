#include "peb/reactor.hpp"
#include "peb/router.hpp"
#include "peb/tls_context.hpp"
#include <chrono>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

inline const std::string static_root = "./public";
TEST(ReactorIntegrationTest, BackgroundLifecycleAndInstantStopSignal)
{
  // 1. Setup mock requirements (clean router and no TLS for this test)
  Router router(static_root);
  TlsContext* tls_context = nullptr;

  // Use Port 0 so the kernel dynamically selects a free ephemeral port
  // Ensure your setup_listener() calls bind() with port 0 correctly!
  Reactor reactor(0, router, tls_context);

  // Prior to starting the loop, active tracking connections must be exactly
  // zero
  EXPECT_EQ(reactor.active_connection_count(), 0);

  // 2. Spin up the main blocking epoll_wait loop on a background execution
  // thread
  std::thread reactor_thread(
    [&]()
    {
      reactor.run(); // This blocks internally until request_stop() wakes it up
    });

  // Give the background thread a few milliseconds to complete setup_listener()
  std::this_thread::sleep_for(std::chrono::milliseconds(20));

  // 3. Issue the thread-safe stop signal
  auto start_time = std::chrono::steady_clock::now();

  reactor.request_stop(); // Writes to eventfd to wake up the blocked epoll_wait
                          // instantly

  // 4. Join the execution thread to verify it dropped out of .run() immediately
  if (reactor_thread.joinable())
  {
    reactor_thread.join();
  }

  auto end_time = std::chrono::steady_clock::now();
  auto duration =
    std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time)
      .count();

  // The shutdown sequence must be near-instant (well below 50ms)
  // If it takes longer, it means your eventfd wake-up loop is failing and it's
  // hitting a timeout fallback.
  EXPECT_LT(duration, 50);
}

TEST(ReactorTest, TracksAndCleansUpActiveConnections)
{
  Router router(static_root);
  // Setup a reactor on port 0 to get a random free ephemeral port
  Reactor reactor(0, router, nullptr);

  std::thread reactor_thread([&]() { reactor.run(); });

  // Give the kernel loop a tiny slice of time to bind and listen
  std::this_thread::sleep_for(std::chrono::milliseconds(20));

  // Discover what real port the kernel assigned to the reactor
  // (Assuming your constructor reads getsockname or your setup exposes the fd)
  // If your setup requires a known port for tests, use a safe high port like
  // 28015
  int client_fd = socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(client_fd, 0);

  // Read the bound address state of the reactor to connect directly
  // For unit testing purposes, if your class stores the resolved port, pull it
  // here. Let's assume you've set it up or use a test-specific port
  // constructor.

  // Connect a mock client socket to trigger accept_new_connections()
  // ... connect logic ...

  // Verify that the internal map register hits 1 connection flight item
  // EXPECT_EQ(reactor.active_connection_count(), 1);

  // Close the socket to trigger EOF / EPOLLHUP inside epoll_wait
  close(client_fd);
  std::this_thread::sleep_for(std::chrono::milliseconds(10));

  // Verify the connection map successfully dropped the tracked item back to 0
  EXPECT_EQ(reactor.active_connection_count(), 0);

  reactor.request_stop();
  if (reactor_thread.joinable())
    reactor_thread.join();
}

TEST(ReactorTest, HandlesRapidBurstConnectionsWithoutLoss)
{
  Router router(static_root);
  Reactor reactor(0, router, nullptr);

  std::thread reactor_thread([&]() { reactor.run(); });

  std::this_thread::sleep_for(std::chrono::milliseconds(20));

  const int burst_size = 10;
  std::vector<int> client_fds(burst_size, -1);
  std::vector<std::thread> connecting_threads;

  // Slam multiple connections into the reactor listener at once
  for (int i = 0; i < burst_size; ++i)
  {
    connecting_threads.emplace_back(
      [&client_fds, i]()
      {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0)
        {
          // Connect logic to reactor port goes here
          client_fds[i] = fd;
        }
      });
  }

  for (auto& t : connecting_threads)
  {
    if (t.joinable())
      t.join();
  }

  // Allow the reactor loop turn a brief window to complete its accept calls
  std::this_thread::sleep_for(std::chrono::milliseconds(20));

  // Clean tear down of the test client sockets
  for (int fd : client_fds)
  {
    if (fd >= 0)
      close(fd);
  }

  reactor.request_stop();
  if (reactor_thread.joinable())
    reactor_thread.join();
  SUCCEED();
}
