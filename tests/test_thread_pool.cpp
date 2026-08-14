#include "peb/thread_pool.hpp"
#include <gtest/gtest.h>

TEST(ThreadPoolExtendedTest, WaitForDrainReturnsFalseOnStalledJobs)
{
  ThreadPool pool(1);

  // Enqueue a job designed to stall longer than the drain window
  pool.enqueue(
    []() { std::this_thread::sleep_for(std::chrono::milliseconds(300)); });

  // Allow the task a tiny slice of time to cycle into an active state
  std::this_thread::sleep_for(std::chrono::milliseconds(10));
  EXPECT_EQ(pool.active_count(), 1);

  // Attempt a drain with a short 50ms timeout window
  bool drained_successfully =
    pool.wait_for_drain(std::chrono::milliseconds(50));

  // It should hit the timeout barrier and return false
  EXPECT_FALSE(drained_successfully);
}

TEST(ThreadPoolExtendedTest, ActiveCountTracksFlightAccurately)
{
  ThreadPool pool(2);
  std::mutex block_mutex;
  std::condition_variable cv;
  bool hold_workers = true;

  // Queue up two items to immediately saturate both execution worker loops
  auto job = [&]()
  {
    std::unique_lock<std::mutex> lock(block_mutex);
    cv.wait(lock, [&] { return !hold_workers; });
  };

  pool.enqueue(job);
  pool.enqueue(job);

  // Pause briefly to let the worker threads grab and step inside the lambda
  // routines
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  EXPECT_EQ(pool.active_count(), 2);

  // Release the gate lock to let them finish processing
  {
    std::lock_guard<std::mutex> lock(block_mutex);
    hold_workers = false;
  }
  cv.notify_all();

  // Verify successful clearance down to 0 flight targets
  bool clear = pool.wait_for_drain(std::chrono::milliseconds(100));
  EXPECT_TRUE(clear);
  EXPECT_EQ(pool.active_count(), 0);
}

TEST(ThreadPoolEdgeTest, HandlesZeroWorkerConfigurationCleanly)
{
  // Instantiate an completely empty thread pool context
  ThreadPool pool(0);

  // Draining an empty pool should return instantly or complete gracefully
  bool drained = pool.wait_for_drain(std::chrono::milliseconds(10));
  EXPECT_TRUE(drained);

  // Enqueuing a job shouldn't crash or block on queue insertions
  pool.enqueue([]() {});
  EXPECT_EQ(pool.active_count(), 0);
}

TEST(ThreadPoolStressTest, RapidFireMicroJobsDoNotCauseLockStarvation)
{
  ThreadPool pool(4);
  std::atomic<int> completed_count{ 0 };
  const int total_burst_jobs = 5000;

  // Fire off thousands of tiny tasks instantly
  for (int i = 0; i < total_burst_jobs; ++i)
  {
    pool.enqueue([&completed_count]()
      { completed_count.fetch_add(1, std::memory_order_relaxed); });
  }

  // Wait for everything to completely execute using your built-in drain block
  bool success = pool.wait_for_drain(std::chrono::seconds(2));

  EXPECT_TRUE(success);
  EXPECT_EQ(completed_count.load(), total_burst_jobs);
}
