#pragma once
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <algorithm>
#include <functional>
#include <mutex>
#include <limits>
#include <queue>
#include <thread>
#include <vector>
#include "peb/metrics.hpp"

// A simple fixed-size thread pool. We hand it a std::function<void()> job
// (in our case: "handle this one client connection") and it runs it on
// whichever worker thread is free.
class ThreadPool
{
public:
  explicit ThreadPool(std::size_t num_threads, std::size_t max_queued_jobs = 0)
    : max_queued_jobs_(max_queued_jobs == 0
          ? std::numeric_limits<std::size_t>::max()
          : max_queued_jobs),
      stopping_(false)
  {
    num_threads = std::max<std::size_t>(1, num_threads);
    for (std::size_t i = 0; i < num_threads; ++i)
    {
      workers_.emplace_back([this] { worker_loop(); });
    }
  }

  ~ThreadPool()
  {
    {
      std::lock_guard<std::mutex> lock(queue_mutex_);
      stopping_ = true;
    }
    cv_.notify_all();
    for (auto& worker : workers_)
    {
      if (worker.joinable())
        worker.join();
    }
  }

  bool enqueue(std::function<void()> job)
  {
    {
      std::lock_guard<std::mutex> lock(queue_mutex_);
      if (stopping_ || jobs_.size() >= max_queued_jobs_)
        return false;
      jobs_.push(std::move(job));
      ServerMetrics::instance().queue_job_added();
    }
    cv_.notify_one();
    return true;
  }

  // How many jobs are currently executing (not counting ones still
  // waiting in the queue) -- for the thread-pool connection model, one
  // job == one connection being handled, so this doubles as "how many
  // connections are still in flight," which graceful shutdown needs to
  // know when it's actually safe to exit.
  int active_count() const
  {
    return active_jobs_.load(std::memory_order_relaxed);
  }

  // Polls active_count() (and the queue) until both are empty or the
  // timeout elapses. Returns true if fully drained, false if the
  // timeout was hit first -- callers use the false case to decide
  // whether to force-exit rather than wait indefinitely for a
  // misbehaving/slow client.
  bool wait_for_drain(std::chrono::milliseconds timeout)
  {
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline)
    {
      {
        std::lock_guard<std::mutex> lock(queue_mutex_);
        if (jobs_.empty() && active_jobs_.load(std::memory_order_relaxed) == 0)
          return true;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    std::lock_guard<std::mutex> lock(queue_mutex_);
    return jobs_.empty() && active_jobs_.load(std::memory_order_relaxed) == 0;
  }

private:
  void worker_loop()
  {
    while (true)
    {
      std::function<void()> job;
      {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        cv_.wait(lock, [this] { return stopping_ || !jobs_.empty(); });
        if (stopping_ && jobs_.empty())
          return;
        job = std::move(jobs_.front());
        jobs_.pop();
        ServerMetrics::instance().queue_job_removed();
      }
      active_jobs_.fetch_add(1, std::memory_order_relaxed);
      job(); // run outside the lock
      active_jobs_.fetch_sub(1, std::memory_order_relaxed);
    }
  }

  std::vector<std::thread> workers_;
  std::queue<std::function<void()>> jobs_;
  const std::size_t max_queued_jobs_;
  std::mutex queue_mutex_;
  std::condition_variable cv_;
  std::atomic<bool> stopping_;
  std::atomic<int> active_jobs_{ 0 };
};
