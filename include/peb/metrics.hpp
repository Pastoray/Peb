#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>

class ServerMetrics
{
public:
  static ServerMetrics& instance();

  void connection_opened();
  void connection_closed();
  void connection_rejected();
  void queue_job_added();
  void queue_job_removed();
  void send_queue_bytes_added(uint64_t bytes);
  void send_queue_bytes_removed(uint64_t bytes);
  void request_finished(std::chrono::nanoseconds elapsed, int status);
  void error();
  void buffer_budget_rejected();
  std::string prometheus() const;

private:
  static constexpr std::array<uint64_t, 10> latency_bounds_us_ = {
    100, 500, 1000, 5000, 10000, 50000, 100000, 500000, 1000000, 5000000
  };
  std::atomic<uint64_t> active_connections_{0};
  std::atomic<uint64_t> rejected_connections_{0};
  std::atomic<uint64_t> queue_depth_{0};
  std::atomic<uint64_t> send_queue_bytes_{0};
  std::atomic<uint64_t> requests_{0};
  std::atomic<uint64_t> request_errors_{0};
  std::atomic<uint64_t> errors_{0};
  std::atomic<uint64_t> buffer_budget_rejections_{0};
  std::atomic<uint64_t> request_duration_ns_{0};
  std::array<std::atomic<uint64_t>, 10> latency_buckets_{};
  std::atomic<uint64_t> latency_overflow_{0};
};
