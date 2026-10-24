#include "peb/metrics.hpp"
#include "peb/buffer_budget.hpp"

#include <fstream>
#include <sstream>
#include <sys/resource.h>
#include <unistd.h>

ServerMetrics& ServerMetrics::instance()
{
  static ServerMetrics metrics;
  return metrics;
}

void ServerMetrics::connection_opened() { ++active_connections_; }
void ServerMetrics::connection_closed() { --active_connections_; }
void ServerMetrics::connection_rejected() { ++rejected_connections_; }
void ServerMetrics::queue_job_added() { ++queue_depth_; }
void ServerMetrics::queue_job_removed() { --queue_depth_; }
void ServerMetrics::send_queue_bytes_added(uint64_t bytes)
{
  send_queue_bytes_.fetch_add(bytes, std::memory_order_relaxed);
}
void ServerMetrics::send_queue_bytes_removed(uint64_t bytes)
{
  send_queue_bytes_.fetch_sub(bytes, std::memory_order_relaxed);
}
void ServerMetrics::error() { ++errors_; }
void ServerMetrics::buffer_budget_rejected() { ++buffer_budget_rejections_; }

void ServerMetrics::request_finished(std::chrono::nanoseconds elapsed,
                                     int status)
{
  ++requests_;
  if (status >= 400) ++request_errors_;
  uint64_t micros = static_cast<uint64_t>(
    std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count());
  request_duration_ns_ += static_cast<uint64_t>(elapsed.count());
  bool recorded = false;
  for (std::size_t i = 0; i < latency_bounds_us_.size(); ++i) {
    if (micros <= latency_bounds_us_[i]) {
      ++latency_buckets_[i];
      recorded = true;
      break;
    }
  }
  if (!recorded) ++latency_overflow_;
}

std::string ServerMetrics::prometheus() const
{
  long resident_pages = 0;
  std::ifstream statm("/proc/self/statm");
  long total_pages = 0;
  if (statm >> total_pages >> resident_pages) (void)total_pages;
  long page_size = sysconf(_SC_PAGESIZE);
  uint64_t rss = resident_pages > 0 && page_size > 0
    ? static_cast<uint64_t>(resident_pages) * static_cast<uint64_t>(page_size)
    : 0;
  if (rss == 0) {
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage) == 0 && usage.ru_maxrss > 0) {
#if defined(__APPLE__)
      rss = static_cast<uint64_t>(usage.ru_maxrss);
#else
      rss = static_cast<uint64_t>(usage.ru_maxrss) * 1024;
#endif
    }
  }

  std::ostringstream out;
  out << "# TYPE peb_active_connections gauge\n"
      << "peb_active_connections " << active_connections_.load() << "\n"
      << "# TYPE peb_rejected_connections_total counter\n"
      << "peb_rejected_connections_total " << rejected_connections_.load() << "\n"
      << "# TYPE peb_worker_queue_depth gauge\n"
      << "peb_worker_queue_depth " << queue_depth_.load() << "\n"
      << "# TYPE peb_application_send_queue_bytes gauge\n"
      << "peb_application_send_queue_bytes " << send_queue_bytes_.load() << "\n"
      << "# TYPE peb_process_resident_memory_bytes gauge\n"
      << "peb_process_resident_memory_bytes " << rss << "\n"
      << "# TYPE peb_buffered_bytes gauge\n"
      << "peb_buffered_bytes " << BufferBudget::used() << "\n"
      << "# TYPE peb_buffered_bytes_limit gauge\n"
      << "peb_buffered_bytes_limit " << BufferBudget::limit() << "\n"
      << "# TYPE peb_buffer_budget_rejections_total counter\n"
      << "peb_buffer_budget_rejections_total "
      << buffer_budget_rejections_.load() << "\n"
      << "# TYPE peb_requests_total counter\n"
      << "peb_requests_total " << requests_.load() << "\n"
      << "# TYPE peb_request_errors_total counter\n"
      << "peb_request_errors_total " << request_errors_.load() << "\n"
      << "# TYPE peb_errors_total counter\n"
      << "peb_errors_total " << errors_.load() << "\n"
      << "# TYPE peb_request_duration_seconds histogram\n";

  uint64_t cumulative = 0;
  for (std::size_t i = 0; i < latency_bounds_us_.size(); ++i) {
    cumulative += latency_buckets_[i].load();
    out << "peb_request_duration_seconds_bucket{le=\""
        << (latency_bounds_us_[i] / 1000000.0) << "\"} " << cumulative << "\n";
  }
  cumulative += latency_overflow_.load();
  out << "peb_request_duration_seconds_bucket{le=\"+Inf\"} " << cumulative << "\n"
      << "peb_request_duration_seconds_count " << requests_.load() << "\n"
      << "peb_request_duration_seconds_sum "
      << (request_duration_ns_.load() / 1000000000.0) << "\n";
  return out.str();
}
