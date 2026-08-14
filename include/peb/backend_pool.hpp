#pragma once
#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <vector>

// Opens a short-lived blocking TCP connection to host:port with a
// connect/read/write timeout, so an unresponsive server can't hang
// whichever thread is waiting on it forever. Used both for health-check
// probes and for the proxy's actual backend connections.
int connect_with_timeout(
  const std::string& host, int port, int timeout_seconds);

// One backend server the proxy can forward requests to.
struct Backend
{
  std::string host;
  int port;
  std::atomic<bool> healthy{
    true
  }; // optimistic until the first health check says otherwise

  Backend(std::string h, int p) : host(std::move(h)), port(p) {}
};

// Owns the set of backend servers, hands out round-robin picks among the
// currently-healthy ones, and runs a background thread that periodically
// probes each backend so a dead one gets taken out of rotation without
// needing a real client request to discover the failure first.
//
// Backend holds a std::atomic, so it's non-copyable/non-movable -- the
// pool stores them as unique_ptr and hands out raw pointers, which is
// safe here because the pool (and therefore every Backend) outlives every
// request it's used for.
class BackendPool
{
public:
  // backend_specs: e.g. {"127.0.0.1:9001", "127.0.0.1:9002"}
  // health_check_path: HTTP path probed periodically (e.g. "/api/health")
  // health_check_interval: how often each backend gets re-probed
  BackendPool(const std::vector<std::string>& backend_specs,
    std::string health_check_path, std::chrono::seconds health_check_interval);
  ~BackendPool();

  BackendPool(const BackendPool&) = delete;
  BackendPool& operator=(const BackendPool&) = delete;

  // Round-robins across backends currently marked healthy. Returns
  // nullptr if every backend is currently unhealthy (caller should
  // respond 502 Bad Gateway).
  Backend* pick_backend();

  std::size_t backend_count() const { return backends_.size(); }

private:
  void health_check_loop();
  bool probe_backend(const Backend& backend) const;

  std::vector<std::unique_ptr<Backend>> backends_;
  std::atomic<std::size_t> round_robin_index_{ 0 };

  std::string health_check_path_;
  std::chrono::seconds health_check_interval_;
  std::atomic<bool> stopping_{ false };
  std::thread health_check_thread_;
};
