#pragma once
#include "async_file_reader.hpp"
#include "connection.hpp"
#include "router.hpp"
#include "tls_context.hpp"
#include <atomic>
#include <memory>
#include <unordered_map>

// One Reactor = one epoll instance + one listening socket + the set of
// connections currently owned by this thread. Multiple Reactor instances
// (one per thread, typically one per CPU core) all bind to the SAME port
// using SO_REUSEPORT -- the kernel load-balances incoming connections
// across them. This is architecturally the same trick nginx uses with
// `reuseport` across its worker processes; here we use threads within one
// process instead of separate processes, but the effect is the same: no
// shared lock is needed between reactors, each one is fully independent.
class Reactor
{
public:
  Reactor(int port, const Router& router, TlsContext* tls_context,
          std::size_t max_connections = 4096);
  ~Reactor();

  void
  run(); // blocks until request_stop() is called (and the drain period elapses)

  // Thread-safe: can be called from any thread (typically the thread
  // that caught a shutdown signal) to ask this reactor to stop. Wakes
  // epoll_wait() up immediately via an eventfd rather than waiting for
  // its next scheduled timeout, so shutdown doesn't have to wait out
  // whatever idle period the reactor happened to be in.
  void request_stop();

  int active_connection_count() const
  {
    return static_cast<int>(connections_.size());
  }

private:
  void setup_listener();
  void accept_new_connections();
  void fire_due_timers();
  void sync_all_connections_after_external_event();
  void close_connection(int fd);
  void update_epoll_interest(Connection& conn);
  int compute_epoll_timeout_ms() const;
  int compute_epoll_timeout_ms_or(int fallback_if_negative) const;

  int port_;
  const std::size_t max_connections_;
  int listen_fd_ = -1;
  int epoll_fd_ = -1;
  int stop_eventfd_ = -1;
  std::atomic<bool> stopping_{ false };
  const Router& router_;
  TlsContext* tls_context_;
  AsyncFileReader async_file_reader_; // one io_uring ring per reactor thread
  std::unordered_map<int, std::unique_ptr<Connection>> connections_;
};
