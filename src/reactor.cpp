#include "peb/reactor.hpp"
#include "peb/logger.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

Reactor::Reactor(int port, const Router& router, TlsContext* tls_context,
                 std::size_t max_connections)
    : port_(port), max_connections_(std::max<std::size_t>(1, max_connections)),
      router_(router), tls_context_(tls_context)
{
}

Reactor::~Reactor()
{
  if (epoll_fd_ != -1)
    close(epoll_fd_);
  if (listen_fd_ != -1)
    close(listen_fd_);
  if (stop_eventfd_ != -1)
    close(stop_eventfd_);
}

void Reactor::setup_listener()
{
  listen_fd_ = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
  if (listen_fd_ < 0)
  {
    Logger::error("reactor",
      "Failed to create listening socket: " + std::string(strerror(errno)));
    return;
  }

  int reuse_opt = 1;
  setsockopt(
    listen_fd_, SOL_SOCKET, SO_REUSEADDR, &reuse_opt, sizeof(reuse_opt));

  // SO_REUSEPORT is what allows multiple Reactor threads to each bind
  // their own listening socket to the SAME port -- the kernel then
  // distributes incoming connections across all of them (roughly evenly,
  // hashed by the connection 4-tuple). This is what lets us scale
  // "accept" itself across cores instead of funneling every new
  // connection through one thread.
  setsockopt(
    listen_fd_, SOL_SOCKET, SO_REUSEPORT, &reuse_opt, sizeof(reuse_opt));

  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = INADDR_ANY;
  address.sin_port = htons(port_);

  if (bind(listen_fd_, (sockaddr*)&address, sizeof(address)) < 0)
  {
    Logger::error("reactor",
      "Bind failed on port " + std::to_string(port_) + ": " + strerror(errno));
    close(listen_fd_);
    listen_fd_ = -1;
    return;
  }

  if (listen(listen_fd_, 512) < 0)
  {
    Logger::error("reactor", "Listen failed: " + std::string(strerror(errno)));
    close(listen_fd_);
    listen_fd_ = -1;
    return;
  }
}

void Reactor::request_stop()
{
  stopping_ = true;
  if (stop_eventfd_ != -1)
  {
    // Writing to the eventfd wakes epoll_wait() up immediately, rather
    // than waiting for whatever timeout it happened to currently be
    // blocked on -- without this, a reactor sitting idle (no timers,
    // epoll_wait blocked indefinitely) wouldn't notice stopping_ until
    // its next connection event, which might be a long time.
    uint64_t one = 1;
    ssize_t result = write(stop_eventfd_, &one, sizeof(one));
    (void)result; // best-effort wakeup; nothing actionable if this fails
  }
}

void Reactor::run()
{
  // OpenSSL's socket BIO may write while a peer has already reset its
  // connection; treat SIGPIPE as a per-connection I/O failure.
  std::signal(SIGPIPE, SIG_IGN);
  setup_listener();
  if (listen_fd_ == -1)
    return;

  epoll_fd_ = epoll_create1(0);
  if (epoll_fd_ == -1)
  {
    Logger::error(
      "reactor", "epoll_create1 failed: " + std::string(strerror(errno)));
    return;
  }

  stop_eventfd_ = eventfd(0, EFD_NONBLOCK);

  epoll_event listen_event{};
  listen_event.events = EPOLLIN | EPOLLET;
  listen_event.data.fd = listen_fd_;
  epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, listen_fd_, &listen_event);

  epoll_event stop_event{};
  stop_event.events = EPOLLIN;
  stop_event.data.fd = stop_eventfd_;
  epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, stop_eventfd_, &stop_event);

  int uring_fd = -1;
  if (async_file_reader_.is_valid())
  {
    uring_fd = async_file_reader_.ring_fd();
    epoll_event uring_event{};
    uring_event.events = EPOLLIN; // level-triggered: fine, we always drain
                                  // every completion available
    uring_event.data.fd = uring_fd;
    epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, uring_fd, &uring_event);
  }
  else
  {
    Logger::warn("reactor",
      "io_uring unavailable -- static file serving on this "
      "reactor will fall back to synchronous reads");
  }

  Logger::info("reactor", "Listening on port " + std::to_string(port_));

  constexpr int max_events = 512;
  std::vector<epoll_event> events(max_events);

  while (!stopping_)
  {
    int timeout_ms = compute_epoll_timeout_ms();
    int nfds = epoll_wait(epoll_fd_, events.data(), max_events, timeout_ms);

    // Chunked-response pacing: check whether any connection's
    // scheduled "send the next chunk" deadline has arrived. This is
    // what lets /api/stream pace its output over real wall-clock time
    // without ever blocking this thread with sleep().
    fire_due_timers();

    for (int i = 0; i < nfds; i++)
    {
      int event_fd = events[i].data.fd;

      if (event_fd == stop_eventfd_)
        continue; // just a wakeup nudge
      if (event_fd == uring_fd)
      {
        async_file_reader_.process_completions();
        sync_all_connections_after_external_event();
        continue;
      }
      if (event_fd == listen_fd_)
      {
        accept_new_connections();
        continue;
      }

      auto it = connections_.find(event_fd);
      if (it == connections_.end())
        continue; // already closed this tick
      Connection& conn = *it->second;

      bool still_open = true;
      if (events[i].events & (EPOLLHUP | EPOLLERR))
      {
        still_open = false;
      }
      if (still_open && (events[i].events & EPOLLIN))
      {
        still_open = conn.on_readable();
      }
      if (still_open && (events[i].events & EPOLLOUT))
      {
        still_open = conn.on_writable();
      }

      if (!still_open || conn.should_close())
      {
        close_connection(event_fd);
        continue;
      }
      update_epoll_interest(conn);
    }
  }

  // --- Graceful drain phase ---
  // Stop accepting new connections immediately; let existing ones keep
  // running (their normal read/write/timer events keep flowing through
  // the same epoll loop) up to a bounded deadline, then force-close
  // whatever's left. This is what lets an in-flight streamed response
  // finish instead of being cut off mid-stream by a plain process exit.
  epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, listen_fd_, nullptr);
  close(listen_fd_);
  listen_fd_ = -1;

  Logger::info("reactor",
    "Draining " + std::to_string(connections_.size()) + " connection(s)...");

  auto drain_deadline = Clock::now() + std::chrono::seconds(10);
  while (!connections_.empty() && Clock::now() < drain_deadline)
  {
    auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      drain_deadline - Clock::now())
                          .count();
    int timeout_ms = std::min(
      static_cast<int>(remaining_ms), compute_epoll_timeout_ms_or(200));

    int nfds = epoll_wait(epoll_fd_, events.data(), max_events, timeout_ms);
    fire_due_timers();

    for (int i = 0; i < nfds; i++)
    {
      int event_fd = events[i].data.fd;
      if (event_fd == stop_eventfd_)
        continue;
      if (event_fd == uring_fd)
      {
        async_file_reader_.process_completions();
        sync_all_connections_after_external_event();
        continue;
      }

      auto it = connections_.find(event_fd);
      if (it == connections_.end())
        continue;
      Connection& conn = *it->second;

      bool still_open = true;
      if (events[i].events & (EPOLLHUP | EPOLLERR))
        still_open = false;
      if (still_open && (events[i].events & EPOLLIN))
        still_open = conn.on_readable();
      if (still_open && (events[i].events & EPOLLOUT))
        still_open = conn.on_writable();

      if (!still_open || conn.should_close())
      {
        close_connection(event_fd);
        continue;
      }
      update_epoll_interest(conn);
    }
  }

  if (!connections_.empty())
  {
    Logger::warn("reactor",
      "Drain deadline hit with " + std::to_string(connections_.size()) +
        " connection(s) still open -- closing them now");
  }
  for (std::size_t i = 0; i < connections_.size(); ++i)
    ServerMetrics::instance().connection_closed();
  connections_
    .clear(); // each Connection's destructor closes its fd/SSL cleanly

  Logger::info(
    "reactor", "Reactor on port " + std::to_string(port_) + " shut down");
}

void Reactor::accept_new_connections()
{
  // Edge-triggered listening socket: must accept() in a loop until
  // EAGAIN, or we could miss connections that arrived in a burst.
  while (true)
  {
    sockaddr_in client_addr{};
    socklen_t client_len = sizeof(client_addr);

    int client_fd =
      accept4(listen_fd_, (sockaddr*)&client_addr, &client_len, SOCK_NONBLOCK);
    if (client_fd < 0)
    {
      if (errno != EAGAIN && errno != EWOULDBLOCK)
      {
        Logger::warn(
          "reactor", "accept4 failed: " + std::string(strerror(errno)));
      }
      break;
    }

    // Reject promptly under load. The listen backlog absorbs short bursts;
    // accepted sockets never accumulate outside the bounded reactor map.
    if (connections_.size() >= max_connections_)
    {
      ServerMetrics::instance().connection_rejected();
      close(client_fd);
      continue;
    }

    // Disable Nagle's algorithm: we write full HTTP responses (or
    // full chunk frames) in one go, so batching small writes to wait
    // for more data would only add latency here.
    int nodelay_opt = 1;
    setsockopt(
      client_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay_opt, sizeof(nodelay_opt));

    SSL* ssl = nullptr;
    if (tls_context_ && tls_context_->is_valid())
    {
      ssl = SSL_new(tls_context_->raw_ctx());
      SSL_set_fd(ssl, client_fd);
    }

    auto connection = std::make_unique<Connection>(client_fd,
      ssl,
      &router_,
      async_file_reader_.is_valid() ? &async_file_reader_ : nullptr);
    ServerMetrics::instance().connection_opened();

    epoll_event client_event{};
    client_event.events = EPOLLIN | EPOLLET;
    client_event.data.fd = client_fd;
    epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, client_fd, &client_event);

    // Defensive: in edge-triggered mode, if data (e.g. the client's
    // TLS ClientHello) arrived in the brief window between accept()
    // and epoll_ctl(ADD), we want to process it now rather than
    // possibly waiting on an event that already fired.
    bool still_open = connection->on_readable();

    connections_[client_fd] = std::move(connection);
    if (!still_open || connections_[client_fd]->should_close())
    {
      close_connection(client_fd);
    }
    else
    {
      update_epoll_interest(*connections_[client_fd]);
    }
  }
}

// AsyncFileReader's completion callbacks call directly into Connection
// (e.g. send_bytes -> flush_write_buffer, which may set want_write_event_
// if a large response can't fit in one send() call) -- but that path
// never goes through on_readable()/on_writable(), which is normally what
// triggers update_epoll_interest(). Without this, a connection could
// correctly WANT EPOLLOUT registered but epoll would never actually be
// told to watch for it, silently stalling the response forever. Same
// O(n) full-scan style already used by fire_due_timers -- an io_uring
// completion event is comparatively rare, so this isn't the hot path.
void Reactor::sync_all_connections_after_external_event()
{
  std::vector<int> to_close;
  for (auto& [fd, connection] : connections_)
  {
    if (connection->should_close())
    {
      to_close.push_back(fd);
    }
    else
    {
      update_epoll_interest(*connection);
    }
  }
  for (int fd : to_close)
    close_connection(fd);
}

void Reactor::fire_due_timers()
{
  auto now = Clock::now();
  std::vector<int> to_close;

  for (auto& [fd, connection] : connections_)
  {
    auto deadline = connection->next_deadline();
    if (deadline && *deadline <= now)
    {
      bool still_open = connection->on_timer();
      if (!still_open || connection->should_close())
      {
        to_close.push_back(fd);
      }
      else
      {
        update_epoll_interest(*connection);
      }
    }
  }

  for (int fd : to_close)
    close_connection(fd);
}

void Reactor::close_connection(int fd)
{
  epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr);
  if (connections_.erase(fd) != 0)
    ServerMetrics::instance().connection_closed(); // closes fd and SSL*
}

void Reactor::update_epoll_interest(Connection& conn)
{
  uint32_t events = EPOLLET;
  if (conn.wants_read_event())
    events |= EPOLLIN;
  if (conn.wants_write_event())
    events |= EPOLLOUT;

  epoll_event ev{};
  ev.events = events;
  ev.data.fd = conn.fd();
  epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, conn.fd(), &ev);
}

int Reactor::compute_epoll_timeout_ms() const
{
  // A real production reactor would use a proper timer wheel or a
  // sorted structure (e.g. a min-heap keyed by deadline) instead of
  // scanning every connection on every wakeup -- this linear scan is a
  // deliberate simplification that's fine at demo scale (hundreds to
  // low thousands of connections) but wouldn't be how nginx does it
  // internally at very large connection counts.
  std::optional<Clock::time_point> earliest;
  for (auto& [fd, connection] : connections_)
  {
    auto deadline = connection->next_deadline();
    if (deadline && (!earliest || *deadline < *earliest))
    {
      earliest = deadline;
    }
  }

  if (!earliest)
    return -1; // no pending timers -- block indefinitely for new I/O

  auto now = Clock::now();
  if (*earliest <= now)
    return 0; // already due
  auto ms =
    std::chrono::duration_cast<std::chrono::milliseconds>(*earliest - now)
      .count();
  return static_cast<int>(ms);
}

int Reactor::compute_epoll_timeout_ms_or(int fallback_if_negative) const
{
  int t = compute_epoll_timeout_ms();
  return t < 0 ? fallback_if_negative : t;
}
