#include "peb/quic_reactor.hpp"
#include "peb/picoquic_http3_transport.hpp"

#include <cerrno>
#include <cstring>
#include <picoquic.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <chrono>
#include <stdexcept>
#include <unistd.h>

namespace {
// picoquic gives us a delay in microseconds. Clamp so epoll never blocks
// past ~1s — that way stop() is noticed within a second even if nothing
// else is happening.
int clamp_timeout_us_to_ms(int64_t delay_us)
{
  if (delay_us < 0) return 1;            // -1 means "no timer pending"
  if (delay_us == 0) return 1;           // 0 would mean "return immediately"
  int64_t ms = delay_us / 1000;
  if (ms < 1) ms = 1;
  if (ms > 1000) ms = 1000;
  return static_cast<int>(ms);
}
} // namespace

QuicReactor::QuicReactor(uint16_t port, const Router& router,
                         std::string key_path, std::string cert_path)
  : router_(router), key_path_(std::move(key_path)),
    cert_path_(std::move(cert_path)), port_(port)
{
  quic_ctx_ = picoquic_create(1024, cert_path_.c_str(), key_path_.c_str(),
      nullptr, "h3", &QuicReactor::picoquic_callback, this,
      nullptr, nullptr, nullptr, picoquic_current_time(), nullptr,
      nullptr, nullptr, 0);
  if (!quic_ctx_) throw std::runtime_error("Could not initialize picoquic");
  picoquic_adjust_max_connections(quic_ctx_, 1024);
  picoquic_set_default_idle_timeout(quic_ctx_, 60000);
  picoquic_set_default_handshake_timeout(quic_ctx_, 10ULL * 1000 * 1000);
  picoquic_set_cookie_mode(quic_ctx_, 2);

  udp_fd_ = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
  if (udp_fd_ < 0) throw std::runtime_error("Could not create QUIC UDP socket");
  int reuse = 1;
  setsockopt(udp_fd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(port_);
  if (::bind(udp_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0)
    throw std::runtime_error("Could not bind QUIC UDP port");
  epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
  if (epoll_fd_ < 0) throw std::runtime_error("Could not create QUIC epoll fd");
  epoll_event ev{};
  ev.events = EPOLLIN;
  ev.data.fd = udp_fd_;
  if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, udp_fd_, &ev) < 0)
    throw std::runtime_error("Could not register QUIC UDP socket");
}

QuicReactor::~QuicReactor()
{
  if (epoll_fd_ >= 0) close(epoll_fd_);
  if (udp_fd_ >= 0) close(udp_fd_);
  if (quic_ctx_) picoquic_free(quic_ctx_);
}

int QuicReactor::picoquic_callback(picoquic_cnx_t* cnx, uint64_t stream_id,
    uint8_t* bytes, size_t length, picoquic_call_back_event_t event,
    void* context, void*)
{
  auto* self = static_cast<QuicReactor*>(context);
  if (event == picoquic_callback_close || event == picoquic_callback_application_close) {
    self->closing_conns_.insert(cnx);
    return 0;
  }
  if (event != picoquic_callback_ready &&
      event != picoquic_callback_stream_data &&
      event != picoquic_callback_stream_fin &&
      event != picoquic_callback_stream_reset &&
      event != picoquic_callback_prepare_to_send) return 0;
  if (event == picoquic_callback_ready && self->stop_requested_.load()) {
    picoquic_close(cnx, Http3Connection::H3_NO_ERROR);
    return 0;
  }
  auto it = self->conns_.find(cnx);
  if (it == self->conns_.end()) {
    it = self->conns_.emplace(cnx, std::make_unique<PicoquicHttp3Transport>(
        self->router_, self->quic_ctx_, cnx)).first;
    ServerMetrics::instance().connection_opened();
  }
  if (event == picoquic_callback_stream_data || event == picoquic_callback_stream_fin)
    it->second->on_stream_data(stream_id, bytes, length,
                               event == picoquic_callback_stream_fin);
  else if (event == picoquic_callback_stream_reset)
    it->second->on_stream_closed(stream_id, 0);
  else if (event == picoquic_callback_prepare_to_send)
    return it->second->prepare_to_send(stream_id, bytes, length);
  return 0;
}

void QuicReactor::run()
{
  bool draining = false;
  bool close_sent = false;
  auto drain_deadline = std::chrono::steady_clock::time_point::max();
  auto close_deadline = std::chrono::steady_clock::time_point::max();
  epoll_event events[64];
  uint8_t recv_buf[65536];
  uint8_t send_buf[1536];

  while (running_.load()) {
    auto steady_now = std::chrono::steady_clock::now();
    if (stop_requested_.load() && !draining) {
      draining = true;
      drain_deadline = steady_now + std::chrono::seconds(5);
      for (auto& [cnx, transport] : conns_) {
        (void)cnx;
        transport->h3().send_goaway();
      }
      if (conns_.empty()) {
        close_sent = true;
        close_deadline = steady_now + std::chrono::milliseconds(250);
      }
    }
    if (draining && !close_sent) {
      bool active_requests = false;
      for (const auto& [cnx, transport] : conns_) {
        (void)cnx;
        active_requests = active_requests ||
          transport->h3().active_request_count() != 0;
      }
      if (!active_requests || steady_now >= drain_deadline) {
        for (auto& [cnx, transport] : conns_) {
          (void)transport;
          picoquic_close(cnx, Http3Connection::H3_NO_ERROR);
        }
        close_sent = true;
        close_deadline = steady_now + std::chrono::milliseconds(250);
      }
    }
    if (close_sent && steady_now >= close_deadline) {
      running_.store(false);
      break;
    }
    uint64_t now = picoquic_current_time();

    // Ask picoquic how long until it next needs to run. delay_max caps it.
    int64_t delay_us = picoquic_get_next_wake_delay(
        quic_ctx_, now, /* delay_max = */ 1000 * 1000);   // 1s cap
    int timeout_ms = clamp_timeout_us_to_ms(delay_us);

    int n = epoll_wait(epoll_fd_, events, 64, timeout_ms);
    if (n < 0 && errno != EINTR) break;

    // ---- 1. Handle inbound datagrams ----
    for (int i = 0; i < n; ++i) {
      if (events[i].data.fd != udp_fd_) continue;

      for (;;) {
        sockaddr_storage peer{};
        sockaddr_storage local{};
        socklen_t peer_len = sizeof(peer);
        ssize_t got = ::recvfrom(
            udp_fd_, recv_buf, sizeof(recv_buf), MSG_DONTWAIT,
            reinterpret_cast<sockaddr*>(&peer), &peer_len);
        if (got <= 0) break;

        socklen_t local_len = sizeof(local);
        if (::getsockname(udp_fd_, reinterpret_cast<sockaddr*>(&local), &local_len) < 0)
          continue;

        now = picoquic_current_time();

        picoquic_incoming_packet(
            quic_ctx_,
            recv_buf,
            static_cast<size_t>(got),
            reinterpret_cast<sockaddr*>(&peer),
            reinterpret_cast<sockaddr*>(&local),
            /* if_index_to = */ 0,
            /* received_ecn = */ 0,
            now);
        for (auto* cnx : closing_conns_)
          if (conns_.erase(cnx) != 0)
            ServerMetrics::instance().connection_closed();
        closing_conns_.clear();
      }
    }

    // ---- 2. Pump H3 timers on every connection ----
    for (auto& [cnx, transport] : conns_) {
      transport->fire_due_timers();
    }

    // ---- 3. Drain the outbound queue ----
    for (;;) {
      now = picoquic_current_time();

      size_t send_len = 0;
      sockaddr_storage peer{};
      sockaddr_storage local{};
      int if_index = 0;
      picoquic_connection_id_t log_cid{};
      picoquic_cnx_t* last_cnx = nullptr;

      int rc = picoquic_prepare_next_packet(
          quic_ctx_, now,
          send_buf, sizeof(send_buf), &send_len,
          &peer, &local, &if_index,
          &log_cid, &last_cnx);

      if (rc != 0 || send_len == 0) break;

      ::sendto(udp_fd_, send_buf, send_len, 0,
               reinterpret_cast<sockaddr*>(&peer),
               peer.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in));
    }
    for (auto* cnx : closing_conns_)
      if (conns_.erase(cnx) != 0)
        ServerMetrics::instance().connection_closed();
    closing_conns_.clear();
  }
}

void QuicReactor::stop()
{
  stop_requested_.store(true);
  // The run loop sends GOAWAY, lets existing requests drain for up to five
  // seconds, then closes connections and exits.
}
