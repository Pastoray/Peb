#include "peb/router.hpp"
#include "peb/picoquic_http3_transport.hpp"
#include <picoquic.h>
#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>

class QuicReactor
{
public:
  QuicReactor(uint16_t port, const Router& router, std::string key_path, std::string cert_path);
  ~QuicReactor();

  void run();
  void stop();

private:
  static int picoquic_callback(picoquic_cnx_t*, uint64_t, uint8_t*, size_t,
                               picoquic_call_back_event_t, void*, void*);
  int udp_fd_ = -1;
  int epoll_fd_ = -1;
  picoquic_quic_t* quic_ctx_ = nullptr;
  std::unordered_map<picoquic_cnx_t*, std::unique_ptr<PicoquicHttp3Transport>> conns_;
  std::unordered_set<picoquic_cnx_t*> closing_conns_;
  std::atomic<bool> running_{ true };
  std::atomic<bool> stop_requested_{ false };
  const Router& router_;
  std::string key_path_;
  std::string cert_path_;
  uint16_t port_;
};

