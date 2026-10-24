#pragma once
#include "peb/http3_connection.hpp"
#include "peb/quic_transport.hpp"
#include "peb/router.hpp"
#include <deque>
#include <unordered_map>

extern "C"
{
  typedef struct st_picoquic_quic_t picoquic_quic_t;
  typedef struct st_picoquic_cnx_t  picoquic_cnx_t;
}

// Concrete QuicTransport backed by picoquic. One instance per QUIC
// connection. Owns the Http3Connection that speaks HTTP/3 framing on
// top of the streams picoquic gives us.
class PicoquicHttp3Transport : public QuicTransport {
public:
  PicoquicHttp3Transport(const Router& router,
                         picoquic_quic_t* quic_ctx,
                         picoquic_cnx_t* cnx);
  ~PicoquicHttp3Transport();

  // --- QuicTransport interface ---
  bool stream_send(uint64_t stream_id,
                   const uint8_t* data, std::size_t len,
                   bool fin) override;
  void stream_reset(uint64_t stream_id, uint64_t app_error) override;
  void stream_stop(uint64_t stream_id, uint64_t app_error) override;
  void connection_close(uint64_t app_error) override;
  uint64_t open_uni_stream() override;
  uint64_t open_bidi_stream() override;

  // --- called from picoquic's C callbacks (see the .cpp) ---
  void on_stream_data(uint64_t stream_id,
                      const uint8_t* data, std::size_t len,
                      bool fin);
  void on_stream_closed(uint64_t stream_id, uint64_t app_error);
  int prepare_to_send(uint64_t stream_id, void* context, std::size_t allowed);

  // Accessor so the reactor can pump the H3 timers.
  Http3Connection& h3() { return h3_; }
  std::optional<Clock::time_point> next_deadline() const {
    return h3_.next_deadline();
  }
  void fire_due_timers() { h3_.fire_due_timers(); }

private:
  struct PendingSegment
  {
    std::string bytes;
    std::size_t offset = 0;
    bool fin = false;
  };
  static constexpr std::size_t kMaxQueuedBytes = 256 * 1024;
  std::unordered_map<uint64_t, std::deque<PendingSegment>> send_queues_;
  std::size_t queued_bytes_ = 0;
  std::size_t reserved_bytes_ = 0;
  picoquic_quic_t* quic_ctx_;
  picoquic_cnx_t* cnx_;
  Http3Connection h3_;
};
