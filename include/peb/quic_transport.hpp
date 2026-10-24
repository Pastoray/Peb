#pragma once
#include <cstddef>
#include <cstdint>

// Abstract QUIC transport. Http3Connection only needs this small surface;
// plug in quiche, msquic, ngtcp2, lsquic, etc. behind it.
class QuicTransport {
public:
  virtual ~QuicTransport() = default;

  // Send application data on a stream. `fin` marks end-of-stream.
  // (QUIC handles flow control internally; you don't manage windows here.)
  // Returns false when the bounded application send queue is full. The
  // caller must retain the bytes and retry after transport progress.
  virtual bool stream_send(uint64_t stream_id,
                           const uint8_t* data, std::size_t len,
                           bool fin) = 0;

  // Abort a stream (RFC 9000 RESET_STREAM / STOP_SENDING).
  virtual void stream_reset(uint64_t stream_id, uint64_t app_error) = 0;
  virtual void stream_stop(uint64_t stream_id, uint64_t app_error) = 0;
  virtual void connection_close(uint64_t app_error) = 0;

  // Open a new locally-initiated stream; QUIC assigns the id.
  virtual uint64_t open_uni_stream() = 0;
  virtual uint64_t open_bidi_stream() = 0;
};
