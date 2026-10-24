#pragma once
#include "hpack.hpp"
#include "http_response.hpp"
#include "router.hpp"
#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>

using Clock = std::chrono::steady_clock;

// One Http2Connection handles ALL the multiplexed streams on a single
// TCP/TLS connection -- this is the entire point of HTTP/2: what used to
// require one TCP connection per in-flight request (or careful keep-alive
// queuing in HTTP/1.1) now happens as interleaved frames on one socket.
//
// This class knows nothing about sockets or epoll -- it's handed raw
// bytes via feed() and produces raw bytes to send via a callback. That
// keeps it testable in isolation and lets Connection (connection.hpp)
// plug it in as an alternative to the HTTP/1.1 path after ALPN picks "h2".
class Http2Connection
{
public:
  using SendFn = std::function<void(const std::string&)>;

  Http2Connection(const Router& router, SendFn send_fn);

  // The TLS handshake (and any mTLS client-certificate verification)
  // completes before this object even exists -- Connection extracts the
  // subject and hands it here once, and every request dispatched on
  // this connection gets it attached.
  void set_client_cert_subject(std::string subject)
  {
    client_cert_subject_ = std::move(subject);
  }

  // Feeds newly-arrived bytes. Returns false on an unrecoverable
  // connection-level protocol error (caller should close the connection).
  bool feed(const char* data, std::size_t len);

  // Called when a stream's scheduled chunk-pacing deadline arrives.
  void fire_due_timers();
  std::optional<Clock::time_point> next_deadline() const;

  bool goaway_received() const { return goaway_received_; }

private:
  // --- Connection preface: every HTTP/2 connection starts with this
  // exact 24-byte magic string (RFC 7540 Section 3.5), even after ALPN
  // already picked h2 -- it's a safety net against talking h2 to a
  // server that doesn't support it.
  static constexpr const char* kPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  static constexpr std::size_t kPrefaceLen = 24;

  enum class FrameType : uint8_t
  {
    data = 0x0,
    headers = 0x1,
    priority = 0x2,
    rst_stream = 0x3,
    settings = 0x4,
    push_promise = 0x5,
    ping = 0x6,
    goaway = 0x7,
    window_update = 0x8,
    continuation = 0x9,
  };

  struct FrameHeader
  {
    uint32_t length;
    FrameType type;
    uint8_t flags;
    uint32_t stream_id;
  };

  struct Stream
  {
    uint32_t id;
    std::string
      header_block_buffer; // accumulates HEADERS (+ CONTINUATION) fragments
    BufferReservation request_header_reservation;
    bool headers_complete = false;
    HttpRequest pending_request; // built once headers are fully decoded
    std::shared_ptr<StreamingRequestSession> streaming_session;
    std::string body;
    std::size_t body_bytes_received = 0;
    BufferReservation request_body_reservation;
    BufferReservation response_body_reservation;
    std::shared_ptr<BufferReservation> response_body_lease;
    bool end_stream_received = false;
    int32_t send_window =
      65535; // how many more DATA bytes we may send on this stream

    // Paced chunked-response state (mirrors Connection's HTTP/1.1
    // equivalent, but per-stream since many can be paced at once here).
    std::function<std::optional<std::string>()> chunk_generator;
    bool streaming_response = false;
    std::optional<Clock::time_point> next_chunk_deadline;

    std::string
      pending_body; // response bytes queued but not yet sent (flow control)
    bool pending_body_is_final =
      false; // true once no more bytes will ever be appended
    bool response_complete =
      false; // true once END_STREAM has actually been sent
  };

  bool consume_preface();
  bool process_frames();
  bool handle_frame(const FrameHeader& header, const uint8_t* payload);

  bool handle_settings(const FrameHeader& header, const uint8_t* payload);
  bool handle_headers(const FrameHeader& header, const uint8_t* payload);
  bool handle_continuation(const FrameHeader& header, const uint8_t* payload);
  bool handle_data(const FrameHeader& header, const uint8_t* payload);
  bool handle_window_update(const FrameHeader& header, const uint8_t* payload);
  bool handle_ping(const FrameHeader& header, const uint8_t* payload);
  bool handle_rst_stream(const FrameHeader& header, const uint8_t* payload);
  bool handle_goaway(const FrameHeader& header, const uint8_t* payload);

  bool finish_headers_for_stream(Stream& stream);
  void dispatch_request(Stream& stream);
  void send_response(Stream& stream, HttpResponse& res);
  void send_frame(FrameType type, uint8_t flags, uint32_t stream_id,
    const std::string& payload);
  void try_send_data(Stream& stream);
  void produce_next_chunk(Stream& stream);

  const Router& router_;
  SendFn send_fn_;

  std::string read_buffer_;
  BufferReservation read_buffer_reservation_;
  bool preface_consumed_ = false;
  bool settings_received_ = false;
  bool goaway_received_ = false;

  hpack::Decoder hpack_decoder_;
  hpack::Encoder hpack_encoder_;

  int32_t connection_send_window_ =
    65535; // peer's advertised connection-level window
  uint32_t peer_initial_window_size_ = 65535;

  std::unordered_map<uint32_t, Stream> streams_;
  uint32_t last_continuation_stream_id_ =
    0; // stream currently expecting CONTINUATION frames
  std::string client_cert_subject_; // set once via set_client_cert_subject(),
                                    // applied to every request
};
