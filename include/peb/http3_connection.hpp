#pragma once
#include "peb/router.hpp"
#include "peb/quic_transport.hpp"
#include "peb/qpack.hpp"
#include <chrono>
#include <cstdint>
#include <functional>
#include <deque>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

using Clock = std::chrono::steady_clock;
class Http3Connection {
public:

  // HTTP/3 error codes (RFC 9114 §8.1).
  static constexpr uint64_t H3_NO_ERROR               = 0x100;
  static constexpr uint64_t H3_GENERAL_PROTOCOL_ERROR = 0x101;
  static constexpr uint64_t H3_INTERNAL_ERROR         = 0x102;
  static constexpr uint64_t H3_STREAM_CREATION_ERROR  = 0x103;
  static constexpr uint64_t H3_CLOSED_CRITICAL_STREAM = 0x104;
  static constexpr uint64_t H3_FRAME_UNEXPECTED       = 0x105;
  static constexpr uint64_t H3_FRAME_ERROR            = 0x106;
  static constexpr uint64_t H3_EXCESSIVE_LOAD         = 0x107;
  static constexpr uint64_t H3_ID_ERROR               = 0x108;
  static constexpr uint64_t H3_SETTINGS_ERROR         = 0x109;
  static constexpr uint64_t H3_MISSING_SETTINGS       = 0x10a;
  static constexpr uint64_t H3_REQUEST_REJECTED       = 0x10b;
  static constexpr uint64_t H3_REQUEST_CANCELLED      = 0x10c;
  static constexpr uint64_t H3_REQUEST_INCOMPLETE     = 0x10d;
  static constexpr uint64_t H3_MESSAGE_ERROR          = 0x10e;

  static constexpr uint64_t QPACK_DECOMPRESSION_FAILED = 0x200;
  static constexpr uint64_t QPACK_ENCODER_STREAM_ERROR = 0x201;
  static constexpr uint64_t QPACK_DECODER_STREAM_ERROR = 0x202;

  Http3Connection(const Router& router, QuicTransport& quic);

  // Called by the QUIC layer when stream data arrives / a stream closes.
  void on_stream_data(uint64_t stream_id, const uint8_t* data,
                      std::size_t len, bool fin);
  void on_stream_closed(uint64_t stream_id, uint64_t app_error);
  void send_goaway();
  std::size_t active_request_count() const;
  bool failed() const { return failed_; }

  // Timer pump for chunked/streaming responses (mirrors Http2Connection).
  void fire_due_timers();
  std::optional<Clock::time_point> next_deadline() const;

private:
  enum class StreamKind {
    Unknown, UniPending, UnknownUni, Control, QpackEncoder, QpackDecoder, Push, Request,
  };

  struct Stream {
    uint64_t id = 0;
    StreamKind kind = StreamKind::Unknown;
    std::string read_buffer;
    BufferReservation read_buffer_reservation;
    bool settings_received = false;
    bool end_stream_received = false;
    bool headers_complete = false;
    bool qpack_blocked = false;
    bool saw_data = false;
    bool trailers_received = false;
    bool dispatched = false;
    bool headers_sent = false;
    bool request_frame_active = false;
    uint64_t request_frame_type = 0;
    uint64_t request_frame_remaining = 0;
    BufferReservation request_header_reservation;
    std::string body;
    BufferReservation request_body_reservation;
    std::size_t body_bytes = 0;
    HttpRequest pending_request;
    std::optional<StreamingRequestSession> streaming_session;

    std::string pending_body;
    BufferReservation response_body_reservation;
    std::shared_ptr<BufferReservation> response_body_lease;
    std::string pending_headers_frame;
    std::vector<uint8_t> pending_encoder_instructions;
    bool headers_fin = false;
    bool pending_body_is_final = false;
    bool streaming_response = false;
    std::function<std::optional<std::string>()> chunk_generator;
    std::optional<Clock::time_point> next_chunk_deadline;
    bool response_complete = false;
  };

  bool process_control_stream(Stream& s);
  bool process_qpack_encoder_stream(Stream& s);
  bool process_qpack_decoder_stream(Stream& s);
  bool process_request_stream(Stream& s);

  bool handle_control_frame(Stream& s, uint64_t type,
                            const uint8_t* payload, std::size_t length);
  bool handle_request_frame(Stream& s, uint64_t type,
                            const uint8_t* payload, std::size_t length);

  void dispatch_request(Stream& s);
  void send_response(Stream& s, HttpResponse& res);
  void try_send_data(Stream& s);
  void consume_read_buffer(Stream& s, std::size_t bytes);
  void produce_next_chunk(Stream& s);
  void queue_aux_send(uint64_t stream_id, const uint8_t* data,
                      std::size_t len, bool fin = false);
  void flush_aux_sends();
  void flush_response_headers();
  void fail_connection(uint64_t error);

  const Router& router_;
  QuicTransport& quic_;

  std::unordered_map<uint64_t, Stream> streams_;
  struct PendingAuxSend { uint64_t stream_id; std::string bytes; bool fin; };
  struct PendingResponseHeader {
    uint64_t stream_id;
    std::vector<uint8_t> encoder_instructions;
    std::string frame;
    bool fin;
  };
  std::deque<PendingAuxSend> pending_aux_sends_;
  BufferReservation pending_aux_reservation_;
  std::size_t pending_aux_bytes_ = 0;
  std::deque<PendingResponseHeader> pending_response_headers_;
  BufferReservation pending_response_header_reservation_;
  std::size_t pending_response_header_bytes_ = 0;

  uint64_t control_stream_id_ = 0;
  uint64_t qpack_encoder_stream_id_ = 0;
  uint64_t qpack_decoder_stream_id_ = 0;
  bool settings_received_ = false;
  bool goaway_received_ = false;
  bool peer_control_stream_seen_ = false;
  bool peer_qpack_encoder_stream_seen_ = false;
  bool peer_qpack_decoder_stream_seen_ = false;
  bool failed_ = false;
  bool peer_goaway_received_ = false;
  bool local_goaway_sent_ = false;
  bool have_client_request_stream_ = false;
  uint64_t peer_goaway_id_ = 0;
  uint64_t local_goaway_id_ = 0;
  uint64_t highest_client_request_stream_id_ = 0;
  uint64_t connection_error_code_ = 0;
  std::size_t blocked_request_streams_ = 0;

  uint64_t peer_qpack_max_table_capacity_ = 0;
  uint64_t peer_qpack_blocked_streams_ = 0;
  uint64_t decoder_acknowledged_insert_count_ = 0;

  qpack::Encoder qpack_encoder_;
  qpack::Decoder qpack_decoder_;

  std::string client_cert_subject_;
};
