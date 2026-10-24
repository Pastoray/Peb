#include "peb/http3_connection.hpp"
#include "peb/metrics.hpp"
#include <algorithm>
#include <cctype>
#include <strings.h>
#include <unordered_set>

namespace {

// QUIC variable-length integer (RFC 9000 §16).
void encode_varint(std::string& out, uint64_t v)
{
  if (v < (1ull << 6)) {
    out.push_back(static_cast<char>(v));
  } else if (v < (1ull << 14)) {
    out.push_back(static_cast<char>(0x40 | (v >> 8)));
    out.push_back(static_cast<char>(v & 0xff));
  } else if (v < (1ull << 30)) {
    out.push_back(static_cast<char>(0x80 | (v >> 24)));
    out.push_back(static_cast<char>((v >> 16) & 0xff));
    out.push_back(static_cast<char>((v >> 8) & 0xff));
    out.push_back(static_cast<char>(v & 0xff));
  } else {
    out.push_back(static_cast<char>(0xc0 | ((v >> 56) & 0x3f)));
    for (int i = 6; i >= 0; --i)
      out.push_back(static_cast<char>((v >> (i * 8)) & 0xff));
  }
}

bool decode_varint(const uint8_t* data, std::size_t len,
                   std::size_t& pos, uint64_t& out)
{
  if (pos >= len) return false;
  std::size_t n = std::size_t{1} << (data[pos] >> 6);
  if (pos + n > len) return false;
  uint64_t v = data[pos] & 0x3f;
  for (std::size_t i = 1; i < n; ++i)
    v = (v << 8) | data[pos + i];
  pos += n;
  out = v;
  return true;
}

void append_frame(std::string& out, uint64_t type,
                  const void* payload, std::size_t len)
{
  encode_varint(out, type);
  encode_varint(out, len);
  if (len) out.append(reinterpret_cast<const char*>(payload), len);
}

} // namespace

Http3Connection::Http3Connection(const Router& router, QuicTransport& quic)
  : router_(router), quic_(quic)
{
  // Open our control stream and send our SETTINGS as the first frame.
  control_stream_id_ = quic_.open_uni_stream();

  std::string buf;
  encode_varint(buf, 0x00); // stream type: control

  std::string settings;
  auto put = [&](uint64_t id, uint64_t val) {
    encode_varint(settings, id);
    encode_varint(settings, val);
  };
  put(0x1, 4096);   // SETTINGS_QPACK_MAX_TABLE_CAPACITY
  put(0x7, 16);     // SETTINGS_QPACK_BLOCKED_STREAMS
  put(0x6, 65536);  // SETTINGS_MAX_FIELD_SECTION_SIZE

  append_frame(buf, 0x04, settings.data(), settings.size());

  (void)quic_.stream_send(control_stream_id_,
                    reinterpret_cast<const uint8_t*>(buf.data()),
                    buf.size(),
                    /*fin=*/false);

  qpack_decoder_.set_max_capacity(4096);

  // QPACK encoder and decoder streams carry the dynamic table instructions
  // and acknowledgments for this connection.
  for (uint64_t stream_type : {uint64_t{0x02}, uint64_t{0x03}}) {
    uint64_t stream_id = quic_.open_uni_stream();
    if (stream_type == 0x02) qpack_encoder_stream_id_ = stream_id;
    else qpack_decoder_stream_id_ = stream_id;
    std::string type_prefix;
    encode_varint(type_prefix, stream_type);
    (void)quic_.stream_send(stream_id,
        reinterpret_cast<const uint8_t*>(type_prefix.data()),
        type_prefix.size(), false);
  }
}

void Http3Connection::on_stream_data(uint64_t id, const uint8_t* data,
                                     std::size_t len, bool fin)
{
  if (failed_) return;
  auto it = streams_.find(id);
  if (it == streams_.end()) {
    Stream s;
    s.id = id;
    it = streams_.emplace(id, std::move(s)).first;
  }
  Stream& s = it->second;

  if (len != 0 && !s.read_buffer_reservation.grow(len)) {
    if (s.kind == StreamKind::Request) quic_.stream_reset(id, H3_EXCESSIVE_LOAD);
    else fail_connection(H3_EXCESSIVE_LOAD);
    return;
  }
  if (len != 0)
    s.read_buffer.append(reinterpret_cast<const char*>(data), len);
  constexpr std::size_t kMaxBufferedStreamBytes = 128 * 1024;
  if (s.read_buffer.size() > kMaxBufferedStreamBytes) {
    if (s.kind == StreamKind::Request) quic_.stream_reset(id, H3_EXCESSIVE_LOAD);
    else fail_connection(H3_EXCESSIVE_LOAD);
    return;
  }
  if (fin) s.end_stream_received = true;

  // Classify the stream on first sight using the QUIC stream-id bits:
  //   0 = client bidi (request)   1 = server bidi
  //   2 = client uni              3 = server uni
  if (s.kind == StreamKind::Unknown) {
    uint8_t kind = id & 0x3;
    if (kind == 0x0) {
      s.kind = StreamKind::Request;
      if ((peer_goaway_received_ && id >= peer_goaway_id_) ||
          (local_goaway_sent_ && id >= local_goaway_id_)) {
        quic_.stream_reset(id, H3_REQUEST_REJECTED);
        streams_.erase(id);
        return;
      }
      have_client_request_stream_ = true;
      highest_client_request_stream_id_ =
        std::max(highest_client_request_stream_id_, id);
    }
    else if (kind == 0x2) s.kind = StreamKind::UniPending;
    else {
      fail_connection(H3_STREAM_CREATION_ERROR);
      return;
    }
  }

  // Uni streams start with a stream-type varint.
  if (s.kind == StreamKind::UniPending) {
    std::size_t pos = 0;
    uint64_t stream_type = 0;
    if (!decode_varint(
          reinterpret_cast<const uint8_t*>(s.read_buffer.data()),
          s.read_buffer.size(), pos, stream_type)) {
      if (s.end_stream_received) fail_connection(H3_STREAM_CREATION_ERROR);
      return;
    }
    consume_read_buffer(s, pos);

    switch (stream_type) {
      case 0x00:
        if (peer_control_stream_seen_) { fail_connection(H3_STREAM_CREATION_ERROR); return; }
        peer_control_stream_seen_ = true; s.kind = StreamKind::Control; break;
      case 0x02:
        if (peer_qpack_encoder_stream_seen_) { fail_connection(H3_STREAM_CREATION_ERROR); return; }
        peer_qpack_encoder_stream_seen_ = true; s.kind = StreamKind::QpackEncoder; break;
      case 0x03:
        if (peer_qpack_decoder_stream_seen_) { fail_connection(H3_STREAM_CREATION_ERROR); return; }
        peer_qpack_decoder_stream_seen_ = true; s.kind = StreamKind::QpackDecoder; break;
      case 0x01: fail_connection(H3_STREAM_CREATION_ERROR); return;
      default:
        s.kind = StreamKind::UnknownUni;
        quic_.stream_stop(id, H3_NO_ERROR);
        return;
    }
  }

  bool ok = true;
  switch (s.kind) {
    case StreamKind::Control:      ok = process_control_stream(s); break;
    case StreamKind::QpackEncoder: ok = process_qpack_encoder_stream(s); break;
    case StreamKind::QpackDecoder: ok = process_qpack_decoder_stream(s); break;
    case StreamKind::Request:      ok = process_request_stream(s); break;
    default: break;
  }
  if (!ok) {
    uint64_t error = H3_GENERAL_PROTOCOL_ERROR;
    if (s.kind == StreamKind::QpackEncoder) error = QPACK_ENCODER_STREAM_ERROR;
    else if (s.kind == StreamKind::QpackDecoder) error = QPACK_DECODER_STREAM_ERROR;
    else if (s.kind == StreamKind::Request) error = QPACK_DECOMPRESSION_FAILED;
    if (connection_error_code_ != 0) error = connection_error_code_;
    fail_connection(error);
    return;
  }

  if (s.kind == StreamKind::QpackEncoder) {
    std::vector<uint64_t> ready;
    for (auto& [request_id, request] : streams_) {
      if (request.kind == StreamKind::Request && request.qpack_blocked &&
          process_request_stream(request) && !request.qpack_blocked &&
          request.end_stream_received && request.headers_complete && !request.dispatched) {
        request.dispatched = true;
        ready.push_back(request_id);
      }
    }
    for (uint64_t request_id : ready) {
      auto request = streams_.find(request_id);
      if (request != streams_.end()) dispatch_request(request->second);
    }
  }

  if (s.kind == StreamKind::Control && settings_received_) {
    std::vector<uint64_t> ready;
    for (auto& [request_id, request] : streams_) {
      if (request.kind == StreamKind::Request && !request.dispatched) {
        if (!process_request_stream(request)) {
          fail_connection(connection_error_code_ ? connection_error_code_ : H3_GENERAL_PROTOCOL_ERROR);
          return;
          request.dispatched = true;
        } else if (request.end_stream_received && request.headers_complete) {
          request.dispatched = true;
          ready.push_back(request_id);
        }
      }
    }
    for (uint64_t request_id : ready) {
      auto request = streams_.find(request_id);
      if (request != streams_.end()) dispatch_request(request->second);
    }
  }

  if (s.end_stream_received &&
      (s.kind == StreamKind::Control || s.kind == StreamKind::QpackEncoder ||
       s.kind == StreamKind::QpackDecoder)) {
    fail_connection(H3_CLOSED_CRITICAL_STREAM);
    return;
  }

  // End-of-request: QUIC FIN replaces HTTP/2's END_STREAM flag.
  if (s.kind == StreamKind::Request && s.end_stream_received && !s.qpack_blocked) {
    if (!s.read_buffer.empty() ||
        (s.request_frame_active && s.request_frame_remaining != 0)) {
      fail_connection(H3_FRAME_ERROR);
      return;
    }
    if (!s.qpack_blocked && !s.headers_complete) {
      quic_.stream_reset(id, H3_REQUEST_INCOMPLETE);
      return;
    }
  }

  if (s.kind == StreamKind::Request
      && s.end_stream_received
      && s.headers_complete
      && !s.dispatched) {
    s.dispatched = true;
    dispatch_request(s); // may erase s -- do nothing with s after this
  }
}

void Http3Connection::fail_connection(uint64_t error)
{
  if (failed_) return;
  failed_ = true;
  ServerMetrics::instance().error();
  quic_.connection_close(error);
}

void Http3Connection::consume_read_buffer(Stream& s, std::size_t bytes)
{
  bytes = std::min(bytes, s.read_buffer.size());
  s.read_buffer.erase(0, bytes);
  s.read_buffer_reservation.shrink(bytes);
  if (s.read_buffer.empty()) std::string().swap(s.read_buffer);
  else if (s.read_buffer.capacity() > s.read_buffer.size() * 2 + 4096)
    s.read_buffer.shrink_to_fit();
}

void Http3Connection::send_goaway()
{
  if (failed_ || local_goaway_sent_) return;
  uint64_t last_stream_id = have_client_request_stream_
    ? highest_client_request_stream_id_ + 4 : 0;
  local_goaway_id_ = last_stream_id;
  std::string payload;
  encode_varint(payload, last_stream_id);
  std::string frame;
  append_frame(frame, 0x07, payload.data(), payload.size());
  queue_aux_send(control_stream_id_,
                 reinterpret_cast<const uint8_t*>(frame.data()),
                 frame.size(), false);
  local_goaway_sent_ = true;
}

void Http3Connection::queue_aux_send(uint64_t stream_id, const uint8_t* data,
                                     std::size_t len, bool fin)
{
  constexpr std::size_t kMaxAuxBytes = 64 * 1024;
  if (len > kMaxAuxBytes - std::min(pending_aux_bytes_, kMaxAuxBytes)) {
    fail_connection(H3_EXCESSIVE_LOAD);
    return;
  }
  if (!pending_aux_reservation_.grow(len)) {
    fail_connection(H3_EXCESSIVE_LOAD);
    return;
  }
  PendingAuxSend pending{stream_id, {}, fin};
  if (len != 0)
    pending.bytes.assign(reinterpret_cast<const char*>(data), len);
  pending_aux_bytes_ += len;
  pending_aux_sends_.push_back(std::move(pending));
  flush_aux_sends();
}

void Http3Connection::flush_aux_sends()
{
  while (!pending_aux_sends_.empty() && !failed_) {
    auto& pending = pending_aux_sends_.front();
    if (!quic_.stream_send(pending.stream_id,
          reinterpret_cast<const uint8_t*>(pending.bytes.data()),
          pending.bytes.size(), pending.fin)) return;
    pending_aux_bytes_ -= pending.bytes.size();
    pending_aux_reservation_.shrink(pending.bytes.size());
    pending_aux_sends_.pop_front();
  }
}

void Http3Connection::flush_response_headers()
{
  // SETTINGS and capacity instructions are queued on the same critical
  // streams as later response instructions. Keep their wire order intact.
  if (!pending_aux_sends_.empty()) return;
  while (!pending_response_headers_.empty() && !failed_) {
    auto& pending = pending_response_headers_.front();
    if (!pending.encoder_instructions.empty()) {
      if (!quic_.stream_send(qpack_encoder_stream_id_,
            pending.encoder_instructions.data(),
            pending.encoder_instructions.size(), false)) return;
      pending_response_header_bytes_ -= pending.encoder_instructions.size();
      pending_response_header_reservation_.shrink(pending.encoder_instructions.size());
      pending.encoder_instructions.clear();
    }
    if (!pending.frame.empty()) {
      if (!quic_.stream_send(pending.stream_id,
            reinterpret_cast<const uint8_t*>(pending.frame.data()),
            pending.frame.size(), pending.fin)) return;
      pending_response_header_bytes_ -= pending.frame.size();
      pending_response_header_reservation_.shrink(pending.frame.size());
    }
    uint64_t stream_id = pending.stream_id;
    bool fin = pending.fin;
    pending_response_headers_.pop_front();
    auto it = streams_.find(stream_id);
    if (it == streams_.end()) continue;
    Stream& stream = it->second;
    stream.headers_sent = true;
    if (fin) {
      stream.response_complete = true;
      continue;
    }
    if (!stream.pending_body.empty() || stream.pending_body_is_final)
      try_send_data(stream);
    else if (stream.streaming_response)
      produce_next_chunk(stream);
  }
}

std::size_t Http3Connection::active_request_count() const
{
  std::size_t count = 0;
  for (const auto& [id, stream] : streams_)
    if (stream.kind == StreamKind::Request) ++count;
  return count;
}

void Http3Connection::on_stream_closed(uint64_t id, uint64_t /*app_error*/)
{
  auto it = streams_.find(id);
  if (it != streams_.end() && it->second.qpack_blocked &&
      blocked_request_streams_ != 0)
    --blocked_request_streams_;
  streams_.erase(id);
  for (auto pending = pending_response_headers_.begin();
       pending != pending_response_headers_.end();) {
    if (pending->stream_id == id) {
      pending_response_header_bytes_ -= pending->frame.size();
      pending_response_header_reservation_.shrink(pending->frame.size());
      pending->frame.clear();
      pending->fin = false;
      qpack_encoder_.cancel_stream(id);
      if (pending->encoder_instructions.empty())
        pending = pending_response_headers_.erase(pending);
      else
        ++pending;
    } else {
      ++pending;
    }
  }
}

bool Http3Connection::process_control_stream(Stream& s)
{
  while (true) {
    std::size_t pos = 0;
    const uint8_t* buf = reinterpret_cast<const uint8_t*>(s.read_buffer.data());
    std::size_t size = s.read_buffer.size();
    uint64_t type = 0, length = 0;
    if (!decode_varint(buf, size, pos, type))   return true;
    if (!decode_varint(buf, size, pos, length)) return true;
    if (size - pos < length) return true;

    if (!handle_control_frame(s, type, buf + pos, length))
      return false;
    consume_read_buffer(s, pos + length);
  }
}

bool Http3Connection::handle_control_frame(Stream& s, uint64_t type,
                                            const uint8_t* payload,
                                            std::size_t length)
{
  if (!s.settings_received) {
    if (type != 0x04) {
      connection_error_code_ = H3_MISSING_SETTINGS;
      return false;
    }
    std::size_t p = 0;
    std::unordered_set<uint64_t> seen;
    while (p < length) {
      uint64_t id = 0, value = 0;
      if (!decode_varint(payload, length, p, id) ||
          !decode_varint(payload, length, p, value)) {
        connection_error_code_ = H3_SETTINGS_ERROR;
        return false;
      }
      if (!seen.insert(id).second || id == 0x2) {
        connection_error_code_ = H3_SETTINGS_ERROR;
        return false;
      }
      if (id == 0x1)      peer_qpack_max_table_capacity_ = value;
      else if (id == 0x7) peer_qpack_blocked_streams_ = value;
      // Other settings are accepted but not separately enforced.
    }
    s.settings_received = true;
    settings_received_ = true;
    auto capacity_instruction = qpack_encoder_.set_capacity(
      std::min<std::size_t>(peer_qpack_max_table_capacity_, 4096));
    qpack_encoder_.set_blocked_streams(peer_qpack_blocked_streams_);
    queue_aux_send(qpack_encoder_stream_id_, capacity_instruction.data(),
                   capacity_instruction.size(), false);
    return true;
  }

  switch (type) {
    case 0x07: { // GOAWAY
      std::size_t p = 0;
      uint64_t stream_id = 0;
      if (!decode_varint(payload, length, p, stream_id) || p != length ||
          (stream_id & 0x3) != 0 ||
          (peer_goaway_received_ && stream_id > peer_goaway_id_)) {
        connection_error_code_ = H3_ID_ERROR;
        return false;
      }
      peer_goaway_received_ = true;
      peer_goaway_id_ = stream_id;
      return true;
    }
    case 0x0d: { // MAX_PUSH_ID
      std::size_t p = 0;
      uint64_t ignored = 0;
      if (!decode_varint(payload, length, p, ignored) || p != length) {
        connection_error_code_ = H3_FRAME_ERROR;
        return false;
      }
      return true;
    }
    case 0x04: // second SETTINGS frame
      connection_error_code_ = H3_SETTINGS_ERROR;
      return false;
    default:
      return true; // Unknown extension frames are ignored.
  }
}

bool Http3Connection::process_qpack_encoder_stream(Stream& s)
{
  std::size_t consumed = 0;
  if (!qpack_decoder_.process_encoder_instructions(
        reinterpret_cast<const uint8_t*>(s.read_buffer.data()),
        s.read_buffer.size(), consumed)) return false;
  consume_read_buffer(s, consumed);
  uint64_t current_insert_count = qpack_decoder_.insert_count();
  if (current_insert_count > decoder_acknowledged_insert_count_) {
    uint64_t increment = current_insert_count - decoder_acknowledged_insert_count_;
    std::vector<uint8_t> acknowledgment;
    uint64_t value = increment;
    if (value < 63) acknowledgment.push_back(static_cast<uint8_t>(value));
    else {
      acknowledgment.push_back(0x3f);
      value -= 63;
      while (value >= 128) {
        acknowledgment.push_back(static_cast<uint8_t>((value & 0x7f) | 0x80));
        value >>= 7;
      }
      acknowledgment.push_back(static_cast<uint8_t>(value));
    }
    queue_aux_send(qpack_decoder_stream_id_, acknowledgment.data(),
                   acknowledgment.size(), false);
    decoder_acknowledged_insert_count_ = current_insert_count;
  }
  return true;
}

bool Http3Connection::process_qpack_decoder_stream(Stream& s)
{
  std::size_t consumed = 0;
  if (!qpack_encoder_.process_decoder_instructions(
        reinterpret_cast<const uint8_t*>(s.read_buffer.data()),
        s.read_buffer.size(), consumed)) return false;
  consume_read_buffer(s, consumed);
  return true;
}

bool Http3Connection::process_request_stream(Stream& s)
{
  if (!settings_received_) return true; // streams can arrive before SETTINGS
  while (true) {
    if (!s.request_frame_active) {
      std::size_t pos = 0;
      const uint8_t* buf = reinterpret_cast<const uint8_t*>(s.read_buffer.data());
      uint64_t type = 0, length = 0;
      if (!decode_varint(buf, s.read_buffer.size(), pos, type) ||
          !decode_varint(buf, s.read_buffer.size(), pos, length)) return true;
      if (type == 0x1 && length > 65536) {
        connection_error_code_ = H3_EXCESSIVE_LOAD;
        return false;
      }
      if (type == 0x0 && (!s.headers_complete || s.trailers_received)) {
        connection_error_code_ = H3_FRAME_UNEXPECTED;
        return false;
      }
      if (type == 0x0 && length > 20 * 1024 * 1024 - s.body_bytes) {
        connection_error_code_ = H3_EXCESSIVE_LOAD;
        return false;
      }
      consume_read_buffer(s, pos);
      s.request_frame_active = true;
      s.request_frame_type = type;
      s.request_frame_remaining = length;
    }

    if (s.request_frame_type == 0x0) { // stream DATA payload incrementally
      std::size_t take = static_cast<std::size_t>(std::min<uint64_t>(
        s.request_frame_remaining, s.read_buffer.size()));
      if (take != 0) {
        std::string_view chunk(s.read_buffer.data(), take);
        try {
          if (s.streaming_session && s.streaming_session->on_body)
            s.streaming_session->on_body(chunk);
          else {
            if (!s.request_body_reservation.grow(take)) {
              connection_error_code_ = H3_EXCESSIVE_LOAD;
              return false;
            }
            s.body.append(chunk.data(), chunk.size());
          }
        } catch (...) {
          connection_error_code_ = H3_INTERNAL_ERROR;
          return false;
        }
        s.body_bytes += take;
        s.saw_data = true;
        consume_read_buffer(s, take);
        s.request_frame_remaining -= take;
      }
      if (s.request_frame_remaining != 0) return true;
      s.request_frame_active = false;
      continue;
    }

    if (s.request_frame_remaining > s.read_buffer.size()) {
      // Extension frames are ignored and can be discarded as they arrive.
      if (s.request_frame_type != 0x1) {
        std::size_t take = static_cast<std::size_t>(std::min<uint64_t>(
          s.request_frame_remaining, s.read_buffer.size()));
        consume_read_buffer(s, take);
        s.request_frame_remaining -= take;
        if (s.request_frame_remaining == 0) s.request_frame_active = false;
      }
      return true;
    }

    const uint8_t* payload = reinterpret_cast<const uint8_t*>(s.read_buffer.data());
    std::size_t length = static_cast<std::size_t>(s.request_frame_remaining);
    if (!handle_request_frame(s, s.request_frame_type, payload, length))
      return false;
    if (s.qpack_blocked) return true;
    consume_read_buffer(s, length);
    s.request_frame_active = false;
  }
}

bool Http3Connection::handle_request_frame(Stream& s, uint64_t type,
                                            const uint8_t* payload,
                                            std::size_t length)
{
  switch (type) {
    case 0x1: { // HEADERS
      bool blocked = false, dynamic_reference = false;
      if (!qpack_decoder_.can_decode(payload, length, blocked, dynamic_reference)) {
        connection_error_code_ = QPACK_DECOMPRESSION_FAILED;
        return false;
      }
      if (blocked) {
        if (!s.qpack_blocked && ++blocked_request_streams_ > 16) {
          --blocked_request_streams_;
          return false;
        }
        s.qpack_blocked = true;
        return true;
      }
      if (length > 128 * 1024 - std::min<std::size_t>(
            s.request_header_reservation.bytes(), 128 * 1024) ||
          !s.request_header_reservation.grow(length)) {
        connection_error_code_ = H3_EXCESSIVE_LOAD;
        return false;
      }
      auto decoded = qpack_decoder_.decode(payload, length);
      if (!decoded) {
        connection_error_code_ = QPACK_DECOMPRESSION_FAILED;
        return false;
      }
      if (s.qpack_blocked && blocked_request_streams_ != 0)
        --blocked_request_streams_;
      s.qpack_blocked = false;
      if (dynamic_reference) {
        std::vector<uint8_t> acknowledgment;
        // Section Acknowledgment: 1 + request stream ID (prefix 7).
        uint64_t value = s.id;
        if (value < 127) acknowledgment.push_back(static_cast<uint8_t>(0x80 | value));
        else {
          acknowledgment.push_back(0xff);
          value -= 127;
          while (value >= 128) {
            acknowledgment.push_back(static_cast<uint8_t>((value & 0x7f) | 0x80));
            value >>= 7;
          }
          acknowledgment.push_back(static_cast<uint8_t>(value));
        }
        queue_aux_send(qpack_decoder_stream_id_, acknowledgment.data(),
                       acknowledgment.size(), false);
      }

      bool trailers = s.headers_complete;
      if (trailers && s.trailers_received) {
        connection_error_code_ = H3_FRAME_UNEXPECTED;
        return false;
      }
      bool regular_seen = trailers;
      bool saw_scheme = false;
      bool saw_authority = false;
      std::unordered_set<std::string> pseudo_seen;
      for (const auto& field : *decoded) {
        std::string lower_name = field.name;
        for (auto& c : lower_name)
          c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (field.name.empty() || field.name != lower_name) {
          connection_error_code_ = H3_MESSAGE_ERROR;
          return false;
        }
        if (field.name[0] == ':') {
          if (trailers || regular_seen || !pseudo_seen.insert(field.name).second) {
            connection_error_code_ = H3_MESSAGE_ERROR;
            return false;
          }
          if (field.name == ":method") s.pending_request.method = field.value;
          else if (field.name == ":path") s.pending_request.path = field.value;
          else if (field.name == ":authority") {
            saw_authority = true;
            s.pending_request.headers["Host"] = field.value;
          }
          else if (field.name == ":scheme") saw_scheme = true;
          else if (field.name != ":protocol") {
            connection_error_code_ = H3_MESSAGE_ERROR;
            return false;
          }
        } else {
          regular_seen = true;
          static const std::unordered_set<std::string> forbidden = {
            "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade"
          };
          if (forbidden.count(field.name)) {
            connection_error_code_ = H3_MESSAGE_ERROR;
            return false;
          }
          auto existing = s.pending_request.headers.find(field.name);
          if (existing == s.pending_request.headers.end())
            s.pending_request.headers[field.name] = field.value;
          else
            existing->second += ", " + field.value;
        }
      }
      s.pending_request.version = "HTTP/3";
      s.pending_request.client_cert_subject = client_cert_subject_;
      if (!trailers &&
          (s.pending_request.method.empty() ||
           (s.pending_request.method == "CONNECT"
              ? !saw_authority
              : (s.pending_request.path.empty() || !saw_scheme ||
                 (!saw_authority && s.pending_request.headers.find("host") ==
                                      s.pending_request.headers.end()))))) {
        connection_error_code_ = H3_MESSAGE_ERROR;
        return false;
      }
      if (!trailers) {
        try {
          s.streaming_session = router_.create_streaming_session(s.pending_request);
        } catch (...) {
          connection_error_code_ = H3_INTERNAL_ERROR;
          return false;
        }
      }
      if (trailers) s.trailers_received = true;
      s.headers_complete = true;
      return true;
    }
    case 0x0: { // DATA
      return true;
    }
    default:
      return true; // Unknown extension frames are ignored.
  }
}

void Http3Connection::dispatch_request(Stream& s)
{
  s.pending_request.body = std::move(s.body);
  uint64_t id = s.id;
  HttpResponse res;
  if (s.streaming_session && s.streaming_session->on_complete) {
    auto started = std::chrono::steady_clock::now();
    try {
      res = s.streaming_session->on_complete(s.pending_request);
    } catch (...) {
      ServerMetrics::instance().error();
      res = HttpResponse::make_500();
    }
    ServerMetrics::instance().request_finished(
      std::chrono::steady_clock::now() - started, res.status_code);
  } else {
    res = router_.route(s.pending_request);
  }
  send_response(s, res);
  if (s.response_complete) {
    streams_.erase(id); // `s` is now dangling
  }
}

void Http3Connection::send_response(Stream& s, HttpResponse& res)
{
  if (!res.use_chunked_encoding && !res.body.empty()) {
    if (res.body_reservation) {
      s.response_body_lease = res.body_reservation;
    } else if (!s.response_body_reservation.grow(res.body.size())) {
      res = HttpResponse{};
      res.set_status(503, "Service Unavailable");
    }
  }
  std::vector<qpack::HeaderField> fields;
  fields.push_back({ ":status", std::to_string(res.status_code) });

  for (auto& [key, value] : res.headers) {
    // HTTP/3 forbids connection-specific header fields entirely.
    if (strcasecmp(key.c_str(), "Connection") == 0) continue;
    if (strcasecmp(key.c_str(), "Transfer-Encoding") == 0) continue;
    std::string lower_key = key;
    for (auto& c : lower_key)
      c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    fields.push_back({ std::move(lower_key), value });
  }

  auto encoded = qpack_encoder_.encode_dynamic(fields, s.id);

  std::string headers_frame;
  append_frame(headers_frame, 0x1, encoded.field_section.data(),
               encoded.field_section.size());

  bool fin = !res.use_chunked_encoding && res.body.empty();
  if (!fin && !res.use_chunked_encoding) {
    s.pending_body.swap(res.body);
    s.pending_body_is_final = true;
  } else {
    if (res.use_chunked_encoding) {
      s.chunk_generator = res.next_chunk;
      s.streaming_response = true;
    }
  }

  constexpr std::size_t kMaxPendingHeaderBytes = 1024 * 1024;
  std::size_t pending_size = headers_frame.size() + encoded.encoder_instructions.size();
  if (pending_size > kMaxPendingHeaderBytes -
        std::min(pending_response_header_bytes_, kMaxPendingHeaderBytes)) {
    fail_connection(H3_EXCESSIVE_LOAD);
    return;
  }
  if (!pending_response_header_reservation_.grow(pending_size)) {
    fail_connection(H3_EXCESSIVE_LOAD);
    return;
  }
  pending_response_header_bytes_ += pending_size;
  pending_response_headers_.push_back({s.id, std::move(encoded.encoder_instructions),
                                       std::move(headers_frame), fin});
  flush_response_headers();
}

void Http3Connection::try_send_data(Stream& s)
{
  constexpr std::size_t kMaxFrame = 16384;
  if (!s.headers_sent) return;

  while (true) {
    if (s.pending_body.empty()) {
      if (s.pending_body_is_final) {
        if (!quic_.stream_send(s.id, nullptr, 0, /*fin=*/true)) return;
        s.pending_body_is_final = false;
        s.response_complete = true;
      }
      return;
    }

    std::size_t take = std::min(kMaxFrame, s.pending_body.size());
    bool is_final = (take == s.pending_body.size())
                    && s.pending_body_is_final
                    && !s.streaming_response;

    std::string frame;
    append_frame(frame, 0x0, s.pending_body.data(), take);
    if (!quic_.stream_send(s.id,
          reinterpret_cast<const uint8_t*>(frame.data()), frame.size(), is_final))
      return;
    s.pending_body.erase(0, take);
    if (s.pending_body.empty()) {
      std::string().swap(s.pending_body);
      s.response_body_reservation.shrink(
        s.response_body_reservation.bytes());
      s.response_body_lease.reset();
    }

    if (is_final) {
      s.pending_body_is_final = false;
      s.response_complete = true;
      return;
    }
    if (s.pending_body.empty()) {
      if (s.streaming_response && !s.next_chunk_deadline)
        s.next_chunk_deadline = Clock::now() + std::chrono::milliseconds(300);
      return;
    }
  }
}

void Http3Connection::produce_next_chunk(Stream& s)
{
  if (!s.headers_sent || !s.streaming_response || !s.pending_body.empty()) return;
  auto chunk = s.chunk_generator();
  if (!chunk) {
    s.streaming_response = false;
    s.pending_body_is_final = true;
    s.next_chunk_deadline.reset();
    try_send_data(s);
    return;
  }
  if (!s.response_body_reservation.grow(chunk->size())) {
    fail_connection(H3_EXCESSIVE_LOAD);
    return;
  }
  s.pending_body = std::move(*chunk);
  s.next_chunk_deadline.reset();
  try_send_data(s);
}

void Http3Connection::fire_due_timers()
{
  auto now = Clock::now();
  flush_aux_sends();
  flush_response_headers();
  std::vector<uint64_t> to_erase;
  for (auto& [id, s] : streams_) {
    if (s.next_chunk_deadline && *s.next_chunk_deadline <= now)
      produce_next_chunk(s);
    else if (!s.pending_body.empty() || s.pending_body_is_final)
      try_send_data(s);
    if (s.response_complete)
      to_erase.push_back(id);
  }
  for (auto id : to_erase) streams_.erase(id);
}

std::optional<Clock::time_point> Http3Connection::next_deadline() const
{
  std::optional<Clock::time_point> earliest;
  for (auto& [id, s] : streams_) {
    if (s.next_chunk_deadline
        && (!earliest || *s.next_chunk_deadline < *earliest))
      earliest = s.next_chunk_deadline;
  }
  return earliest;
}
