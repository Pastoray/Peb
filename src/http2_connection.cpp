#include "peb/http2_connection.hpp"
#include <algorithm>
#include <cctype>
#include <strings.h>
#include <vector>

Http2Connection::Http2Connection(const Router& router, SendFn send_fn)
    : router_(router), send_fn_(std::move(send_fn))
{
}

bool Http2Connection::consume_preface()
{
  if (read_buffer_.size() < kPrefaceLen)
    return true; // need more bytes, not an error yet
  if (read_buffer_.compare(0, kPrefaceLen, kPreface) != 0)
    return false;
  read_buffer_.erase(0, kPrefaceLen);
  preface_consumed_ = true;
  send_frame(FrameType::settings,
    0,
    0,
    ""); // our initial SETTINGS (empty = all defaults)
  return true;
}

bool Http2Connection::feed(const char* data, std::size_t len)
{
  if (!read_buffer_reservation_.grow(len)) return false;
  read_buffer_.append(data, len);
  bool ok = true;
  if (!preface_consumed_)
  {
    if (!consume_preface())
      ok = false;
    else if (preface_consumed_)
      ok = process_frames();
  }
  else
    ok = process_frames();
  if (read_buffer_reservation_.bytes() > read_buffer_.size())
    read_buffer_reservation_.shrink(
      read_buffer_reservation_.bytes() - read_buffer_.size());
  if (read_buffer_.empty()) std::string().swap(read_buffer_);
  else if (read_buffer_.capacity() > read_buffer_.size() * 2 + 4096)
    read_buffer_.shrink_to_fit();
  return ok;
}

bool Http2Connection::process_frames()
{
  while (true)
  {
    if (read_buffer_.size() < 9)
      return true; // need more for a frame header

    const uint8_t* buf = reinterpret_cast<const uint8_t*>(read_buffer_.data());
    FrameHeader header;
    header.length = (static_cast<uint32_t>(buf[0]) << 16) |
                    (static_cast<uint32_t>(buf[1]) << 8) | buf[2];
    header.type = static_cast<FrameType>(buf[3]);
    header.flags = buf[4];
    header.stream_id = ((static_cast<uint32_t>(buf[5]) << 24) |
                         (static_cast<uint32_t>(buf[6]) << 16) |
                         (static_cast<uint32_t>(buf[7]) << 8) | buf[8]) &
                       0x7fffffff;

    if (read_buffer_.size() < 9 + header.length)
      return true; // need more for the payload

    const uint8_t* payload = buf + 9;
    if (!handle_frame(header, payload))
      return false;

    read_buffer_.erase(0, 9 + header.length);
  }
}

bool Http2Connection::handle_frame(
  const FrameHeader& header, const uint8_t* payload)
{
  switch (header.type)
  {
    case FrameType::settings:
      return handle_settings(header, payload);
    case FrameType::headers:
      return handle_headers(header, payload);
    case FrameType::continuation:
      return handle_continuation(header, payload);
    case FrameType::data:
      return handle_data(header, payload);
    case FrameType::window_update:
      return handle_window_update(header, payload);
    case FrameType::ping:
      return handle_ping(header, payload);
    case FrameType::rst_stream:
      return handle_rst_stream(header, payload);
    case FrameType::goaway:
      return handle_goaway(header, payload);
    case FrameType::priority:
      return true; // no-op: we don't do priority scheduling
    case FrameType::push_promise:
      return true; // servers never receive these; ignore defensively
    default:
      return true; // unknown frame type -- spec says ignore, not error
  }
}

bool Http2Connection::handle_settings(
  const FrameHeader& header, const uint8_t* payload)
{
  if (header.flags & 0x1)
    return true; // ACK of our own SETTINGS
  if (header.length % 6 != 0)
    return false;

  for (uint32_t off = 0; off < header.length; off += 6)
  {
    uint16_t id = (static_cast<uint16_t>(payload[off]) << 8) | payload[off + 1];
    uint32_t value = (static_cast<uint32_t>(payload[off + 2]) << 24) |
                     (static_cast<uint32_t>(payload[off + 3]) << 16) |
                     (static_cast<uint32_t>(payload[off + 4]) << 8) |
                     payload[off + 5];
    if (id == 0x4)
    { // SETTINGS_INITIAL_WINDOW_SIZE
      peer_initial_window_size_ = value;
    }
    // Other settings (header table size, max frame size, concurrent
    // stream limits, etc.) are acknowledged but not separately enforced
    // -- a deliberate scope simplification.
  }
  settings_received_ = true;
  send_frame(FrameType::settings, 0x1, 0, ""); // ACK
  return true;
}

bool Http2Connection::handle_headers(
  const FrameHeader& header, const uint8_t* payload)
{
  uint32_t offset = 0;
  uint32_t remaining = header.length;
  uint8_t pad_length = 0;

  if (header.flags & 0x8)
  { // PADDED
    if (remaining < 1)
      return false;
    pad_length = payload[0];
    offset += 1;
    remaining -= 1;
  }
  if (header.flags & 0x20)
  { // PRIORITY -- stream dependency (4B) + weight (1B), unused
    if (remaining < 5)
      return false;
    offset += 5;
    remaining -= 5;
  }
  if (pad_length > remaining)
    return false;
  remaining -= pad_length;

  Stream& stream = streams_[header.stream_id];
  stream.id = header.stream_id;
  if (remaining > 64 * 1024 -
        std::min<std::size_t>(stream.request_header_reservation.bytes(), 64 * 1024) ||
      !stream.request_header_reservation.grow(remaining))
    return false;
  stream.header_block_buffer.append(
    reinterpret_cast<const char*>(payload + offset), remaining);

  if (header.flags & 0x1)
    stream.end_stream_received = true; // END_STREAM

  if (header.flags & 0x4)
  { // END_HEADERS
    if (!finish_headers_for_stream(stream))
      return false;
  }
  else
  {
    last_continuation_stream_id_ =
      header.stream_id; // more header data coming via CONTINUATION
  }
  return true;
}

bool Http2Connection::handle_continuation(
  const FrameHeader& header, const uint8_t* payload)
{
  if (header.stream_id != last_continuation_stream_id_)
    return false; // out-of-sequence
  auto it = streams_.find(header.stream_id);
  if (it == streams_.end())
    return false;

  if (header.length > 64 * 1024 -
        std::min<std::size_t>(it->second.request_header_reservation.bytes(), 64 * 1024) ||
      !it->second.request_header_reservation.grow(header.length))
    return false;

  it->second.header_block_buffer.append(
    reinterpret_cast<const char*>(payload), header.length);

  if (header.flags & 0x4)
  { // END_HEADERS
    last_continuation_stream_id_ = 0;
    if (!finish_headers_for_stream(it->second))
      return false;
  }
  return true;
}

bool Http2Connection::finish_headers_for_stream(Stream& stream)
{
  auto decoded = hpack_decoder_.decode(
    reinterpret_cast<const uint8_t*>(stream.header_block_buffer.data()),
    stream.header_block_buffer.size());
  if (!decoded)
    return false; // HPACK desync is a fatal connection-level error per spec

  stream.headers_complete = true;
  HttpRequest req;
  req.version = "HTTP/2";
  for (auto& field : *decoded)
  {
    if (field.name == ":method")
      req.method = field.value;
    else if (field.name == ":path")
      req.path = field.value;
    else if (field.name == ":authority")
      req.headers["Host"] = field.value;
    else if (!field.name.empty() && field.name[0] == ':')
    { /* :scheme etc -- not needed here */
    }
    else
      req.headers[field.name] = field.value;
  }
  stream.pending_request = std::move(req);
  stream.pending_request.client_cert_subject = client_cert_subject_;
  if (auto session = router_.create_streaming_session(stream.pending_request))
  {
    stream.streaming_session =
      std::make_shared<StreamingRequestSession>(std::move(*session));
    stream.pending_request.streaming_session = stream.streaming_session;
  }
  std::string().swap(stream.header_block_buffer);

  if (stream.end_stream_received)
  {
    dispatch_request(
      stream); // may erase `stream` from streams_ -- do nothing with it after
  }
  return true;
}

bool Http2Connection::handle_data(
  const FrameHeader& header, const uint8_t* payload)
{
  auto it = streams_.find(header.stream_id);
  if (it == streams_.end())
    return true; // lenient: ignore data for an unknown/already-closed stream
  Stream& stream = it->second;

  uint32_t offset = 0;
  uint32_t remaining = header.length;
  uint8_t pad_length = 0;
  if (header.flags & 0x8)
  {
    if (remaining < 1)
      return false;
    pad_length = payload[0];
    offset += 1;
    remaining -= 1;
  }
  if (pad_length > remaining)
    return false;
  remaining -= pad_length;

  constexpr std::size_t max_body_size = 20 * 1024 * 1024;
  if (remaining > max_body_size - stream.body_bytes_received)
    return false;
  stream.body_bytes_received += remaining;
  if (stream.streaming_session)
  {
    if (stream.streaming_session->on_body && remaining)
      stream.streaming_session->on_body(std::string_view(
        reinterpret_cast<const char*>(payload + offset), remaining));
  }
  else
  {
    if (!stream.request_body_reservation.grow(remaining))
      return false;
    stream.body.append(
      reinterpret_cast<const char*>(payload + offset), remaining);
  }

  // Replenish flow control for what we just consumed, at both stream and
  // connection level -- without this, a client sending a body larger
  // than the initial 65535-byte window would stall forever.
  if (header.length > 0)
  {
    std::string increment_payload(4, '\0');
    increment_payload[0] = static_cast<char>((header.length >> 24) & 0x7f);
    increment_payload[1] = static_cast<char>((header.length >> 16) & 0xff);
    increment_payload[2] = static_cast<char>((header.length >> 8) & 0xff);
    increment_payload[3] = static_cast<char>(header.length & 0xff);
    send_frame(
      FrameType::window_update, 0, header.stream_id, increment_payload);
    send_frame(FrameType::window_update, 0, 0, increment_payload);
  }

  if (header.flags & 0x1)
  { // END_STREAM
    stream.end_stream_received = true;
    if (stream.headers_complete)
    {
      dispatch_request(
        stream); // may erase `stream` -- return immediately after
    }
  }
  return true;
}

bool Http2Connection::handle_window_update(
  const FrameHeader& header, const uint8_t* payload)
{
  if (header.length != 4)
    return false;
  uint32_t increment =
    ((static_cast<uint32_t>(payload[0]) << 24) |
      (static_cast<uint32_t>(payload[1]) << 16) |
      (static_cast<uint32_t>(payload[2]) << 8) | payload[3]) &
    0x7fffffff;
  if (increment == 0)
    return true; // technically a stream error per spec; ignore leniently here

  if (header.stream_id == 0)
  {
    connection_send_window_ += static_cast<int32_t>(increment);
    for (auto& [id, stream] : streams_)
      try_send_data(stream);
  }
  else
  {
    auto it = streams_.find(header.stream_id);
    if (it != streams_.end())
    {
      it->second.send_window += static_cast<int32_t>(increment);
      try_send_data(it->second);
    }
  }
  return true;
}

bool Http2Connection::handle_ping(
  const FrameHeader& header, const uint8_t* payload)
{
  if (header.length != 8)
    return false;
  if (header.flags & 0x1)
    return true; // ACK of a ping we never sent -- ignore
  std::string echo(reinterpret_cast<const char*>(payload), 8);
  send_frame(FrameType::ping, 0x1, 0, echo);
  return true;
}

bool Http2Connection::handle_rst_stream(
  const FrameHeader& header, const uint8_t*)
{
  if (header.length != 4)
    return false;
  streams_.erase(header.stream_id);
  if (last_continuation_stream_id_ == header.stream_id)
    last_continuation_stream_id_ = 0;
  return true;
}

bool Http2Connection::handle_goaway(const FrameHeader&, const uint8_t*)
{
  goaway_received_ = true;
  // We don't force any additional shutdown behavior here -- a fuller
  // implementation would stop accepting new streams and close once
  // in-flight ones finish; left as a known simplification.
  return true;
}

void Http2Connection::dispatch_request(Stream& stream)
{
  stream.pending_request.body = std::move(stream.body);
  uint32_t stream_id = stream.id;
  HttpResponse res = router_.route(stream.pending_request);
  send_response(stream, res); // `stream` still valid here
  if (stream.response_complete)
  {
    streams_.erase(
      stream_id); // `stream` is now dangling -- must not be touched again
  }
}

void Http2Connection::send_response(Stream& stream, HttpResponse& res)
{
  if (!res.use_chunked_encoding && !res.body.empty()) {
    if (res.body_reservation) {
      stream.response_body_lease = res.body_reservation;
    } else if (!stream.response_body_reservation.grow(res.body.size())) {
      res = HttpResponse{};
      res.set_status(503, "Service Unavailable");
    }
  }
  std::vector<hpack::HeaderField> fields;
  fields.push_back({ ":status", std::to_string(res.status_code) });
  for (auto& [key, value] : res.headers)
  {
    // HTTP/2 forbids connection-specific header fields entirely --
    // framing itself replaces what Connection/Transfer-Encoding did.
    if (strcasecmp(key.c_str(), "Connection") == 0)
      continue;
    if (strcasecmp(key.c_str(), "Transfer-Encoding") == 0)
      continue;
    std::string lower_key = key;
    for (auto& c : lower_key)
      c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    fields.push_back({ lower_key, value });
  }

  auto encoded_headers = hpack_encoder_.encode(fields);
  std::string header_payload(encoded_headers.begin(), encoded_headers.end());

  if (!res.use_chunked_encoding && res.body.empty())
  {
    send_frame(FrameType::headers,
      0x4 | 0x1,
      stream.id,
      header_payload); // END_HEADERS | END_STREAM
    stream.response_complete = true;
    return;
  }

  send_frame(FrameType::headers,
    0x4,
    stream.id,
    header_payload); // END_HEADERS only

  if (!res.use_chunked_encoding)
  {
    stream.pending_body = std::move(res.body);
    stream.pending_body_is_final = true;
    try_send_data(stream);
  }
  else
  {
    stream.chunk_generator = res.next_chunk;
    stream.streaming_response = true;
    produce_next_chunk(stream);
  }
}

void Http2Connection::try_send_data(Stream& stream)
{
  while (true)
  {
    if (stream.pending_body.empty())
    {
      if (stream.pending_body_is_final)
      {
        send_frame(FrameType::data,
          0x1,
          stream.id,
          ""); // empty DATA + END_STREAM
        stream.pending_body_is_final = false;
        stream.response_complete = true;
      }
      return;
    }

    int32_t available = std::min(connection_send_window_, stream.send_window);
    available = std::min(
      available, static_cast<int32_t>(16384)); // conservative max frame size
    if (available <= 0)
      return; // flow-control blocked -- wait for WINDOW_UPDATE

    std::size_t take =
      std::min(static_cast<std::size_t>(available), stream.pending_body.size());
    std::string frame_payload = stream.pending_body.substr(0, take);
    bool is_final_frame = take == stream.pending_body.size() &&
                          stream.pending_body_is_final &&
                          !stream.streaming_response;
    send_frame(
      FrameType::data, is_final_frame ? 0x1 : 0x0, stream.id, frame_payload);
    stream.pending_body.erase(0, take);
    if (stream.pending_body.empty()) {
      std::string().swap(stream.pending_body);
      stream.response_body_reservation.shrink(
        stream.response_body_reservation.bytes());
      stream.response_body_lease.reset();
    }

    connection_send_window_ -= static_cast<int32_t>(take);
    stream.send_window -= static_cast<int32_t>(take);

    if (is_final_frame)
    {
      stream.pending_body_is_final = false;
      stream.response_complete = true;
      return;
    }
    if (stream.pending_body.empty())
      return; // drained current batch; more may arrive later
  }
}

void Http2Connection::produce_next_chunk(Stream& stream)
{
  auto chunk = stream.chunk_generator();
  if (!chunk)
  {
    stream.streaming_response = false;
    stream.pending_body_is_final = true;
    stream.next_chunk_deadline.reset();
    try_send_data(stream);
    return;
  }
  if (!stream.response_body_reservation.grow(chunk->size())) {
    std::string rst_payload(4, '\0');
    rst_payload[3] = static_cast<char>(0x0b); // ENHANCE_YOUR_CALM
    send_frame(FrameType::rst_stream, 0, stream.id, rst_payload);
    stream.response_complete = true;
    return;
  }
  stream.pending_body = std::move(*chunk);
  try_send_data(stream);
  stream.next_chunk_deadline = Clock::now() + std::chrono::milliseconds(300);
}

void Http2Connection::send_frame(
  FrameType type, uint8_t flags, uint32_t stream_id, const std::string& payload)
{
  std::string frame;
  frame.reserve(9 + payload.size());
  uint32_t length = static_cast<uint32_t>(payload.size());
  frame.push_back(static_cast<char>((length >> 16) & 0xff));
  frame.push_back(static_cast<char>((length >> 8) & 0xff));
  frame.push_back(static_cast<char>(length & 0xff));
  frame.push_back(static_cast<char>(static_cast<uint8_t>(type)));
  frame.push_back(static_cast<char>(flags));
  frame.push_back(static_cast<char>((stream_id >> 24) & 0x7f));
  frame.push_back(static_cast<char>((stream_id >> 16) & 0xff));
  frame.push_back(static_cast<char>((stream_id >> 8) & 0xff));
  frame.push_back(static_cast<char>(stream_id & 0xff));
  frame += payload;
  send_fn_(frame);
}

void Http2Connection::fire_due_timers()
{
  auto now = Clock::now();
  std::vector<uint32_t> to_erase;
  for (auto& [id, stream] : streams_)
  {
    if (stream.next_chunk_deadline && *stream.next_chunk_deadline <= now)
    {
      produce_next_chunk(stream);
    }
    if (stream.response_complete)
      to_erase.push_back(id);
  }
  for (auto id : to_erase)
    streams_.erase(id);
}

std::optional<Clock::time_point> Http2Connection::next_deadline() const
{
  std::optional<Clock::time_point> earliest;
  for (auto& [id, stream] : streams_)
  {
    if (stream.next_chunk_deadline &&
        (!earliest || *stream.next_chunk_deadline < *earliest))
    {
      earliest = stream.next_chunk_deadline;
    }
  }
  return earliest;
}
