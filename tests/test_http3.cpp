#include "peb/http3_connection.hpp"
#include <gtest/gtest.h>
#include <limits>

namespace {
void varint(std::string& out, uint64_t value)
{
  if (value < 64) out.push_back(static_cast<char>(value));
  else if (value < 16384) {
    out.push_back(static_cast<char>(0x40 | (value >> 8)));
    out.push_back(static_cast<char>(value));
  } else if (value < (1ull << 30)) {
    out.push_back(static_cast<char>(0x80 | (value >> 24)));
    out.push_back(static_cast<char>(value >> 16));
    out.push_back(static_cast<char>(value >> 8));
    out.push_back(static_cast<char>(value));
  } else {
    out.push_back(static_cast<char>(0xc0 | (value >> 56)));
    for (int shift = 48; shift >= 0; shift -= 8)
      out.push_back(static_cast<char>(value >> shift));
  }
}
void frame(std::string& out, uint64_t type, const std::string& payload)
{
  varint(out, type); varint(out, payload.size()); out += payload;
}
class FakeQuic final : public QuicTransport {
public:
  bool stream_send(uint64_t id, const uint8_t* data, std::size_t len, bool fin) override
  {
    if (len > max_queued_bytes - std::min(queued_bytes, max_queued_bytes)) return false;
    sent[id].append(reinterpret_cast<const char*>(data), len);
    queued_bytes += len;
    fins[id] = fin;
    return true;
  }
  void stream_reset(uint64_t id, uint64_t error) override { resets[id] = error; }
  void stream_stop(uint64_t id, uint64_t error) override { stops[id] = error; }
  void connection_close(uint64_t error) override { connection_errors.push_back(error); }
  uint64_t open_uni_stream() override { auto id = next_uni; next_uni += 4; return id; }
  uint64_t open_bidi_stream() override { return 0; }
  std::map<uint64_t, std::string> sent;
  std::map<uint64_t, bool> fins;
  std::map<uint64_t, uint64_t> resets;
  std::map<uint64_t, uint64_t> stops;
  std::vector<uint64_t> connection_errors;
  std::size_t max_queued_bytes = std::numeric_limits<std::size_t>::max();
  std::size_t queued_bytes = 0;
  void drain(std::size_t bytes) { queued_bytes -= std::min(bytes, queued_bytes); }
  uint64_t next_uni = 3;
};

void send_settings(Http3Connection& connection, uint64_t capacity = 0,
                   uint64_t blocked_streams = 0)
{
  std::string settings;
  varint(settings, 0x1); varint(settings, capacity);
  varint(settings, 0x7); varint(settings, blocked_streams);
  std::string control{0};
  frame(control, 0x4, settings);
  connection.on_stream_data(2, reinterpret_cast<const uint8_t*>(control.data()),
                            control.size(), false);
}

std::string request_headers(const std::vector<qpack::HeaderField>& fields)
{
  qpack::Encoder encoder;
  auto block = encoder.encode(fields);
  std::string bytes;
  frame(bytes, 0x1, std::string(reinterpret_cast<const char*>(block.data()), block.size()));
  return bytes;
}
}

TEST(Http3, SettingsAndRequestReachRouterAndReturnResponse)
{
  bool routed = false;
  Router router("./public");
  router.post("/h3", [&routed](const HttpRequest& request) {
    routed = request.version == "HTTP/3" && request.method == "POST" &&
             request.path == "/h3" && request.body == "payload";
    HttpResponse response;
    response.set_body(request.body, "text/plain");
    return response;
  });
  FakeQuic transport;
  Http3Connection connection(router, transport);

  // Client control stream: stream type 0, SETTINGS with dynamic QPACK enabled.
  std::string control{0};
  std::string settings{1, 0x50, 0, 7, 16, 6, 0x44, 0};
  frame(control, 4, settings);
  connection.on_stream_data(2, reinterpret_cast<const uint8_t*>(control.data()), control.size(), false);

  qpack::Encoder encoder;
  auto block = encoder.encode({{":method", "POST"}, {":scheme", "https"},
                                {":authority", "localhost"}, {":path", "/h3"}});
  std::string headers;
  frame(headers, 1, std::string(reinterpret_cast<const char*>(block.data()), block.size()));
  connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(headers.data()), headers.size(), false);
  std::string body;
  frame(body, 0, "payload");
  connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(body.data()), body.size(), true);

  EXPECT_TRUE(routed);
  EXPECT_FALSE(transport.sent[0].empty());
  EXPECT_TRUE(transport.fins[0]);
  EXPECT_GT(transport.sent[7].size(), 3u); // stream type + capacity + response insert
  EXPECT_TRUE(transport.resets.empty());
}

TEST(Http3, UnblocksDynamicQpackRequestWhenEncoderInstructionsArrive)
{
  bool routed = false;
  Router router("./public");
  router.get("/blocked", [&routed](const HttpRequest& request) {
    routed = request.version == "HTTP/3" && request.path == "/blocked";
    HttpResponse response;
    response.set_body("released", "text/plain");
    return response;
  });
  FakeQuic transport;
  Http3Connection connection(router, transport);

  // Enable the table and blocked requests in the peer's SETTINGS.
  std::string control{0};
  std::string settings{1, 0x50, 0, 7, 16};
  frame(control, 4, settings);
  connection.on_stream_data(2, reinterpret_cast<const uint8_t*>(control.data()),
                            control.size(), false);

  qpack::Encoder peer_encoder;
  peer_encoder.set_blocked_streams(8);
  auto capacity = peer_encoder.set_capacity(4096);
  auto section = peer_encoder.encode_dynamic({
    {":method", "GET"}, {":scheme", "https"},
    {":authority", "localhost"}, {":path", "/blocked"}
  });
  ASSERT_TRUE(section.references_dynamic);

  std::string request_headers;
  frame(request_headers, 1, std::string(
    reinterpret_cast<const char*>(section.field_section.data()),
    section.field_section.size()));
  connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(request_headers.data()),
                            request_headers.size(), true);
  EXPECT_FALSE(routed);

  std::string encoder_stream{2};
  encoder_stream.append(reinterpret_cast<const char*>(capacity.data()), capacity.size());
  encoder_stream.append(reinterpret_cast<const char*>(section.encoder_instructions.data()),
                        section.encoder_instructions.size());
  connection.on_stream_data(6, reinterpret_cast<const uint8_t*>(encoder_stream.data()),
                            encoder_stream.size(), false);

  EXPECT_TRUE(routed);
  EXPECT_FALSE(transport.sent[11].empty()); // Insert Count Increment + Section Ack
  EXPECT_FALSE(transport.sent[0].empty());
  EXPECT_TRUE(transport.resets.empty());
}

TEST(Http3, AcceptsTrailersAndIgnoresUnknownRequestFrames)
{
  bool routed = false;
  Router router("./public");
  router.post("/trailers", [&routed](const HttpRequest& request) {
    routed = request.body == "payload" &&
             request.headers.at("x-finish") == "done";
    HttpResponse response;
    response.set_body("ok", "text/plain");
    return response;
  });
  FakeQuic transport;
  Http3Connection connection(router, transport);
  send_settings(connection);

  std::string request;
  frame(request, 0x21, "extension payload"); // unknown extension is ignored
  request += request_headers({{":method", "POST"}, {":scheme", "https"},
    {":authority", "localhost"}, {":path", "/trailers"}});
  connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(request.data()),
                            request.size(), false);
  std::string data;
  frame(data, 0, "payload");
  connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(data.data()),
                            data.size(), false);
  auto trailer_block = qpack::Encoder().encode({{"x-finish", "done"}});
  std::string trailer_frame;
  frame(trailer_frame, 0x1, std::string(
    reinterpret_cast<const char*>(trailer_block.data()), trailer_block.size()));
  connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(trailer_frame.data()),
                            trailer_frame.size(), true);

  EXPECT_TRUE(routed);
  EXPECT_TRUE(transport.connection_errors.empty());
  EXPECT_TRUE(transport.resets.empty());
}

TEST(Http3, SendsGracefulGoawayAndRejectsRequestsAtItsBoundary)
{
  Router router("./public");
  router.get("/ok", [](const HttpRequest&) { return HttpResponse{}; });
  FakeQuic transport;
  Http3Connection connection(router, transport);
  send_settings(connection);

  auto headers = request_headers({{":method", "GET"}, {":scheme", "https"},
    {":authority", "localhost"}, {":path", "/ok"}});
  connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(headers.data()),
                            headers.size(), true);
  connection.send_goaway();

  // The control stream has stream-type + SETTINGS, followed by GOAWAY(4).
  const std::string& control = transport.sent[3];
  ASSERT_GE(control.size(), 2u);
  EXPECT_NE(control.find(std::string("\x07\x01\x04", 3)), std::string::npos);

  connection.on_stream_data(4, reinterpret_cast<const uint8_t*>(headers.data()),
                            headers.size(), true);
  EXPECT_EQ(transport.resets[4], Http3Connection::H3_REQUEST_REJECTED);
  EXPECT_TRUE(transport.connection_errors.empty());
}

TEST(Http3, HonorsPeerGoawayBoundaryAndRejectsIncreasingGoawayIds)
{
  Router router("./public");
  FakeQuic transport;
  Http3Connection connection(router, transport);
  send_settings(connection);

  std::string first_goaway;
  std::string goaway_id;
  varint(goaway_id, 4);
  frame(first_goaway, 0x7, goaway_id);
  connection.on_stream_data(2, reinterpret_cast<const uint8_t*>(first_goaway.data()),
                            first_goaway.size(), false);
  auto headers = request_headers({{":method", "GET"}, {":scheme", "https"},
    {":authority", "localhost"}, {":path", "/"}});
  connection.on_stream_data(4, reinterpret_cast<const uint8_t*>(headers.data()),
                            headers.size(), true);
  EXPECT_EQ(transport.resets[4], Http3Connection::H3_REQUEST_REJECTED);
  EXPECT_TRUE(transport.connection_errors.empty());

  std::string increasing;
  std::string larger_id;
  varint(larger_id, 8);
  frame(increasing, 0x7, larger_id);
  connection.on_stream_data(2, reinterpret_cast<const uint8_t*>(increasing.data()),
                            increasing.size(), false);
  ASSERT_EQ(transport.connection_errors.size(), 1u);
  EXPECT_EQ(transport.connection_errors.front(), Http3Connection::H3_ID_ERROR);
}

TEST(Http3, ConvertsMalformedFramesAndCriticalStreamErrorsToConnectionClose)
{
  {
    Router router("./public");
    FakeQuic transport;
    Http3Connection connection(router, transport);
    send_settings(connection);
    std::string data;
    frame(data, 0, "illegal before HEADERS");
    connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(data.data()),
                              data.size(), false);
    ASSERT_EQ(transport.connection_errors.size(), 1u);
    EXPECT_EQ(transport.connection_errors.front(), Http3Connection::H3_FRAME_UNEXPECTED);
  }
  {
    Router router("./public");
    FakeQuic transport;
    Http3Connection connection(router, transport);
    send_settings(connection);
    std::string duplicate_settings{1, 0};
    std::string second;
    frame(second, 4, duplicate_settings);
    connection.on_stream_data(2, reinterpret_cast<const uint8_t*>(second.data()),
                              second.size(), false);
    ASSERT_EQ(transport.connection_errors.size(), 1u);
    EXPECT_EQ(transport.connection_errors.front(), Http3Connection::H3_SETTINGS_ERROR);
  }
  {
    Router router("./public");
    FakeQuic transport;
    Http3Connection connection(router, transport);
    // A second client control stream is a connection-level stream creation error.
    std::string first{0}; frame(first, 4, std::string{});
    connection.on_stream_data(2, reinterpret_cast<const uint8_t*>(first.data()),
                              first.size(), false);
    std::string duplicate{0}; frame(duplicate, 4, std::string{});
    connection.on_stream_data(6, reinterpret_cast<const uint8_t*>(duplicate.data()),
                              duplicate.size(), false);
    ASSERT_EQ(transport.connection_errors.size(), 1u);
    EXPECT_EQ(transport.connection_errors.front(), Http3Connection::H3_STREAM_CREATION_ERROR);
  }
  {
    Router router("./public");
    FakeQuic transport;
    Http3Connection connection(router, transport);
    send_settings(connection);
    std::string malformed_headers;
    frame(malformed_headers, 0x1, std::string(1, '\0'));
    connection.on_stream_data(0,
      reinterpret_cast<const uint8_t*>(malformed_headers.data()),
      malformed_headers.size(), false);
    ASSERT_EQ(transport.connection_errors.size(), 1u);
    EXPECT_EQ(transport.connection_errors.front(),
              Http3Connection::QPACK_DECOMPRESSION_FAILED);
  }
  {
    Router router("./public");
    FakeQuic transport;
    Http3Connection connection(router, transport);
    send_settings(connection);
    const uint8_t truncated_frame[] = {0x01}; // HEADERS type without a length
    connection.on_stream_data(0, truncated_frame, sizeof(truncated_frame), true);
    ASSERT_EQ(transport.connection_errors.size(), 1u);
    EXPECT_EQ(transport.connection_errors.front(), Http3Connection::H3_FRAME_ERROR);
  }
  {
    Router router("./public");
    FakeQuic transport;
    Http3Connection connection(router, transport);
    send_settings(connection);
    qpack::Encoder peer_encoder;
    auto oversized_capacity = peer_encoder.set_capacity(8192);
    std::string encoder_stream{2};
    encoder_stream.append(reinterpret_cast<const char*>(oversized_capacity.data()),
                          oversized_capacity.size());
    connection.on_stream_data(6,
      reinterpret_cast<const uint8_t*>(encoder_stream.data()),
      encoder_stream.size(), false);
    ASSERT_EQ(transport.connection_errors.size(), 1u);
    EXPECT_EQ(transport.connection_errors.front(),
              Http3Connection::QPACK_ENCODER_STREAM_ERROR);
  }
  {
    Router router("./public");
    FakeQuic transport;
    Http3Connection connection(router, transport);
    send_settings(connection);
    const uint8_t invalid_decoder_stream[] = {0x03, 0x00}; // zero Insert Count Increment
    connection.on_stream_data(10, invalid_decoder_stream,
      sizeof(invalid_decoder_stream), false);
    ASSERT_EQ(transport.connection_errors.size(), 1u);
    EXPECT_EQ(transport.connection_errors.front(),
              Http3Connection::QPACK_DECODER_STREAM_ERROR);
  }
}

TEST(Http3, SplitsLargeResponseIntoFlowControlledSizedDataFrames)
{
  constexpr std::size_t body_size = 40000;
  Router router("./public");
  router.get("/large", [=](const HttpRequest&) {
    HttpResponse response;
    response.set_body(std::string(body_size, 'x'), "application/octet-stream");
    return response;
  });
  FakeQuic transport;
  Http3Connection connection(router, transport);
  send_settings(connection);
  auto headers = request_headers({{":method", "GET"}, {":scheme", "https"},
    {":authority", "localhost"}, {":path", "/large"}});
  connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(headers.data()),
                            headers.size(), true);

  const std::string& response = transport.sent[0];
  std::size_t pos = 0, total_data = 0, data_frames = 0;
  auto read_varint = [&](uint64_t& value) {
    if (pos >= response.size()) return false;
    std::size_t size = std::size_t{1} <<
      (static_cast<uint8_t>(response[pos]) >> 6);
    if (pos + size > response.size()) return false;
    value = static_cast<uint8_t>(response[pos]) & 0x3f;
    for (std::size_t i = 1; i < size; ++i)
      value = (value << 8) | static_cast<uint8_t>(response[pos + i]);
    pos += size;
    return true;
  };
  while (pos < response.size()) {
    uint64_t type = 0, length = 0;
    ASSERT_TRUE(read_varint(type));
    ASSERT_TRUE(read_varint(length));
    ASSERT_LE(length, response.size() - pos);
    if (type == 0) {
      EXPECT_LE(length, 16384u);
      total_data += length;
      ++data_frames;
    }
    pos += static_cast<std::size_t>(length);
  }
  EXPECT_GE(data_frames, 3u);
  EXPECT_EQ(total_data, body_size);
  EXPECT_TRUE(transport.fins[0]);
  EXPECT_TRUE(transport.connection_errors.empty());
}

TEST(Http3, RetainsResponseBodyWhenTransportQueueAppliesBackpressure)
{
  constexpr std::size_t body_size = 256 * 1024;
  Router router("./public");
  router.get("/queued", [=](const HttpRequest&) {
    HttpResponse response;
    response.set_body(std::string(body_size, 'q'), "application/octet-stream");
    return response;
  });
  FakeQuic transport;
  Http3Connection connection(router, transport);
  send_settings(connection);
  transport.drain(transport.queued_bytes);
  transport.max_queued_bytes = 32 * 1024;

  auto headers = request_headers({{":method", "GET"}, {":scheme", "https"},
    {":authority", "localhost"}, {":path", "/queued"}});
  connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(headers.data()),
                            headers.size(), true);
  EXPECT_LE(transport.queued_bytes, transport.max_queued_bytes);

  for (std::size_t attempt = 0; attempt < 32; ++attempt) {
    transport.drain(transport.queued_bytes);
    connection.fire_due_timers();
  }
  EXPECT_LE(transport.queued_bytes, transport.max_queued_bytes);

  const std::string& response = transport.sent[0];
  std::size_t pos = 0, total_data = 0;
  auto read_varint = [&](uint64_t& value) {
    if (pos >= response.size()) return false;
    std::size_t size = std::size_t{1} <<
      (static_cast<uint8_t>(response[pos]) >> 6);
    if (pos + size > response.size()) return false;
    value = static_cast<uint8_t>(response[pos]) & 0x3f;
    for (std::size_t i = 1; i < size; ++i)
      value = (value << 8) | static_cast<uint8_t>(response[pos + i]);
    pos += size;
    return true;
  };
  while (pos < response.size()) {
    uint64_t type = 0, length = 0;
    ASSERT_TRUE(read_varint(type));
    ASSERT_TRUE(read_varint(length));
    ASSERT_LE(length, response.size() - pos);
    if (type == 0) total_data += length;
    pos += static_cast<std::size_t>(length);
  }
  EXPECT_EQ(total_data, body_size);
  EXPECT_TRUE(transport.fins[0]);
}

TEST(Http3, StreamsRequestBodyToRouteWithoutBuildingHttpRequestBody)
{
  constexpr std::size_t body_size = 256 * 1024;
  auto received = std::make_shared<std::size_t>(0);
  bool completed_without_body_buffer = false;
  Router router("./public");
  router.post_streaming("/upload", [received, &completed_without_body_buffer](
      const HttpRequest& request) {
    EXPECT_EQ(request.version, "HTTP/3");
    StreamingRequestSession session;
    session.on_body = [received](std::string_view bytes) {
      *received += bytes.size();
    };
    session.on_complete = [received, &completed_without_body_buffer](
        const HttpRequest& complete_request) {
      completed_without_body_buffer = complete_request.body.empty();
      HttpResponse response;
      response.set_body(std::to_string(*received), "text/plain");
      return response;
    };
    return session;
  });
  FakeQuic transport;
  Http3Connection connection(router, transport);
  send_settings(connection);
  auto headers = request_headers({{":method", "POST"}, {":scheme", "https"},
    {":authority", "localhost"}, {":path", "/upload"}});
  connection.on_stream_data(0, reinterpret_cast<const uint8_t*>(headers.data()),
                            headers.size(), false);

  std::string payload(body_size, 'u');
  std::string data_frame;
  frame(data_frame, 0, payload);
  for (std::size_t offset = 0; offset < data_frame.size();) {
    std::size_t take = std::min<std::size_t>(8192, data_frame.size() - offset);
    bool fin = offset + take == data_frame.size();
    connection.on_stream_data(0,
      reinterpret_cast<const uint8_t*>(data_frame.data() + offset), take, fin);
    offset += take;
  }
  EXPECT_EQ(*received, body_size);
  EXPECT_TRUE(completed_without_body_buffer);
  EXPECT_TRUE(transport.connection_errors.empty());
}

TEST(Http3, IgnoresUnknownUnidirectionalStreams)
{
  Router router("./public");
  FakeQuic transport;
  Http3Connection connection(router, transport);
  const uint8_t unknown_stream[] = {0x05, 0xaa};
  connection.on_stream_data(14, unknown_stream, sizeof(unknown_stream), false);
  EXPECT_EQ(transport.stops[14], Http3Connection::H3_NO_ERROR);
  EXPECT_TRUE(transport.connection_errors.empty());
}
