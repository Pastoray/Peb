#pragma once
#include <cstdint>
#include <deque>
#include <string>

// WebSocket protocol support (RFC 6455): the HTTP-Upgrade handshake and
// binary frame parsing/building. Once a connection upgrades, its
// "protocol" for the rest of its lifetime is WebSocket framing instead of
// HTTP request/response cycles -- Connection switches modes the same way
// it does for HTTP/2 after ALPN picks h2.
namespace websocket
{

  // Computes the Sec-WebSocket-Accept header value from the client's
  // Sec-WebSocket-Key, per RFC 6455 Section 1.3:
  //   base64(SHA1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
  // The GUID is a fixed magic constant from the spec, not a secret --
  // every WebSocket implementation everywhere uses this exact same value.
  std::string compute_accept_key(const std::string& client_key);

  enum class Opcode : uint8_t
  {
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xA,
  };

  struct Message
  {
    Opcode opcode; // text or binary -- control frames are handled internally,
                   // never surfaced here
    std::string data;
  };

  // Builds one complete WebSocket frame ready to send. Per RFC 6455 Section
  // 5.1, server-to-client frames must NOT be masked (only client-to-server
  // frames are masked) -- this always builds an unmasked frame.
  std::string build_frame(Opcode opcode, const std::string& payload);

  // Incremental, resumable frame parser -- same rationale as
  // HttpRequestParser and Http2Connection's frame reader: bytes arrive in
  // arbitrarily-sized, arbitrarily-split non-blocking reads, so parsing has
  // to remember exactly where it left off between feed() calls.
  class FrameParser
  {
  public:
    // Feeds newly-arrived bytes. Returns false on an unrecoverable
    // protocol error (caller should close the connection).
    bool feed(const char* data, std::size_t len);

    bool has_message() const { return !completed_messages_.empty(); }
    Message pop_message();

    // Set once a Close frame is received -- caller should reply with its
    // own Close frame and then close the TCP connection.
    bool close_received() const { return close_received_; }

    // Set when a Ping frame arrives -- caller should reply with a Pong
    // carrying the same payload (pop_ping() also clears this entry).
    bool has_ping() const { return !pending_pings_.empty(); }
    std::string pop_ping();

  private:
    bool process_available();
    void handle_complete_frame(
      uint8_t opcode_byte, bool fin, const std::string& payload);

    std::string buffer_;
    std::deque<Message> completed_messages_;
    std::deque<std::string> pending_pings_;
    bool close_received_ = false;

    // Fragmentation state: a message can be split across multiple frames
    // (opcode continuation, FIN=0 until the final fragment) -- these
    // accumulate here and only surface as one complete Message once
    // FIN=1 arrives.
    std::string fragment_buffer_;
    Opcode fragment_opcode_ = Opcode::text;
    bool fragmenting_ = false;
  };

} // namespace websocket
