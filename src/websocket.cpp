#include "peb/websocket.hpp"
#include <openssl/evp.h>
#include <vector>

namespace websocket
{

  namespace
  {
    constexpr const char* kMagicGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    constexpr uint64_t kMaxFrameSize =
      20 * 1024 * 1024; // guard against a peer claiming an enormous frame
  } // namespace

  std::string compute_accept_key(const std::string& client_key)
  {
    std::string combined = client_key + kMagicGuid;

    unsigned char sha1_digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr);
    EVP_DigestUpdate(ctx, combined.data(), combined.size());
    EVP_DigestFinal_ex(ctx, sha1_digest, &digest_len);
    EVP_MD_CTX_free(ctx);

    // Base64-encode the raw 20-byte SHA-1 digest. EVP_EncodeBlock needs an
    // output buffer sized ceil(len/3)*4, plus we add a byte of headroom;
    // unlike PEM-style encoding helpers, it does NOT insert newlines,
    // which is exactly the single-line format an HTTP header value needs.
    std::vector<unsigned char> encoded(((digest_len + 2) / 3) * 4 + 1);
    int encoded_len = EVP_EncodeBlock(
      encoded.data(), sha1_digest, static_cast<int>(digest_len));
    return std::string(reinterpret_cast<char*>(encoded.data()), encoded_len);
  }

  std::string build_frame(Opcode opcode, const std::string& payload)
  {
    std::string frame;
    frame.push_back(static_cast<char>(
      0x80 | static_cast<uint8_t>(opcode))); // FIN=1, given opcode

    std::size_t len = payload.size();
    if (len <= 125)
    {
      frame.push_back(
        static_cast<char>(len)); // MASK bit = 0: server frames are never masked
    }
    else if (len <= 0xFFFF)
    {
      frame.push_back(static_cast<char>(126));
      frame.push_back(static_cast<char>((len >> 8) & 0xFF));
      frame.push_back(static_cast<char>(len & 0xFF));
    }
    else
    {
      frame.push_back(static_cast<char>(127));
      for (int shift = 56; shift >= 0; shift -= 8)
      {
        frame.push_back(static_cast<char>((len >> shift) & 0xFF));
      }
    }

    frame += payload;
    return frame;
  }

  bool FrameParser::feed(const char* data, std::size_t len)
  {
    buffer_.append(data, len);
    return process_available();
  }

  bool FrameParser::process_available()
  {
    while (true)
    {
      if (buffer_.size() < 2)
        return true; // need more for the base 2-byte header

      uint8_t byte0 = static_cast<uint8_t>(buffer_[0]);
      uint8_t byte1 = static_cast<uint8_t>(buffer_[1]);

      bool fin = (byte0 & 0x80) != 0;
      uint8_t opcode_val = byte0 & 0x0F;
      bool masked = (byte1 & 0x80) != 0;
      uint64_t payload_len = byte1 & 0x7F;

      std::size_t pos = 2;
      if (payload_len == 126)
      {
        if (buffer_.size() < pos + 2)
          return true;
        payload_len = (static_cast<uint8_t>(buffer_[pos]) << 8) |
                      static_cast<uint8_t>(buffer_[pos + 1]);
        pos += 2;
      }
      else if (payload_len == 127)
      {
        if (buffer_.size() < pos + 8)
          return true;
        payload_len = 0;
        for (int i = 0; i < 8; i++)
        {
          payload_len =
            (payload_len << 8) | static_cast<uint8_t>(buffer_[pos + i]);
        }
        pos += 8;
      }

      if (payload_len > kMaxFrameSize)
        return false;

      uint8_t masking_key[4] = { 0, 0, 0, 0 };
      if (masked)
      {
        if (buffer_.size() < pos + 4)
          return true;
        for (int i = 0; i < 4; i++)
          masking_key[i] = static_cast<uint8_t>(buffer_[pos + i]);
        pos += 4;
      }
      else
      {
        // RFC 6455 Section 5.1: a client MUST mask every frame it
        // sends; a server MUST close the connection on an unmasked
        // frame. We're the server, so this is a protocol violation.
        return false;
      }

      if (buffer_.size() < pos + payload_len)
        return true; // need more data for the payload

      std::string payload = buffer_.substr(pos, payload_len);
      for (std::size_t i = 0; i < payload.size(); i++)
      {
        payload[i] = static_cast<char>(
          static_cast<uint8_t>(payload[i]) ^ masking_key[i % 4]);
      }

      buffer_.erase(0, pos + payload_len);
      handle_complete_frame(opcode_val, fin, payload);
    }
  }

  void FrameParser::handle_complete_frame(
    uint8_t opcode_byte, bool fin, const std::string& payload)
  {
    Opcode opcode = static_cast<Opcode>(opcode_byte);

    if (opcode == Opcode::close)
    {
      close_received_ = true;
      return;
    }
    if (opcode == Opcode::ping)
    {
      pending_pings_.push_back(payload);
      return;
    }
    if (opcode == Opcode::pong)
    {
      return; // we never send pings in this implementation, so nothing to
              // correlate a pong to
    }

    if (opcode == Opcode::continuation)
    {
      if (!fragmenting_)
        return; // protocol error from the peer; lenient: just drop it
      fragment_buffer_ += payload;
      if (fin)
      {
        completed_messages_.push_back(
          { fragment_opcode_, std::move(fragment_buffer_) });
        fragment_buffer_.clear();
        fragmenting_ = false;
      }
      return;
    }

    // opcode is text or binary
    if (!fin)
    {
      fragmenting_ = true; // first frame of a fragmented message
      fragment_opcode_ = opcode;
      fragment_buffer_ = payload;
      return;
    }

    completed_messages_.push_back({ opcode, payload });
  }

  Message FrameParser::pop_message()
  {
    Message msg = std::move(completed_messages_.front());
    completed_messages_.pop_front();
    return msg;
  }

  std::string FrameParser::pop_ping()
  {
    std::string payload = std::move(pending_pings_.front());
    pending_pings_.pop_front();
    return payload;
  }

} // namespace websocket
