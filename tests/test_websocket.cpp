#include "peb/websocket.hpp"
#include <gtest/gtest.h>

TEST(WebSocketHandshakeTest, ComputesCorrectAcceptKey)
{
  std::string client_key = "dGhlIHNhbXBsZSBub25jZQ==";
  std::string expected_accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

  std::string result = websocket::compute_accept_key(client_key);
  EXPECT_EQ(result, expected_accept);
}

TEST(WebSocketParserTest, ReassemblesFragmentedMessages)
{
  websocket::FrameParser parser;

  // Frame 1: FIN=0, Opcode=Text (0x01). Length=3. Masked (0x83).
  // Mask key: [0x11, 0x11, 0x11, 0x11]. Payload: "Foo" -> Masked: [0x57, 0x7E,
  // 0x7E]
  std::vector<char> frame1 = {
    0x01, (char)0x83, 0x11, 0x11, 0x11, 0x11, 0x57, 0x7E, 0x7E
  };

  // Frame 2: FIN=1, Opcode=Continuation (0x00). Length=3. Masked (0x83).
  // Mask key: [0x11, 0x11, 0x11, 0x11]. Payload: "Bar" -> Masked: [0x53, 0x70,
  // 0x63]
  std::vector<char> frame2 = {
    (char)0x80, (char)0x83, 0x11, 0x11, 0x11, 0x11, 0x53, 0x70, 0x63
  };

  // Feed first frame
  EXPECT_TRUE(parser.feed(frame1.data(), frame1.size()));
  EXPECT_FALSE(parser.has_message()); // Incomplete fragment stream

  // Feed second terminating frame
  EXPECT_TRUE(parser.feed(frame2.data(), frame2.size()));
  EXPECT_TRUE(parser.has_message()); // Finished!

  websocket::Message msg = parser.pop_message();
  EXPECT_EQ(msg.opcode, websocket::Opcode::text);
  EXPECT_EQ(msg.data, "FooBar");
}

TEST(WebSocketSecurityTest, RejectsUnmaskedClientFrames)
{
  websocket::FrameParser parser;

  // Header: FIN=1, Opcode=Text (0x81). Mask bit is 0, Length=5 (0x05)
  // Payload: "Hello" unmasked string literal
  std::vector<char> illegal_unmasked_frame = {
    (char)0x81, 0x05, 'H', 'e', 'l', 'l', 'o'
  };

  // feed() must drop the packet and return false on protocol violation
  EXPECT_FALSE(
    parser.feed(illegal_unmasked_frame.data(), illegal_unmasked_frame.size()));
}

TEST(WebSocketParserTest, HandlesInterleavedPingDuringFragmentation)
{
  websocket::FrameParser parser;

  // 1. First fragment of text frame: FIN=0, Opcode=Text (0x01), Length=3,
  // Mask=[0x00...]
  std::vector<char> text_frag1 = {
    0x01, (char)0x83, 0x00, 0x00, 0x00, 0x00, 'A', 'B', 'C'
  };
  EXPECT_TRUE(parser.feed(text_frag1.data(), text_frag1.size()));

  // 2. Interleaved Ping Frame: FIN=1, Opcode=Ping (0x89), Length=4,
  // Mask=[0x00...]
  std::vector<char> ping_frame = {
    (char)0x89, (char)0x84, 0x00, 0x00, 0x00, 0x00, 'p', 'o', 'n', 'g'
  };
  EXPECT_TRUE(parser.feed(ping_frame.data(), ping_frame.size()));

  // Verify the ping was peeled off and flagged internally right away
  EXPECT_TRUE(parser.has_ping());
  EXPECT_FALSE(
    parser.has_message()); // Underlying text assembly is still pending
  EXPECT_EQ(parser.pop_ping(), "pong");

  // 3. Final text fragment: FIN=1, Opcode=Continuation (0x80), Length=3,
  // Mask=[0x00...]
  std::vector<char> text_frag2 = {
    (char)0x80, (char)0x83, 0x00, 0x00, 0x00, 0x00, 'D', 'E', 'F'
  };
  EXPECT_TRUE(parser.feed(text_frag2.data(), text_frag2.size()));

  // Verify the original fragmented message compiled safely
  EXPECT_TRUE(parser.has_message());
  auto msg = parser.pop_message();
  EXPECT_EQ(msg.data, "ABCDEF");
}
