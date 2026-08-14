#include "peb/hpack.hpp"
#include <gtest/gtest.h>

TEST(HpackWireTest, VariableLengthIntegers)
{
  // Encode the number 1337 into a 5-bit prefix slot, with an 0x80 flag in the
  // top bits
  uint64_t original_value = 1337;
  std::vector<uint8_t> wire_bytes =
    hpack::encode_integer(original_value, 5, 0x80);

  // The first byte should have the high bits set, and the lower 5 bits filled
  // with 1s (0x1F)
  EXPECT_EQ(wire_bytes[0] & 0x1F, 0x1F);

  // Decode it back using the reference tracker
  std::size_t pos = 0;
  auto decoded_value =
    hpack::decode_integer(wire_bytes.data(), wire_bytes.size(), pos, 5);

  ASSERT_TRUE(decoded_value.has_value());
  EXPECT_EQ(decoded_value.value(), original_value);
  EXPECT_EQ(pos,
    wire_bytes.size()); // Ensured it consumed the exact number of bytes
}

TEST(HpackWireTest, EncoderProducesValidLiteralBlocks)
{
  hpack::Encoder encoder;
  std::vector<hpack::HeaderField> headers = {
    { ":status", "200" },            // Exists in Static Table (Index 8)
    { "custom-server", "PebEngine" } // Totally custom string
  };

  std::vector<uint8_t> output = encoder.encode(headers);
  ASSERT_FALSE(output.empty());

  // A fully compliant decoder should pass this block perfectly
  hpack::Decoder decoder;
  auto result = decoder.decode(output.data(), output.size());
  ASSERT_TRUE(result.has_value());
  EXPECT_EQ(result.value()[0].name, ":status");
  EXPECT_EQ(result.value()[1].value, "PebEngine");
}

TEST(HpackSecurityTest, RejectsTruncatedVariableLengthIntegers)
{
  // 0x1F sets the lower 5 bits to 1, indicating a large integer follows.
  // 0x90 has the MSB (high bit) set to 1, signaling "more bytes to come".
  // Missing the final byte!
  std::vector<uint8_t> truncated_integer = { 0x1F, 0x90 };

  std::size_t pos = 0;
  auto result = hpack::decode_integer(
    truncated_integer.data(), truncated_integer.size(), pos, 5);

  // It must return nullopt, not garbage or crash
  EXPECT_FALSE(result.has_value());
}

TEST(HpackSecurityTest, RejectsInvalidHuffmanPadding)
{
  // Inject a valid Huffman sequence but alter the final trailing padding bits
  // to 0
  std::vector<uint8_t> malformed_huffman = { 0x82,
    0x00 }; // Adjust bytes to match your internal table's structure

  auto result =
    hpack::huffman_decode(malformed_huffman.data(), malformed_huffman.size());

  // Compliance check: must fail on wrong bit-padding schemes
  EXPECT_FALSE(result.has_value());
}
