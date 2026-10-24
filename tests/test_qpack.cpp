#include "peb/qpack.hpp"
#include <gtest/gtest.h>

TEST(Qpack, FieldSectionHasRequiredPrefixAndRoundTrips)
{
  qpack::Encoder encoder;
  qpack::Decoder decoder;
  std::vector<qpack::HeaderField> fields = {
    {":method", "GET"}, {":path", "/"}, {"content-type", "text/plain"},
    {"x-custom", "hello"}
  };
  auto encoded = encoder.encode(fields);
  ASSERT_GE(encoded.size(), 2u);
  EXPECT_EQ(encoded[0], 0);
  EXPECT_EQ(encoded[1], 0);
  auto decoded = decoder.decode(encoded.data(), encoded.size());
  ASSERT_TRUE(decoded);
  ASSERT_EQ(decoded->size(), fields.size());
  for (std::size_t i = 0; i < fields.size(); ++i) {
    EXPECT_EQ((*decoded)[i].name, fields[i].name);
    EXPECT_EQ((*decoded)[i].value, fields[i].value);
  }
}

TEST(Qpack, RejectsMalformedPrefixAndUnavailableDynamicReference)
{
  qpack::Decoder decoder;
  const uint8_t truncated[] = {0};
  EXPECT_FALSE(decoder.decode(truncated, sizeof(truncated)));
  const uint8_t dynamic[] = {1, 0};
  EXPECT_FALSE(decoder.decode(dynamic, sizeof(dynamic)));
}

TEST(Qpack, DynamicTableInstructionsReferencesAndAcknowledgmentsRoundTrip)
{
  qpack::Encoder encoder;
  qpack::Decoder decoder;
  decoder.set_max_capacity(4096);
  encoder.set_blocked_streams(8);
  auto capacity = encoder.set_capacity(4096);
  std::size_t consumed = 0;
  ASSERT_TRUE(decoder.process_encoder_instructions(capacity.data(), capacity.size(), consumed));
  EXPECT_EQ(consumed, capacity.size());

  const std::vector<qpack::HeaderField> fields = {
    {":status", "200"}, {"x-dynamic", "reused value"},
    {"content-type", "application/json"}
  };
  auto first = encoder.encode_dynamic(fields);
  ASSERT_TRUE(first.references_dynamic);
  ASSERT_FALSE(first.encoder_instructions.empty());
  ASSERT_TRUE(decoder.process_encoder_instructions(
    first.encoder_instructions.data(), first.encoder_instructions.size(), consumed));
  EXPECT_EQ(consumed, first.encoder_instructions.size());
  auto decoded = decoder.decode(first.field_section.data(), first.field_section.size());
  ASSERT_TRUE(decoded);
  ASSERT_EQ(decoded->size(), fields.size());
  for (std::size_t i = 0; i < fields.size(); ++i) {
    EXPECT_EQ((*decoded)[i].name, fields[i].name);
    EXPECT_EQ((*decoded)[i].value, fields[i].value);
  }

  auto second = encoder.encode_dynamic(fields);
  EXPECT_TRUE(second.references_dynamic);
  EXPECT_TRUE(second.encoder_instructions.empty());
  decoded = decoder.decode(second.field_section.data(), second.field_section.size());
  ASSERT_TRUE(decoded);
  EXPECT_EQ((*decoded)[1].value, "reused value");

  const uint8_t section_ack[] = {0x80}; // Section Ack for stream 0
  EXPECT_TRUE(encoder.process_decoder_instructions(section_ack, sizeof(section_ack), consumed));
  EXPECT_EQ(consumed, sizeof(section_ack));
}

TEST(Qpack, BlocksUntilRequiredInsertionsAndRejectsOversizedCapacity)
{
  qpack::Encoder encoder;
  qpack::Decoder decoder;
  decoder.set_max_capacity(128);
  encoder.set_blocked_streams(4);
  auto capacity = encoder.set_capacity(128);
  std::size_t consumed = 0;
  ASSERT_TRUE(decoder.process_encoder_instructions(capacity.data(), capacity.size(), consumed));

  auto encoded = encoder.encode_dynamic({{"x-blocked", "value"}});
  ASSERT_TRUE(encoded.references_dynamic);
  bool blocked = false, dynamic = false;
  ASSERT_TRUE(decoder.can_decode(encoded.field_section.data(), encoded.field_section.size(),
                                 blocked, dynamic));
  EXPECT_TRUE(blocked);
  EXPECT_TRUE(dynamic);

  ASSERT_TRUE(decoder.process_encoder_instructions(
    encoded.encoder_instructions.data(), encoded.encoder_instructions.size(), consumed));
  auto decoded = decoder.decode(encoded.field_section.data(), encoded.field_section.size());
  ASSERT_TRUE(decoded);
  EXPECT_EQ(decoded->front().name, "x-blocked");

  qpack::Encoder oversized_encoder;
  auto oversized = oversized_encoder.set_capacity(256);
  EXPECT_FALSE(decoder.process_encoder_instructions(
    oversized.data(), oversized.size(), consumed));
}

TEST(Qpack, RetainsPartialEncoderInstructionForCallerRetry)
{
  qpack::Decoder decoder;
  decoder.set_max_capacity(256);
  qpack::Encoder encoder;
  auto instruction = encoder.set_capacity(256);
  std::size_t consumed = 0;
  ASSERT_GT(instruction.size(), 1u);
  ASSERT_TRUE(decoder.process_encoder_instructions(instruction.data(), 1, consumed));
  EXPECT_EQ(consumed, 0u);
  ASSERT_TRUE(decoder.process_encoder_instructions(instruction.data(), instruction.size(), consumed));
  EXPECT_EQ(consumed, instruction.size());
}
