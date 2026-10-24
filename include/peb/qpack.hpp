#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

namespace qpack {

struct HeaderField {
  std::string name;
  std::string value;
};

struct EncodedSection {
  std::vector<uint8_t> field_section;
  std::vector<uint8_t> encoder_instructions;
  bool references_dynamic = false;
};

class Encoder {
public:
  std::vector<uint8_t> encode(const std::vector<HeaderField>& fields);
  std::vector<uint8_t> set_capacity(std::size_t capacity);
  void set_blocked_streams(std::size_t count) { max_blocked_streams_ = count; }
  EncodedSection encode_dynamic(const std::vector<HeaderField>& fields,
                                uint64_t stream_id = 0);
  bool process_decoder_instructions(const uint8_t* data, std::size_t len,
                                    std::size_t& consumed);
  void cancel_stream(uint64_t stream_id);

private:
  struct Entry { std::string name, value; std::size_t size; uint64_t absolute; };
  std::deque<Entry> table_;
  std::size_t capacity_ = 0, used_ = 0;
  uint64_t insert_count_ = 0;
  uint64_t known_received_count_ = 0;
  std::size_t outstanding_sections_ = 0;
  std::size_t max_blocked_streams_ = 0;
  std::unordered_map<uint64_t, std::size_t> outstanding_by_stream_;
};

class Decoder {
public:
  std::optional<std::vector<HeaderField>> decode(
    const uint8_t* data, std::size_t len);
  void set_max_capacity(std::size_t capacity) { max_capacity_ = capacity; }
  // Consumes complete encoder-stream instructions and retains a partial tail.
  bool process_encoder_instructions(const uint8_t* data, std::size_t len,
                                    std::size_t& consumed);
  bool can_decode(const uint8_t* data, std::size_t len, bool& blocked,
                  bool& dynamic_reference) const;
  uint64_t insert_count() const { return insert_count_; }

private:
  struct Entry { std::string name, value; std::size_t size; uint64_t absolute; };
  bool insert(std::string name, std::string value);
  std::deque<Entry> table_;
  std::size_t max_capacity_ = 0, capacity_ = 0, used_ = 0;
  uint64_t insert_count_ = 0;
};

} // namespace qpack
