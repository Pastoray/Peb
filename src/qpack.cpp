#include "peb/qpack.hpp"
#include "peb/hpack.hpp"
#include <algorithm>

namespace qpack {
namespace {

struct StaticEntry { const char* name; const char* value; };

// RFC 9204, Appendix A. Index = position in this array.
constexpr StaticEntry kStaticTable[] = {
  { ":authority", "" },
  { ":path", "/" },
  { "age", "0" },
  { "content-disposition", "" },
  { "content-length", "0" },
  { "cookie", "" },
  { "date", "" },
  { "etag", "" },
  { "if-modified-since", "" },
  { "if-none-match", "" },
  { "last-modified", "" },
  { "link", "" },
  { "location", "" },
  { "referer", "" },
  { "set-cookie", "" },
  { ":method", "CONNECT" },
  { ":method", "DELETE" },
  { ":method", "GET" },
  { ":method", "HEAD" },
  { ":method", "OPTIONS" },
  { ":method", "POST" },
  { ":method", "PUT" },
  { ":scheme", "http" },
  { ":scheme", "https" },
  { ":status", "103" },
  { ":status", "200" },
  { ":status", "304" },
  { ":status", "404" },
  { ":status", "503" },
  { "accept", "*/*" },
  { "accept", "application/dns-message" },
  { "accept-encoding", "gzip, deflate, br" },
  { "accept-ranges", "bytes" },
  { "access-control-allow-headers", "cache-control" },
  { "access-control-allow-headers", "content-type" },
  { "access-control-allow-origin", "*" },
  { "cache-control", "max-age=0" },
  { "cache-control", "max-age=2592000" },
  { "cache-control", "max-age=604800" },
  { "cache-control", "no-cache" },
  { "cache-control", "no-store" },
  { "cache-control", "public, max-age=31536000" },
  { "content-encoding", "br" },
  { "content-encoding", "gzip" },
  { "content-type", "application/dns-message" },
  { "content-type", "application/javascript" },
  { "content-type", "application/json" },
  { "content-type", "application/x-www-form-urlencoded" },
  { "content-type", "image/gif" },
  { "content-type", "image/jpeg" },
  { "content-type", "image/png" },
  { "content-type", "text/css" },
  { "content-type", "text/html; charset=utf-8" },
  { "content-type", "text/plain" },
  { "content-type", "text/plain;charset=utf-8" },
  { "range", "bytes=0-" },
  { "strict-transport-security", "max-age=31536000" },
  { "strict-transport-security", "max-age=31536000; includesubdomains" },
  { "strict-transport-security",
    "max-age=31536000; includesubdomains; preload" },
  { "vary", "accept-encoding" },
  { "vary", "origin" },
  { "x-content-type-options", "nosniff" },
  { "x-xss-protection", "1; mode=block" },
  { ":status", "100" },
  { ":status", "204" },
  { ":status", "206" },
  { ":status", "302" },
  { ":status", "400" },
  { ":status", "403" },
  { ":status", "404" },
  { ":status", "500" },
  { "accept-language", "" },
  { "access-control-allow-credentials", "FALSE" },
  { "access-control-allow-credentials", "TRUE" },
  { "access-control-allow-headers", "*" },
  { "access-control-allow-methods", "get" },
  { "access-control-allow-methods", "get, post, options" },
  { "access-control-allow-methods", "options" },
  { "access-control-expose-headers", "content-length" },
  { "access-control-request-headers", "content-type" },
  { "access-control-request-method", "get" },
  { "access-control-request-method", "post" },
  { "alt-svc", "clear" },
  { "authorization", "" },
  { "content-security-policy",
    "script-src 'none'; object-src 'none'; base-uri 'none'" },
  { "early-data", "1" },
  { "expect-ct", "" },
  { "forwarded", "" },
  { "if-range", "" },
  { "origin", "" },
  { "purpose", "prefetch" },
  { "server", "" },
  { "timing-allow-origin", "*" },
  { "upgrade-insecure-requests", "1" },
  { "user-agent", "" },
  { "x-forwarded-for", "" },
  { "x-frame-options", "deny" },
  { "x-frame-options", "sameorigin" },
  { "x-xss-protection", "" },
};

constexpr std::size_t kStaticTableSize = sizeof(kStaticTable) / sizeof(kStaticTable[0]);

// HPACK/QPACK prefix integer coding.
void encode_int(std::vector<uint8_t>& out, uint64_t value,
                unsigned prefix_bits, uint8_t flags)
{
  uint8_t max_prefix = static_cast<uint8_t>((1u << prefix_bits) - 1);
  if (value < max_prefix) {
    out.push_back(static_cast<uint8_t>(flags | value));
    return;
  }
  out.push_back(static_cast<uint8_t>(flags | max_prefix));
  value -= max_prefix;
  while (value >= 128) {
    out.push_back(static_cast<uint8_t>((value & 0x7f) | 0x80));
    value >>= 7;
  }
  out.push_back(static_cast<uint8_t>(value));
}

bool decode_int(const uint8_t* data, std::size_t len, std::size_t& pos,
                unsigned prefix_bits, uint64_t& out)
{
  if (pos >= len) return false;
  uint8_t max_prefix = static_cast<uint8_t>((1u << prefix_bits) - 1);
  uint64_t value = data[pos++] & max_prefix;
  if (value < max_prefix) { out = value; return true; }
  unsigned shift = 0;
  while (true) {
    if (pos >= len) return false;
    uint8_t b = data[pos++];
    if (shift >= 64 || (static_cast<uint64_t>(b & 0x7f) >
        (UINT64_MAX - value) >> shift)) return false;
    value += static_cast<uint64_t>(b & 0x7f) << shift;
    if ((b & 0x80) == 0) break;
    shift += 7;
    if (shift > 56) return false;
  }
  out = value;
  return true;
}

// QPACK uses the same Huffman coding as HPACK.
bool decode_string_value(const uint8_t* data, std::size_t len,
                         std::size_t& pos, std::string& out)
{
  if (pos >= len) return false;
  bool huffman = (data[pos] & 0x80) != 0;
  uint64_t length = 0;
  if (!decode_int(data, len, pos, 7, length)) return false;
  if (length > len - pos) return false;
  if (huffman) {
    auto decoded = hpack::huffman_decode(data + pos, static_cast<std::size_t>(length));
    if (!decoded) return false;
    out = std::move(*decoded);
  } else {
    out.assign(reinterpret_cast<const char*>(data + pos), static_cast<std::size_t>(length));
  }
  pos += length;
  return true;
}

} // namespace

namespace {
void encode_string(std::vector<uint8_t>& out, const std::string& value)
{
  encode_int(out, value.size(), 7, 0);
  out.insert(out.end(), value.begin(), value.end());
}

std::size_t entry_size(const std::string& name, const std::string& value)
{
  return name.size() + value.size() + 32;
}

bool sensitive(const std::string& name)
{
  return name == "authorization" || name == "cookie" || name == "set-cookie";
}

bool static_exact(const HeaderField& field, std::size_t& index)
{
  for (std::size_t i = 0; i < kStaticTableSize; ++i) {
    if (field.name == kStaticTable[i].name && field.value == kStaticTable[i].value) {
      index = i;
      return true;
    }
  }
  return false;
}

bool static_name(const std::string& name, std::size_t& index)
{
  for (std::size_t i = 0; i < kStaticTableSize; ++i) {
    if (name == kStaticTable[i].name) { index = i; return true; }
  }
  return false;
}

} // namespace

std::vector<uint8_t> Encoder::encode(const std::vector<HeaderField>& fields)
{
  std::vector<uint8_t> out;
  // Required Insert Count = 0 and Delta Base = 0. This field section prefix
  // is mandatory even when the dynamic table is disabled.
  out.push_back(0);
  out.push_back(0);
  for (const auto& f : fields) {
    // 1. Exact match against the static table -> Indexed Field Line.
    bool exact = false;
    for (std::size_t i = 0; i < kStaticTableSize; ++i) {
      if (f.name == kStaticTable[i].name && f.value == kStaticTable[i].value) {
        encode_int(out, i, 6, 0xc0); // 1 T=1
        exact = true;
        break;
      }
    }
    if (exact) continue;

    // 2. Name match -> Literal Field Line With Name Reference.
    bool have_name = false;
    uint64_t name_idx = 0;
    for (std::size_t i = 0; i < kStaticTableSize; ++i) {
      if (f.name == kStaticTable[i].name) { name_idx = i; have_name = true; break; }
    }
    if (have_name) {
      encode_int(out, name_idx, 4, 0x50); // 01 N=0 T=1
      encode_int(out, f.value.size(), 7, 0x00);
      out.insert(out.end(), f.value.begin(), f.value.end());
      continue;
    }

    // 3. Fallback -> Literal Field Line With Literal Name.
    encode_int(out, f.name.size(), 3, 0x20); // 001 N=0 H=0
    out.insert(out.end(), f.name.begin(), f.name.end());
    encode_int(out, f.value.size(), 7, 0x00);
    out.insert(out.end(), f.value.begin(), f.value.end());
  }
  return out;
}

std::vector<uint8_t> Encoder::set_capacity(std::size_t capacity)
{
  capacity_ = capacity;
  while (used_ > capacity_ && !table_.empty()) {
    used_ -= table_.front().size;
    table_.pop_front();
  }
  std::vector<uint8_t> out;
  encode_int(out, capacity_, 5, 0x20); // Set Dynamic Table Capacity
  return out;
}

EncodedSection Encoder::encode_dynamic(const std::vector<HeaderField>& fields,
                                       uint64_t stream_id)
{
  EncodedSection result;
  if (capacity_ == 0) {
    result.field_section = encode(fields);
    return result;
  }

  // Keep entries referenced by outstanding field sections. Once every such
  // section is acknowledged or cancelled, old entries can be evicted safely.
  std::vector<uint64_t> references;
  references.reserve(fields.size());
  for (const auto& field : fields) {
    std::size_t exact = 0;
    if (static_exact(field, exact)) { references.push_back(UINT64_MAX); continue; }
    if (sensitive(field.name) || entry_size(field.name, field.value) > capacity_) {
      references.push_back(UINT64_MAX);
      continue;
    }
    auto found = std::find_if(table_.rbegin(), table_.rend(), [&](const Entry& e) {
      return e.name == field.name && e.value == field.value;
    });
    bool may_block = outstanding_sections_ < max_blocked_streams_;
    std::size_t needed = entry_size(field.name, field.value);
    if (found == table_.rend() && may_block && outstanding_sections_ == 0) {
      while (used_ + needed > capacity_ && !table_.empty()) {
        used_ -= table_.front().size;
        table_.pop_front();
      }
    }
    if (found == table_.rend() && may_block &&
        used_ + needed <= capacity_) {
      std::size_t name_index = 0;
      if (static_name(field.name, name_index)) {
        encode_int(result.encoder_instructions, name_index, 6, 0xc0);
      } else {
        encode_int(result.encoder_instructions, field.name.size(), 5, 0x40);
        result.encoder_instructions.insert(result.encoder_instructions.end(),
          field.name.begin(), field.name.end());
      }
      encode_string(result.encoder_instructions, field.value);
      ++insert_count_;
      std::size_t size = entry_size(field.name, field.value);
      table_.push_back({field.name, field.value, size, insert_count_});
      used_ += size;
      found = table_.rbegin();
    }
    if (found != table_.rend() && !may_block &&
        found->absolute > known_received_count_) found = table_.rend();
    references.push_back(found == table_.rend() ? UINT64_MAX : found->absolute);
  }

  const std::size_t max_entries = capacity_ / 32;
  uint64_t required_insert_count = 0;
  for (uint64_t absolute : references)
    if (absolute != UINT64_MAX) required_insert_count = std::max(required_insert_count, absolute);
  uint64_t encoded_insert_count = required_insert_count == 0 ? 0 :
    (required_insert_count % (2 * max_entries)) + 1;
  encode_int(result.field_section, encoded_insert_count, 8, 0);
  encode_int(result.field_section, 0, 7, 0); // Base = Required Insert Count

  for (std::size_t n = 0; n < fields.size(); ++n) {
    const auto& field = fields[n];
    if (references[n] != UINT64_MAX) {
      // Indexed Field Line, dynamic relative index (Base - absolute).
      encode_int(result.field_section, required_insert_count - references[n], 6, 0x80);
      result.references_dynamic = true;
      continue;
    }
    std::size_t exact = 0;
    if (static_exact(field, exact)) {
      encode_int(result.field_section, exact, 6, 0xc0);
      continue;
    }
    std::size_t name_index = 0;
    if (static_name(field.name, name_index)) {
      encode_int(result.field_section, name_index, 4, 0x50);
      encode_string(result.field_section, field.value);
    } else {
      encode_int(result.field_section, field.name.size(), 3, 0x20);
      result.field_section.insert(result.field_section.end(), field.name.begin(), field.name.end());
      encode_string(result.field_section, field.value);
    }
  }
  if (result.references_dynamic) {
    ++outstanding_sections_;
    ++outstanding_by_stream_[stream_id];
  }
  return result;
}

bool Encoder::process_decoder_instructions(const uint8_t* data, std::size_t len,
                                           std::size_t& consumed)
{
  consumed = 0;
  while (consumed < len) {
    std::size_t pos = consumed;
    uint8_t first = data[pos];
    uint64_t value = 0;
    if ((first & 0x80) != 0) { // Section Acknowledgment
      if (!decode_int(data, len, pos, 7, value)) break;
      auto it = outstanding_by_stream_.find(value);
      if (it == outstanding_by_stream_.end() || it->second == 0) return false;
      if (--it->second == 0) outstanding_by_stream_.erase(it);
      --outstanding_sections_;
    } else if ((first & 0xc0) == 0x40) { // Stream Cancellation
      if (!decode_int(data, len, pos, 6, value)) break;
      auto it = outstanding_by_stream_.find(value);
      if (it == outstanding_by_stream_.end()) return false;
      outstanding_sections_ -= it->second;
      outstanding_by_stream_.erase(it);
    } else { // Insert Count Increment
      if (!decode_int(data, len, pos, 6, value)) break;
      if (value == 0 || value > insert_count_ - known_received_count_) return false;
      known_received_count_ += value;
    }
    consumed = pos;
  }
  return true;
}

void Encoder::cancel_stream(uint64_t stream_id)
{
  auto it = outstanding_by_stream_.find(stream_id);
  if (it == outstanding_by_stream_.end()) return;
  outstanding_sections_ -= it->second;
  outstanding_by_stream_.erase(it);
}

bool Decoder::insert(std::string name, std::string value)
{
  std::size_t size = entry_size(name, value);
  if (size > capacity_) return false;
  while (used_ + size > capacity_ && !table_.empty()) {
    used_ -= table_.front().size;
    table_.pop_front();
  }
  if (used_ + size > capacity_) return false;
  ++insert_count_;
  used_ += size;
  table_.push_back({std::move(name), std::move(value), size, insert_count_});
  return true;
}

bool Decoder::process_encoder_instructions(const uint8_t* data, std::size_t len,
                                           std::size_t& consumed)
{
  consumed = 0;
  while (consumed < len) {
    std::size_t pos = consumed;
    uint8_t b = data[pos];
    if ((b & 0x80) != 0) { // Insert With Name Reference
      bool is_static = (b & 0x40) != 0;
      uint64_t index = 0;
      if (!decode_int(data, len, pos, 6, index)) break;
      std::string name;
      if (is_static) {
        if (index >= kStaticTableSize) return false;
        name = kStaticTable[index].name;
      } else {
        if (index >= table_.size()) return false;
        name = table_[table_.size() - 1 - index].name;
      }
      std::string value;
      if (!decode_string_value(data, len, pos, value)) break;
      if (!insert(std::move(name), std::move(value))) return false;
    } else if ((b & 0xc0) == 0x40) { // Insert Without Name Reference
      bool huffman = (b & 0x20) != 0;
      uint64_t name_len = 0;
      if (!decode_int(data, len, pos, 5, name_len)) break;
      if (name_len > len - pos) break;
      std::string name;
      if (huffman) {
        auto decoded = hpack::huffman_decode(data + pos, name_len);
        if (!decoded) return false;
        name = std::move(*decoded);
      } else name.assign(reinterpret_cast<const char*>(data + pos), name_len);
      pos += name_len;
      std::string value;
      if (!decode_string_value(data, len, pos, value)) break;
      if (!insert(std::move(name), std::move(value))) return false;
    } else if ((b & 0xe0) == 0x00) { // Duplicate
      uint64_t index = 0;
      if (!decode_int(data, len, pos, 5, index)) break;
      if (index >= table_.size()) return false;
      const auto& entry = table_[table_.size() - 1 - index];
      if (!insert(entry.name, entry.value)) return false;
    } else if ((b & 0xe0) == 0x20) { // Set Dynamic Table Capacity
      uint64_t capacity = 0;
      if ((b & 0xe0) != 0x20) return false;
      if (!decode_int(data, len, pos, 5, capacity)) break;
      if (capacity > max_capacity_) return false;
      capacity_ = static_cast<std::size_t>(capacity);
      while (used_ > capacity_ && !table_.empty()) {
        used_ -= table_.front().size;
        table_.pop_front();
      }
    }
    consumed = pos;
  }
  return true;
}

std::optional<std::vector<HeaderField>>
Decoder::decode(const uint8_t* data, std::size_t len)
{
  bool blocked = false, dynamic_reference = false;
  if (!can_decode(data, len, blocked, dynamic_reference) || blocked)
    return std::nullopt;
  std::vector<HeaderField> out;
  std::size_t pos = 0;
  uint64_t encoded_insert_count = 0, delta_base = 0;
  decode_int(data, len, pos, 8, encoded_insert_count);
  bool negative_delta = (data[pos] & 0x80) != 0;
  decode_int(data, len, pos, 7, delta_base);
  std::size_t max_entries = max_capacity_ / 32;
  uint64_t required_insert_count = 0;
  if (encoded_insert_count != 0) {
    uint64_t full_range = 2 * max_entries;
    uint64_t max_value = insert_count_ + max_entries;
    uint64_t max_wrapped = (max_value / full_range) * full_range;
    required_insert_count = max_wrapped + encoded_insert_count - 1;
    if (required_insert_count > max_value) {
      if (required_insert_count <= full_range) return std::nullopt;
      required_insert_count -= full_range;
    }
    if (required_insert_count == 0) return std::nullopt;
  }
  uint64_t base = 0;
  if (negative_delta) {
    if (delta_base >= required_insert_count) return std::nullopt;
    base = required_insert_count - delta_base - 1;
  } else {
    if (delta_base > UINT64_MAX - required_insert_count) return std::nullopt;
    base = required_insert_count + delta_base;
  }
  while (pos < len) {
    uint8_t b = data[pos];
    if (b & 0x80) {
      // Indexed Field Line: 1Txxxxxx
      bool is_static = (b & 0x40) != 0;
      uint64_t idx = 0;
      if (!decode_int(data, len, pos, 6, idx)) return std::nullopt;
      if (is_static) {
        if (idx >= kStaticTableSize) return std::nullopt;
        out.push_back({ kStaticTable[idx].name, kStaticTable[idx].value });
      } else {
        if (idx >= base) return std::nullopt;
        uint64_t absolute = base - idx;
        auto entry = std::find_if(table_.begin(), table_.end(), [&](const Entry& e) {
          return e.absolute == absolute;
        });
        if (entry == table_.end()) return std::nullopt;
        out.push_back({entry->name, entry->value});
      }
    } else if ((b & 0xc0) == 0x40) {
      // Literal Field Line With Name Reference: 01NTxxxx
      bool is_static = (b & 0x10) != 0;
      uint64_t idx = 0;
      if (!decode_int(data, len, pos, 4, idx)) return std::nullopt;
      std::string name;
      if (is_static) {
        if (idx >= kStaticTableSize) return std::nullopt;
        name = kStaticTable[idx].name;
      } else {
        if (idx >= base) return std::nullopt;
        uint64_t absolute = base - idx;
        auto entry = std::find_if(table_.begin(), table_.end(), [&](const Entry& e) {
          return e.absolute == absolute;
        });
        if (entry == table_.end()) return std::nullopt;
        name = entry->name;
      }
      std::string value;
      if (!decode_string_value(data, len, pos, value)) return std::nullopt;
      out.push_back({ std::move(name), std::move(value) });
    } else if ((b & 0xe0) == 0x20) {
      // Literal Field Line With Literal Name: 001NHxxx
      bool name_huffman = (b & 0x08) != 0;
      uint64_t name_len = 0;
      if (!decode_int(data, len, pos, 3, name_len)) return std::nullopt;
      if (name_len > len - pos) return std::nullopt;
      std::string name;
      if (name_huffman) {
        auto decoded_name = hpack::huffman_decode(data + pos, static_cast<std::size_t>(name_len));
        if (!decoded_name) return std::nullopt;
        name = std::move(*decoded_name);
      } else {
        name.assign(reinterpret_cast<const char*>(data + pos), static_cast<std::size_t>(name_len));
      }
      pos += name_len;
      std::string value;
      if (!decode_string_value(data, len, pos, value)) return std::nullopt;
      out.push_back({ std::move(name), std::move(value) });
    } else if ((b & 0xf0) == 0x10) { // Indexed Field Line With Post-Base Index
      uint64_t idx = 0;
      if (!decode_int(data, len, pos, 4, idx) || idx >= UINT64_MAX - base)
        return std::nullopt;
      uint64_t absolute = base + idx + 1;
      auto entry = std::find_if(table_.begin(), table_.end(), [&](const Entry& e) {
        return e.absolute == absolute;
      });
      if (entry == table_.end()) return std::nullopt;
      out.push_back({entry->name, entry->value});
    } else if ((b & 0xf0) == 0x00) { // Literal With Post-Base Name Reference
      uint64_t idx = 0;
      if (!decode_int(data, len, pos, 3, idx) || idx >= UINT64_MAX - base)
        return std::nullopt;
      uint64_t absolute = base + idx + 1;
      auto entry = std::find_if(table_.begin(), table_.end(), [&](const Entry& e) {
        return e.absolute == absolute;
      });
      if (entry == table_.end()) return std::nullopt;
      std::string value;
      if (!decode_string_value(data, len, pos, value)) return std::nullopt;
      out.push_back({entry->name, std::move(value)});
    } else {
      return std::nullopt;
    }
  }
  return out;
}

bool Decoder::can_decode(const uint8_t* data, std::size_t len, bool& blocked,
                         bool& dynamic_reference) const
{
  blocked = false;
  dynamic_reference = false;
  std::size_t pos = 0;
  uint64_t encoded = 0, delta = 0;
  if (!decode_int(data, len, pos, 8, encoded) || pos >= len) return false;
  bool negative = (data[pos] & 0x80) != 0;
  if (!decode_int(data, len, pos, 7, delta)) return false;
  std::size_t max_entries = max_capacity_ / 32;
  uint64_t required = 0;
  if (encoded) {
    if (max_entries == 0 || encoded > 2 * max_entries) return false;
    uint64_t full_range = 2 * max_entries;
    uint64_t max_value = insert_count_ + max_entries;
    uint64_t wrapped = (max_value / full_range) * full_range;
    required = wrapped + encoded - 1;
    if (required > max_value) {
      if (required <= full_range) return false;
      required -= full_range;
    }
    if (!required) return false;
    dynamic_reference = true;
    blocked = required > insert_count_;
  }
  if (negative) {
    if (delta >= required) return false;
  } else if (delta > UINT64_MAX - required) return false;
  return true;
}

} // namespace qpack
