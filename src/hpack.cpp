#include "peb/hpack.hpp"
#include <cstring>

namespace hpack
{

  // =======================================================================
  // Static table (RFC 7541 Appendix A)
  // =======================================================================
  const std::array<HeaderField, 61>& static_table()
  {
    static const std::array<HeaderField, 61> table = { {
      { ":authority", "" },
      { ":method", "GET" },
      { ":method", "POST" },
      { ":path", "/" },
      { ":path", "/index.html" },
      { ":scheme", "http" },
      { ":scheme", "https" },
      { ":status", "200" },
      { ":status", "204" },
      { ":status", "206" },
      { ":status", "304" },
      { ":status", "400" },
      { ":status", "404" },
      { ":status", "500" },
      { "accept-charset", "" },
      { "accept-encoding", "gzip, deflate" },
      { "accept-language", "" },
      { "accept-ranges", "" },
      { "accept", "" },
      { "access-control-allow-origin", "" },
      { "age", "" },
      { "allow", "" },
      { "authorization", "" },
      { "cache-control", "" },
      { "content-disposition", "" },
      { "content-encoding", "" },
      { "content-language", "" },
      { "content-length", "" },
      { "content-location", "" },
      { "content-range", "" },
      { "content-type", "" },
      { "cookie", "" },
      { "date", "" },
      { "etag", "" },
      { "expect", "" },
      { "expires", "" },
      { "from", "" },
      { "host", "" },
      { "if-match", "" },
      { "if-modified-since", "" },
      { "if-none-match", "" },
      { "if-range", "" },
      { "if-unmodified-since", "" },
      { "last-modified", "" },
      { "link", "" },
      { "location", "" },
      { "max-forwards", "" },
      { "proxy-authenticate", "" },
      { "proxy-authorization", "" },
      { "range", "" },
      { "referer", "" },
      { "refresh", "" },
      { "retry-after", "" },
      { "server", "" },
      { "set-cookie", "" },
      { "strict-transport-security", "" },
      { "transfer-encoding", "" },
      { "user-agent", "" },
      { "vary", "" },
      { "via", "" },
      { "www-authenticate", "" },
    } };
    return table;
  }

  std::optional<HeaderField> static_table_lookup(std::size_t index)
  {
    const auto& table = static_table();
    if (index < 1 || index > table.size())
      return std::nullopt;
    return table[index - 1];
  }

  std::size_t static_table_find_name(const std::string& name)
  {
    const auto& table = static_table();
    for (std::size_t i = 0; i < table.size(); i++)
    {
      if (table[i].name == name)
        return i + 1;
    }
    return 0;
  }

  // =======================================================================
  // Huffman coding (RFC 7541 Appendix B)
  // Table transcribed directly from the RFC's normative appendix: each
  // entry is {code (right-aligned bits), bit length}. Symbols 0-255 are
  // raw octet values; symbol 256 is EOS (used only for padding detection,
  // never actually emitted by a valid encoder).
  // =======================================================================
  namespace
  {

    struct HuffmanCode
    {
      uint32_t code;
      uint8_t bits;
    };

    const std::array<HuffmanCode, 257>& huffman_table()
    {
      static const std::array<HuffmanCode, 257> table = { {
        { 0x1ff8, 13 },
        { 0x7fffd8, 23 },
        { 0xfffffe2, 28 },
        { 0xfffffe3, 28 },
        { 0xfffffe4, 28 },
        { 0xfffffe5, 28 },
        { 0xfffffe6, 28 },
        { 0xfffffe7, 28 },
        { 0xfffffe8, 28 },
        { 0xffffea, 24 },
        { 0x3ffffffc, 30 },
        { 0xfffffe9, 28 },
        { 0xfffffea, 28 },
        { 0x3ffffffd, 30 },
        { 0xfffffeb, 28 },
        { 0xfffffec, 28 },
        { 0xfffffed, 28 },
        { 0xfffffee, 28 },
        { 0xfffffef, 28 },
        { 0xffffff0, 28 },
        { 0xffffff1, 28 },
        { 0xffffff2, 28 },
        { 0x3ffffffe, 30 },
        { 0xffffff3, 28 },
        { 0xffffff4, 28 },
        { 0xffffff5, 28 },
        { 0xffffff6, 28 },
        { 0xffffff7, 28 },
        { 0xffffff8, 28 },
        { 0xffffff9, 28 },
        { 0xffffffa, 28 },
        { 0xffffffb, 28 },
        { 0x14, 6 },
        { 0x3f8, 10 },
        { 0x3f9, 10 },
        { 0xffa, 12 },
        { 0x1ff9, 13 },
        { 0x15, 6 },
        { 0xf8, 8 },
        { 0x7fa, 11 },
        { 0x3fa, 10 },
        { 0x3fb, 10 },
        { 0xf9, 8 },
        { 0x7fb, 11 },
        { 0xfa, 8 },
        { 0x16, 6 },
        { 0x17, 6 },
        { 0x18, 6 },
        { 0x0, 5 },
        { 0x1, 5 },
        { 0x2, 5 },
        { 0x19, 6 },
        { 0x1a, 6 },
        { 0x1b, 6 },
        { 0x1c, 6 },
        { 0x1d, 6 },
        { 0x1e, 6 },
        { 0x1f, 6 },
        { 0x5c, 7 },
        { 0xfb, 8 },
        { 0x7ffc, 15 },
        { 0x20, 6 },
        { 0xffb, 12 },
        { 0x3fc, 10 },
        { 0x1ffa, 13 },
        { 0x21, 6 },
        { 0x5d, 7 },
        { 0x5e, 7 },
        { 0x5f, 7 },
        { 0x60, 7 },
        { 0x61, 7 },
        { 0x62, 7 },
        { 0x63, 7 },
        { 0x64, 7 },
        { 0x65, 7 },
        { 0x66, 7 },
        { 0x67, 7 },
        { 0x68, 7 },
        { 0x69, 7 },
        { 0x6a, 7 },
        { 0x6b, 7 },
        { 0x6c, 7 },
        { 0x6d, 7 },
        { 0x6e, 7 },
        { 0x6f, 7 },
        { 0x70, 7 },
        { 0x71, 7 },
        { 0x72, 7 },
        { 0xfc, 8 },
        { 0x73, 7 },
        { 0xfd, 8 },
        { 0x1ffb, 13 },
        { 0x7fff0, 19 },
        { 0x1ffc, 13 },
        { 0x3ffc, 14 },
        { 0x22, 6 },
        { 0x7ffd, 15 },
        { 0x3, 5 },
        { 0x23, 6 },
        { 0x4, 5 },
        { 0x24, 6 },
        { 0x5, 5 },
        { 0x25, 6 },
        { 0x26, 6 },
        { 0x27, 6 },
        { 0x6, 5 },
        { 0x74, 7 },
        { 0x75, 7 },
        { 0x28, 6 },
        { 0x29, 6 },
        { 0x2a, 6 },
        { 0x7, 5 },
        { 0x2b, 6 },
        { 0x76, 7 },
        { 0x2c, 6 },
        { 0x8, 5 },
        { 0x9, 5 },
        { 0x2d, 6 },
        { 0x77, 7 },
        { 0x78, 7 },
        { 0x79, 7 },
        { 0x7a, 7 },
        { 0x7b, 7 },
        { 0x7ffe, 15 },
        { 0x7fc, 11 },
        { 0x3ffd, 14 },
        { 0x1ffd, 13 },
        { 0xffffffc, 28 },
        { 0xfffe6, 20 },
        { 0x3fffd2, 22 },
        { 0xfffe7, 20 },
        { 0xfffe8, 20 },
        { 0x3fffd3, 22 },
        { 0x3fffd4, 22 },
        { 0x3fffd5, 22 },
        { 0x7fffd9, 23 },
        { 0x3fffd6, 22 },
        { 0x7fffda, 23 },
        { 0x7fffdb, 23 },
        { 0x7fffdc, 23 },
        { 0x7fffdd, 23 },
        { 0x7fffde, 23 },
        { 0xffffeb, 24 },
        { 0x7fffdf, 23 },
        { 0xffffec, 24 },
        { 0xffffed, 24 },
        { 0x3fffd7, 22 },
        { 0x7fffe0, 23 },
        { 0xffffee, 24 },
        { 0x7fffe1, 23 },
        { 0x7fffe2, 23 },
        { 0x7fffe3, 23 },
        { 0x7fffe4, 23 },
        { 0x1fffdc, 21 },
        { 0x3fffd8, 22 },
        { 0x7fffe5, 23 },
        { 0x3fffd9, 22 },
        { 0x7fffe6, 23 },
        { 0x7fffe7, 23 },
        { 0xffffef, 24 },
        { 0x3fffda, 22 },
        { 0x1fffdd, 21 },
        { 0xfffe9, 20 },
        { 0x3fffdb, 22 },
        { 0x3fffdc, 22 },
        { 0x7fffe8, 23 },
        { 0x7fffe9, 23 },
        { 0x1fffde, 21 },
        { 0x7fffea, 23 },
        { 0x3fffdd, 22 },
        { 0x3fffde, 22 },
        { 0xfffff0, 24 },
        { 0x1fffdf, 21 },
        { 0x3fffdf, 22 },
        { 0x7fffeb, 23 },
        { 0x7fffec, 23 },
        { 0x1fffe0, 21 },
        { 0x1fffe1, 21 },
        { 0x3fffe0, 22 },
        { 0x1fffe2, 21 },
        { 0x7fffed, 23 },
        { 0x3fffe1, 22 },
        { 0x7fffee, 23 },
        { 0x7fffef, 23 },
        { 0xfffea, 20 },
        { 0x3fffe2, 22 },
        { 0x3fffe3, 22 },
        { 0x3fffe4, 22 },
        { 0x7ffff0, 23 },
        { 0x3fffe5, 22 },
        { 0x3fffe6, 22 },
        { 0x7ffff1, 23 },
        { 0x3ffffe0, 26 },
        { 0x3ffffe1, 26 },
        { 0xfffeb, 20 },
        { 0x7fff1, 19 },
        { 0x3fffe7, 22 },
        { 0x7ffff2, 23 },
        { 0x3fffe8, 22 },
        { 0x1ffffec, 25 },
        { 0x3ffffe2, 26 },
        { 0x3ffffe3, 26 },
        { 0x3ffffe4, 26 },
        { 0x7ffffde, 27 },
        { 0x7ffffdf, 27 },
        { 0x3ffffe5, 26 },
        { 0xfffff1, 24 },
        { 0x1ffffed, 25 },
        { 0x7fff2, 19 },
        { 0x1fffe3, 21 },
        { 0x3ffffe6, 26 },
        { 0x7ffffe0, 27 },
        { 0x7ffffe1, 27 },
        { 0x3ffffe7, 26 },
        { 0x7ffffe2, 27 },
        { 0xfffff2, 24 },
        { 0x1fffe4, 21 },
        { 0x1fffe5, 21 },
        { 0x3ffffe8, 26 },
        { 0x3ffffe9, 26 },
        { 0xffffffd, 28 },
        { 0x7ffffe3, 27 },
        { 0x7ffffe4, 27 },
        { 0x7ffffe5, 27 },
        { 0xfffec, 20 },
        { 0xfffff3, 24 },
        { 0xfffed, 20 },
        { 0x1fffe6, 21 },
        { 0x3fffe9, 22 },
        { 0x1fffe7, 21 },
        { 0x1fffe8, 21 },
        { 0x7ffff3, 23 },
        { 0x3fffea, 22 },
        { 0x3fffeb, 22 },
        { 0x1ffffee, 25 },
        { 0x1ffffef, 25 },
        { 0xfffff4, 24 },
        { 0xfffff5, 24 },
        { 0x3ffffea, 26 },
        { 0x7ffff4, 23 },
        { 0x3ffffeb, 26 },
        { 0x7ffffe6, 27 },
        { 0x3ffffec, 26 },
        { 0x3ffffed, 26 },
        { 0x7ffffe7, 27 },
        { 0x7ffffe8, 27 },
        { 0x7ffffe9, 27 },
        { 0x7ffffea, 27 },
        { 0x7ffffeb, 27 },
        { 0xffffffe, 28 },
        { 0x7ffffec, 27 },
        { 0x7ffffed, 27 },
        { 0x7ffffee, 27 },
        { 0x7ffffef, 27 },
        { 0x7fffff0, 27 },
        { 0x3ffffee, 26 },
        { 0x3fffffff, 30 }, // 256 = EOS
      } };
      return table;
    }

    // Binary trie for decoding: built once from the canonical Huffman table
    // above. Each node is either an internal node (both children set) or a
    // leaf carrying a symbol (0-256).
    struct HuffmanNode
    {
      int symbol = -1; // -1 = internal node
      std::unique_ptr<HuffmanNode> children[2];
    };

    HuffmanNode& huffman_trie_root()
    {
      static HuffmanNode root;
      static bool built = false;
      if (!built)
      {
        const auto& table = huffman_table();
        for (std::size_t symbol = 0; symbol < table.size(); symbol++)
        {
          HuffmanNode* node = &root;
          uint32_t code = table[symbol].code;
          uint8_t bits = table[symbol].bits;
          for (int b = bits - 1; b >= 0; b--)
          {
            int bit = (code >> b) & 1;
            if (!node->children[bit])
              node->children[bit] = std::make_unique<HuffmanNode>();
            node = node->children[bit].get();
          }
          node->symbol = static_cast<int>(symbol);
        }
        built = true;
      }
      return root;
    }

  } // namespace

  std::optional<std::string> huffman_decode(
    const uint8_t* data, std::size_t len)
  {
    const HuffmanNode& root = huffman_trie_root();
    std::string out;
    const HuffmanNode* node = &root;

    for (std::size_t i = 0; i < len; i++)
    {
      for (int b = 7; b >= 0; b--)
      {
        int bit = (data[i] >> b) & 1;
        if (!node->children[bit])
          return std::nullopt; // invalid code
        node = node->children[bit].get();
        if (node->symbol != -1)
        {
          if (node->symbol == 256)
            return std::nullopt; // EOS must never be emitted
          out += static_cast<char>(node->symbol);
          node = &root;
        }
      }
    }

    if (node != &root)
    {
      // The remaining bits in the current byte were padding.
      // We need to make sure they were all 1-bits (matching EOS pattern).
      // We can check this by verifying if our current position can reach
      // the end of the trie solely by traversing '1' branches.
      const HuffmanNode* pad_check = node;
      while (pad_check && pad_check->symbol == -1)
      {
        // If there's a 0-branch available instead of a 1-branch
        // from our terminal path, the padding was malformed.
        if (pad_check->children[0] && !pad_check->children[1])
          return std::nullopt;

        pad_check = pad_check->children[1].get();
      }

      if (pad_check && pad_check->symbol != 256)
        return std::nullopt; // Didn't properly align with the EOS path
                             // structure
    }
    // // Whatever's left (< 8 bits) at the trie's root-relative position is
    // // padding, expected to be all 1-bits (the MSBs of the EOS code) -- we
    // // don't strictly validate that here, matching common lenient decoders.
    return out;
  }

  // =======================================================================
  // Integer representation (RFC 7541 Section 5.1)
  // =======================================================================
  std::optional<uint64_t> decode_integer(
    const uint8_t* data, std::size_t len, std::size_t& pos, int prefix_bits)
  {
    if (pos >= len)
      return std::nullopt;
    uint8_t prefix_mask = static_cast<uint8_t>((1 << prefix_bits) - 1);
    uint64_t value = data[pos] & prefix_mask;
    pos++;

    if (value < prefix_mask)
      return value; // fits entirely in the prefix

    uint64_t multiplier = 1;
    while (true)
    {
      if (pos >= len)
        return std::nullopt;
      uint8_t byte = data[pos++];
      value += static_cast<uint64_t>(byte & 0x7f) * multiplier;
      if ((byte & 0x80) == 0)
        break;
      multiplier *= 128;
      if (multiplier > (1ull << 40))
        return std::nullopt; // sanity cap
    }
    return value;
  }

  std::vector<uint8_t> encode_integer(
    uint64_t value, int prefix_bits, uint8_t prefix_bits_value)
  {
    std::vector<uint8_t> out;
    uint64_t max_prefix = (1ull << prefix_bits) - 1;

    if (value < max_prefix)
    {
      out.push_back(static_cast<uint8_t>(prefix_bits_value | value));
      return out;
    }

    out.push_back(static_cast<uint8_t>(prefix_bits_value | max_prefix));
    value -= max_prefix;
    while (value >= 128)
    {
      out.push_back(static_cast<uint8_t>((value % 128) + 128));
      value /= 128;
    }
    out.push_back(static_cast<uint8_t>(value));
    return out;
  }

  namespace
  {

    // Decodes a string literal (H-bit + length-prefixed data) starting at
    // data[pos]. Advances pos past the whole literal.
    std::optional<std::string> decode_string_literal(
      const uint8_t* data, std::size_t len, std::size_t& pos)
    {
      if (pos >= len)
        return std::nullopt;
      bool huffman = (data[pos] & 0x80) != 0;
      auto str_len = decode_integer(data, len, pos, 7);
      if (!str_len)
        return std::nullopt;
      if (pos + *str_len > len)
        return std::nullopt;

      std::string result;
      if (huffman)
      {
        auto decoded = huffman_decode(data + pos, *str_len);
        if (!decoded)
          return std::nullopt;
        result = *decoded;
      }
      else
      {
        result.assign(reinterpret_cast<const char*>(data + pos), *str_len);
      }
      pos += *str_len;
      return result;
    }

  } // namespace

  // =======================================================================
  // Dynamic table
  // =======================================================================
  void DynamicTable::evict_to_fit(std::size_t incoming_size)
  {
    while (!entries_.empty() && current_size_ + incoming_size > max_size_)
    {
      current_size_ -= entry_size(entries_.back());
      entries_.pop_back();
    }
  }

  void DynamicTable::add(const HeaderField& field)
  {
    std::size_t size = entry_size(field);
    if (size > max_size_)
    {
      entries_.clear();
      current_size_ = 0;
      return; // per spec: too-large entry empties the table instead of being
              // stored
    }
    evict_to_fit(size);
    entries_.push_front(field);
    current_size_ += size;
  }

  std::optional<HeaderField> DynamicTable::lookup(
    std::size_t index_after_static) const
  {
    if (index_after_static >= entries_.size())
      return std::nullopt;
    return entries_[index_after_static];
  }

  void DynamicTable::set_max_size(std::size_t new_max_size)
  {
    max_size_ = new_max_size;
    evict_to_fit(0);
  }

  // =======================================================================
  // Decoder
  // =======================================================================
  std::optional<std::vector<HeaderField>> Decoder::decode(
    const uint8_t* data, std::size_t len)
  {
    std::vector<HeaderField> result;
    std::size_t pos = 0;

    while (pos < len)
    {
      uint8_t first_byte = data[pos];

      if (first_byte & 0x80)
      {
        // Indexed Header Field (Section 6.1): '1' + 7-bit index
        auto index = decode_integer(data, len, pos, 7);
        if (!index || *index == 0)
          return std::nullopt;

        if (*index <= static_table().size())
        {
          result.push_back(*static_table_lookup(*index));
        }
        else
        {
          auto entry =
            dynamic_table_.lookup(*index - static_table().size() - 1);
          if (!entry)
            return std::nullopt;
          result.push_back(*entry);
        }
      }
      else if (first_byte & 0x40)
      {
        // Literal Header Field with Incremental Indexing (Section 6.2.1): '01'
        // + 6-bit index
        auto index = decode_integer(data, len, pos, 6);
        if (!index)
          return std::nullopt;

        std::string name;
        if (*index == 0)
        {
          auto decoded_name = decode_string_literal(data, len, pos);
          if (!decoded_name)
            return std::nullopt;
          name = *decoded_name;
        }
        else if (*index <= static_table().size())
        {
          name = static_table_lookup(*index)->name;
        }
        else
        {
          auto entry =
            dynamic_table_.lookup(*index - static_table().size() - 1);
          if (!entry)
            return std::nullopt;
          name = entry->name;
        }

        auto value = decode_string_literal(data, len, pos);
        if (!value)
          return std::nullopt;

        HeaderField field{ name, *value };
        result.push_back(field);
        dynamic_table_.add(field);
      }
      else if (first_byte & 0x20)
      {
        // Dynamic Table Size Update (Section 6.3): '001' + 5-bit size
        auto new_size = decode_integer(data, len, pos, 5);
        if (!new_size)
          return std::nullopt;
        dynamic_table_.set_max_size(static_cast<std::size_t>(*new_size));
      }
      else
      {
        // Literal Header Field without Indexing (Section 6.2.2, '0000') or
        // Never Indexed (Section 6.2.3, '0001') -- identical wire format,
        // we don't distinguish since we don't re-encode/proxy these.
        int prefix_bits = 4;
        auto index = decode_integer(data, len, pos, prefix_bits);
        if (!index)
          return std::nullopt;

        std::string name;
        if (*index == 0)
        {
          auto decoded_name = decode_string_literal(data, len, pos);
          if (!decoded_name)
            return std::nullopt;
          name = *decoded_name;
        }
        else if (*index <= static_table().size())
        {
          name = static_table_lookup(*index)->name;
        }
        else
        {
          auto entry =
            dynamic_table_.lookup(*index - static_table().size() - 1);
          if (!entry)
            return std::nullopt;
          name = entry->name;
        }

        auto value = decode_string_literal(data, len, pos);
        if (!value)
          return std::nullopt;

        result.push_back({ name, *value });
      }
    }

    return result;
  }

  // =======================================================================
  // Encoder
  // =======================================================================
  std::vector<uint8_t> Encoder::encode_one(const HeaderField& field) const
  {
    std::vector<uint8_t> out;

    std::size_t name_index = static_table_find_name(field.name);
    if (name_index != 0)
    {
      // Literal Header Field without Indexing -- Indexed Name (Section 6.2.2)
      auto prefix = encode_integer(name_index, 4, 0x00);
      out.insert(out.end(), prefix.begin(), prefix.end());
    }
    else
    {
      // Literal Header Field without Indexing -- New Name (Section 6.2.2)
      out.push_back(0x00);
      auto name_len =
        encode_integer(field.name.size(), 7, 0x00); // H=0, raw octets
      out.insert(out.end(), name_len.begin(), name_len.end());
      out.insert(out.end(), field.name.begin(), field.name.end());
    }

    auto value_len =
      encode_integer(field.value.size(), 7, 0x00); // H=0, raw octets
    out.insert(out.end(), value_len.begin(), value_len.end());
    out.insert(out.end(), field.value.begin(), field.value.end());
    return out;
  }

  std::vector<uint8_t> Encoder::encode(
    const std::vector<HeaderField>& fields) const
  {
    std::vector<uint8_t> out;
    for (const auto& field : fields)
    {
      auto encoded = encode_one(field);
      out.insert(out.end(), encoded.begin(), encoded.end());
    }
    return out;
  }

} // namespace hpack
