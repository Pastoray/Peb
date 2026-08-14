#pragma once
#include <array>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// HPACK (RFC 7541) is HTTP/2's header compression scheme. Where HTTP/1.1
// just sends "Content-Type: application/json\r\n" as literal bytes every
// single request, HTTP/2 replaces (almost) every common header with a
// single byte referencing a shared table -- and Huffman-codes whatever's
// left. This file implements enough of it to decode what real clients
// (curl/nghttp2, browsers) actually send, and to encode valid (if not
// maximally compressed) responses back.
namespace hpack
{

  struct HeaderField
  {
    std::string name;
    std::string value;
  };

  // ---------------------------------------------------------------------
  // Static table (RFC 7541 Appendix A): 61 predefined common header
  // fields, shared by every HPACK implementation everywhere -- indices
  // 1-61 always mean the same thing on every HTTP/2 connection that has
  // ever existed.
  // ---------------------------------------------------------------------
  const std::array<HeaderField, 61>& static_table();

  // Looks up a static-table entry by its 1-based index. Returns nullopt if
  // out of range.
  std::optional<HeaderField> static_table_lookup(std::size_t index);

  // Finds a static-table index whose NAME matches (ignoring value) --
  // used by the encoder to send "indexed name, literal value" instead of
  // spelling out common header names like "content-type" every time.
  // Returns 0 if no match.
  std::size_t static_table_find_name(const std::string& name);

  // ---------------------------------------------------------------------
  // Huffman coding (RFC 7541 Appendix B) -- a fixed canonical code, the
  // same for every HPACK connection ever. Real clients (curl's nghttp2,
  // browsers) Huffman-encode nearly all header values by default, so a
  // decoder that skips this will fail to interoperate with almost anyone.
  // ---------------------------------------------------------------------
  std::optional<std::string> huffman_decode(
    const uint8_t* data, std::size_t len);

  // ---------------------------------------------------------------------
  // Integer representation (RFC 7541 Section 5.1) -- HPACK's variable-
  // length integer encoding, used for indices, string lengths, and table
  // size updates. N is the number of prefix bits available in the
  // current (partially used) octet.
  // ---------------------------------------------------------------------
  // Decodes starting at data[pos], where the low N bits of data[pos] are
  // the prefix. Advances pos past the bytes consumed. Returns nullopt on
  // malformed/truncated input.
  std::optional<uint64_t> decode_integer(
    const uint8_t* data, std::size_t len, std::size_t& pos, int prefix_bits);

  // Encodes value using an N-bit prefix; prefix_bits_value is the pattern
  // to OR into the high bits of the first octet (e.g. 0x80 for an indexed
  // field's leading '1' bit).
  std::vector<uint8_t> encode_integer(
    uint64_t value, int prefix_bits, uint8_t prefix_bits_value);

  // ---------------------------------------------------------------------
  // Dynamic table (RFC 7541 Section 2.3.2) -- a small per-connection FIFO
  // of recently-seen header fields, indexed starting right after the
  // static table's 61 entries. This implementation keeps decode-side and
  // encode-side tables completely separate, per spec (Section 2.2).
  // ---------------------------------------------------------------------
  class DynamicTable
  {
  public:
    explicit DynamicTable(std::size_t max_size = 4096) : max_size_(max_size) {}

    void add(const HeaderField& field);
    std::optional<HeaderField> lookup(std::size_t index_after_static) const;
    void set_max_size(std::size_t new_max_size);

  private:
    // RFC 7541 Section 4.1: an entry's size is name+value octet lengths
    // plus a fixed 32-byte overhead estimate.
    static std::size_t entry_size(const HeaderField& field)
    {
      return field.name.size() + field.value.size() + 32;
    }

    void evict_to_fit(std::size_t incoming_size);

    std::deque<HeaderField> entries_; // front = most recently added
    std::size_t current_size_ = 0;
    std::size_t max_size_;
  };

  // ---------------------------------------------------------------------
  // Decoder: turns an HTTP/2 HEADERS-frame header-block into a list of
  // (name, value) pairs. Maintains a DynamicTable across calls, since
  // HPACK's compression relies on state built up over the connection's
  // lifetime.
  // ---------------------------------------------------------------------
  class Decoder
  {
  public:
    // Returns nullopt on any malformed input (caller should treat as a
    // connection error per the HTTP/2 spec).
    std::optional<std::vector<HeaderField>> decode(
      const uint8_t* data, std::size_t len);

  private:
    DynamicTable dynamic_table_;
  };

  // ---------------------------------------------------------------------
  // Encoder: for our own OUTGOING responses. Deliberately simple -- every
  // header is sent as a literal (indexed name where the static table has
  // a name match, new-name literal otherwise), never Huffman-encoded, and
  // the encode-side dynamic table is not used at all. This produces valid
  // but not maximally-compressed HPACK; any compliant decoder (which MUST
  // support raw literals) can read it fine.
  // ---------------------------------------------------------------------
  class Encoder
  {
  public:
    std::vector<uint8_t> encode(const std::vector<HeaderField>& fields) const;

  private:
    std::vector<uint8_t> encode_one(const HeaderField& field) const;
  };

} // namespace hpack
