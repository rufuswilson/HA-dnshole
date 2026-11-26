#pragma once
#include <stddef.h>
#include <stdint.h>

namespace esphome { namespace DNShole {
constexpr uint32_t MAX_BLOB = 14u * 1024 * 1024;
constexpr uint32_t MAX_COUNT = 1835008;
constexpr size_t MAX_NAME = 253;

// Reader owns the medium; reads must be bounded and exact.
class Reader {
 public:
  virtual ~Reader() = default;
  virtual bool read(uint32_t offset, void *out, size_t length) = 0;
  virtual uint32_t capacity() const = 0;
};

enum class Match { ERROR, NO, YES };
class NameStore {
 public:
  explicit NameStore(Reader &reader) : reader_(reader) {}
  bool validate();
  Match match(const char *name);
  uint32_t size() const { return size_; }
  uint32_t count() const { return count_; }
 private:
  bool read32(uint32_t offset, uint32_t &out);
  bool bounds(uint32_t block, uint32_t &start, uint32_t &end);
  bool entry(uint32_t &pos, uint32_t end, char *name, size_t &len);
  bool canonical(const char *name, size_t len);
  Match contains(const char *target);
  Reader &reader_;
  uint32_t count_{0}, blocks_{0}, data_{0}, size_{0};
  bool valid_{false};
  char name_[MAX_NAME + 1]{};
  char last_[MAX_NAME + 1]{};
  char target_[MAX_NAME + 1]{};
};

class SliceReader : public Reader {
 public:
  explicit SliceReader(Reader &reader) : reader_(reader) {}
  void set(uint32_t offset, uint32_t length) { offset_ = offset; length_ = length; }
  uint32_t capacity() const override { return length_; }
  bool read(uint32_t offset, void *out, size_t length) override {
    return offset <= length_ && length <= length_ - offset && reader_.read(offset_ + offset, out, length);
  }
 private:
  Reader &reader_;
  uint32_t offset_{0}, length_{0};
};

class Store {
 public:
  explicit Store(Reader &reader) : reader_(reader), blocks_reader_(reader), allows_reader_(reader), blocks_(blocks_reader_), allows_(allows_reader_) {}
  bool validate();
  Match match(const char *name);
  uint32_t size() const { return size_; }
  uint32_t count() const { return format_ == 3 ? blocks_.count() : hash_block_count_; }
  uint32_t format() const { return format_; }
 private:
  Match hash_match(const char *name, bool allowed);
  bool hash_value(uint32_t index, uint64_t &value);
  Reader &reader_;
  uint32_t hash_block_count_{0}, hash_allow_count_{0}, hash_width_{0};
  SliceReader blocks_reader_, allows_reader_;
  NameStore blocks_, allows_;
  uint32_t size_{0}, format_{0};
};

constexpr size_t MAX_DNS_PACKET = 1232;
struct DnsQuery {
  size_t question_end{0};
  size_t opt_offset{0};
  uint16_t udp_size{512};
  uint8_t version{0};
};
// Accept one uncompressed question and at most one well-formed OPT record.
bool parse_query(const uint8_t *packet, size_t length, char *domain, size_t capacity, DnsQuery &query);
size_t local_response(uint8_t *packet, const DnsQuery &query, uint8_t rcode, bool bad_version = false);
bool matches_response(const uint8_t *response, size_t length, const uint8_t *request, const DnsQuery &query, size_t max_length = 0);
}}  // namespace esphome::DNShole
