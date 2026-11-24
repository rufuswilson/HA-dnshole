#pragma once
#include <stddef.h>
#include <stdint.h>

namespace esphome { namespace esp_hole {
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
class Store {
 public:
  explicit Store(Reader &reader) : reader_(reader) {}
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

// Returns the question's end offset, or 0 for unsupported/malformed packets.
size_t question(const uint8_t *packet, size_t length, char *domain, size_t domain_capacity);
}}  // namespace esphome::esp_hole
