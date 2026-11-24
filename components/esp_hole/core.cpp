#include "core.h"
#include <string.h>

namespace esphome { namespace esp_hole {
bool Store::read32(uint32_t offset, uint32_t &out) {
  uint8_t b[4];
  if (!reader_.read(offset, b, sizeof(b))) return false;
  out = uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24;
  return true;
}
bool Store::bounds(uint32_t block, uint32_t &start, uint32_t &end) {
  uint32_t a, b;
  if (block >= blocks_ || !read32(12 + block * 4, a) || !read32(16 + block * 4, b) ||
      a >= b || b > size_ - data_) return false;
  start = data_ + a; end = data_ + b; return true;
}
bool Store::entry(uint32_t &pos, uint32_t end, char *name, size_t &len) {
  uint8_t record[2];
  if (pos > end || end - pos < 2 || !reader_.read(pos, record, 2)) return false;
  pos += 2;
  if (record[0] > len || !record[1] || size_t(record[0]) + record[1] > MAX_NAME ||
      record[1] > end - pos || !reader_.read(pos, name + record[0], record[1])) return false;
  pos += record[1]; len = record[0] + record[1]; name[len] = 0;
  return true;
}
bool Store::canonical(const char *s, size_t len) {
  size_t start = 0, labels = 0; bool ip = true;
  for (size_t i = 0; i <= len; ++i) {
    if (i == len || s[i] == '.') {
      size_t n = i - start;
      if (!n || n > 63) return false;
      char c = s[start];
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
      if (n > 3) ip = false;
      for (size_t j = start; j < i; ++j) {
        c = s[j];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return false;
        if (c < '0' || c > '9') ip = false;
      }
      ++labels; start = i + 1;
    }
  }
  return labels >= 2 && !(labels == 4 && ip) && strcmp(s, "localdomain.localhost") != 0;
}
bool Store::validate() {
  valid_ = false; size_ = count_ = blocks_ = data_ = 0;
  uint8_t magic[4]; uint32_t last_offset, first;
  if (reader_.capacity() < 20 || !reader_.read(0, magic, 4) || memcmp(magic, "EHP2", 4) ||
      !read32(4, count_) || !read32(8, blocks_) || count_ == 0 || count_ > MAX_COUNT ||
      blocks_ != (count_ + 63) / 64) return false;
  data_ = 12 + 4 * (blocks_ + 1);
  if (data_ > reader_.capacity() || data_ > MAX_BLOB || !read32(12, first) || first ||
      !read32(12 + blocks_ * 4, last_offset) || last_offset > MAX_BLOB - data_ ||
      last_offset > reader_.capacity() - data_) return false;
  size_ = data_ + last_offset;
  last_[0] = 0;
  for (uint32_t b = 0; b < blocks_; ++b) {
    uint32_t pos, end;
    if (!bounds(b, pos, end)) return false;
    size_t len = 0; name_[0] = 0;
    uint32_t n = count_ - b * 64; if (n > 64) n = 64;
    for (uint32_t i = 0; i < n; ++i) {
      if (!entry(pos, end, name_, len) || !canonical(name_, len) ||
          (last_[0] && strcmp(last_, name_) >= 0)) return false;
      memcpy(last_, name_, len + 1);
    }
    if (pos != end) return false;
  }
  valid_ = true; return true;
}
Match Store::contains(const char *target) {
  uint32_t lo = 0, hi = blocks_;
  while (lo < hi) {
    uint32_t mid = lo + (hi - lo) / 2, pos, end; size_t len = 0;
    if (!bounds(mid, pos, end) || !entry(pos, end, name_, len)) return Match::ERROR;
    if (strcmp(name_, target) <= 0) lo = mid + 1; else hi = mid;
  }
  if (!lo) return Match::NO;
  uint32_t block = lo - 1, pos, end; size_t len = 0;
  if (!bounds(block, pos, end)) return Match::ERROR;
  uint32_t n = count_ - block * 64; if (n > 64) n = 64;
  for (uint32_t i = 0; i < n; ++i) {
    if (!entry(pos, end, name_, len)) return Match::ERROR;
    int cmp = strcmp(name_, target);
    if (cmp == 0) return Match::YES;
    if (cmp > 0) return Match::NO;
  }
  return Match::NO;
}
Match Store::match(const char *name) {
  if (!valid_) return Match::ERROR;
  size_t len = strlen(name);
  if (!len || len > MAX_NAME) return Match::NO;
  size_t out = 0, end = len;
  while (end) {
    size_t start = end;
    while (start && name[start - 1] != '.') --start;
    if (start == end) return Match::NO;
    if (out) target_[out++] = '.';
    for (size_t i = start; i < end; ++i) {
      char c = name[i]; target_[out++] = (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
    }
    end = start ? start - 1 : 0;
  }
  target_[out] = 0;
  if (!canonical(target_, out)) return Match::NO;
  // Reversed names make parent domains prefixes ending at a label boundary.
  for (size_t i = 0; i <= out; ++i) {
    if (target_[i] != '.' && target_[i] != 0) continue;
    if (i == out || memchr(target_, '.', i)) {
      char saved = target_[i]; target_[i] = 0;
      Match result = contains(target_); target_[i] = saved;
      if (result != Match::NO) return result;
    }
  }
  return Match::NO;
}
size_t question(const uint8_t *p, size_t n, char *domain, size_t cap) {
  if (n < 17 || n > 512 || (p[2] & 0xfa) || p[4] || p[5] != 1 ||
      p[6] || p[7] || p[8] || p[9] || p[10] || p[11]) return 0;
  size_t pos = 12, used = 0, wire = 1;
  while (pos < n) {
    uint8_t len = p[pos++];
    if (!len) {
      if (pos + 4 != n || used >= cap) return 0;
      domain[used] = 0; return pos + 4;
    }
    if (len > 63 || pos + len > n || (wire += len + 1) > 255 || used + len + (used != 0) >= cap) return 0;
    if (used) domain[used++] = '.';
    for (unsigned i = 0; i < len; ++i) {
      if (p[pos] >= 128 || p[pos] == 0 || p[pos] == '.') return 0;
      domain[used++] = static_cast<char>(p[pos++]);
    }
  }
  return 0;
}
}}  // namespace esphome::esp_hole
