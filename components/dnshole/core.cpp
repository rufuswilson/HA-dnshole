#include "core.h"
#include <string.h>
#include <initializer_list>

namespace esphome { namespace DNShole {
bool NameStore::read32(uint32_t offset, uint32_t &out) {
  uint8_t b[4];
  if (!reader_.read(offset, b, sizeof(b))) return false;
  out = uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24;
  return true;
}
bool NameStore::bounds(uint32_t block, uint32_t &start, uint32_t &end) {
  uint32_t a, b;
  if (block >= blocks_ || !read32(12 + block * 4, a) || !read32(16 + block * 4, b) ||
      a >= b || b > size_ - data_) return false;
  start = data_ + a; end = data_ + b; return true;
}
bool NameStore::entry(uint32_t &pos, uint32_t end, char *name, size_t &len) {
  uint8_t record[2];
  if (pos > end || end - pos < 2 || !reader_.read(pos, record, 2)) return false;
  pos += 2;
  if (record[0] > len || !record[1] || size_t(record[0]) + record[1] > MAX_NAME ||
      record[1] > end - pos || !reader_.read(pos, name + record[0], record[1])) return false;
  pos += record[1]; len = record[0] + record[1]; name[len] = 0;
  return true;
}
bool NameStore::canonical(const char *s, size_t len) {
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
bool NameStore::validate() {
  valid_ = false; size_ = count_ = blocks_ = data_ = 0;
  uint8_t magic[4]; uint32_t last_offset, first;
  if (reader_.capacity() < 16 || !reader_.read(0, magic, 4) || memcmp(magic, "DHP2", 4) ||
      !read32(4, count_) || !read32(8, blocks_) || count_ > MAX_COUNT ||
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
Match NameStore::contains(const char *target) {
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
Match NameStore::match(const char *name) {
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
bool Store::hash_value(uint32_t index, uint64_t &value) {
  uint8_t bytes[8];
  if (!reader_.read(12 + index * hash_width_, bytes, hash_width_)) return false;
  value = 0;
  for (unsigned i = 0; i < hash_width_; ++i) value |= uint64_t(bytes[i]) << (8 * i);
  return true;
}
Match Store::hash_match(const char *name, bool allowed) {
  size_t len = strlen(name);
  if (!len || len > MAX_NAME) return Match::NO;
  size_t label = 0, labels = 0; bool ip = true;
  for (size_t i = 0; i <= len; ++i) {
    unsigned char c = name[i];
    if (!c || c == '.') {
      if (!label || label > 63) return Match::NO;
      if (label > 3) ip = false;
      ++labels; label = 0;
    } else {
      if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || (label && c == '-'))) return Match::NO;
      if (c < '0' || c > '9') ip = false;
      ++label;
    }
  }
  if (labels < 2 || (labels == 4 && ip)) return Match::NO;
  for (size_t start = 0; start < len; ++start) {
    if (start && name[start - 1] != '.') continue;
    if (!strchr(name + start, '.')) continue;
    uint64_t hash = UINT64_C(0xcbf29ce484222325);
    for (size_t i = start; i < len; ++i) {
      unsigned char c = name[i];
      if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
      hash = (hash ^ c) * UINT64_C(0x100000001b3);
    }
    if (hash_width_ == 5) hash &= UINT64_C(0xffffffffff);
    uint32_t base = allowed ? hash_block_count_ : 0;
    uint32_t lo = 0, hi = allowed ? hash_allow_count_ : hash_block_count_;
    while (lo < hi) {
      uint32_t mid = lo + (hi - lo) / 2; uint64_t value;
      if (!hash_value(base + mid, value)) return Match::ERROR;
      if (value < hash) lo = mid + 1; else hi = mid;
    }
    uint32_t count = allowed ? hash_allow_count_ : hash_block_count_;
    if (lo < count) { uint64_t value; if (!hash_value(base + lo, value)) return Match::ERROR; if (value == hash) return Match::YES; }
  }
  return Match::NO;
}
bool Store::validate() {
  size_ = format_ = 0;
  uint8_t header[12];
  if (reader_.capacity() < 12 || !reader_.read(0, header, sizeof(header))) return false;
  if (!memcmp(header, "DH40", 4) || !memcmp(header, "DH64", 4)) {
    auto number = [](const uint8_t *p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; };
    hash_width_ = header[2] == '4' ? 5 : 8;
    hash_block_count_ = number(header + 4); hash_allow_count_ = number(header + 8);
    if (hash_block_count_ > MAX_COUNT || hash_allow_count_ > MAX_COUNT) return false;
    uint64_t size = 12 + uint64_t(hash_width_) * (hash_block_count_ + hash_allow_count_);
    if (size > MAX_BLOB || size > reader_.capacity()) return false;
    uint32_t base = 0;
    for (uint32_t count : {hash_block_count_, hash_allow_count_}) {
      uint64_t previous = 0;
      for (uint32_t i = 0; i < count; ++i) {
        uint64_t value; if (!hash_value(base + i, value) || (i && value <= previous)) return false; previous = value;
      }
      base += count;
    }
    size_ = static_cast<uint32_t>(size); format_ = hash_width_ == 5 ? 4 : 5; return true;
  }
  if (memcmp(header, "DHP3", 4) || !reader_.read(0, header, sizeof(header))) return false;
  auto number = [](const uint8_t *p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; };
  uint32_t block_size = number(header + 4), allow_size = number(header + 8);
  if (block_size < 16 || allow_size < 16 || block_size > MAX_BLOB - 12 ||
      allow_size > MAX_BLOB - 12 - block_size || 12 + block_size + allow_size > reader_.capacity()) return false;
  blocks_reader_.set(12, block_size); allows_reader_.set(12 + block_size, allow_size);
  if (!blocks_.validate() || blocks_.size() != block_size || !allows_.validate() || allows_.size() != allow_size) return false;
  size_ = 12 + block_size + allow_size; format_ = 3; return true;
}
Match Store::match(const char *name) {
  if (!format_) return Match::ERROR;
  Match allowed = format_ == 3 ? allows_.match(name) : hash_match(name, true);
  if (allowed == Match::ERROR) return Match::ERROR;
  if (allowed == Match::YES) return Match::NO;
  return format_ == 3 ? blocks_.match(name) : hash_match(name, false);
}
bool parse_query(const uint8_t *p, size_t n, char *domain, size_t cap, DnsQuery &q) {
  q = DnsQuery{};
  if (n < 17 || n > MAX_DNS_PACKET || (p[2] & 0xfa) || p[4] || p[5] != 1 ||
      p[6] || p[7] || p[8] || p[9] || p[10] || p[11] > 1) return false;
  size_t pos = 12, used = 0, wire = 1;
  while (pos < n) {
    uint8_t len = p[pos++];
    if (!len) {
      if (n - pos < 4 || used >= cap) return false;
      domain[used] = 0; pos += 4; q.question_end = pos;
      break;
    }
    if (len > 63 || len > n - pos || (wire += len + 1) > 255 || used + len + (used != 0) >= cap) return false;
    if (used) domain[used++] = '.';
    for (unsigned i = 0; i < len; ++i) {
      if (p[pos] >= 128 || p[pos] == 0 || p[pos] == '.') return false;
      domain[used++] = static_cast<char>(p[pos++]);
    }
  }
  if (!q.question_end) return false;
  if (!p[11]) return pos == n;
  if (n - pos < 11 || p[pos] != 0 || p[pos + 1] != 0 || p[pos + 2] != 41 || p[pos + 5] != 0) return false;
  q.opt_offset = pos;
  unsigned advertised = unsigned(p[pos + 3]) * 256 + p[pos + 4];
  q.udp_size = advertised < 512 ? 512 : advertised > MAX_DNS_PACKET ? MAX_DNS_PACKET : advertised;
  q.version = p[pos + 6];
  size_t options = unsigned(p[pos + 9]) * 256 + p[pos + 10];
  pos += 11;
  if (options != n - pos) return false;
  while (pos < n) {
    if (n - pos < 4) return false;
    size_t option_len = unsigned(p[pos + 2]) * 256 + p[pos + 3];
    pos += 4;
    if (option_len > n - pos) return false;
    pos += option_len;
  }
  return true;
}
size_t local_response(uint8_t *p, const DnsQuery &q, uint8_t rcode, bool bad_version) {
  uint8_t dnssec = q.opt_offset ? p[q.opt_offset + 7] & 0x80 : 0;
  p[2] = 0x80 | (p[2] & 1); p[3] = (p[3] & 0x10) | rcode;
  p[6] = p[7] = p[8] = p[9] = p[10] = 0; p[11] = q.opt_offset ? 1 : 0;
  size_t pos = q.question_end;
  if (q.opt_offset) {
    const uint8_t opt[] = {0, 0, 41, uint8_t(MAX_DNS_PACKET >> 8), uint8_t(MAX_DNS_PACKET),
                           uint8_t(bad_version ? 1 : 0), 0, dnssec, 0, 0, 0};
    memcpy(p + pos, opt, sizeof(opt)); pos += sizeof(opt);
  }
  return pos;
}
bool matches_response(const uint8_t *r, size_t n, const uint8_t *request, const DnsQuery &q, size_t max_length) {
  return n >= q.question_end && n <= (max_length ? max_length : q.udp_size) && r[0] == request[0] && r[1] == request[1] &&
      (r[2] & 0xf8) == 0x80 && r[4] == 0 && r[5] == 1 &&
      !memcmp(r + 12, request + 12, q.question_end - 12);
}
}}  // namespace esphome::DNShole
