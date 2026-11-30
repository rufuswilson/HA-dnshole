#pragma once
#include "core.h"
#include <string.h>
#include <new>

namespace esphome { namespace DNShole {
// Callers serialize access. Entries contain complete wire packets, never pointers.
class DnsCache {
 public:
  static constexpr size_t TARGET_ENTRIES = 1024;
  static constexpr size_t MIN_ENTRIES = 16;
  // available is free PSRAM measured before allocating the active list.
  static size_t target_for_space(size_t available, uint32_t list_size) {
    const uint64_t reserved = (uint64_t(list_size) * 14 + 4) / 5;
    if (reserved >= available) return 0;
    uint64_t count = (available - reserved) / sizeof(Entry);
    return count > TARGET_ENTRIES ? TARGET_ENTRIES : static_cast<size_t>(count);
  }
  using Allocator = void *(*)(size_t, void *);
  // The caller owns the allocation and releases it after detach().
  bool initialize(Allocator allocate, void *context, size_t target = TARGET_ENTRIES) {
    if (entries_ || !allocate || target < MIN_ENTRIES) return false;
    if (target > TARGET_ENTRIES) target = TARGET_ENTRIES;
    for (size_t count = target;;) {
      void *memory = allocate(count * sizeof(Entry), context);
      if (memory) {
        entries_ = static_cast<Entry *>(memory);
        for (size_t i = 0; i < count; ++i) new (&entries_[i]) Entry;
        capacity_ = count;
        return true;
      }
      if (count == MIN_ENTRIES) break;
      count = count / 2 < MIN_ENTRIES ? MIN_ENTRIES : count / 2;
    }
    return false;
  }
  size_t capacity() const { return capacity_; }
  // Callers must exclude lookups and inserts before detaching the allocation.
  void *detach() {
    void *memory = entries_;
    entries_ = nullptr; capacity_ = 0; next_ = 0;
    return memory;
  }
  static size_t bytes_per_entry() { return sizeof(Entry); }
  bool lookup(const uint8_t *query, size_t query_len, const DnsQuery &parsed,
              uint64_t now, uint8_t *out, size_t &out_len) {
    if (!eligible_query(query, query_len, parsed)) return false;
    for (size_t i = 0; i < capacity_; ++i) {
      const Entry &entry = entries_[i];
      if (!entry.valid || now < entry.stored || now - entry.stored >= entry.lifetime ||
          entry.query_len != query_len || memcmp(entry.query + 2, query + 2, query_len - 2)) continue;
      memcpy(out, entry.response, entry.response_len);
      out[0] = query[0]; out[1] = query[1];
      uint32_t age = static_cast<uint32_t>(now - entry.stored);
      size_t pos = parsed.question_end;
      unsigned records = read16(out + 6) + read16(out + 8) + read16(out + 10);
      for (unsigned record = 0; record < records; ++record) {
        skip_name(out, entry.response_len, pos);
        uint16_t type = read16(out + pos);
        if (type != 41) write32(out + pos + 4, read32(out + pos + 4) - age);
        pos += 10 + read16(out + pos + 8);
      }
      out_len = entry.response_len;
      return true;
    }
    return false;
  }
  void insert(const uint8_t *query, size_t query_len, const DnsQuery &parsed,
              const uint8_t *response, size_t response_len, uint64_t now) {
    if (!capacity_ || !eligible_query(query, query_len, parsed) || response_len > MAX_DNS_PACKET ||
        !matches_response(response, response_len, query, parsed) || (response[2] & 2) ||
        (response[3] & 15) || !read16(response + 6)) return;
    size_t pos = parsed.question_end;
    unsigned records = read16(response + 6) + read16(response + 8) + read16(response + 10);
    uint32_t lifetime = UINT32_MAX;
    for (unsigned i = 0; i < records; ++i) {
      if (!skip_name(response, response_len, pos) || response_len - pos < 10) return;
      uint16_t type = read16(response + pos), klass = read16(response + pos + 2);
      uint32_t ttl = read32(response + pos + 4);
      size_t rdlen = read16(response + pos + 8);
      pos += 10;
      if (rdlen > response_len - pos) return;
      if (type == 41) {
        // An OPT TTL is metadata, not a lifetime. Avoid option-specific responses.
        if (ttl & 0xffff0000U || rdlen) return;
      } else {
        if (klass != 1 || (type != 1 && type != 28 && type != 5) || !ttl || (ttl & 0x80000000U) ||
            (type == 1 && rdlen != 4) || (type == 28 && rdlen != 16)) return;
        if (ttl < lifetime) lifetime = ttl;
      }
      pos += rdlen;
    }
    if (pos != response_len || lifetime == UINT32_MAX) return;
    Entry &entry = entries_[next_];
    next_ = (next_ + 1) % capacity_;
    entry.valid = true; entry.stored = now; entry.lifetime = lifetime;
    entry.query_len = query_len; entry.response_len = response_len;
    memcpy(entry.query, query, query_len); memcpy(entry.response, response, response_len);
  }
 private:
  struct Entry {
    uint8_t query[MAX_DNS_PACKET]; uint8_t response[MAX_DNS_PACKET];
    size_t query_len{0}, response_len{0}; uint64_t stored{0}; uint32_t lifetime{0}; bool valid{false};
  };
  Entry *entries_{nullptr}; size_t capacity_{0}, next_{0};
  static uint16_t read16(const uint8_t *p) { return uint16_t(p[0]) << 8 | p[1]; }
  static uint32_t read32(const uint8_t *p) { return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3]; }
  static void write32(uint8_t *p, uint32_t n) { p[0] = uint8_t(n >> 24); p[1] = uint8_t(n >> 16); p[2] = uint8_t(n >> 8); p[3] = uint8_t(n); }
  static bool eligible_query(const uint8_t *q, size_t n, const DnsQuery &p) {
    if (n < p.question_end || p.question_end < 16 || n > MAX_DNS_PACKET ||
        read16(q + p.question_end - 2) != 1 ||
        (read16(q + p.question_end - 4) != 1 && read16(q + p.question_end - 4) != 28)) return false;
    return !p.opt_offset || (n == p.opt_offset + 11 && q[p.opt_offset + 9] == 0 && q[p.opt_offset + 10] == 0);
  }
  static bool skip_name(const uint8_t *p, size_t n, size_t &pos) {
    size_t wire = 0;
    while (pos < n && wire++ < 255) {
      uint8_t len = p[pos++];
      if (!len) return true;
      if ((len & 0xc0) == 0xc0) { if (pos >= n) return false; ++pos; return true; }
      if (len > 63 || len > n - pos) return false;
      pos += len; wire += len;
    }
    return false;
  }
};
}}  // namespace esphome::DNShole
