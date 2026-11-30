#include "../components/dnshole/dns_cache.h"
#include "../components/dnshole/psram_recovery.h"
#include <cassert>
#include <cstring>
#include <cstdlib>
#include <vector>
using namespace esphome::DNShole;

struct Allocation {
  size_t limit;
  void *memory{nullptr};
  std::vector<size_t> attempts;
  ~Allocation() { free(memory); }
};
static void *allocate(size_t size, void *context) {
  auto &state = *static_cast<Allocation *>(context);
  state.attempts.push_back(size);
  return size <= state.limit ? (state.memory = malloc(size)) : nullptr;
}

int main() {
  assert(psram_recovery_worth_trying(100, 60, 120, 10));  // Fragmented free space.
  assert(psram_recovery_worth_trying(100, 60, 70, 30));   // Cache release may make room.
  assert(!psram_recovery_worth_trying(100, 100, 120, 10));
  assert(!psram_recovery_worth_trying(100, 60, 69, 30));
  assert(!psram_recovery_worth_trying(100, 60, 120, 0));
  const size_t entry = DnsCache::bytes_per_entry();
  // The budget reserves 2.8 times the list size, rounding upward in bytes.
  assert(DnsCache::target_for_space(2800 + 30 * entry, 1000) == 30);
  assert(DnsCache::target_for_space(2800, 1000) == 0);
  assert(DnsCache::target_for_space(2 + 16 * entry, 1) == 15);
  assert(DnsCache::target_for_space(3 + 16 * entry, 1) == 16);
  assert(DnsCache::target_for_space(2000 * entry, 0) == 1024);
  Allocation fallback{entry * 16}; DnsCache small;
  assert(small.initialize(allocate, &fallback, 64) && small.capacity() == 16);
  assert((fallback.attempts == std::vector<size_t>{64 * entry, 32 * entry, 16 * entry}));
  Allocation failed{0}; DnsCache disabled;
  assert(!disabled.initialize(allocate, &failed, 20) && disabled.capacity() == 0);
  assert(disabled.detach() == nullptr && disabled.capacity() == 0);
  assert((failed.attempts == std::vector<size_t>{20 * entry, 16 * entry}));
  Allocation below_min{entry * 15}; DnsCache too_small;
  assert(!too_small.initialize(allocate, &below_min, 15) && below_min.attempts.empty());
  Allocation large{entry * DnsCache::TARGET_ENTRIES}; DnsCache full;
  assert(full.initialize(allocate, &large) && full.capacity() == 1024);

  const uint8_t raw[] = {0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
  std::vector<uint8_t> q(raw, raw + sizeof(raw));
  DnsQuery parsed; char domain[254];
  assert(parse_query(q.data(), q.size(), domain, sizeof(domain), parsed));
  std::vector<uint8_t> answer = q;
  answer[2] = 0x81; answer[3] = 0x80; answer[7] = 2;
  const uint8_t cname[] = {0xc0,12,0,5,0,1,0,0,0,20,0,2,0xc0,12};
  const uint8_t a[] = {0xc0,12,0,1,0,1,0,0,0,10,0,4,192,0,2,1};
  answer.insert(answer.end(), cname, cname + sizeof(cname));
  answer.insert(answer.end(), a, a + sizeof(a));
  Allocation storage{DnsCache::bytes_per_entry() * 16}; DnsCache cache;
  assert(cache.initialize(allocate, &storage, 16));
  uint8_t out[MAX_DNS_PACKET]; size_t len = 0;
  cache.insert(q.data(), q.size(), parsed, answer.data(), answer.size(), 100);
  q[0] = 0xab; q[1] = 0xcd;
  assert(cache.lookup(q.data(), q.size(), parsed, 103, out, len));
  assert(len == answer.size() && out[0] == 0xab && out[1] == 0xcd);
  assert(out[parsed.question_end + 9] == 17 && out[parsed.question_end + sizeof(cname) + 9] == 7);
  assert(!cache.lookup(q.data(), q.size(), parsed, 110, out, len));
  q[2] ^= 1; assert(!cache.lookup(q.data(), q.size(), parsed, 103, out, len)); q[2] ^= 1;
  answer[0] = q[0]; answer[1] = q[1];
  Allocation rejected_storage{DnsCache::bytes_per_entry() * 16}; DnsCache rejected;
  assert(rejected.initialize(allocate, &rejected_storage, 16));
  answer[2] |= 2; rejected.insert(q.data(), q.size(), parsed, answer.data(), answer.size(), 100);
  assert(!rejected.lookup(q.data(), q.size(), parsed, 100, out, len)); answer[2] &= ~2;
  answer[parsed.question_end + sizeof(cname) + 9] = 0;
  rejected.insert(q.data(), q.size(), parsed, answer.data(), answer.size(), 100);
  assert(!rejected.lookup(q.data(), q.size(), parsed, 100, out, len));
  answer[parsed.question_end + sizeof(cname) + 9] = 10;
  rejected.insert(q.data(), q.size(), parsed, answer.data(), answer.size() - 1, 100);
  assert(!rejected.lookup(q.data(), q.size(), parsed, 100, out, len));
  // A 16-entry fallback holds distinct questions and evicts the oldest.
  for (uint8_t letter = 'a'; letter <= 'q'; ++letter) {
    q[13] = letter; answer[13] = letter;
    small.insert(q.data(), q.size(), parsed, answer.data(), answer.size(), 100);
  }
  q[13] = 'a'; assert(!small.lookup(q.data(), q.size(), parsed, 101, out, len));
  q[13] = 'b'; assert(small.lookup(q.data(), q.size(), parsed, 101, out, len));
  q[13] = 'q'; assert(small.lookup(q.data(), q.size(), parsed, 101, out, len));
  q[13] = 'e'; answer[13] = 'e';
  // EDNS without options can be cached; option-bearing requests cannot.
  q[11] = 1; const uint8_t opt[] = {0,0,41,4,208,0,0,0,0,0,0};
  q.insert(q.end(), opt, opt + sizeof(opt));
  assert(parse_query(q.data(), q.size(), domain, sizeof(domain), parsed));
  answer.resize(sizeof(raw)); answer[0] = q[0]; answer[1] = q[1]; answer[7] = 1; answer[11] = 0;
  answer.insert(answer.end(), a, a + sizeof(a));
  cache.insert(q.data(), q.size(), parsed, answer.data(), answer.size(), 200);
  assert(cache.lookup(q.data(), q.size(), parsed, 201, out, len));
  q[q.size() - 1] = 4; q.insert(q.end(), {0,1,0,0});
  assert(parse_query(q.data(), q.size(), domain, sizeof(domain), parsed));
  assert(!cache.lookup(q.data(), q.size(), parsed, 201, out, len));
  void *memory = cache.detach();
  assert(memory == storage.memory && cache.capacity() == 0);
  assert(cache.detach() == nullptr);
  assert(!cache.lookup(q.data(), q.size(), parsed, 201, out, len));
  free(memory); storage.memory = nullptr;
  assert(cache.initialize(allocate, &storage, 16) && cache.capacity() == 16);
  assert(!cache.lookup(q.data(), q.size(), parsed, 201, out, len));
}
