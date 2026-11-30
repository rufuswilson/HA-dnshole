#include "../components/dnshole/core.h"
#include "../components/dnshole/flash_slots.h"
#include "../components/dnshole/update_prerequisites.h"
#include <cassert>
#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>
using namespace esphome::DNShole;
class Memory : public Reader {
 public:
  std::vector<uint8_t> bytes;
  uint32_t capacity() const override { return static_cast<uint32_t>(bytes.size()); }
  bool read(uint32_t offset, void *out, size_t length) override {
    if (offset > bytes.size() || length > bytes.size() - offset) return false;
    memcpy(out, bytes.data() + offset, length); return true;
  }
};
int main(int argc, char **argv) {
  static_assert(split_slot_capacity(8192, 4096) == 4096, "minimum split");
  static_assert(split_slot_capacity(12288, 4096) == 4096, "odd sector is unused");
  static_assert(split_slot_capacity(8191, 4096) == 0, "two whole sectors required");
  static_assert(split_slot_capacity(8192, 1) == 0, "partition must be aligned");
  static_assert(split_slot_capacity(16 * 1024 * 1024, 0) == 8 * 1024 * 1024, "large partition");
  static_assert(independent_update(4096, 0, 4096, 4096, true), "slot zero has independent destination");
  static_assert(independent_update(4096, 4096, 4096, 4096, true), "slot one has independent destination");
  static_assert(!independent_update(4096, 0, 4097, 4096, true), "large old list overlaps destination");
  static_assert(!independent_update(4096, 0, 4096, 8192, true), "large new list needs in-place update");
  static_assert(!independent_update(4096, 0, 4096, 4096, false), "RAM-only list has no flash rollback");
  static_assert(!independent_update(0, 0, 4096, 4096, true), "one sector cannot hold two slots");
  uint32_t reserved = 0, copies = 0;
  assert(reserved_flash_space(16384, 8192, 4097, 1, MAX_BLOB, reserved, copies) && reserved == 12288 && copies == 2);
  assert(reserved_flash_space(16384, 8192, 9000, 0, MAX_BLOB, reserved, copies) && reserved == 12288 && copies == 1);
  assert(reserved_flash_space(16384, 8192, 0, 0, MAX_BLOB, reserved, copies) && reserved == 0 && copies == 0);
  assert(!reserved_flash_space(16384, 8192, 9000, 1, MAX_BLOB, reserved, copies));
  assert(!reserved_flash_space(16384, 8192, 1, 8193, MAX_BLOB, reserved, copies));
  assert(reserved_flash_space(16384, 8192, 0, 1, MAX_BLOB, reserved, copies) && reserved == 4096 && copies == 1);
  assert(!reserved_flash_space(4096, 8192, 0, 4097, MAX_BLOB, reserved, copies));
  assert(!reserved_flash_space(16384, 8192, UINT32_MAX, 0, UINT32_MAX, reserved, copies));
  struct RecoveryRecord { unsigned size; };
  RecoveryRecord records[2]{{100}, {200}};
  uint32_t selected = 1;
  invalidate_before_update(records, selected, 1, 0, true);
  assert(selected == 0 && records[0].size == 100 && records[1].size == 0);
  records[1].size = 200;
  invalidate_before_update(records, selected, 0, 1, false);
  assert(selected == 0 && records[0].size == 0 && records[1].size == 0);
  assert(update_prerequisites(1, true, false, true, true) == 0);
  assert(update_prerequisites(0, false, false, true, true) == UPDATE_PARTITION_MISSING);
  assert(update_prerequisites(2, false, false, true, true) == UPDATE_PARTITION_AMBIGUOUS);
  assert(update_prerequisites(1, false, true, true, true) == (UPDATE_SLOT_LAYOUT_INVALID | UPDATE_PARTITION_ENCRYPTED));
  assert(update_prerequisites(1, true, false, false, false) == UPDATE_URL_MISSING);
  assert(update_prerequisites(1, true, false, true, false) == UPDATE_TASK_UNAVAILABLE);
  assert(argc == 2);
  std::ifstream input(argv[1], std::ios::binary);
  Memory m; m.bytes.assign(std::istreambuf_iterator<char>(input), {});
  assert(!m.bytes.empty());
  Store s(m); assert(s.validate()); assert(s.count() == 143 && s.format() == 3);
  assert(s.match("EXAMPLE.COM") == Match::YES);
  assert(s.match("child.example.com") == Match::YES);
  assert(s.match("safe.example.com") == Match::NO);
  assert(s.match("BLOCKED.SAFE.EXAMPLE.COM") == Match::NO);
  assert(s.match("other.example.com") == Match::YES);
  assert(s.match("notsafe.example.com") == Match::YES);
  assert(s.match("host139.test.com") == Match::YES);
  assert(s.match("host999.test.com") == Match::NO);
  assert(s.match("notexample.com") == Match::NO);
  assert(s.match("bad..example.com") == Match::NO);
  const uint8_t q[] = {0,1,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
  char name[254]; DnsQuery parsed;
  assert(parse_query(q, sizeof(q), name, sizeof(name), parsed));
  assert(parsed.question_end == sizeof(q) && parsed.udp_size == 512 && !parsed.opt_offset);
  assert(!strcmp(name, "example.com"));
  assert(!parse_query(q, sizeof(q)-1, name, sizeof(name), parsed));
  std::vector<uint8_t> badq(q, q + sizeof(q)); badq[12] = 0xc0;
  assert(!parse_query(badq.data(), badq.size(), name, sizeof(name), parsed));

  // Typical dig-style EDNS query with DO and an unknown option, e.g. a cookie.
  std::vector<uint8_t> edns(q, q + sizeof(q)); edns[11] = 1;
  const uint8_t opt[] = {0,0,41,0x10,0,0,0,0x80,0,0,8,0,10,0,4,1,2,3,4};
  edns.insert(edns.end(), opt, opt + sizeof(opt));
  assert(parse_query(edns.data(), edns.size(), name, sizeof(name), parsed));
  assert(parsed.question_end == sizeof(q) && parsed.opt_offset == sizeof(q));
  assert(parsed.udp_size == 1232 && parsed.version == 0);
  std::vector<uint8_t> response(q, q + sizeof(q)); response[2] = 0x81; response[3] = 0x80;
  response.insert(response.end(), 600, 0);
  assert(matches_response(response.data(), response.size(), edns.data(), parsed));
  response[13] ^= 1; assert(!matches_response(response.data(), response.size(), edns.data(), parsed));
  response[13] ^= 1; response.resize(1233);
  assert(!matches_response(response.data(), response.size(), edns.data(), parsed));
  auto local = edns;
  size_t size = local_response(local.data(), parsed, 3);
  assert(size == sizeof(q) + 11 && local[3] == 3 && local[11] == 1);
  assert(local[sizeof(q)+7] == 0x80 && local[sizeof(q)+9] == 0 && local[sizeof(q)+10] == 0);
  local = edns; size = local_response(local.data(), parsed, 0, true);
  assert(size == sizeof(q) + 11 && local[sizeof(q)+5] == 1 && local[sizeof(q)+6] == 0);
  badq = edns; badq.back() = 0; badq[sizeof(q)+14] = 5; // option length exceeds its record
  assert(!parse_query(badq.data(), badq.size(), name, sizeof(name), parsed));
  badq = edns; badq[11] = 2;
  assert(!parse_query(badq.data(), badq.size(), name, sizeof(name), parsed));
  badq = edns; badq.pop_back();
  assert(!parse_query(badq.data(), badq.size(), name, sizeof(name), parsed));
  badq = edns; badq[sizeof(q)+3] = 0; badq[sizeof(q)+4] = 1;
  assert(parse_query(badq.data(), badq.size(), name, sizeof(name), parsed) && parsed.udp_size == 512);
  badq = edns; badq[sizeof(q)+6] = 1;
  assert(parse_query(badq.data(), badq.size(), name, sizeof(name), parsed) && parsed.version == 1);
  assert(parse_query(q, sizeof(q), name, sizeof(name), parsed));
  local.assign(q, q + sizeof(q)); assert(local_response(local.data(), parsed, 2) == sizeof(q));
  assert(local[3] == 2 && local[11] == 0);
  // Known FNV-1a 64-bit vector for example.com, truncated to low 40 bits.
  for (unsigned width : {5u, 8u}) {
    Memory hashes; hashes.bytes = {'D','H', width == 5 ? uint8_t('4') : uint8_t('6'), width == 5 ? uint8_t('0') : uint8_t('4'), 1,0,0,0, 0,0,0,0};
    const uint8_t vector[] = {0xc6, 0x14, 0x27, 0x4e, 0x63, 0x46, 0x68, 0x57};
    hashes.bytes.insert(hashes.bytes.end(), vector, vector + width);
    Store hs(hashes); assert(hs.validate()); assert(hs.format() == (width == 5 ? 4u : 5u));
    assert(hs.match("EXAMPLE.COM") == Match::YES);
    assert(hs.match("child.example.com") == Match::YES);
    assert(hs.match("bad..example.com") == Match::NO);
    assert(hs.match("other.com") == Match::NO);
    hashes.bytes.pop_back(); assert(!hs.validate());
  }
  Memory empty;
  empty.bytes = {'D', 'H', 'P', '3', 16, 0, 0, 0, 16, 0, 0, 0,
                 'D', 'H', 'P', '2', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                 'D', 'H', 'P', '2', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
  Store empty_store(empty);
  assert(empty_store.validate());
  assert(empty_store.count() == 0 && empty_store.size() == 44);
  assert(empty_store.match("example.com") == Match::NO);
  empty.bytes.erase(empty.bytes.begin(), empty.bytes.begin() + 12);
  assert(!empty_store.validate());
  m.bytes[0] = 'X'; assert(!s.validate()); assert(s.match("example.com") == Match::ERROR);
  m.bytes[0] = 'D'; m.bytes.pop_back(); assert(!s.validate());
}
