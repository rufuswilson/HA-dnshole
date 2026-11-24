#include "../components/esp_hole/core.h"
#include <cassert>
#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>
using namespace esphome::esp_hole;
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
  assert(argc == 2);
  std::ifstream input(argv[1], std::ios::binary);
  Memory m; m.bytes.assign(std::istreambuf_iterator<char>(input), {});
  assert(!m.bytes.empty());
  Store s(m); assert(s.validate()); assert(s.count() == 142);
  assert(s.match("EXAMPLE.COM") == Match::YES);
  assert(s.match("child.example.com") == Match::YES);
  assert(s.match("host139.test.com") == Match::YES);
  assert(s.match("host999.test.com") == Match::NO);
  assert(s.match("notexample.com") == Match::NO);
  assert(s.match("bad..example.com") == Match::NO);
  const uint8_t q[] = {0,1,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
  char name[254]; assert(question(q, sizeof(q), name, sizeof(name)) == sizeof(q));
  assert(!strcmp(name, "example.com"));
  assert(!question(q, sizeof(q)-1, name, sizeof(name)));
  std::vector<uint8_t> badq(q, q + sizeof(q)); badq[12] = 0xc0;
  assert(!question(badq.data(), badq.size(), name, sizeof(name)));
  m.bytes[0] = 'X'; assert(!s.validate()); assert(s.match("example.com") == Match::ERROR);
  m.bytes[0] = 'E'; m.bytes.pop_back(); assert(!s.validate());
}
