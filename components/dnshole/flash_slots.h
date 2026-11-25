#pragma once
#include <stdint.h>

namespace esphome { namespace DNShole {
// Both halves must start and end at erase-sector boundaries. An odd trailing
// sector is intentionally unused, so no erase can touch the other slot.
constexpr uint32_t split_slot_capacity(uint32_t size, uint32_t address) {
  return address % 4096 == 0 && ((size / 2) & ~uint32_t(4095)) >= 4096
      ? (size / 2) & ~uint32_t(4095) : 0;
}
}}
