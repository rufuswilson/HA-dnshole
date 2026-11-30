#pragma once
#include <stdint.h>

namespace esphome { namespace DNShole {
// Both halves must start and end at erase-sector boundaries. An odd trailing
// sector is intentionally unused, so no erase can touch the other slot.
constexpr uint32_t split_slot_capacity(uint32_t size, uint32_t address) {
  return address % 4096 == 0 && ((size / 2) & ~uint32_t(4095)) >= 4096
      ? (size / 2) & ~uint32_t(4095) : 0;
}
// Existing formats use two fixed half-partition offsets. A list larger than a
// half uses the complete partition and cannot retain an independent rollback.
constexpr bool independent_update(uint32_t half, uint32_t old_base, uint32_t old_size,
                                  uint32_t new_erase_size, bool old_flash_valid) {
  return old_flash_valid && half && old_size <= half && new_erase_size <= half &&
         (old_base == 0 || old_base == half);
}
inline bool reserved_flash_space(uint32_t capacity, uint32_t half, uint32_t first, uint32_t second,
                                 uint32_t maximum, uint32_t &reserved, uint32_t &copies) {
  reserved = copies = 0;
  if (!capacity || first > maximum || second > maximum ||
      first > UINT32_MAX - 4095u || second > UINT32_MAX - 4095u) return false;
  // Copies occupy whole erase sectors. The second starts at the half-slot
  // boundary, so a large first copy must not overlap it.
  const uint32_t first_reserved = (first + 4095u) & ~uint32_t(4095);
  const uint32_t second_reserved = (second + 4095u) & ~uint32_t(4095);
  if (first_reserved > capacity || second_reserved > half ||
      (second && first_reserved > half) || second_reserved > capacity - first_reserved)
    return false;
  reserved = first_reserved + second_reserved;
  copies = (first != 0) + (second != 0);
  return true;
}
template<typename Record>
void invalidate_before_update(Record (&records)[2], uint32_t &active,
                              unsigned destination, unsigned previous, bool independent) {
  if (independent) {
    records[destination] = Record{};
    active = previous;
  } else {
    records[0] = Record{};
    records[1] = Record{};
    active = destination;
  }
}
}}
