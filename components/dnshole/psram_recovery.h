#pragma once
#include <stddef.h>

namespace esphome { namespace DNShole {
// The cache is worth releasing only if the desired allocation cannot currently
// fit and reclaiming its bytes could make enough total space available.
inline bool psram_recovery_worth_trying(size_t size, size_t largest, size_t free, size_t cache_bytes) {
  return size && largest < size && cache_bytes && (free >= size || cache_bytes >= size - free);
}
}}
