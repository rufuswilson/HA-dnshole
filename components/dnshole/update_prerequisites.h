#pragma once
#include <stdint.h>

namespace esphome { namespace DNShole {
enum UpdatePrerequisite : uint32_t {
  UPDATE_INITIALIZING = 1u << 0,
  UPDATE_URL_MISSING = 1u << 1,
  UPDATE_PARTITION_MISSING = 1u << 2,
  UPDATE_PARTITION_AMBIGUOUS = 1u << 3,
  UPDATE_SLOT_LAYOUT_INVALID = 1u << 4,
  UPDATE_PARTITION_ENCRYPTED = 1u << 5,
  UPDATE_TASK_UNAVAILABLE = 1u << 6,
};
inline uint32_t update_prerequisites(unsigned matching, bool valid_layout, bool encrypted, bool has_url, bool task_started) {
  uint32_t reasons = has_url ? 0u : static_cast<uint32_t>(UPDATE_URL_MISSING);
  if (!matching) reasons |= UPDATE_PARTITION_MISSING;
  else if (matching > 1) reasons |= UPDATE_PARTITION_AMBIGUOUS;
  else {
    if (!valid_layout) reasons |= UPDATE_SLOT_LAYOUT_INVALID;
    if (encrypted) reasons |= UPDATE_PARTITION_ENCRYPTED;
  }
  if (has_url && !task_started) reasons |= UPDATE_TASK_UNAVAILABLE;
  return reasons;
}
}}  // namespace esphome::DNShole
