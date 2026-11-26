#pragma once
#include <stdint.h>

namespace esphome { namespace DNShole {
enum class UpdateError : uint8_t {
  NONE, PREREQUISITES, MANIFEST_FETCH, MANIFEST_READ, MANIFEST_INVALID,
  MANIFEST_AUTHENTICATION, LIST_TOO_LARGE, METADATA, ACTIVE_LIST_READ,
  SLOT_COPY, LIST_FETCH, LIST_TRANSFER, LIST_HASH, LIST_DIGEST, LIST_FORMAT
};

inline const char *update_error_name(UpdateError error) {
  switch (error) {
    case UpdateError::PREREQUISITES: return "prerequisites";
    case UpdateError::MANIFEST_FETCH: return "manifest_fetch";
    case UpdateError::MANIFEST_READ: return "manifest_read";
    case UpdateError::MANIFEST_INVALID: return "manifest_invalid";
    case UpdateError::MANIFEST_AUTHENTICATION: return "manifest_authentication";
    case UpdateError::LIST_TOO_LARGE: return "list_too_large";
    case UpdateError::METADATA: return "metadata";
    case UpdateError::ACTIVE_LIST_READ: return "active_list_read";
    case UpdateError::SLOT_COPY: return "slot_copy";
    case UpdateError::LIST_FETCH: return "list_fetch";
    case UpdateError::LIST_TRANSFER: return "list_transfer";
    case UpdateError::LIST_HASH: return "list_hash";
    case UpdateError::LIST_DIGEST: return "list_digest";
    case UpdateError::LIST_FORMAT: return "list_format";
    default: return nullptr;
  }
}
}}  // namespace esphome::DNShole
