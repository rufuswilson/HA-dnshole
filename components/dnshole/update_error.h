#pragma once
#include <stdint.h>

namespace esphome { namespace DNShole {
enum class UpdateError : uint8_t {
  NONE, PREREQUISITES, MANIFEST_FETCH, MANIFEST_READ, MANIFEST_INVALID,
  LIST_TOO_LARGE, METADATA, ACTIVE_LIST_READ,
  SLOT_COPY, LIST_FETCH, LIST_TRANSFER, LIST_HASH, LIST_DIGEST, LIST_FORMAT,
  PUBLISHER_KEY_INVALID, MANIFEST_SIGNATURE, MANIFEST_REPLAY,
  REPLAY_STATE_READ, REPLAY_STATE_WRITE, MANIFEST_CRYPTO
};

inline const char *update_error_name(UpdateError error) {
  switch (error) {
    case UpdateError::PREREQUISITES: return "prerequisites";
    case UpdateError::MANIFEST_FETCH: return "manifest_fetch";
    case UpdateError::MANIFEST_READ: return "manifest_read";
    case UpdateError::MANIFEST_INVALID: return "manifest_invalid";
    case UpdateError::PUBLISHER_KEY_INVALID: return "publisher_key_invalid";
    case UpdateError::MANIFEST_SIGNATURE: return "manifest_signature";
    case UpdateError::MANIFEST_REPLAY: return "manifest_replay";
    case UpdateError::REPLAY_STATE_READ: return "replay_state_read";
    case UpdateError::REPLAY_STATE_WRITE: return "replay_state_write";
    case UpdateError::MANIFEST_CRYPTO: return "manifest_crypto";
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
