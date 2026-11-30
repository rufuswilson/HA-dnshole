#include "dnshole.h"
#include "flash_slots.h"
#include "esphome/core/log.h"
#include "esp_http_client.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "nvs.h"
#include "cJSON.h"
#include "mbedtls/sha256.h"
#ifdef USE_DNSHOLE_SIGNATURE_VERIFICATION
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#endif
#include <cmath>
#include <cstring>

namespace esphome { namespace DNShole {
namespace {
static const char *const TAG = "DNShole.update";
constexpr uint32_t META_MAGIC = 0x324c4845;
constexpr int64_t DEADLINE_US = 300LL * 1000000;
struct Record { uint32_t size; uint32_t count; uint8_t digest[32]; };
struct Metadata { uint32_t magic; uint32_t active; Record slot[2]; };
struct TimeRecord { uint8_t digest[32]; uint64_t installed; };
struct Times { uint32_t magic; TimeRecord slot[2]; };
constexpr uint32_t TIMES_MAGIC = 0x31544844;

bool hash_partition(const esp_partition_t *p, uint32_t base, uint32_t capacity, uint32_t size, uint8_t *digest) {
  if (!p || base > p->size || capacity > p->size - base || !size || size > capacity || size > MAX_BLOB) return false;
  mbedtls_sha256_context ctx; mbedtls_sha256_init(&ctx);
  bool ok = mbedtls_sha256_starts(&ctx, 0) == 0;
  uint8_t buffer[1024];
  for (uint32_t pos = 0; ok && pos < size;) {
    size_t n = size - pos; if (n > sizeof(buffer)) n = sizeof(buffer);
    ok = esp_partition_read(p, base + pos, buffer, n) == ESP_OK && mbedtls_sha256_update(&ctx, buffer, n) == 0;
    pos += n; vTaskDelay(1);
  }
  ok = ok && mbedtls_sha256_finish(&ctx, digest) == 0;
  mbedtls_sha256_free(&ctx); return ok;
}
enum class MetadataState { MISSING, VALID, ERROR };
MetadataState read_metadata(Metadata &meta) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open("dnshole_lists", NVS_READONLY, &nvs);
  if (err == ESP_ERR_NVS_NOT_FOUND) return MetadataState::MISSING;
  if (err != ESP_OK) return MetadataState::ERROR;
  size_t len = sizeof(meta);
  err = nvs_get_blob(nvs, "slots", &meta, &len);
  nvs_close(nvs);
  if (err == ESP_ERR_NVS_NOT_FOUND) return MetadataState::MISSING;
  return err == ESP_OK && len == sizeof(meta) && meta.magic == META_MAGIC && meta.active < 2
      ? MetadataState::VALID : MetadataState::ERROR;
}
bool save_metadata(const Metadata &meta) {
  nvs_handle_t nvs;
  if (nvs_open("dnshole_lists", NVS_READWRITE, &nvs) != ESP_OK) return false;
  bool ok = nvs_set_blob(nvs, "slots", &meta, sizeof(meta)) == ESP_OK && nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs); return ok;
}
bool read_times(Times &times) {
  nvs_handle_t nvs;
  if (nvs_open("dnshole_lists", NVS_READONLY, &nvs) != ESP_OK) return false;
  size_t len = sizeof(times);
  esp_err_t err = nvs_get_blob(nvs, "times", &times, &len);
  nvs_close(nvs);
  return err == ESP_OK && len == sizeof(times) && times.magic == TIMES_MAGIC;
}
uint64_t find_time(const Times &times, const uint8_t *digest) {
  for (const auto &record : times.slot)
    if (record.installed && !memcmp(record.digest, digest, 32)) return record.installed;
  return 0;
}
bool save_times(const Times &times) {
  nvs_handle_t nvs;
  if (nvs_open("dnshole_lists", NVS_READWRITE, &nvs) != ESP_OK) return false;
  bool ok = nvs_set_blob(nvs, "times", &times, sizeof(times)) == ESP_OK && nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs);
  return ok;
}
bool parse_digest(const char *s, uint8_t *out) {
  if (!s || strlen(s) != 64) return false;
  for (int i = 0; i < 32; ++i) {
    auto hex = [](char c) -> int { return c >= '0' && c <= '9' ? c-'0' : c >= 'a' && c <= 'f' ? c-'a'+10 : -1; };
    int a = hex(s[2*i]), b = hex(s[2*i+1]); if (a < 0 || b < 0) return false;
    out[i] = static_cast<uint8_t>(a * 16 + b);
  }
  return true;
}
#ifdef USE_DNSHOLE_SIGNATURE_VERIFICATION
bool decode_hex(const char *s, uint8_t *out, size_t bytes) {
  if (!s || strlen(s) != bytes * 2) return false;
  for (size_t i = 0; i < bytes; ++i) {
    auto nibble = [](char c) -> int { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    int a = nibble(s[i * 2]), b = nibble(s[i * 2 + 1]);
    if (a < 0 || b < 0) return false;
    out[i] = static_cast<uint8_t>(a * 16 + b);
  }
  return true;
}
UpdateError verify_manifest(const char *key, const char *signature, const char *payload, uint64_t sequence) {
  uint8_t public_key[65], sig[72], hash[32];
  if (!decode_hex(key, public_key, sizeof(public_key))) return UpdateError::PUBLISHER_KEY_INVALID;
  if (!signature) return UpdateError::MANIFEST_INVALID;
  size_t sig_len = strlen(signature) / 2;
  if (sig_len < 8 || sig_len > sizeof(sig) || !decode_hex(signature, sig, sig_len)) return UpdateError::MANIFEST_INVALID;
  if (mbedtls_sha256(reinterpret_cast<const uint8_t *>(payload), strlen(payload), hash, 0) != 0)
    return UpdateError::MANIFEST_CRYPTO;
  mbedtls_ecdsa_context ctx; mbedtls_ecdsa_init(&ctx);
  if (mbedtls_ecp_group_load(&ctx.MBEDTLS_PRIVATE(grp), MBEDTLS_ECP_DP_SECP256R1) != 0) {
    mbedtls_ecdsa_free(&ctx); return UpdateError::MANIFEST_CRYPTO;
  }
  if (mbedtls_ecp_point_read_binary(&ctx.MBEDTLS_PRIVATE(grp), &ctx.MBEDTLS_PRIVATE(Q), public_key, sizeof(public_key)) != 0 ||
      mbedtls_ecp_check_pubkey(&ctx.MBEDTLS_PRIVATE(grp), &ctx.MBEDTLS_PRIVATE(Q)) != 0) {
    mbedtls_ecdsa_free(&ctx); return UpdateError::PUBLISHER_KEY_INVALID;
  }
  bool ok = mbedtls_ecdsa_read_signature(&ctx, hash, sizeof(hash), sig, sig_len) == 0;
  mbedtls_ecdsa_free(&ctx);
  if (!ok) { ESP_LOGW(TAG, "Manifest signature verification failed; check the publisher key and manifest"); return UpdateError::MANIFEST_SIGNATURE; }
  struct Replay { uint64_t sequence; uint8_t hash[32]; uint8_t key_hash[32]; } saved{};
  uint8_t key_hash[32];
  if (mbedtls_sha256(public_key, sizeof(public_key), key_hash, 0) != 0) return UpdateError::MANIFEST_CRYPTO;
  nvs_handle_t nvs;
  if (nvs_open("dnshole_lists", NVS_READWRITE, &nvs) != ESP_OK) {
    ESP_LOGW(TAG, "Could not open replay protection state in NVS"); return UpdateError::REPLAY_STATE_READ;
  }
  size_t size = sizeof(saved);
  esp_err_t err = nvs_get_blob(nvs, "replay", &saved, &size);
  if (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND) {
    ESP_LOGW(TAG, "Could not read replay protection state: %s", esp_err_to_name(err)); nvs_close(nvs); return UpdateError::REPLAY_STATE_READ;
  }
  if (err == ESP_OK && size != sizeof(saved)) {
    ESP_LOGW(TAG, "Invalid replay protection state in NVS"); nvs_close(nvs); return UpdateError::REPLAY_STATE_READ;
  }
  if (err == ESP_OK && memcmp(saved.key_hash, key_hash, sizeof(key_hash))) err = ESP_ERR_NVS_NOT_FOUND;
  if (err == ESP_OK && (sequence < saved.sequence ||
      (sequence == saved.sequence && memcmp(saved.hash, hash, sizeof(hash))))) {
    ESP_LOGW(TAG, "Manifest rejected by replay protection: sequence %llu, stored sequence %llu",
             static_cast<unsigned long long>(sequence), static_cast<unsigned long long>(saved.sequence));
    nvs_close(nvs); return UpdateError::MANIFEST_REPLAY;
  }
  if (err == ESP_ERR_NVS_NOT_FOUND || sequence > saved.sequence) {
    saved.sequence = sequence; memcpy(saved.hash, hash, sizeof(hash));
    memcpy(saved.key_hash, key_hash, sizeof(key_hash));
    ok = nvs_set_blob(nvs, "replay", &saved, sizeof(saved)) == ESP_OK && nvs_commit(nvs) == ESP_OK;
    if (!ok) ESP_LOGW(TAG, "Could not save replay protection state in NVS");
  }
  nvs_close(nvs); return ok ? UpdateError::NONE : UpdateError::REPLAY_STATE_WRITE;
}
#endif
bool number(cJSON *root, const char *key, uint32_t &out) {
  cJSON *item = cJSON_GetObjectItemCaseSensitive(root, key);
  if (!cJSON_IsNumber(item) || !std::isfinite(item->valuedouble) || item->valuedouble < 0 ||
      item->valuedouble > MAX_BLOB || std::floor(item->valuedouble) != item->valuedouble) return false;
  out = static_cast<uint32_t>(item->valuedouble); return true;
}
esp_http_client_handle_t open_http(const char *url, int64_t &length) {
  if (!url || strncmp(url, "http://", 7) || strlen(url) >= 256) {
    ESP_LOGW(TAG, "HTTP request rejected: URL must be HTTP and shorter than 256 bytes");
    return nullptr;
  }
  esp_http_client_config_t config{}; config.url = url; config.timeout_ms = 5000; config.disable_auto_redirect = true;
  auto client = esp_http_client_init(&config);
  if (!client) { ESP_LOGW(TAG, "HTTP client initialization failed"); return nullptr; }
  esp_err_t err = esp_http_client_open(client, 0);
  if (err != ESP_OK) {
    ESP_LOGW(TAG, "HTTP connection failed: %s", esp_err_to_name(err));
    esp_http_client_cleanup(client); return nullptr;
  }
  length = esp_http_client_fetch_headers(client);
  if (length < 0 || esp_http_client_get_status_code(client) != 200 || esp_http_client_is_chunked_response(client)) {
    ESP_LOGW(TAG, "HTTP response rejected: status=%d, length=%lld, chunked=%s",
             esp_http_client_get_status_code(client), static_cast<long long>(length),
             esp_http_client_is_chunked_response(client) ? "yes" : "no");
    esp_http_client_close(client); esp_http_client_cleanup(client); return nullptr;
  }
  return client;
}
void close_http(esp_http_client_handle_t c) { esp_http_client_close(c); esp_http_client_cleanup(c); }
}

bool DNShole::hash_slot(int slot, uint8_t *digest) {
  return slot >= 0 && slot < 2 && hash_partition(slots_[slot], slot_base_[slot], slot_size_[slot], stores_[slot].size(), digest);
}
bool flash_reservation(uint32_t capacity, uint32_t half, uint32_t manual_size, uint32_t &reserved, uint32_t &copies) {
  reserved = copies = 0;
  if (!capacity) return false;
  Metadata meta{};
  const MetadataState state = read_metadata(meta);
  if (state == MetadataState::ERROR) return false;
  uint32_t sizes[2] = {state == MetadataState::MISSING ? manual_size : meta.slot[0].size,
                       state == MetadataState::MISSING ? 0u : meta.slot[1].size};
  return reserved_flash_space(capacity, half, sizes[0], sizes[1], MAX_BLOB, reserved, copies);
}
uint64_t DNShole::installed_time_for(const uint8_t *digest) {
  Times times{};
  return read_times(times) ? find_time(times, digest) : 0;
}

bool DNShole::load_active() {
  Metadata meta{};
  MetadataState state = read_metadata(meta);
  if (state == MetadataState::ERROR) return false;
  if (state == MetadataState::MISSING) {
    // A manually provisioned first slot can be adopted without metadata.
    if (slots_[0] && stores_[0].validate()) { active_ = 0; return true; }
    return false;
  }
  for (unsigned i = 0; i < 2; ++i) {
    unsigned slot = i ? 1 - meta.active : meta.active;
    Record &r = meta.slot[slot];
    uint8_t digest[32];
    if (r.size && slots_[slot] && hash_partition(slots_[slot], slot_base_[slot], slot_size_[slot], r.size, digest) &&
        !memcmp(digest, r.digest, 32) && stores_[slot].validate() &&
        stores_[slot].size() == r.size && stores_[slot].count() == r.count) {
      active_ = slot; return true;
    }
  }
  return false;
}

void DNShole::update_task_entry(void *arg) { static_cast<DNShole *>(arg)->update_loop(); vTaskDelete(nullptr); }
void DNShole::update_loop() {
  unsigned failures = 0;
  for (;;) {
    update_progress_.store(255);  // Checking; no meaningful percentage yet.
    update_state_.store(1); report_requested_.store(true);
    UpdateError error = update_once();
    bool ok = error == UpdateError::NONE;
    update_state_.store(ok ? 0 : (2u | (static_cast<uint16_t>(error) << 8))); report_requested_.store(true);
    failures = ok ? 0 : (failures < 7 ? failures + 1 : 7);
    unsigned ceiling = ok ? 3960 : (60U << (failures - 1));
    if (!ok && ceiling > 3600) ceiling = 3600;
    unsigned floor = ok ? 3240 : ceiling / 2;
    unsigned seconds = floor + esp_random() % (ceiling - floor + 1);
    if (!ok) ESP_LOGW(TAG, "List update failed; retrying in %u seconds", seconds);
    while (seconds--) {
      if (update_requested_.exchange(false)) break;
      vTaskDelay(pdMS_TO_TICKS(1000));
    }
  }
}
UpdateError DNShole::update_once() {
  if (!slots_[0] || !slots_[1] || slots_[0]->encrypted || slots_[1]->encrypted) {
    ESP_LOGW(TAG, "Updates require an unencrypted list partition");
    return UpdateError::PREREQUISITES;
  }
  int64_t deadline = esp_timer_get_time() + DEADLINE_US, length;
  auto client = open_http(update_url_, length);
  if (!client) { ESP_LOGW(TAG, "Could not fetch list manifest"); return UpdateError::MANIFEST_FETCH; }
  char manifest[2049]; int used = 0;
  bool ok = length > 0 && length <= 2048;
  while (ok && used < length && esp_timer_get_time() < deadline) {
    int n = esp_http_client_read(client, manifest + used, static_cast<int>(length) - used);
    if (n <= 0) { ok = false; break; } used += n;
  }
  ok = ok && used == length && esp_http_client_is_complete_data_received(client);
  close_http(client);
  if (!ok) { ESP_LOGW(TAG, "Manifest read failed or invalid length (received %d of %lld bytes; maximum 2048)",
                       used, static_cast<long long>(length)); return UpdateError::MANIFEST_READ; }
  const int64_t manifest_received = esp_timer_get_time();
  manifest[used] = 0;
  cJSON *json = cJSON_ParseWithLength(manifest, used);
  if (!json) { ESP_LOGW(TAG, "Manifest is not valid JSON"); return UpdateError::MANIFEST_INVALID; }
  uint32_t format, size, count; uint8_t expected[32]; char url[256]{};
  cJSON *url_item = cJSON_GetObjectItemCaseSensitive(json, "url");
  cJSON *hash_item = cJSON_GetObjectItemCaseSensitive(json, "sha256");
  cJSON *time_item = cJSON_GetObjectItemCaseSensitive(json, "served_at");
  uint64_t served_at = 0;
  bool valid_time = cJSON_IsNumber(time_item) && std::isfinite(time_item->valuedouble) &&
      time_item->valuedouble >= 946684800 && time_item->valuedouble <= 253402300000.0 &&
      std::floor(time_item->valuedouble) == time_item->valuedouble;
  if (valid_time)
    served_at = static_cast<uint64_t>(time_item->valuedouble);
  ok = number(json, "format", format) && (format == 3 || format == 4 || format == 5) && number(json, "size", size) && size >= (format == 3 ? 44u : 12u) && size <= MAX_BLOB &&
       number(json, "count", count) && count <= MAX_COUNT && cJSON_IsString(url_item) &&
       url_item->valuestring && strlen(url_item->valuestring) < sizeof(url) && cJSON_IsString(hash_item) &&
       parse_digest(hash_item->valuestring, expected) && valid_time;
  cJSON *sequence_item = cJSON_GetObjectItemCaseSensitive(json, "sequence");
  cJSON *signature_item = cJSON_GetObjectItemCaseSensitive(json, "signature");
  ok = ok && cJSON_IsNumber(sequence_item) && std::isfinite(sequence_item->valuedouble) &&
      sequence_item->valuedouble >= 1 && sequence_item->valuedouble <= 9007199254740991.0 &&
      std::floor(sequence_item->valuedouble) == sequence_item->valuedouble && cJSON_IsString(signature_item) &&
      signature_item->valuestring;
  if (ok) {
    size_t len = strlen(signature_item->valuestring);
    ok = len >= 16 && len <= 144 && len % 2 == 0;
    for (size_t i = 0; ok && i < len; ++i) {
      char c = signature_item->valuestring[i];
      ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    }
  }
  UpdateError manifest_error = UpdateError::MANIFEST_INVALID;
  if (!ok) ESP_LOGW(TAG, "Manifest fields are missing or invalid");
#ifdef USE_DNSHOLE_SIGNATURE_VERIFICATION
  if (ok) {
    uint64_t sequence = static_cast<uint64_t>(sequence_item->valuedouble);
    char payload[512];
    int written = snprintf(payload, sizeof(payload), "DNShole-MANIFEST-1\n%llu\n%u\n%u\n%u\n%s\n%s\n",
        static_cast<unsigned long long>(sequence), static_cast<unsigned>(format), static_cast<unsigned>(size),
        static_cast<unsigned>(count), hash_item->valuestring, url_item->valuestring);
    if (written <= 0 || static_cast<size_t>(written) >= sizeof(payload)) {
      manifest_error = UpdateError::MANIFEST_INVALID;
    } else {
      manifest_error = verify_manifest(publisher_public_key_, signature_item->valuestring, payload, sequence);
    }
    ok = manifest_error == UpdateError::NONE;
    if (!ok) ESP_LOGW(TAG, "Manifest verification failed: %s", update_error_name(manifest_error));
  }
#endif
  if (ok) strcpy(url, url_item->valuestring);
  cJSON_Delete(json);
  if (!ok) return manifest_error;

  xSemaphoreTake(list_mutex_, portMAX_DELAY);
  const int previous = active_;
  const int target = previous == 1 ? 0 : 1;
  const bool currently_serving = serving_ && previous >= 0;
  const bool old_cached = currently_serving && readers_[previous].cached();
  const bool old_flash_valid = currently_serving && active_flash_valid_;
  const uint32_t old_base = previous >= 0 ? slot_base_[previous] : 0;
  const uint32_t old_size = previous >= 0 ? stores_[previous].size() : 0;
  uint8_t previous_digest[32]{};
  bool previous_digest_known = currently_serving && digest_known_;
  if (previous_digest_known) memcpy(previous_digest, active_digest_, sizeof(previous_digest));
  xSemaphoreGive(list_mutex_);
  const esp_partition_t *partition = slots_[0];
  const uint32_t full = partition->address % 4096 == 0 ? partition->size & ~uint32_t(4095) : 0;
  const uint32_t half = split_slot_capacity(partition->size, partition->address);
  const uint32_t erase_size = (size + 4095u) & ~4095u;
  if (!full || erase_size > full) {
    ESP_LOGW(TAG, "List too large for list partition: %u bytes required, %u available",
             static_cast<unsigned>(size), static_cast<unsigned>(full));
    return UpdateError::LIST_TOO_LARGE;
  }
  // Two non-overlapping half slots are possible only when the existing and
  // incoming lists both fit. A RAM-only old list cannot provide flash rollback.
  const bool dual = independent_update(half, old_base, old_size, erase_size, old_flash_valid);
  const uint32_t target_base = dual && old_base == 0 ? half : 0;
  const unsigned physical_target = target_base ? 1 : 0;
  const unsigned physical_previous = old_base ? 1 : 0;
  const uint32_t target_capacity = target_base ? half : full;
  Metadata meta{};
  MetadataState state = read_metadata(meta);
  if (state == MetadataState::ERROR) { ESP_LOGW(TAG, "Could not read list metadata from NVS"); return UpdateError::METADATA; }
  if (state == MetadataState::MISSING) { meta.magic = META_MAGIC; meta.active = physical_target; }
  if (old_flash_valid) {
    Record &old = meta.slot[physical_previous];
    old.size = old_size; old.count = stores_[previous].count();
    if (!hash_partition(partition, old_base, old_base ? half : full, old.size, old.digest)) {
      ESP_LOGW(TAG, "Could not hash the active list partition"); return UpdateError::ACTIVE_LIST_READ;
    }
    memcpy(previous_digest, old.digest, sizeof(previous_digest));
    previous_digest_known = true;
    if (currently_serving && stores_[previous].format() == format && old.size == size &&
        old.count == count && !memcmp(old.digest, expected, 32)) {
      if (!dual) return UpdateError::NONE;
      readers_[target].clear_cache();
      slots_[target] = partition; slot_base_[target] = target_base; slot_size_[target] = target_capacity;
      readers_[target].set(partition, target_base, target_capacity);
      const Record &saved = meta.slot[physical_target];
      uint8_t digest[32];
      if (saved.size && hash_partition(partition, target_base, target_capacity, saved.size, digest) &&
          !memcmp(digest, saved.digest, 32) && stores_[target].validate() &&
          stores_[target].size() == saved.size && stores_[target].count() == saved.count)
        return UpdateError::NONE;
      memset(&meta.slot[physical_target], 0, sizeof(Record));
      meta.active = physical_previous;
      if (!save_metadata(meta)) return UpdateError::METADATA;
      update_progress_.store(2u << 8); report_requested_.store(true);
      bool copied = esp_partition_erase_range(partition, target_base, erase_size) == ESP_OK;
      uint8_t buffer[1024];
      TickType_t last_progress_report = xTaskGetTickCount();
      for (uint32_t pos = 0; copied && pos < size;) {
        size_t n = size - pos; if (n > sizeof(buffer)) n = sizeof(buffer);
        copied = esp_partition_read(partition, old_base + pos, buffer, n) == ESP_OK &&
                 esp_partition_write(partition, target_base + pos, buffer, n) == ESP_OK;
        if (copied) {
          pos += n;
          update_progress_.store((2u << 8) | static_cast<uint16_t>((static_cast<uint64_t>(pos) * 100) / size));
          TickType_t now = xTaskGetTickCount();
          if (now - last_progress_report >= pdMS_TO_TICKS(5000)) { report_requested_.store(true); last_progress_report = now; }
        }
        vTaskDelay(1);
      }
      update_progress_.store((3u << 8) | 255u); report_requested_.store(true);
      if (!copied || !hash_partition(partition, target_base, target_capacity, size, digest) ||
          memcmp(digest, expected, 32) || !stores_[target].validate() ||
          stores_[target].format() != format || stores_[target].size() != size || stores_[target].count() != count)
        return UpdateError::SLOT_COPY;
      meta.slot[physical_target] = old;
      if (!save_metadata(meta)) return UpdateError::METADATA;
      ESP_LOGI(TAG, "Initialized second list slot with the current list");
      return UpdateError::NONE;
    }
  }
  // The spare reader is never used by DNS until activation. Its flash location
  // can therefore be reassigned without changing the currently served reader.
  readers_[target].clear_cache();
  slots_[target] = partition; slot_base_[target] = target_base; slot_size_[target] = target_capacity;
  readers_[target].set(partition, target_base, target_capacity);
  // Open the transfer before invalidating any existing list.
  client = open_http(url, length);
  if (!client) { ESP_LOGW(TAG, "Could not fetch list blob"); return UpdateError::LIST_FETCH; }
  if (length != size || esp_timer_get_time() >= deadline || erase_size > slot_size_[target]) {
    ESP_LOGW(TAG, "List transfer rejected: length=%lld, expected=%u, deadline_expired=%s, erase_size=%u, partition_size=%u",
             static_cast<long long>(length), static_cast<unsigned>(size),
             esp_timer_get_time() >= deadline ? "yes" : "no", static_cast<unsigned>(erase_size),
             static_cast<unsigned>(slot_size_[target]));
    close_http(client); return UpdateError::LIST_TRANSFER;
  }
  // Record invalidation before the erase so interrupted writes cannot boot as valid.
  invalidate_before_update(meta.slot, meta.active, physical_target, physical_previous, dual);
  if (!save_metadata(meta)) { ESP_LOGW(TAG, "Could not save list metadata to NVS"); close_http(client); return UpdateError::METADATA; }
  if (!dual && currently_serving) {
    xSemaphoreTake(list_mutex_, portMAX_DELAY);
    active_flash_valid_ = false;
    if (!old_cached) { serving_ = false; active_ = -1; digest_known_ = false; installed_time_ = 0; }
    xSemaphoreGive(list_mutex_);
  }
  update_mode_.store(dual ? (old_cached ? 4 : 2) : (old_cached ? 3 : 1));
  update_progress_.store(1u << 8); report_requested_.store(true);
  ok = esp_partition_erase_range(slots_[target], slot_base_[target], erase_size) == ESP_OK;
  uint8_t buffer[1024]; uint32_t pos = 0;
  TickType_t last_progress_report = xTaskGetTickCount();
  while (ok && pos < size && esp_timer_get_time() < deadline) {
    size_t remaining = size - pos; size_t nbytes = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
    int n = esp_http_client_read(client, reinterpret_cast<char *>(buffer), nbytes);
    if (n <= 0 || esp_partition_write(slots_[target], slot_base_[target] + pos, buffer, n) != ESP_OK) { ok = false; break; }
    pos += n;
    update_progress_.store((1u << 8) | static_cast<uint16_t>((static_cast<uint64_t>(pos) * 100) / size));
    TickType_t now = xTaskGetTickCount();
    if (now - last_progress_report >= pdMS_TO_TICKS(5000)) { report_requested_.store(true); last_progress_report = now; }
    vTaskDelay(1);
  }
  ok = ok && pos == size && esp_http_client_is_complete_data_received(client);
  close_http(client);
  uint8_t digest[32];
  if (!ok) {
    ESP_LOGW(TAG, "List download or flash write failed (received %u of %u bytes)",
             static_cast<unsigned>(pos), static_cast<unsigned>(size));
    return UpdateError::LIST_TRANSFER;
  }
  update_progress_.store((3u << 8) | 255u); report_requested_.store(true);
  if (!hash_partition(slots_[target], slot_base_[target], slot_size_[target], size, digest)) {
    ESP_LOGW(TAG, "Could not hash downloaded list partition"); return UpdateError::LIST_HASH;
  }
  if (memcmp(digest, expected, 32)) { ESP_LOGW(TAG, "Downloaded list SHA-256 mismatch"); return UpdateError::LIST_DIGEST; }
  if (!stores_[target].validate() || stores_[target].format() != format || stores_[target].size() != size || stores_[target].count() != count) {
    ESP_LOGW(TAG, "Downloaded list format, size, or domain count is invalid"); return UpdateError::LIST_FORMAT;
  }
  bool cached = cache_list_with_recovery(target, size);
  if (cached) ESP_LOGI(TAG, "Cached new blocklist in PSRAM before activation");
  if (old_cached && cached) update_mode_.store(dual ? 6 : 5);
  Record &record = meta.slot[physical_target]; record.size = size; record.count = count; memcpy(record.digest, digest, 32);
  update_progress_.store((4u << 8) | 255u); report_requested_.store(true);
  meta.active = physical_target;
  if (!save_metadata(meta)) { ESP_LOGW(TAG, "Could not commit list metadata to NVS"); return UpdateError::METADATA; }
  uint64_t installed = served_at ? served_at + static_cast<uint64_t>((esp_timer_get_time() - manifest_received) / 1000000) : 0;
  Times old_times{}, times{};
  times.magic = TIMES_MAGIC;
  memcpy(times.slot[0].digest, digest, 32);
  times.slot[0].installed = installed;
  if (previous_digest_known && read_times(old_times)) {
    memcpy(times.slot[1].digest, previous_digest, 32);
    times.slot[1].installed = find_time(old_times, previous_digest);
  }
  if (!save_times(times)) {
    ESP_LOGW(TAG, "Could not save list installation time");
    installed = 0;
  }
  xSemaphoreTake(list_mutex_, portMAX_DELAY);
  active_ = target; serving_ = true; active_flash_valid_ = true;
  if (previous >= 0 && previous != target) readers_[previous].clear_cache();
  installed_time_ = installed;
  memcpy(active_digest_, digest, sizeof(digest)); digest_known_ = true;
  xSemaphoreGive(list_mutex_);
  report_requested_.store(true);
  ESP_LOGI(TAG, "Activated validated list with %u domains", static_cast<unsigned>(count));
  if (!cached) {
    // The old cache may have prevented a second allocation. Serve from flash
    // while loading the new cache, then publish it under the lookup mutex.
    ESP_LOGI(TAG, "Serving new blocklist from flash while retrying PSRAM cache");
    if (cache_list_with_recovery(target, size, list_mutex_))
      ESP_LOGI(TAG, "Cached active blocklist in PSRAM");
    else
      ESP_LOGI(TAG, "PSRAM cache unavailable; continuing with flash lookups");
  }
  return UpdateError::NONE;
}
}}  // namespace esphome::DNShole
