#include "esp_hole.h"
#include "esphome/core/log.h"
#include "esp_http_client.h"
#include "esp_timer.h"
#include "nvs.h"
#include "cJSON.h"
#include "mbedtls/sha256.h"
#include <cmath>
#include <cstring>

namespace esphome { namespace esp_hole {
namespace {
static const char *const TAG = "esp_hole.update";
constexpr uint32_t META_MAGIC = 0x324c4845;
constexpr int64_t DEADLINE_US = 300LL * 1000000;
struct Record { uint32_t size; uint32_t count; uint8_t digest[32]; };
struct Metadata { uint32_t magic; uint32_t active; Record slot[2]; };

bool hash_partition(const esp_partition_t *p, uint32_t size, uint8_t *digest) {
  if (!p || !size || size > p->size || size > MAX_BLOB) return false;
  mbedtls_sha256_context ctx; mbedtls_sha256_init(&ctx);
  bool ok = mbedtls_sha256_starts(&ctx, 0) == 0;
  uint8_t buffer[1024];
  for (uint32_t pos = 0; ok && pos < size;) {
    size_t n = size - pos; if (n > sizeof(buffer)) n = sizeof(buffer);
    ok = esp_partition_read(p, pos, buffer, n) == ESP_OK && mbedtls_sha256_update(&ctx, buffer, n) == 0;
    pos += n; vTaskDelay(1);
  }
  ok = ok && mbedtls_sha256_finish(&ctx, digest) == 0;
  mbedtls_sha256_free(&ctx); return ok;
}
enum class MetadataState { MISSING, VALID, ERROR };
MetadataState read_metadata(Metadata &meta) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open("esphole_lists", NVS_READONLY, &nvs);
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
  if (nvs_open("esphole_lists", NVS_READWRITE, &nvs) != ESP_OK) return false;
  bool ok = nvs_set_blob(nvs, "slots", &meta, sizeof(meta)) == ESP_OK && nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs); return ok;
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
bool number(cJSON *root, const char *key, uint32_t &out) {
  cJSON *item = cJSON_GetObjectItemCaseSensitive(root, key);
  if (!cJSON_IsNumber(item) || !std::isfinite(item->valuedouble) || item->valuedouble < 0 ||
      item->valuedouble > MAX_BLOB || std::floor(item->valuedouble) != item->valuedouble) return false;
  out = static_cast<uint32_t>(item->valuedouble); return true;
}
esp_http_client_handle_t open_http(const char *url, int64_t &length) {
  if (!url || strncmp(url, "http://", 7) || strlen(url) >= 256) return nullptr;
  esp_http_client_config_t config{}; config.url = url; config.timeout_ms = 5000; config.disable_auto_redirect = true;
  auto client = esp_http_client_init(&config);
  if (!client) return nullptr;
  if (esp_http_client_open(client, 0) != ESP_OK) { esp_http_client_cleanup(client); return nullptr; }
  length = esp_http_client_fetch_headers(client);
  if (length < 0 || esp_http_client_get_status_code(client) != 200 || esp_http_client_is_chunked_response(client)) {
    esp_http_client_close(client); esp_http_client_cleanup(client); return nullptr;
  }
  return client;
}
void close_http(esp_http_client_handle_t c) { esp_http_client_close(c); esp_http_client_cleanup(c); }
}

bool EspHole::hash_slot(int slot, uint8_t *digest) {
  return slot >= 0 && slot < 2 && hash_partition(slots_[slot], stores_[slot].size(), digest);
}

bool EspHole::load_active() {
  Metadata meta{};
  MetadataState state = read_metadata(meta);
  if (state == MetadataState::ERROR) return false;
  if (state == MetadataState::MISSING) {
    // A pre-updater installation may have a manually provisioned first slot.
    if (slots_[0] && stores_[0].validate()) { active_ = 0; return true; }
    return false;
  }
  // Match each committed record against either physical slot. This preserves
  // the active list if a partition is added or the label order changes.
  for (unsigned i = 0; i < 2; ++i) {
    unsigned record = i ? 1 - meta.active : meta.active;
    Record &r = meta.slot[record];
    for (unsigned j = 0; r.size && j < 2; ++j) {
      unsigned slot = j ? 1 - record : record;
      uint8_t digest[32];
      if (slots_[slot] && hash_partition(slots_[slot], r.size, digest) &&
          !memcmp(digest, r.digest, 32) && stores_[slot].validate() &&
          stores_[slot].size() == r.size && stores_[slot].count() == r.count) {
        active_ = slot; return true;
      }
    }
  }
  return false;
}

void EspHole::update_task_entry(void *arg) { static_cast<EspHole *>(arg)->update_loop(); vTaskDelete(nullptr); }
void EspHole::update_loop() {
  for (;;) {
    update_state_.store(1); report_requested_.store(true);
    bool ok = update_once();
    update_state_.store(ok ? 0 : 2); report_requested_.store(true);
    if (!ok) ESP_LOGW(TAG, "List update failed; retrying in one minute");
    unsigned seconds = ok ? 3600 : 60;
    while (seconds--) {
      if (update_requested_.exchange(false)) break;
      vTaskDelay(pdMS_TO_TICKS(1000));
    }
  }
}
bool EspHole::update_once() {
  if (!slots_[0] || slots_[0]->encrypted || (slots_[1] && slots_[1]->encrypted)) return false;
  const bool single_slot = slots_[1] == nullptr;
  int64_t deadline = esp_timer_get_time() + DEADLINE_US, length;
  auto client = open_http(update_url_, length);
  if (!client) return false;
  char manifest[2049]; int used = 0;
  bool ok = length > 0 && length <= 2048;
  while (ok && used < length && esp_timer_get_time() < deadline) {
    int n = esp_http_client_read(client, manifest + used, static_cast<int>(length) - used);
    if (n <= 0) { ok = false; break; } used += n;
  }
  ok = ok && used == length && esp_http_client_is_complete_data_received(client);
  close_http(client);
  if (!ok) return false;
  manifest[used] = 0;
  cJSON *json = cJSON_ParseWithLength(manifest, used);
  if (!json) return false;
  uint32_t format, size, count; uint8_t expected[32]; char url[256]{};
  cJSON *url_item = cJSON_GetObjectItemCaseSensitive(json, "url");
  cJSON *hash_item = cJSON_GetObjectItemCaseSensitive(json, "sha256");
  ok = number(json, "format", format) && format == 2 && number(json, "size", size) && size >= 20 && size <= MAX_BLOB &&
       number(json, "count", count) && count > 0 && count <= MAX_COUNT && cJSON_IsString(url_item) &&
       url_item->valuestring && strlen(url_item->valuestring) < sizeof(url) && cJSON_IsString(hash_item) &&
       parse_digest(hash_item->valuestring, expected);
  if (ok) strcpy(url, url_item->valuestring);
  cJSON_Delete(json);
  if (!ok) return false;

  xSemaphoreTake(list_mutex_, portMAX_DELAY);
  int previous = active_, target = single_slot ? 0 : (previous == 1 ? 0 : 1);
  bool currently_serving = serving_;
  xSemaphoreGive(list_mutex_);
  if (size > slots_[target]->size) return false;
  Metadata meta{};
  MetadataState state = read_metadata(meta);
  if (state == MetadataState::ERROR) return false;
  if (state == MetadataState::MISSING) { meta.magic = META_MAGIC; meta.active = previous >= 0 ? previous : target; }
  if (previous >= 0) {
    Record &old = meta.slot[previous];
    old.size = stores_[previous].size(); old.count = stores_[previous].count();
    if (!hash_partition(slots_[previous], old.size, old.digest)) return false;
    if (currently_serving && old.size == size && old.count == count && !memcmp(old.digest, expected, 32)) return true;
  }
  // Open the transfer before invalidating any existing list.
  client = open_http(url, length);
  if (!client) return false;
  uint32_t erase_size = (size + 4095u) & ~4095u;
  if (length != size || esp_timer_get_time() >= deadline || erase_size > slots_[target]->size) {
    close_http(client); return false;
  }
  // Record invalidation before the erase so interrupted writes cannot boot as valid.
  memset(&meta.slot[target], 0, sizeof(Record));
  if (single_slot) memset(&meta.slot[1], 0, sizeof(Record));
  meta.active = previous >= 0 && !single_slot ? previous : target;
  if (!save_metadata(meta)) { close_http(client); return false; }
  if (single_slot) {
    xSemaphoreTake(list_mutex_, portMAX_DELAY);
    serving_ = false; active_ = -1; digest_known_ = false;
    xSemaphoreGive(list_mutex_);
    report_requested_.store(true);
    ESP_LOGW(TAG, "Overwriting the only list slot; filtering is unavailable until validation succeeds");
  }
  ok = esp_partition_erase_range(slots_[target], 0, erase_size) == ESP_OK;
  uint8_t buffer[1024]; uint32_t pos = 0;
  while (ok && pos < size && esp_timer_get_time() < deadline) {
    size_t remaining = size - pos; size_t nbytes = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
    int n = esp_http_client_read(client, reinterpret_cast<char *>(buffer), nbytes);
    if (n <= 0 || esp_partition_write(slots_[target], pos, buffer, n) != ESP_OK) { ok = false; break; }
    pos += n; vTaskDelay(1);
  }
  ok = ok && pos == size && esp_http_client_is_complete_data_received(client);
  close_http(client);
  uint8_t digest[32];
  if (!ok || !hash_partition(slots_[target], size, digest) || memcmp(digest, expected, 32) ||
      !stores_[target].validate() || stores_[target].size() != size || stores_[target].count() != count) return false;
  Record &record = meta.slot[target]; record.size = size; record.count = count; memcpy(record.digest, digest, 32);
  meta.active = target;
  if (!save_metadata(meta)) return false;
  xSemaphoreTake(list_mutex_, portMAX_DELAY);
  active_ = target; serving_ = true;
  memcpy(active_digest_, digest, sizeof(digest)); digest_known_ = true;
  xSemaphoreGive(list_mutex_);
  report_requested_.store(true);
  ESP_LOGI(TAG, "Activated validated list with %u domains", static_cast<unsigned>(count));
  return true;
}
}}  // namespace esphome::esp_hole
