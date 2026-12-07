#include "dnshole.h"
#include "flash_slots.h"
#include "psram_recovery.h"
#include "udp_wait.h"
#include "esphome/core/log.h"
#include "esphome/core/hal.h"
#include "esphome/core/application.h"
#include "lwip/inet.h"
#include "esp_random.h"
#include "esp_ota_ops.h"
#include "esp_image_format.h"
#include "esp_system.h"
#include "esp_timer.h"
#include <new>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

namespace esphome { namespace DNShole {
static const char *const TAG = "DNShole";
static constexpr uint32_t TASK_STACK_BYTES = 8192;
static constexpr uint32_t TIMEOUT_MS = 2000;
static constexpr uint32_t REPORT_STACK_BYTES = 12288;

bool PartitionReader::cache(uint32_t size, SemaphoreHandle_t mutex) {
  if (!partition_ || !size || size > size_) return false;
  auto *buffer = static_cast<uint8_t *>(heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  if (!buffer) return false;
  cache_allocated_.fetch_add(size);
  cache_copies_.fetch_add(1);
  for (uint32_t offset = 0; offset < size;) {
    size_t n = size - offset;
    if (n > 4096) n = 4096;
    if (esp_partition_read(partition_, base_ + offset, buffer + offset, n) != ESP_OK) {
      heap_caps_free(buffer); cache_allocated_.fetch_sub(size); cache_copies_.fetch_sub(1); return false;
    }
    offset += n;
    vTaskDelay(1);
  }
  // Do not expose a partially filled buffer to concurrent lookups.
  if (mutex) xSemaphoreTake(mutex, portMAX_DELAY);
  clear_cache();
  cache_ = buffer; cache_size_ = size;
  if (mutex) xSemaphoreGive(mutex);
  return true;
}

bool DNShole::cache_list_with_recovery(int slot, uint32_t size, SemaphoreHandle_t mutex) {
  if (readers_[slot].cache(size, mutex)) return true;
  if (!cache_mutex_ || !size) return false;
  const uint32_t caps = MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT;
  const size_t largest = heap_caps_get_largest_free_block(caps);
  const size_t free = heap_caps_get_free_size(caps);
  xSemaphoreTake(cache_mutex_, portMAX_DELAY);
  const size_t previous_entries = dns_cache_.capacity();
  const size_t cache_bytes = previous_entries * DnsCache::bytes_per_entry();
  if (!psram_recovery_worth_trying(size, largest, free, cache_bytes)) {
    xSemaphoreGive(cache_mutex_);
    return false;
  }
  void *memory = dns_cache_.detach();
  xSemaphoreGive(cache_mutex_);
  heap_caps_free(memory);
  ESP_LOGI(TAG, "PSRAM allocation needs a larger block; released DNS answer cache and retrying");
  const bool cached = readers_[slot].cache(size, mutex);
  // Rebuild only with remaining space, keeping a budget for future lists.
  size_t target = DnsCache::target_for_space(heap_caps_get_free_size(caps), size);
  if (target > previous_entries) target = previous_entries;
  xSemaphoreTake(cache_mutex_, portMAX_DELAY);
  dns_cache_.initialize([](size_t bytes, void *) -> void * {
    return heap_caps_malloc(bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  }, nullptr, target);
  xSemaphoreGive(cache_mutex_);
  ESP_LOGI(TAG, "PSRAM recovery %s; DNS answer cache has %u entries",
           cached ? "loaded the list" : "could not load the list",
           static_cast<unsigned>(dns_cache_.capacity()));
  return cached;
}

void FilteringSwitch::write_state(bool state) {
  parent_->set_filtering_enabled(state);
  publish_state(state);
}

void DNShole::loop() {
  uint32_t now = millis();
  if (published_ && now - last_publish_ < 1000) return;
  last_publish_ = now;
  if (dns_capacity_error_.load()) status_set_warning("DNS capacity unavailable; check logs");
  if (!published_ && filtering_switch_) filtering_switch_->publish_state(filtering_enabled_.load());
  published_ = true;
  if (dns_status_) dns_status_->publish_state(listening_.load());
  if (filtering_status_) filtering_status_->publish_state(listening_.load() && serving_.load() && filtering_enabled_.load());
  if (queries_sensor_) queries_sensor_->publish_state(queries_.load());
  if (blocked_sensor_) blocked_sensor_->publish_state(blocked_.load());
  if (list_installed_sensor_ && list_mutex_ && xSemaphoreTake(list_mutex_, 0) == pdTRUE) {
    uint64_t installed = serving_ ? installed_time_ : 0;
    xSemaphoreGive(list_mutex_);
    if (!installed_time_published_ || installed != published_installed_time_) {
      char text[32] = "Unknown";
      time_t stamp = static_cast<time_t>(installed);
      struct tm utc{};
      if (installed && static_cast<uint64_t>(stamp) == installed && gmtime_r(&stamp, &utc))
        strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &utc);
      list_installed_sensor_->publish_state(text);
      published_installed_time_ = installed;
      installed_time_published_ = true;
    }
  }
}

void DNShole::set_reporting(uint32_t host, uint16_t port) {
  report_host_ = host; report_port_ = port;
}

void DNShole::setup() {
  list_mutex_ = xSemaphoreCreateMutex();
  if (!list_mutex_) { ESP_LOGE(TAG, "Cannot create list mutex"); mark_failed(); return; }
  report_socket_mutex_ = xSemaphoreCreateMutex();
  if (!report_socket_mutex_) { ESP_LOGE(TAG, "Cannot create report socket mutex"); mark_failed(); return; }
  if (report_host_) {
    const auto name = App.get_name();
    if (name.empty() || name.size() >= sizeof(report_name_)) {
      ESP_LOGE(TAG, "ESPHome name is too long for reporting");
    } else {
      memcpy(report_name_, name.c_str(), name.size());
      report_name_[name.size()] = '\0';
      if (xTaskCreate(report_task_entry, "dnshole_report", REPORT_STACK_BYTES, this, 3, nullptr) != pdPASS)
        ESP_LOGE(TAG, "Could not create partition reporting task");
    }
  }
  void *memory = heap_caps_malloc(sizeof(NetworkBuffers), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  if (!memory) {
    ESP_LOGE(TAG, "Cannot allocate %u bytes of internal DNS buffers (UDP slots %u, TCP workers %u; free %u, largest block %u). Lower dnshole.concurrency values and rebuild.",
             static_cast<unsigned>(sizeof(NetworkBuffers)), static_cast<unsigned>(UDP_SLOTS),
             static_cast<unsigned>(TCP_WORKERS),
             static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)),
             static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)));
    dns_capacity_error_.store(1); report_requested_.store(true); mark_failed(); return;
  }
  network_ = new (memory) NetworkBuffers();
  if (xTaskCreate(task_entry, "DNShole", TASK_STACK_BYTES, this, 2, nullptr) != pdPASS) {
    ESP_LOGE(TAG, "Could not allocate DNS task; DNS unavailable. Lower dnshole.concurrency values and rebuild.");
    dns_capacity_error_.store(5); report_requested_.store(true);
    mark_failed();
  }
  if (xTaskCreate(watchdog_task_entry, "dnshole_watchdog", 4096, this, 3, nullptr) != pdPASS) {
    ESP_LOGE(TAG, "Could not create DNS watchdog task");
    mark_failed();
  }
}

void DNShole::dump_config() {
  ESP_LOGCONFIG(TAG, "DNShole: UDP and TCP port %u, UDP slots %u, TCP workers %u",
                port_, static_cast<unsigned>(UDP_SLOTS), static_cast<unsigned>(TCP_WORKERS));
}
void DNShole::task_entry(void *arg) { static_cast<DNShole *>(arg)->run(); vTaskDelete(nullptr); }
void DNShole::watchdog_task_entry(void *arg) { static_cast<DNShole *>(arg)->watchdog_loop(); vTaskDelete(nullptr); }
void DNShole::watchdog_loop() {
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(5000));
    uint32_t now = static_cast<uint32_t>(xTaskGetTickCount());
    bool stalled = (udp_started_.load() && static_cast<int32_t>(now - udp_heartbeat_.load()) > static_cast<int32_t>(pdMS_TO_TICKS(60000))) ||
        (tcp_started_.load() && static_cast<int32_t>(now - tcp_heartbeat_.load()) > static_cast<int32_t>(pdMS_TO_TICKS(60000)));
    for (size_t i = 0; i < TCP_WORKERS; ++i)
      stalled = stalled || (tcp_busy_[i].load() && static_cast<int32_t>(now - tcp_busy_since_[i].load()) > static_cast<int32_t>(pdMS_TO_TICKS(600000)));
    if (stalled) {
      ESP_LOGE(TAG, "DNS task stalled; restarting device");
      esp_restart();
    }
  }
}
void DNShole::report_task_entry(void *arg) { static_cast<DNShole *>(arg)->report_loop(); vTaskDelete(nullptr); }

static bool wait_socket(int fd, bool writing, TickType_t started) {
  TickType_t elapsed = xTaskGetTickCount() - started;
  if (elapsed >= pdMS_TO_TICKS(3000)) return false;
  uint32_t ms = (pdMS_TO_TICKS(3000) - elapsed) * portTICK_PERIOD_MS;
  timeval timeout{static_cast<long>(ms / 1000), static_cast<long>((ms % 1000) * 1000)};
  fd_set set; FD_ZERO(&set); FD_SET(fd, &set);
  return select(fd + 1, writing ? nullptr : &set, writing ? &set : nullptr, nullptr, &timeout) > 0;
}
static bool send_all(int fd, const char *data, size_t size, TickType_t started) {
  while (size) {
    if (!wait_socket(fd, true, started)) return false;
    int n = send(fd, data, size, 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
    if (n <= 0) return false;
    data += n; size -= static_cast<size_t>(n);
  }
  return true;
}
void DNShole::report_loop() {
  for (size_t i = 0; i < 4; ++i)
    snprintf(report_token_ + i * 8, 9, "%08lx", static_cast<unsigned long>(esp_random()));
  int fd = -1;
  unsigned failures = 0;
  for (;;) {
    if (fd < 0) {
      fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
      sockaddr_in local{}; local.sin_family = AF_INET; local.sin_port = htons(report_listen_port_);
      local.sin_addr.s_addr = htonl(INADDR_ANY);
      if (fd < 0 || bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0) {
        if (fd >= 0) close(fd);
        fd = -1; report_listening_ = false;
      } else report_listening_ = true;
    }
    report_requested_.exchange(false);
    xSemaphoreTake(report_socket_mutex_, portMAX_DELAY);
    bool sent = send_report();
    xSemaphoreGive(report_socket_mutex_);
    if (!sent) ESP_LOGW(TAG, "Could not send partition report");
    TickType_t started = xTaskGetTickCount();
    bool healthy = sent && fd >= 0;
    failures = healthy ? 0 : (failures < 7 ? failures + 1 : 7);
    uint32_t ceiling = healthy ? 330000 : (30000U << (failures - 1));
    if (!healthy && ceiling > 900000) ceiling = 900000;
    uint32_t floor = healthy ? 270000 : ceiling / 2;
    uint32_t interval = floor + esp_random() % (ceiling - floor + 1);
    while (fd >= 0) {
      TickType_t elapsed = xTaskGetTickCount() - started;
      if (elapsed >= pdMS_TO_TICKS(interval) || report_requested_.load()) break;
      uint32_t ms = (pdMS_TO_TICKS(interval) - elapsed) * portTICK_PERIOD_MS;
      if (ms > 1000) ms = 1000;
      timeval timeout{static_cast<long>(ms / 1000), static_cast<long>((ms % 1000) * 1000)};
      fd_set readfds; FD_ZERO(&readfds); FD_SET(fd, &readfds);
      int ready = select(fd + 1, &readfds, nullptr, nullptr, &timeout);
      if (ready == 0) continue;
      if (ready < 0) { close(fd); fd = -1; report_listening_ = false; break; }
      char message[322];
      sockaddr_in peer{}; socklen_t peer_len = sizeof(peer);
      int n = recvfrom(fd, message, sizeof(message) - 1, 0, reinterpret_cast<sockaddr *>(&peer), &peer_len);
      if (n > 0) message[n] = 0;
      elapsed = xTaskGetTickCount() - started;
      const char report_prefix[] = "DNSHOLE_REPORT_V1 ";
      const char update_prefix[] = "DNSHOLE_UPDATE_V1 ";
      const char test_prefix[] = "DNSHOLE_TEST_V1 ";
      const size_t prefix_len = sizeof(test_prefix) - 1;
      if (n > static_cast<int>(prefix_len + 32 + 1 + 16 + 1) && n <= static_cast<int>(prefix_len + 32 + 1 + 16 + 1 + 253) &&
          !memcmp(message, test_prefix, prefix_len) &&
          !memcmp(message + prefix_len, report_token_, 32) &&
          message[prefix_len + 32] == ' ' && message[prefix_len + 49] == ' ') {
        char *nonce = message + prefix_len + 33;
        char *domain = message + prefix_len + 50;
        bool valid = strlen(domain) <= 253;
        for (unsigned i = 0; i < 16; ++i)
          if (!((nonce[i] >= '0' && nonce[i] <= '9') || (nonce[i] >= 'a' && nonce[i] <= 'f'))) valid = false;
        for (const char *p = domain; *p; ++p)
          if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '.' || *p == '-' || *p == '_')) valid = false;
        if (valid) {
          nonce[16] = 0;
          const char *decision;
          char digest[65] = "-";
          xSemaphoreTake(list_mutex_, portMAX_DELAY);
          bool enabled = filtering_enabled_.load();
          bool serving = serving_ && active_ >= 0;
          Match match = serving && enabled ? stores_[active_].match(domain) : Match::NO;
          if (match == Match::ERROR) {
            serving_ = false; report_requested_.store(true);
            decision = "error";
          } else if (!enabled) decision = "disabled";
          else if (!serving) decision = "no_list";
          else decision = match == Match::YES ? "blocked" : "forwarded";
          if (serving && digest_known_) {
            static const char hex[] = "0123456789abcdef";
            for (size_t i = 0; i < 32; ++i) { digest[i * 2] = hex[active_digest_[i] >> 4]; digest[i * 2 + 1] = hex[active_digest_[i] & 15]; }
            digest[64] = 0;
          }
          xSemaphoreGive(list_mutex_);
          char response[128];
          int length = snprintf(response, sizeof(response), "DNSHOLE_TEST_V1 %s %s %s", nonce, decision, digest);
          if (length > 0 && static_cast<size_t>(length) < sizeof(response))
            sendto(fd, response, length, 0, reinterpret_cast<sockaddr *>(&peer), peer_len);
        }
      }
      if (n == static_cast<int>(sizeof(report_prefix) - 1 + 32) &&
          !memcmp(message, report_prefix, sizeof(report_prefix) - 1) &&
          !memcmp(message + sizeof(report_prefix) - 1, report_token_, 32)) {
        if (elapsed < pdMS_TO_TICKS(5000)) vTaskDelay(pdMS_TO_TICKS(5000) - elapsed);
        break;
      }
      if (update_url_ && n == static_cast<int>(sizeof(update_prefix) - 1 + 32) &&
          !memcmp(message, update_prefix, sizeof(update_prefix) - 1) &&
          !memcmp(message + sizeof(update_prefix) - 1, report_token_, 32)) update_requested_.store(true);
    }
    if (fd < 0) vTaskDelay(pdMS_TO_TICKS(interval));
  }
}
bool DNShole::send_report() {
  char body[6144];
  char digest_json[67] = "null";
  uint32_t list_offset = 0, list_size = 0, list_psram_size = 0;
  uint64_t installed = 0;
  xSemaphoreTake(list_mutex_, portMAX_DELAY);
  const bool initialized = list_initialized_;
  if (list_initialized_ && active_ < 0) strcpy(digest_json, "\"absent\"");
  if (serving_ && active_ >= 0 && slots_[active_] && active_flash_valid_) {
    list_offset = slots_[active_]->address;
    list_size = stores_[active_].size();
  }
  if (serving_ && active_ >= 0) list_psram_size = readers_[active_].cache_size();
  if (serving_) installed = installed_time_;
  if (serving_ && digest_known_) {
    static const char hex[] = "0123456789abcdef";
    digest_json[0] = '"';
    for (size_t i = 0; i < 32; ++i) {
      digest_json[1 + i * 2] = hex[active_digest_[i] >> 4];
      digest_json[2 + i * 2] = hex[active_digest_[i] & 15];
    }
    digest_json[65] = '"'; digest_json[66] = 0;
  }
  xSemaphoreGive(list_mutex_);
  uint16_t update_result = update_state_.load();
  uint8_t update_state = update_result & 0xff;
  const char *update_status = update_state == 1 ? "updating" : update_state == 2 ? "error" : "idle";
  int used = report_listening_
      ? snprintf(body, sizeof(body), "{\"report_version\":1,\"node\":\"%s\",\"list_sha256\":%s,\"update_state\":\"%s\",\"dns_port\":%u,\"refresh_port\":%u,\"refresh_token\":\"%s\",\"can_update\":%s,\"can_test_detail\":true,\"partitions\":[", report_name_, digest_json, update_status, static_cast<unsigned>(port_), static_cast<unsigned>(report_listen_port_), report_token_, can_update_.load() ? "true" : "false")
      : snprintf(body, sizeof(body), "{\"report_version\":1,\"node\":\"%s\",\"list_sha256\":%s,\"update_state\":\"%s\",\"dns_port\":%u,\"partitions\":[", report_name_, digest_json, update_status, static_cast<unsigned>(port_));
  if (used < 0 || static_cast<size_t>(used) >= sizeof(body)) return false;
  unsigned count = 0;
  esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, nullptr);
  while (it) {
    const esp_partition_t *p = esp_partition_get(it);
    bool valid = p && p->label[0];
    if (valid) for (const char *s = p->label; *s; ++s) {
      if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
            (*s >= '0' && *s <= '9') || *s == '_' || *s == '-')) { valid = false; break; }
    }
    if (!valid || ++count > 32) { esp_partition_iterator_release(it); return false; }
    int n = snprintf(body + used, sizeof(body) - used,
        "%s{\"name\":\"%s\",\"type\":%u,\"subtype\":%u,\"offset\":%lu,\"size\":%lu,\"encrypted\":%s}",
        count == 1 ? "" : ",", p->label, static_cast<unsigned>(p->type),
        static_cast<unsigned>(p->subtype), static_cast<unsigned long>(p->address),
        static_cast<unsigned long>(p->size), p->encrypted ? "true" : "false");
    if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) { esp_partition_iterator_release(it); return false; }
    used += n;
    it = esp_partition_next(it);
  }
  if (static_cast<size_t>(used) + 2 >= sizeof(body)) return false;
  body[used++] = ']'; body[used] = 0;
  // The largest currently allocatable contiguous block is more useful than
  // total free PSRAM for the list cache, which needs one allocation.
  int psram_len = snprintf(body + used, sizeof(body) - used,
                           ",\"psram_largest_free_block\":%lu",
                           static_cast<unsigned long>(heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)));
  if (psram_len < 0 || static_cast<size_t>(psram_len) >= sizeof(body) - used) return false;
  used += psram_len;
  int usage_len = snprintf(body + used, sizeof(body) - used,
                           ",\"list_psram\":{\"size\":%lu,\"capacity\":%lu}",
                           static_cast<unsigned long>(list_psram_size),
                           static_cast<unsigned long>(heap_caps_get_total_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT)));
  if (usage_len < 0 || static_cast<size_t>(usage_len) >= sizeof(body) - used) return false;
  used += usage_len;
  int mode_len = snprintf(body + used, sizeof(body) - used, ",\"list_update_mode\":%u", update_mode_.load());
  if (mode_len < 0 || static_cast<size_t>(mode_len) >= sizeof(body) - used) return false;
  used += mode_len;
  // Flash has no allocator: count erase-aligned committed reservations. During
  // a transfer the staging range can be incomplete, so report it as unknown.
  const uint32_t flash_capacity = reported_slot_capacity_.load();
  uint32_t flash_used = 0, flash_copies = 0;
  const bool flash_known = initialized && update_state != 1 && flash_capacity &&
      flash_reservation(flash_capacity, split_slot_capacity(flash_capacity, 0), list_size, flash_used, flash_copies) &&
      (update_state_.load() & 0xff) != 1;
  int space_len = flash_known
      ? snprintf(body + used, sizeof(body) - used, ",\"list_flash_space\":{\"capacity\":%lu,\"reserved\":%lu,\"reclaimable\":%lu,\"copies\":%lu}",
                 static_cast<unsigned long>(flash_capacity), static_cast<unsigned long>(flash_used),
                 static_cast<unsigned long>(flash_capacity - flash_used), static_cast<unsigned long>(flash_copies))
      : snprintf(body + used, sizeof(body) - used, ",\"list_flash_space\":null");
  if (space_len < 0 || static_cast<size_t>(space_len) >= sizeof(body) - used) return false;
  used += space_len;
  multi_heap_info_t heap{};
  heap_caps_get_info(&heap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  const size_t psram_capacity = heap_caps_get_total_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  const size_t psram_free = heap.total_free_bytes <= psram_capacity ? heap.total_free_bytes : psram_capacity;
  const uint32_t list_allocated = readers_[0].allocated() + readers_[1].allocated();
  const uint32_t list_copies = readers_[0].allocated_copies() + readers_[1].allocated_copies();
  space_len = snprintf(body + used, sizeof(body) - used,
      ",\"psram_space\":{\"capacity\":%lu,\"used\":%lu,\"free\":%lu,\"list\":%lu,\"largest_free\":%lu,\"copies\":%lu}",
      static_cast<unsigned long>(psram_capacity), static_cast<unsigned long>(psram_capacity - psram_free),
      static_cast<unsigned long>(psram_free), static_cast<unsigned long>(list_allocated),
      static_cast<unsigned long>(heap.largest_free_block), static_cast<unsigned long>(list_copies));
  if (space_len < 0 || static_cast<size_t>(space_len) >= sizeof(body) - used) return false;
  used += space_len;
  const char *update_error = update_state == 2 ? update_error_name(static_cast<UpdateError>(update_result >> 8)) : nullptr;
  int error_len = snprintf(body + used, sizeof(body) - used, ",\"update_error\":%s%s%s",
                           update_error ? "\"" : "", update_error ? update_error : "null", update_error ? "\"" : "");
  if (error_len < 0 || static_cast<size_t>(error_len) >= sizeof(body) - used) return false;
  used += error_len;
  if (update_state == 1) {
    const uint16_t progress = update_progress_.load();
    const char *const phases[] = {"checking", "downloading", "copying", "verifying", "installing"};
    const unsigned phase = progress >> 8, percent = progress & 0xff;
    if (phase < sizeof(phases) / sizeof(phases[0])) {
      int n = percent <= 100
          ? snprintf(body + used, sizeof(body) - used, ",\"update_progress\":{\"stage\":\"%s\",\"percent\":%u}", phases[phase], percent)
          : snprintf(body + used, sizeof(body) - used, ",\"update_progress\":{\"stage\":\"%s\"}", phases[phase]);
      if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) return false;
      used += n;
    }
  }
  const esp_partition_t *running = esp_ota_get_running_partition();
  bool firmware_reported = false;
  if (running) {
    const esp_partition_pos_t pos = {running->address, running->size};
    esp_image_metadata_t metadata{};
    if (esp_image_get_metadata(&pos, &metadata) == ESP_OK && metadata.image_len > 0 &&
        metadata.image_len <= running->size) {
      int n = snprintf(body + used, sizeof(body) - used,
                       ",\"firmware\":{\"offset\":%lu,\"size\":%lu}",
                       static_cast<unsigned long>(running->address), static_cast<unsigned long>(metadata.image_len));
      if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) return false;
      used += n;
      firmware_reported = true;
    }
  }
  if (!firmware_reported) {
    int n = snprintf(body + used, sizeof(body) - used, ",\"firmware\":null");
    if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) return false;
    used += n;
  }
  if (list_size) {
    int n = snprintf(body + used, sizeof(body) - used, ",\"list_storage\":{\"offset\":%lu,\"size\":%lu}",
                     static_cast<unsigned long>(list_offset), static_cast<unsigned long>(list_size));
    if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) return false;
    used += n;
  }
  const char *capacity_errors[] = {"none", "dns_buffers", "tcp_queue", "tcp_workers", "tcp_task", "dns_task", "udp_sockets", "tcp_sockets"};
  unsigned capacity_error = dns_capacity_error_.load();
  int n = snprintf(body + used, sizeof(body) - used,
                   ",\"component_version\":\"%s\",\"list_installed_at\":%llu,\"dns_capacity_error\":\"%s\"",
                   COMPONENT_VERSION, static_cast<unsigned long long>(installed),
                   capacity_error < 8 ? capacity_errors[capacity_error] : "unknown");
  if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) return false;
  used += n;
  const struct { uint32_t bit; const char *name; } reasons[] = {
    {UPDATE_INITIALIZING, "initializing"}, {UPDATE_URL_MISSING, "update_url_missing"},
    {UPDATE_PARTITION_MISSING, "list_partition_missing"}, {UPDATE_PARTITION_AMBIGUOUS, "list_partition_ambiguous"},
    {UPDATE_SLOT_LAYOUT_INVALID, "invalid_slot_layout"}, {UPDATE_PARTITION_ENCRYPTED, "list_partition_encrypted"},
    {UPDATE_TASK_UNAVAILABLE, "update_task_unavailable"},
  };
  n = snprintf(body + used, sizeof(body) - used, ",\"update_prerequisites\":[");
  if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) return false;
  used += n; bool first_reason = true; uint32_t reason_bits = update_prerequisites_.load();
  for (const auto &reason : reasons) {
    if (!(reason_bits & reason.bit)) continue;
    n = snprintf(body + used, sizeof(body) - used, "%s\"%s\"", first_reason ? "" : ",", reason.name);
    if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) return false;
    used += n; first_reason = false;
  }
  n = snprintf(body + used, sizeof(body) - used, "]");
  if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) return false;
  used += n;
  n = snprintf(body + used, sizeof(body) - used, ",\"list_slot_capacity\":%lu",
               static_cast<unsigned long>(reported_slot_capacity_.load()));
  if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) return false;
  used += n;
  if (static_cast<size_t>(used) + 1 >= sizeof(body)) return false;
  body[used++] = '}'; body[used] = 0;
  char header[192];
  int header_len = snprintf(header, sizeof(header),
      "POST /node-report HTTP/1.1\r\nHost: generator\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", used);
  if (header_len < 0 || static_cast<size_t>(header_len) >= sizeof(header)) return false;
  int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (fd < 0) return false;
  bool ok = fcntl(fd, F_SETFL, O_NONBLOCK) == 0;
  sockaddr_in remote{}; remote.sin_family = AF_INET; remote.sin_port = htons(report_port_); remote.sin_addr.s_addr = htonl(report_host_);
  TickType_t started = xTaskGetTickCount();
  if (ok && connect(fd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) < 0 && errno != EINPROGRESS) ok = false;
  if (ok && wait_socket(fd, true, started)) {
    int error = 0; socklen_t len = sizeof(error);
    ok = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && error == 0;
  } else ok = false;
  if (ok) ok = send_all(fd, header, header_len, started) && send_all(fd, body, used, started);
  char response[16]{}; size_t received = 0;
  while (ok && received < 12) {
    if (!wait_socket(fd, false, started)) { ok = false; break; }
    int n = recv(fd, response + received, sizeof(response) - received, 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
    if (n <= 0) { ok = false; break; }
    received += n;
  }
  if (ok) ok = !memcmp(response, "HTTP/1.0 204", 12) || !memcmp(response, "HTTP/1.1 204", 12);
  close(fd);
  return ok;
}

bool DNShole::cache_lookup(void *context, const uint8_t *query, size_t query_len, const DnsQuery &parsed,
                           uint8_t *response, size_t &response_len) {
  auto *self = static_cast<DNShole *>(context);
  if (!self->cache_mutex_) return false;
  xSemaphoreTake(self->cache_mutex_, portMAX_DELAY);
  bool hit = self->dns_cache_.lookup(query, query_len, parsed, uint64_t(esp_timer_get_time()) / 1000000, response, response_len);
  xSemaphoreGive(self->cache_mutex_);
  return hit;
}
void DNShole::cache_insert(void *context, const uint8_t *query, size_t query_len, const DnsQuery &parsed,
                           const uint8_t *response, size_t response_len) {
  auto *self = static_cast<DNShole *>(context);
  if (!self->cache_mutex_) return;
  xSemaphoreTake(self->cache_mutex_, portMAX_DELAY);
  self->dns_cache_.insert(query, query_len, parsed, response, response_len, uint64_t(esp_timer_get_time()) / 1000000);
  xSemaphoreGive(self->cache_mutex_);
}

void DNShole::tcp_task_entry(void *arg) { static_cast<DNShole *>(arg)->tcp_loop(); vTaskDelete(nullptr); }
TcpAction DNShole::tcp_query(void *context, uint8_t *packet, size_t &length, DnsQuery &parsed) {
  auto *self = static_cast<DNShole *>(context);
  char domain[254];
  if (!parse_query(packet, length, domain, sizeof(domain), parsed)) return TcpAction::DROP;
  if (parsed.version) {
    length = local_response(packet, parsed, 0, true);
    return TcpAction::RESPOND;
  }
  ++self->queries_;
  xSemaphoreTake(self->list_mutex_, portMAX_DELAY);
  Match match = self->serving_ && self->filtering_enabled_.load()
      ? self->stores_[self->active_].match(domain) : Match::NO;
  if (match == Match::ERROR) {
    self->serving_ = false;
    self->report_requested_.store(true);
    ESP_LOGE(TAG, "List read failed; query dropped, future queries bypass filtering");
  }
  xSemaphoreGive(self->list_mutex_);
  if (match == Match::ERROR) return TcpAction::DROP;
  if (match == Match::YES) {
    ++self->blocked_;
    length = local_response(packet, parsed, 3);
    return TcpAction::RESPOND;
  }
  return TcpAction::FORWARD;
}
void DNShole::tcp_worker_entry(void *arg) { static_cast<DNShole *>(arg)->tcp_worker(); vTaskDelete(nullptr); }
void DNShole::tcp_worker() {
  unsigned index = tcp_buffer_index_.fetch_add(1);
  if (index >= TCP_WORKERS) return;
  auto &buffers = network_->tcp[index];
  for (;;) {
    int client;
    if (xQueueReceive(tcp_queue_, &client, portMAX_DELAY) != pdTRUE) continue;
    tcp_busy_since_[index].store(xTaskGetTickCount());
    tcp_busy_[index].store(true);
    static const TcpCacheHooks cache{cache_lookup, cache_insert};
    serve_tcp_client(client, upstream_, upstream_count_, 53, buffers.query, buffers.response, tcp_query, this, &cache);
    close(client);
    tcp_busy_[index].store(false);
  }
}
void DNShole::tcp_loop() {
  tcp_heartbeat_.store(xTaskGetTickCount());
  tcp_started_.store(true);
  for (;;) {
    tcp_heartbeat_.store(xTaskGetTickCount());
    int listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in local{}; local.sin_family = AF_INET; local.sin_port = htons(port_);
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    if (listener < 0 || bind(listener, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0 ||
        listen(listener, TCP_WORKERS) < 0) {
      if (listener >= 0) close(listener);
      ESP_LOGW(TAG, "Cannot listen for DNS over TCP; retrying");
      vTaskDelay(pdMS_TO_TICKS(5000));
      continue;
    }
    for (;;) {
      tcp_heartbeat_.store(xTaskGetTickCount());
      fd_set readfds; FD_ZERO(&readfds); FD_SET(listener, &readfds);
      timeval timeout{1, 0};
      int ready = select(listener + 1, &readfds, nullptr, nullptr, &timeout);
      if (ready == 0 || (ready < 0 && errno == EINTR)) continue;
      if (ready < 0) break;
      int client = accept(listener, nullptr, nullptr);
      if (client < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (xQueueSend(tcp_queue_, &client, 0) != pdTRUE) close(client);
    }
    close(listener);
  }
}

static int udp_socket() {
  int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd >= 0 && fcntl(fd, F_SETFL, O_NONBLOCK) < 0) { close(fd); return -1; }
  return fd;
}
void DNShole::run() {
  unsigned matching = 0;
  esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, nullptr);
  while (it) {
    const esp_partition_t *part = esp_partition_get(it);
    if (part && strncmp(part->label, "dnshole", 7) == 0) {
      ++matching;
      if (matching == 1) slots_[0] = part;
    }
    it = esp_partition_next(it);
  }
  if (matching > 1) {
    ESP_LOGE(TAG, "Found multiple dnshole* data partitions; list storage disabled");
    slots_[0] = slots_[1] = nullptr;
  }
  if (matching == 1 && slots_[0]) {
    // The first reader can address the entire partition; the second starts
    // at the half-way boundary for independent dual-copy updates.
    uint32_t half = split_slot_capacity(slots_[0]->size, slots_[0]->address);
    if (slots_[0]->address % 4096 == 0) {
      slot_size_[0] = slots_[0]->size & ~uint32_t(4095);
      slots_[1] = slots_[0];
      slot_size_[1] = half;
      slot_base_[1] = half;
    }
  }
  for (int i = 0; i < 2; ++i) {
    readers_[i].set(slots_[i], slot_base_[i], slot_size_[i]);
    if (slots_[i] && slot_size_[i]) ESP_LOGI(TAG, "List slot %d: %s + %u, capacity %u", i, slots_[i]->label,
                                               static_cast<unsigned>(slot_base_[i]), static_cast<unsigned>(slot_size_[i]));
  }
  load_active();
  active_flash_valid_ = active_ >= 0;
  reported_slot_capacity_.store(slot_size_[0]);
  uint8_t digest[32];
  bool known = active_ >= 0 && hash_slot(active_, digest);
  const size_t psram_caps = MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT;
  const size_t total_psram = heap_caps_get_total_size(psram_caps);
  const size_t free_psram = heap_caps_get_free_size(psram_caps);
  const uint32_t list_size = active_ >= 0 ? stores_[active_].size() : 0;
  const size_t cache_target = DnsCache::target_for_space(free_psram, list_size);
  if (active_ >= 0 && readers_[active_].cache(list_size))
    ESP_LOGI(TAG, "Cached active blocklist in PSRAM");
  // Allocate after the blocklist so answer caching never prevents its initial PSRAM load.
  cache_mutex_ = xSemaphoreCreateMutex();
  if (cache_mutex_) {
    dns_cache_.initialize([](size_t bytes, void *) -> void * {
      return heap_caps_malloc(bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }, nullptr, cache_target);
  }
  if (dns_cache_.capacity())
    ESP_LOGI(TAG, "DNS answer cache: %u entries in PSRAM (%u bytes)",
             static_cast<unsigned>(dns_cache_.capacity()),
             static_cast<unsigned>(dns_cache_.capacity() * DnsCache::bytes_per_entry()));
  else if (!total_psram)
    ESP_LOGI(TAG, "DNS answer cache unavailable: no usable PSRAM detected (absent, disabled, or initialization failed); forwarding normally");
  else if (cache_target < DnsCache::MIN_ENTRIES)
    ESP_LOGI(TAG, "DNS answer cache unavailable: PSRAM budget too small (total %u, free before list %u, list %u bytes; minimum %u entries); forwarding normally",
             static_cast<unsigned>(total_psram), static_cast<unsigned>(free_psram), static_cast<unsigned>(list_size),
             static_cast<unsigned>(DnsCache::MIN_ENTRIES));
  else if (!cache_mutex_)
    ESP_LOGI(TAG, "DNS answer cache unavailable: could not create cache mutex; forwarding normally");
  else
    ESP_LOGI(TAG, "DNS answer cache unavailable: PSRAM allocation failed (target %u entries, free %u, largest block %u bytes); forwarding normally",
             static_cast<unsigned>(cache_target), static_cast<unsigned>(heap_caps_get_free_size(psram_caps)),
             static_cast<unsigned>(heap_caps_get_largest_free_block(psram_caps)));
  xSemaphoreTake(list_mutex_, portMAX_DELAY);
  serving_ = active_ >= 0;
  list_initialized_ = true;
  digest_known_ = known;
  installed_time_ = known ? installed_time_for(digest) : 0;
  if (known) memcpy(active_digest_, digest, sizeof(digest));
  xSemaphoreGive(list_mutex_);
  bool task_started = false;
  if (update_url_) {
    task_started = xTaskCreate(update_task_entry, "dnshole_update", 12288, this, 1, nullptr) == pdPASS;
    if (!task_started) ESP_LOGE(TAG, "Could not create update task");
  }
  uint32_t reasons = update_prerequisites(matching, slot_size_[0] != 0,
      matching == 1 && slots_[0] && slots_[0]->encrypted, update_url_ != nullptr, task_started);
  update_prerequisites_.store(reasons);
  can_update_.store(reasons == 0);
  report_requested_.store(true);
  if (active_ >= 0) ESP_LOGI(TAG, "Validated %u domains (%u bytes)", (unsigned) stores_[active_].count(), (unsigned) stores_[active_].size());
  else ESP_LOGW(TAG, "No valid list; queries will be forwarded without filtering");
  // Reserve the UDP listener and one upstream socket per slot before starting DNS.
  int listener = udp_socket();
  auto &requests_ = network_->requests;
  auto release_udp_sockets = [&]() {
    if (listener >= 0) { close(listener); listener = -1; }
    for (auto &request : requests_) {
      if (request.fd >= 0) close(request.fd);
      request.fd = -1;
      request.active = false;
    }
  };
  size_t sockets_reserved = 0;
  if (listener >= 0) {
    for (auto &request : requests_) {
      request.fd = udp_socket();
      if (request.fd < 0) break;
      ++sockets_reserved;
    }
  }
  if (listener < 0 || sockets_reserved != UDP_SLOTS) {
    ESP_LOGE(TAG, "Cannot reserve DNS UDP sockets (%u of %u upstream sockets); DNS unavailable. Check lwIP socket capacity or lower dnshole.concurrency.udp and rebuild.",
             static_cast<unsigned>(sockets_reserved), static_cast<unsigned>(UDP_SLOTS));
    release_udp_sockets();
    dns_capacity_error_.store(6); report_requested_.store(true);
    return;
  }
  // Do not start either listener until every configured TCP worker exists.
  tcp_queue_ = xQueueCreate(TCP_WORKERS, sizeof(int));
  if (!tcp_queue_) {
    ESP_LOGE(TAG, "Cannot allocate DNS TCP queue; DNS unavailable. Lower dnshole.concurrency.tcp and rebuild.");
    release_udp_sockets();
    dns_capacity_error_.store(2); report_requested_.store(true);
    return;
  }
  TaskHandle_t workers[TCP_WORKERS]{};
  size_t started = 0;
  for (; started < TCP_WORKERS; ++started) {
    if (xTaskCreate(tcp_worker_entry, "dnshole_tcp_worker", TASK_STACK_BYTES, this, 2, &workers[started]) != pdPASS) break;
  }
  if (started != TCP_WORKERS) {
    ESP_LOGE(TAG, "Could not allocate DNS TCP worker %u of %u; DNS unavailable. Lower dnshole.concurrency.tcp and rebuild.",
             static_cast<unsigned>(started + 1), static_cast<unsigned>(TCP_WORKERS));
    for (size_t i = 0; i < started; ++i) vTaskDelete(workers[i]);
    vQueueDelete(tcp_queue_); tcp_queue_ = nullptr;
    release_udp_sockets();
    dns_capacity_error_.store(3); report_requested_.store(true);
    return;
  }
  // Probe peak TCP descriptors while UDP slots and worker stacks are allocated:
  // listener, active clients, queued clients, worker upstreams, one transient
  // accepted client, and one outgoing report. Reporting cannot compete while probing.
  constexpr size_t TCP_PROBE_COUNT = 3 * TCP_WORKERS + 3;
  int tcp_probe[TCP_PROBE_COUNT];
  size_t probed = 0;
  xSemaphoreTake(report_socket_mutex_, portMAX_DELAY);
  for (; probed < TCP_PROBE_COUNT; ++probed) {
    tcp_probe[probed] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (tcp_probe[probed] < 0) break;
  }
  for (size_t i = 0; i < probed; ++i) close(tcp_probe[i]);
  xSemaphoreGive(report_socket_mutex_);
  if (probed != TCP_PROBE_COUNT) {
    ESP_LOGE(TAG, "Cannot allocate expected DNS and reporting TCP sockets (%u of %u); DNS unavailable. Increase lwIP socket capacity or lower dnshole.concurrency.tcp and rebuild.",
             static_cast<unsigned>(probed), static_cast<unsigned>(TCP_PROBE_COUNT));
    for (size_t i = 0; i < started; ++i) vTaskDelete(workers[i]);
    vQueueDelete(tcp_queue_); tcp_queue_ = nullptr;
    release_udp_sockets();
    dns_capacity_error_.store(7); report_requested_.store(true);
    return;
  }
  if (xTaskCreate(tcp_task_entry, "dnshole_tcp", TASK_STACK_BYTES, this, 2, nullptr) != pdPASS) {
    ESP_LOGE(TAG, "Could not allocate DNS TCP task; DNS unavailable. Lower dnshole.concurrency values and rebuild.");
    for (size_t i = 0; i < started; ++i) vTaskDelete(workers[i]);
    vQueueDelete(tcp_queue_); tcp_queue_ = nullptr;
    release_udp_sockets();
    dns_capacity_error_.store(4); report_requested_.store(true);
    return;
  }
  auto try_next_upstream = [&](UdpRequest &request) {
    while (request.next_upstream < upstream_count_) {
      // Discard late datagrams before reusing this reserved socket.
      uint8_t discarded[MAX_DNS_PACKET + 1];
      for (unsigned i = 0; i < 32 && recv(request.fd, discarded, sizeof(discarded), 0) >= 0; ++i) {}
      sockaddr_in remote{}; remote.sin_family = AF_INET; remote.sin_port = htons(53);
      remote.sin_addr.s_addr = htonl(upstream_[request.next_upstream++]);
      if (request.fd >= 0 && connect(request.fd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0 &&
          send(request.fd, request.query, request.query_len, 0) == static_cast<int>(request.query_len)) {
        request.started = xTaskGetTickCount();
        request.active = true;
        return true;
      }
    }
    request.active = false;
    return false;
  };
  auto send_failure = [&](UdpRequest &request) {
    request.query[0] = request.client_id[0]; request.query[1] = request.client_id[1];
    size_t length = local_response(request.query, request.parsed, 2);
    sendto(listener, request.query, length, 0, reinterpret_cast<sockaddr *>(&request.client), request.client_len);
  };
  udp_heartbeat_.store(xTaskGetTickCount());
  udp_started_.store(true);
  auto &query_ = network_->query;
  auto &response_ = network_->response;
  auto &domain_ = network_->domain;
  unsigned ready_iterations = 0;
  for (;;) {
    udp_heartbeat_.store(xTaskGetTickCount());
    if (!listening_.load()) {
      if (listener < 0) listener = udp_socket();
      sockaddr_in local{}; local.sin_family = AF_INET; local.sin_port = htons(port_); local.sin_addr.s_addr = htonl(INADDR_ANY);
      if (listener < 0 || bind(listener, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0) {
        if (listener >= 0) close(listener);
        listener = -1;
        vTaskDelay(pdMS_TO_TICKS(1000)); continue;
      }
      listening_.store(true);
    }
    int active_fds[UDP_SLOTS];
    size_t active_count = 0;
    for (const auto &request : requests_)
      if (request.active) active_fds[active_count++] = request.fd;
    // Wake periodically even without traffic to check upstream deadlines and
    // the watchdog heartbeat. Ready sockets wake the loop immediately.
    int ready = wait_for_udp(listener, active_fds, active_count, 50);
    if (ready < 0) {
      if (errno == EINTR) continue;
      ESP_LOGW(TAG, "UDP select failed: %d", errno);
      vTaskDelay(pdMS_TO_TICKS(1000));
      // Probe the sockets below so existing receive-error recovery can run.
    }
    sockaddr_in client{}; socklen_t client_len = sizeof(client);
    int n = recvfrom(listener, query_, sizeof(query_), 0, reinterpret_cast<sockaddr *>(&client), &client_len);
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
      close(listener); listener = -1; listening_.store(false);
      for (auto &request : requests_) request.active = false;
      continue;
    }
    if (n > 0) {
      size_t query_len = static_cast<size_t>(n);
      DnsQuery parsed;
      if (parse_query(query_, query_len, domain_, sizeof(domain_), parsed)) {
        if (parsed.version) {
          size_t length = local_response(query_, parsed, 0, true);
          sendto(listener, query_, length, 0, reinterpret_cast<sockaddr *>(&client), client_len);
        } else {
          if (parsed.opt_offset) {
            query_[parsed.opt_offset + 3] = parsed.udp_size >> 8;
            query_[parsed.opt_offset + 4] = parsed.udp_size & 0xff;
          }
          ++queries_;
          xSemaphoreTake(list_mutex_, portMAX_DELAY);
          Match match = serving_ && filtering_enabled_.load() ? stores_[active_].match(domain_) : Match::NO;
          if (match == Match::ERROR) {
            serving_ = false; report_requested_.store(true);
            ESP_LOGE(TAG, "List read failed; query dropped, future queries bypass filtering");
          }
          xSemaphoreGive(list_mutex_);
          if (match == Match::YES) {
            ++blocked_;
            size_t length = local_response(query_, parsed, 3);
            sendto(listener, query_, length, 0, reinterpret_cast<sockaddr *>(&client), client_len);
          } else if (match == Match::NO) {
            size_t cached_len = 0;
            if (cache_lookup(this, query_, query_len, parsed, response_, cached_len)) {
              sendto(listener, response_, cached_len, 0, reinterpret_cast<sockaddr *>(&client), client_len);
            } else {
              UdpRequest *free = nullptr;
              for (auto &request : requests_) if (!request.active) { free = &request; break; }
              if (!free) {
                size_t length = local_response(query_, parsed, 2);
                sendto(listener, query_, length, 0, reinterpret_cast<sockaddr *>(&client), client_len);
              } else {
                free->client = client; free->client_len = client_len;
                free->query_len = query_len; free->parsed = parsed; free->next_upstream = 0;
                memcpy(free->query, query_, query_len);
                free->client_id[0] = query_[0]; free->client_id[1] = query_[1];
                const uint32_t transaction_id = esp_random();
                free->query[0] = static_cast<uint8_t>(transaction_id >> 8);
                free->query[1] = static_cast<uint8_t>(transaction_id);
                if (!try_next_upstream(*free)) send_failure(*free);
              }
            }
          }
        }
      }
    }
    for (auto &request : requests_) {
      if (!request.active) continue;
      int received = recv(request.fd, response_, sizeof(response_), 0);
      bool complete = received >= 0 && matches_response(response_, static_cast<size_t>(received), request.query, request.parsed);
      bool expired = (xTaskGetTickCount() - request.started) >= pdMS_TO_TICKS(TIMEOUT_MS);
      bool failed = received < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR;
      if (complete || expired || failed) {
        request.active = false;
        if (complete) {
          request.query[0] = response_[0] = request.client_id[0];
          request.query[1] = response_[1] = request.client_id[1];
          cache_insert(this, request.query, request.query_len, request.parsed, response_, static_cast<size_t>(received));
          sendto(listener, response_, received, 0, reinterpret_cast<sockaddr *>(&request.client), request.client_len);
        } else if (!try_next_upstream(request)) send_failure(request);
      }
    }
    // A continuously readable listener must not starve the idle task or other
    // lower-priority work. Idle waits and timeout checks do not require a yield.
    if (ready > 0) {
      if (++ready_iterations >= 32) { ready_iterations = 0; vTaskDelay(1); }
    } else {
      ready_iterations = 0;
    }
  }
}
}}  // namespace esphome::DNShole
