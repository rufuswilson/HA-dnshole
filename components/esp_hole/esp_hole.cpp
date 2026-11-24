#include "esp_hole.h"
#include "esphome/core/log.h"
#include "lwip/inet.h"
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace esphome { namespace esp_hole {
static const char *const TAG = "esp_hole";
static constexpr uint32_t TASK_STACK_BYTES = 8192;
static constexpr uint32_t TIMEOUT_MS = 2000;
static constexpr size_t SEED_PARTITION_SIZE = 65536;
static constexpr size_t SEED_MAX_SIZE = 8192;
static constexpr uint32_t REPORT_STACK_BYTES = 8192;

void EspHole::set_reporting(uint32_t host, uint16_t port, const char *name) {
  report_host_ = host; report_port_ = port;
  snprintf(report_name_, sizeof(report_name_), "%s", name);
}

void EspHole::setup() {
  if (xTaskCreate(task_entry, "esp_hole", TASK_STACK_BYTES, this, 2, nullptr) != pdPASS) {
    ESP_LOGE(TAG, "Could not create DNS task");
    mark_failed();
  }
  if (report_host_ && xTaskCreate(report_task_entry, "esphole_report", REPORT_STACK_BYTES, this, 1, nullptr) != pdPASS)
    ESP_LOGE(TAG, "Could not create partition reporting task");
}
void EspHole::dump_config() {
  ESP_LOGCONFIG(TAG, "ESP-Hole prototype: UDP port %u, one upstream request, 512-byte packets", port_);
}
void EspHole::task_entry(void *arg) { static_cast<EspHole *>(arg)->run(); vTaskDelete(nullptr); }
void EspHole::report_task_entry(void *arg) { static_cast<EspHole *>(arg)->report_loop(); vTaskDelete(nullptr); }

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
void EspHole::report_loop() {
  for (;;) {
    bool sent = send_report();
    if (!sent) ESP_LOGW(TAG, "Could not send partition report");
    vTaskDelay(pdMS_TO_TICKS(sent ? 300000 : 30000));
  }
}
bool EspHole::send_report() {
  char body[4096];
  int used = snprintf(body, sizeof(body), "{\"node\":\"%s\",\"partitions\":[", report_name_);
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
        "%s{\"name\":\"%s\",\"type\":%u,\"subtype\":%u,\"offset\":%lu,\"size\":%lu}",
        count == 1 ? "" : ",", p->label, static_cast<unsigned>(p->type),
        static_cast<unsigned>(p->subtype), static_cast<unsigned long>(p->address),
        static_cast<unsigned long>(p->size));
    if (n < 0 || static_cast<size_t>(n) >= sizeof(body) - used) { esp_partition_iterator_release(it); return false; }
    used += n;
    it = esp_partition_next(it);
  }
  if (static_cast<size_t>(used) + 2 >= sizeof(body)) return false;
  body[used++] = ']'; body[used] = 0;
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

static int udp_socket() {
  int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (fd >= 0 && fcntl(fd, F_SETFL, O_NONBLOCK) < 0) { close(fd); return -1; }
  return fd;
}
bool EspHole::seed_empty_partition(const esp_partition_t *partition) {
  if (!seed_ || seed_size_ < 20 || seed_size_ > SEED_MAX_SIZE || !partition ||
      partition->size != SEED_PARTITION_SIZE || partition->encrypted) {
    ESP_LOGW(TAG, "Test seed requires an unencrypted 64 KiB esphole* partition");
    return false;
  }
  uint8_t buffer[256];
  for (size_t pos = 0; pos < partition->size; pos += sizeof(buffer)) {
    if (esp_partition_read(partition, pos, buffer, sizeof(buffer)) != ESP_OK) {
      ESP_LOGE(TAG, "Cannot read test partition"); return false;
    }
    for (uint8_t byte : buffer) {
      if (byte != 0xff) {
        ESP_LOGW(TAG, "Partition is not empty; test seed not written"); return false;
      }
    }
    vTaskDelay(1);
  }
  // Write the header last, so an interrupted write cannot look like a complete blob.
  for (size_t pos = 20; pos < seed_size_;) {
    size_t n = seed_size_ - pos;
    if (n > sizeof(buffer)) n = sizeof(buffer);
    memcpy(buffer, seed_ + pos, n);
    if (esp_partition_write(partition, pos, buffer, n) != ESP_OK) {
      ESP_LOGE(TAG, "Test seed write failed"); return false;
    }
    pos += n;
  }
  memcpy(buffer, seed_, 20);
  if (esp_partition_write(partition, 0, buffer, 20) != ESP_OK) {
    ESP_LOGE(TAG, "Test seed header write failed"); return false;
  }
  ESP_LOGI(TAG, "Wrote test seed; checking flash contents");
  return true;
}
void EspHole::run() {
  unsigned matching = 0;
  esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, nullptr);
  while (it) {
    const esp_partition_t *part = esp_partition_get(it);
    if (part && strncmp(part->label, "esphole", 7) == 0) {
      ++matching;
      // Sort by label so partition-table order does not change slot selection.
      if (!slots_[0] || strcmp(part->label, slots_[0]->label) < 0) {
        slots_[1] = slots_[0]; slots_[0] = part;
      } else if (!slots_[1] || strcmp(part->label, slots_[1]->label) < 0) slots_[1] = part;
    }
    it = esp_partition_next(it);
  }
  if (matching > 2) {
    ESP_LOGE(TAG, "Found more than two esphole* data partitions; list storage disabled");
    slots_[0] = slots_[1] = nullptr;
  }
  const esp_partition_t *partition = slots_[0];
  if (slots_[0]) ESP_LOGI(TAG, "List slot 0: %s", slots_[0]->label);
  if (slots_[1]) ESP_LOGI(TAG, "List slot 1: %s", slots_[1]->label);
  readers_[0].set(slots_[0]); readers_[1].set(slots_[1]);
  list_mutex_ = xSemaphoreCreateMutex();
  if (!list_mutex_) { ESP_LOGE(TAG, "Cannot create list mutex"); return; }
  if (!load_active()) {
    if (seed_ && seed_empty_partition(partition) && stores_[0].validate()) active_ = 0;
  }
  serving_ = active_ >= 0;
  if (update_url_ && xTaskCreate(update_task_entry, "esphole_update", 12288, this, 1, nullptr) != pdPASS)
    ESP_LOGE(TAG, "Could not create update task");
  if (active_ >= 0) ESP_LOGI(TAG, "Validated %u domains (%u bytes)", (unsigned) stores_[active_].count(), (unsigned) stores_[active_].size());
  else ESP_LOGW(TAG, "No valid list; queries will be forwarded without filtering");
  int listener = -1, upstream = -1;
  sockaddr_in client{}; socklen_t client_len = sizeof(client);
  size_t query_len = 0;
  TickType_t started = 0;
  size_t next_upstream = 0;
  auto try_next_upstream = [&]() {
    while (next_upstream < upstream_count_) {
      upstream = udp_socket();
      sockaddr_in remote{}; remote.sin_family = AF_INET; remote.sin_port = htons(53);
      remote.sin_addr.s_addr = htonl(upstream_[next_upstream++]);
      if (upstream >= 0 && connect(upstream, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0 &&
          send(upstream, query_, query_len, 0) == static_cast<int>(query_len)) {
        started = xTaskGetTickCount();
        return true;
      }
      if (upstream >= 0) close(upstream);
      upstream = -1;
    }
    return false;
  };
  auto send_failure = [&]() {
    query_[2] = 0x80 | (query_[2] & 1); query_[3] = 0x02 | (query_[3] & 0x10);
    sendto(listener, query_, query_len, 0, reinterpret_cast<sockaddr *>(&client), client_len);
  };
  for (;;) {
    if (listener < 0) {
      listener = udp_socket();
      sockaddr_in local{}; local.sin_family = AF_INET; local.sin_port = htons(port_); local.sin_addr.s_addr = htonl(INADDR_ANY);
      if (listener < 0 || bind(listener, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0) {
        if (listener >= 0) close(listener);
        listener = -1;
        vTaskDelay(pdMS_TO_TICKS(1000)); continue;
      }
    }
    if (upstream < 0) {
      client_len = sizeof(client);
      int n = recvfrom(listener, query_, sizeof(query_), 0, reinterpret_cast<sockaddr *>(&client), &client_len);
      if (n > 0) {
        query_len = static_cast<size_t>(n);
        if (question(query_, query_len, domain_, sizeof(domain_))) {
          xSemaphoreTake(list_mutex_, portMAX_DELAY);
          Match match = serving_ ? stores_[active_].match(domain_) : Match::NO;
          if (match == Match::ERROR) {
            serving_ = false;
            ESP_LOGE(TAG, "List read failed; query dropped, future queries bypass filtering");
          }
          xSemaphoreGive(list_mutex_);
          if (match == Match::YES) {
            query_[2] = 0x80 | (query_[2] & 1); query_[3] = 0x03 | (query_[3] & 0x10);
            sendto(listener, query_, query_len, 0, reinterpret_cast<sockaddr *>(&client), client_len);
          } else if (match == Match::NO) {
            next_upstream = 0;
            if (!try_next_upstream()) send_failure();
          }
        }
      }
    } else {
      int n = recv(upstream, response_, sizeof(response_), 0);
      bool complete = n >= 12 && n <= 512 && response_[0] == query_[0] && response_[1] == query_[1] &&
                      (response_[2] & 0x80) && response_[4] == 0 && response_[5] == 1 &&
                      static_cast<size_t>(n) >= query_len && !memcmp(response_ + 12, query_ + 12, query_len - 12);
      bool expired = (xTaskGetTickCount() - started) >= pdMS_TO_TICKS(TIMEOUT_MS);
      bool failed = n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR;
      if (complete || expired || failed) {
        close(upstream); upstream = -1;
        if (complete) sendto(listener, response_, n, 0, reinterpret_cast<sockaddr *>(&client), client_len);
        else if (!try_next_upstream()) send_failure();
      }
    }
    vTaskDelay(pdMS_TO_TICKS(10));
  }
}
}}  // namespace esphome::esp_hole
