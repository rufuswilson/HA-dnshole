#include "dnshole.h"
#include "esphome/core/log.h"
#include "esphome/core/hal.h"
#include "esphome/core/application.h"
#include "lwip/inet.h"
#include "esp_random.h"
#include "esp_ota_ops.h"
#include "esp_image_format.h"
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
static constexpr uint32_t REPORT_STACK_BYTES = 8192;

void FilteringSwitch::write_state(bool state) {
  parent_->set_filtering_enabled(state);
  publish_state(state);
}

void DNShole::loop() {
  uint32_t now = millis();
  if (published_ && now - last_publish_ < 1000) return;
  last_publish_ = now;
  if (!published_ && filtering_switch_) filtering_switch_->publish_state(filtering_enabled_.load());
  published_ = true;
  if (dns_status_) dns_status_->publish_state(listening_.load());
  if (filtering_status_) filtering_status_->publish_state(listening_.load() && serving_.load() && filtering_enabled_.load());
  if (queries_sensor_) queries_sensor_->publish_state(queries_.load());
  if (blocked_sensor_) blocked_sensor_->publish_state(blocked_.load());
  if (list_installed_sensor_ && list_mutex_) {
    xSemaphoreTake(list_mutex_, portMAX_DELAY);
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
  if (xTaskCreate(task_entry, "DNShole", TASK_STACK_BYTES, this, 2, nullptr) != pdPASS) {
    ESP_LOGE(TAG, "Could not create DNS task");
    mark_failed();
  }
  if (report_host_) {
    const auto name = App.get_name();
    if (name.empty() || name.size() >= sizeof(report_name_)) {
      ESP_LOGE(TAG, "ESPHome name is too long for reporting");
    } else {
      memcpy(report_name_, name.c_str(), name.size());
      report_name_[name.size()] = '\0';
      if (xTaskCreate(report_task_entry, "dnshole_report", REPORT_STACK_BYTES, this, 1, nullptr) != pdPASS)
        ESP_LOGE(TAG, "Could not create partition reporting task");
    }
  }
}
void DNShole::dump_config() {
  ESP_LOGCONFIG(TAG, "DNShole prototype: UDP and TCP port %u, bounded DNS packets", port_);
}
void DNShole::task_entry(void *arg) { static_cast<DNShole *>(arg)->run(); vTaskDelete(nullptr); }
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
    bool sent = send_report();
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
      char message[64];
      int n = recv(fd, message, sizeof(message), 0);
      elapsed = xTaskGetTickCount() - started;
      const char report_prefix[] = "DNSHOLE_REPORT_V1 ";
      const char update_prefix[] = "DNSHOLE_UPDATE_V1 ";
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
  char body[4096];
  char digest_json[67] = "null";
  uint32_t list_offset = 0, list_size = 0;
  uint64_t installed = 0;
  xSemaphoreTake(list_mutex_, portMAX_DELAY);
  if (serving_ && active_ >= 0 && slots_[active_]) {
    list_offset = slots_[active_]->address;
    list_size = stores_[active_].size();
    installed = installed_time_;
  }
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
  uint8_t update_state = update_state_.load();
  const char *update_status = update_state == 1 ? "updating" : update_state == 2 ? "error" : "idle";
  int used = report_listening_
      ? snprintf(body, sizeof(body), "{\"node\":\"%s\",\"list_sha256\":%s,\"update_state\":\"%s\",\"dns_port\":%u,\"refresh_port\":%u,\"refresh_token\":\"%s\",\"can_update\":%s,\"partitions\":[", report_name_, digest_json, update_status, static_cast<unsigned>(port_), static_cast<unsigned>(report_listen_port_), report_token_, update_url_ ? "true" : "false")
      : snprintf(body, sizeof(body), "{\"node\":\"%s\",\"list_sha256\":%s,\"update_state\":\"%s\",\"dns_port\":%u,\"partitions\":[", report_name_, digest_json, update_status, static_cast<unsigned>(port_));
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
  int n = snprintf(body + used, sizeof(body) - used,
                   ",\"component_version\":\"%s\",\"list_installed_at\":%llu",
                   COMPONENT_VERSION, static_cast<unsigned long long>(installed));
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
  auto &buffers = tcp_buffers_[index];
  for (;;) {
    int client;
    if (xQueueReceive(tcp_queue_, &client, portMAX_DELAY) != pdTRUE) continue;
    serve_tcp_client(client, upstream_, upstream_count_, 53, buffers.query, buffers.response, tcp_query, this);
    close(client);
  }
}
void DNShole::tcp_loop() {
  tcp_queue_ = xQueueCreate(TCP_WORKERS, sizeof(int));
  if (!tcp_queue_) { ESP_LOGE(TAG, "Cannot create TCP client queue"); return; }
  unsigned workers = 0;
  for (size_t i = 0; i < TCP_WORKERS; ++i) {
    if (xTaskCreate(tcp_worker_entry, "dnshole_tcp_worker", TASK_STACK_BYTES, this, 2, nullptr) == pdPASS) ++workers;
    else ESP_LOGE(TAG, "Could not create DNS TCP worker");
  }
  if (!workers) { ESP_LOGE(TAG, "No DNS TCP workers available"); return; }
  for (;;) {
    int listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in local{}; local.sin_family = AF_INET; local.sin_port = htons(port_);
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    if (listener < 0 || bind(listener, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0 ||
        listen(listener, 2) < 0) {
      if (listener >= 0) close(listener);
      ESP_LOGW(TAG, "Cannot listen for DNS over TCP; retrying");
      vTaskDelay(pdMS_TO_TICKS(5000));
      continue;
    }
    for (;;) {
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
      // Sort by label so partition-table order does not change slot selection.
      if (!slots_[0] || strcmp(part->label, slots_[0]->label) < 0) {
        slots_[1] = slots_[0]; slots_[0] = part;
      } else if (!slots_[1] || strcmp(part->label, slots_[1]->label) < 0) slots_[1] = part;
    }
    it = esp_partition_next(it);
  }
  if (matching > 2) {
    ESP_LOGE(TAG, "Found more than two dnshole* data partitions; list storage disabled");
    slots_[0] = slots_[1] = nullptr;
  }
  if (slots_[0]) ESP_LOGI(TAG, "List slot 0: %s", slots_[0]->label);
  if (slots_[1]) ESP_LOGI(TAG, "List slot 1: %s", slots_[1]->label);
  readers_[0].set(slots_[0]); readers_[1].set(slots_[1]);
  load_active();
  uint8_t digest[32];
  bool known = active_ >= 0 && hash_slot(active_, digest);
  xSemaphoreTake(list_mutex_, portMAX_DELAY);
  serving_ = active_ >= 0;
  digest_known_ = known;
  installed_time_ = known ? installed_time_for(digest) : 0;
  if (known) memcpy(active_digest_, digest, sizeof(digest));
  xSemaphoreGive(list_mutex_);
  report_requested_.store(true);
  if (update_url_ && xTaskCreate(update_task_entry, "dnshole_update", 12288, this, 1, nullptr) != pdPASS)
    ESP_LOGE(TAG, "Could not create update task");
  if (active_ >= 0) ESP_LOGI(TAG, "Validated %u domains (%u bytes)", (unsigned) stores_[active_].count(), (unsigned) stores_[active_].size());
  else ESP_LOGW(TAG, "No valid list; queries will be forwarded without filtering");
  if (xTaskCreate(tcp_task_entry, "dnshole_tcp", TASK_STACK_BYTES, this, 2, nullptr) != pdPASS)
    ESP_LOGE(TAG, "Could not create DNS TCP task");
  int listener = -1;
  auto try_next_upstream = [&](UdpRequest &request) {
    while (request.next_upstream < upstream_count_) {
      request.fd = udp_socket();
      sockaddr_in remote{}; remote.sin_family = AF_INET; remote.sin_port = htons(53);
      remote.sin_addr.s_addr = htonl(upstream_[request.next_upstream++]);
      if (request.fd >= 0 && connect(request.fd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) == 0 &&
          send(request.fd, request.query, request.query_len, 0) == static_cast<int>(request.query_len)) {
        request.started = xTaskGetTickCount();
        return true;
      }
      if (request.fd >= 0) close(request.fd);
      request.fd = -1;
    }
    return false;
  };
  auto send_failure = [&](UdpRequest &request) {
    size_t length = local_response(request.query, request.parsed, 2);
    sendto(listener, request.query, length, 0, reinterpret_cast<sockaddr *>(&request.client), request.client_len);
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
      listening_.store(true);
    }
    sockaddr_in client{}; socklen_t client_len = sizeof(client);
    int n = recvfrom(listener, query_, sizeof(query_), 0, reinterpret_cast<sockaddr *>(&client), &client_len);
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
      close(listener); listener = -1; listening_.store(false);
      for (auto &request : requests_) { if (request.fd >= 0) close(request.fd); request.fd = -1; }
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
            UdpRequest *free = nullptr;
            for (auto &request : requests_) if (request.fd < 0) { free = &request; break; }
            if (!free) {
              size_t length = local_response(query_, parsed, 2);
              sendto(listener, query_, length, 0, reinterpret_cast<sockaddr *>(&client), client_len);
            } else {
              free->client = client; free->client_len = client_len;
              free->query_len = query_len; free->parsed = parsed; free->next_upstream = 0;
              memcpy(free->query, query_, query_len);
              if (!try_next_upstream(*free)) send_failure(*free);
            }
          }
        }
      }
    }
    for (auto &request : requests_) {
      if (request.fd < 0) continue;
      int received = recv(request.fd, response_, sizeof(response_), 0);
      bool complete = received >= 0 && matches_response(response_, static_cast<size_t>(received), request.query, request.parsed);
      bool expired = (xTaskGetTickCount() - request.started) >= pdMS_TO_TICKS(TIMEOUT_MS);
      bool failed = received < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR;
      if (complete || expired || failed) {
        close(request.fd); request.fd = -1;
        if (complete) sendto(listener, response_, received, 0, reinterpret_cast<sockaddr *>(&request.client), request.client_len);
        else if (!try_next_upstream(request)) send_failure(request);
      }
    }
    vTaskDelay(pdMS_TO_TICKS(10));
  }
}
}}  // namespace esphome::DNShole
