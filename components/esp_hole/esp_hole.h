#pragma once
#include "esphome/core/component.h"
#include "core.h"
#include "esp_partition.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "lwip/sockets.h"
#include <atomic>

namespace esphome { namespace esp_hole {
class PartitionReader : public Reader {
 public:
  void set(const esp_partition_t *p) { partition_ = p; }
  uint32_t capacity() const override { return partition_ ? partition_->size : 0; }
  bool read(uint32_t offset, void *out, size_t n) override {
    // Give the idle task time during validation of very large lists.
    if (++reads_ == 1024) { reads_ = 0; vTaskDelay(1); }
    return partition_ && offset <= partition_->size && n <= partition_->size - offset &&
           esp_partition_read(partition_, offset, out, n) == ESP_OK;
  }
 private:
  const esp_partition_t *partition_{nullptr};
  uint16_t reads_{0};
};
class EspHole : public Component {
 public:
  void add_upstream(uint32_t ip) { if (upstream_count_ < 4) upstream_[upstream_count_++] = ip; }
  void set_port(uint16_t port) { port_ = port; }
  void set_seed(const uint8_t *data, size_t size) { seed_ = data; seed_size_ = size; }
  void set_reporting(uint32_t host, uint16_t port, const char *name);
  void set_report_listen_port(uint16_t port) { report_listen_port_ = port; }
  void set_update_url(const char *url) { update_url_ = url; }
  void setup() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::LATE; }
 private:
  static void task_entry(void *arg);
  static void report_task_entry(void *arg);
  static void update_task_entry(void *arg);
  void update_loop();
  bool update_once();
  bool load_active();
  bool hash_slot(int slot, uint8_t *digest);
  void run();
  void report_loop();
  bool send_report();
  bool seed_empty_partition(const esp_partition_t *partition);
  PartitionReader readers_[2];
  Store stores_[2]{Store(readers_[0]), Store(readers_[1])};
  const esp_partition_t *slots_[2]{};
  SemaphoreHandle_t list_mutex_{nullptr};
  int active_{-1};
  bool serving_{false};
  bool digest_known_{false};
  uint8_t active_digest_[32]{};
  const char *update_url_{nullptr};
  uint32_t upstream_[4]{};
  size_t upstream_count_{0};
  uint16_t port_{53};
  const uint8_t *seed_{nullptr};
  size_t seed_size_{0};
  uint32_t report_host_{0};
  uint16_t report_port_{8080};
  uint16_t report_listen_port_{5354};
  bool report_listening_{false};
  std::atomic<bool> update_requested_{false};
  // 0 = idle, 1 = updating, 2 = last update failed.
  std::atomic<uint8_t> update_state_{0};
  std::atomic<bool> report_requested_{false};
  char report_token_[33]{};
  char report_name_[33]{};
  // One query and one response, including a byte to detect oversize datagrams.
  uint8_t query_[513]{};
  uint8_t response_[513]{};
  char domain_[254]{};
};
}}  // namespace esphome::esp_hole
