#pragma once
#include "esphome/core/defines.h"
#include "esphome/core/component.h"
#include "esphome/components/binary_sensor/binary_sensor.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/components/switch/switch.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "core.h"
#include "dns_tcp.h"
#include "esp_partition.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "freertos/queue.h"
#include "lwip/sockets.h"
#include <atomic>

namespace esphome { namespace DNShole {
static constexpr char COMPONENT_VERSION[] = "0.1.0";
class DNShole;
class FilteringSwitch : public switch_::Switch {
 public:
  void set_parent(DNShole *parent) { parent_ = parent; }
 protected:
  void write_state(bool state) override;
  DNShole *parent_{nullptr};
};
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
class DNShole : public Component {
 public:
  void add_upstream(uint32_t ip) { if (upstream_count_ < 4) upstream_[upstream_count_++] = ip; }
  void set_port(uint16_t port) { port_ = port; }
  void set_reporting(uint32_t host, uint16_t port);
#ifdef USE_DNSHOLE_SIGNATURE_VERIFICATION
  void set_publisher_public_key(const char *key) { publisher_public_key_ = key; }
#endif
  void set_report_listen_port(uint16_t port) { report_listen_port_ = port; }
  void set_update_url(const char *url) { update_url_ = url; }
  void set_dns_status(binary_sensor::BinarySensor *s) { dns_status_ = s; }
  void set_filtering_status(binary_sensor::BinarySensor *s) { filtering_status_ = s; }
  void set_queries_sensor(sensor::Sensor *s) { queries_sensor_ = s; }
  void set_blocked_sensor(sensor::Sensor *s) { blocked_sensor_ = s; }
  void set_filtering_switch(FilteringSwitch *s) { filtering_switch_ = s; }
  void set_list_installed_sensor(text_sensor::TextSensor *s) { list_installed_sensor_ = s; }
  void set_filtering_enabled(bool enabled) { filtering_enabled_.store(enabled); }
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::LATE; }
 private:
  static void task_entry(void *arg);
  static void tcp_task_entry(void *arg);
  static void tcp_worker_entry(void *arg);
  static TcpAction tcp_query(void *context, uint8_t *packet, size_t &length, DnsQuery &parsed);
  void tcp_loop();
  void tcp_worker();
  static void report_task_entry(void *arg);
  static void update_task_entry(void *arg);
  void update_loop();
  bool update_once();
  bool load_active();
  bool hash_slot(int slot, uint8_t *digest);
  uint64_t installed_time_for(const uint8_t *digest);
  void run();
  void report_loop();
  bool send_report();
  PartitionReader readers_[2];
  Store stores_[2]{Store(readers_[0]), Store(readers_[1])};
  const esp_partition_t *slots_[2]{};
  SemaphoreHandle_t list_mutex_{nullptr};
  int active_{-1};
  std::atomic<bool> serving_{false};
  std::atomic<bool> listening_{false};
  std::atomic<bool> filtering_enabled_{true};
  std::atomic<uint32_t> queries_{0}, blocked_{0};
  binary_sensor::BinarySensor *dns_status_{nullptr}, *filtering_status_{nullptr};
  sensor::Sensor *queries_sensor_{nullptr}, *blocked_sensor_{nullptr};
  FilteringSwitch *filtering_switch_{nullptr};
  text_sensor::TextSensor *list_installed_sensor_{nullptr};
  uint64_t installed_time_{0};  // Protected by list_mutex_.
  uint64_t published_installed_time_{0};
  bool installed_time_published_{false};
  uint32_t last_publish_{0};
  bool published_{false};
  bool digest_known_{false};
  uint8_t active_digest_[32]{};
  const char *update_url_{nullptr};
  uint32_t upstream_[4]{};
  size_t upstream_count_{0};
  uint16_t port_{53};
  uint32_t report_host_{0};
#ifdef USE_DNSHOLE_SIGNATURE_VERIFICATION
  const char *publisher_public_key_{nullptr};
#endif
  uint16_t report_port_{8080};
  uint16_t report_listen_port_{5354};
  bool report_listening_{false};
  std::atomic<bool> update_requested_{false};
  // 0 = idle, 1 = updating, 2 = last update failed.
  std::atomic<uint8_t> update_state_{0};
  std::atomic<bool> report_requested_{false};
  char report_token_[33]{};
  char report_name_[33]{};
  static constexpr size_t UDP_SLOTS = 4;
  static constexpr size_t TCP_WORKERS = 2;
  struct UdpRequest {
    int fd{-1};
    sockaddr_in client{};
    socklen_t client_len{0};
    uint8_t query[MAX_DNS_PACKET + 1]{};
    size_t query_len{0};
    DnsQuery parsed{};
    size_t next_upstream{0};
    TickType_t started{0};
  };
  UdpRequest requests_[UDP_SLOTS]{};
  uint8_t query_[MAX_DNS_PACKET + 1]{};
  uint8_t response_[MAX_DNS_PACKET + 1]{};
  char domain_[254]{};
  struct TcpBuffers {
    uint8_t query[MAX_DNS_PACKET]{};
    uint8_t response[MAX_TCP_DNS_RESPONSE]{};
  } tcp_buffers_[TCP_WORKERS]{};
  QueueHandle_t tcp_queue_{nullptr};
  std::atomic<unsigned> tcp_buffer_index_{0};
};
}}  // namespace esphome::DNShole
