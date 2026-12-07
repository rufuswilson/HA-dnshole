#pragma once
#include "update_prerequisites.h"
#include "update_error.h"
#include "esphome/core/defines.h"
#include "esphome/core/component.h"
#include "esphome/components/binary_sensor/binary_sensor.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/components/switch/switch.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "core.h"
#include "dns_tcp.h"
#include "dns_cache.h"
#include "esp_partition.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "freertos/queue.h"
#include "lwip/sockets.h"
#include <atomic>
#include <cstring>

namespace esphome { namespace DNShole {
static constexpr char COMPONENT_VERSION[] = "0.2.7";
class DNShole;
bool flash_reservation(uint32_t capacity, uint32_t half, uint32_t manual_size, uint32_t &reserved, uint32_t &copies);
class FilteringSwitch : public switch_::Switch {
 public:
  void set_parent(DNShole *parent) { parent_ = parent; }
 protected:
  void write_state(bool state) override;
  DNShole *parent_{nullptr};
};
class PartitionReader : public Reader {
 public:
  void set(const esp_partition_t *p, uint32_t base, uint32_t size) { partition_ = p; base_ = base; size_ = size; }
  void clear_cache() { if (cache_) { heap_caps_free(cache_); cache_allocated_.fetch_sub(cache_size_); cache_copies_.fetch_sub(1); } cache_ = nullptr; cache_size_ = 0; }
  bool cached() const { return cache_ != nullptr; }
  uint32_t cache_size() const { return cache_size_; }
  uint32_t allocated() const { return cache_allocated_.load(); }
  uint32_t allocated_copies() const { return cache_copies_.load(); }
  // Pass the list mutex when this reader is already serving DNS queries.
  bool cache(uint32_t size, SemaphoreHandle_t mutex = nullptr);
  uint32_t capacity() const override { return partition_ ? size_ : 0; }
  bool read(uint32_t offset, void *out, size_t n) override {
    if (cache_ && offset <= cache_size_ && n <= cache_size_ - offset) {
      memcpy(out, cache_ + offset, n); return true;
    }
    // Give the idle task time during validation of very large lists.
    if (++reads_ == 1024) { reads_ = 0; vTaskDelay(1); }
    return partition_ && offset <= size_ && n <= size_ - offset &&
           esp_partition_read(partition_, base_ + offset, out, n) == ESP_OK;
  }
 private:
  const esp_partition_t *partition_{nullptr};
  uint32_t base_{0}, size_{0};
  uint8_t *cache_{nullptr};
  uint32_t cache_size_{0};
  std::atomic<uint32_t> cache_allocated_{0};
  std::atomic<uint32_t> cache_copies_{0};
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
  static bool cache_lookup(void *, const uint8_t *, size_t, const DnsQuery &, uint8_t *, size_t &);
  static void cache_insert(void *, const uint8_t *, size_t, const DnsQuery &, const uint8_t *, size_t);
  void tcp_loop();
  void tcp_worker();
  static void report_task_entry(void *arg);
  static void update_task_entry(void *arg);
  static void watchdog_task_entry(void *arg);
  void watchdog_loop();
  void update_loop();
  UpdateError update_once();
  bool load_active();
  bool hash_slot(int slot, uint8_t *digest);
  bool cache_list_with_recovery(int slot, uint32_t size, SemaphoreHandle_t mutex = nullptr);
  uint64_t installed_time_for(const uint8_t *digest);
  void run();
  void report_loop();
  bool send_report();
  PartitionReader readers_[2];
  Store stores_[2]{Store(readers_[0]), Store(readers_[1])};
  const esp_partition_t *slots_[2]{};
  uint32_t slot_base_[2]{}, slot_size_[2]{};
  SemaphoreHandle_t list_mutex_{nullptr};
  SemaphoreHandle_t report_socket_mutex_{nullptr};
  SemaphoreHandle_t cache_mutex_{nullptr};
  DnsCache dns_cache_{};
  int active_{-1};
  bool active_flash_valid_{false};  // Protected by list_mutex_.
  // 0 unknown, 1 single flash/no cache, 2 dual flash/no cache,
  // 3 single flash/one cache, 4 dual flash/one cache,
  // 5 single flash/two caches, 6 dual flash/two caches.
  std::atomic<unsigned> update_mode_{0};
  std::atomic<bool> serving_{false};
  std::atomic<bool> listening_{false};
  std::atomic<uint32_t> udp_heartbeat_{0}, tcp_heartbeat_{0};
  std::atomic<bool> udp_started_{false}, tcp_started_{false};
  std::atomic<unsigned> dns_capacity_error_{0};
  std::atomic<bool> tcp_busy_[DNSHOLE_TCP_WORKERS]{};
  std::atomic<uint32_t> tcp_busy_since_[DNSHOLE_TCP_WORKERS]{};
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
  bool list_initialized_{false};  // Protected by list_mutex_.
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
  std::atomic<bool> can_update_{false};
  std::atomic<uint32_t> reported_slot_capacity_{0};
  std::atomic<uint32_t> update_prerequisites_{UPDATE_INITIALIZING};
  // Low byte: 0 = idle, 1 = updating, 2 = failed; high byte: UpdateError.
  std::atomic<uint16_t> update_state_{0};
  // High byte: phase (0 checking, 1 downloading, 2 copying, 3 verifying,
  // 4 installing); low byte: percentage, or 255 when not measurable.
  std::atomic<uint16_t> update_progress_{255};
  std::atomic<bool> report_requested_{false};
  char report_token_[33]{};
  char report_name_[33]{};
  static constexpr size_t UDP_SLOTS = DNSHOLE_UDP_SLOTS;
  static constexpr size_t TCP_WORKERS = DNSHOLE_TCP_WORKERS;
  struct UdpRequest {
    int fd{-1};
    bool active{false};
    uint8_t client_id[2]{};
    sockaddr_in client{};
    socklen_t client_len{0};
    uint8_t query[MAX_DNS_PACKET + 1]{};
    size_t query_len{0};
    DnsQuery parsed{};
    size_t next_upstream{0};
    TickType_t started{0};
  };
  struct TcpBuffers {
    uint8_t query[MAX_DNS_PACKET]{};
    uint8_t response[MAX_TCP_DNS_RESPONSE]{};
  };
  struct NetworkBuffers {
    UdpRequest requests[UDP_SLOTS]{};
    uint8_t query[MAX_DNS_PACKET + 1]{};
    uint8_t response[MAX_DNS_PACKET + 1]{};
    char domain[254]{};
    TcpBuffers tcp[TCP_WORKERS]{};
  };
  NetworkBuffers *network_{nullptr};
  QueueHandle_t tcp_queue_{nullptr};
  std::atomic<unsigned> tcp_buffer_index_{0};
};
}}  // namespace esphome::DNShole
