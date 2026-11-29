#pragma once
#include "esphome/core/component.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/components/switch/switch.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include <cstdint>
#include <string>

namespace esphome { namespace dnshole_stress {
class Stress;
class RunSwitch : public switch_::Switch {
 public:
  void set_parent(Stress *parent) { parent_ = parent; }
  void report(bool state) { publish_state(state); }
 protected:
  void write_state(bool state) override;
  Stress *parent_{nullptr};
};

class Stress : public Component {
 public:
  void set_target(uint32_t v) { target_ = v; }
  void set_port(uint16_t v) { port_ = v; }
  void set_domain(const std::string &v) { domain_ = v; }
  void set_unique_names(bool v) { unique_names_ = v; }
  void set_query_type(uint16_t v) { query_type_ = v; }
  void set_rate(uint32_t v) { rate_ = v; }
  void set_duration(uint32_t v) { duration_ = v; }
  void set_timeout(uint32_t v) { timeout_ = v; }
  void set_max_in_flight(uint16_t v) { max_in_flight_ = v; }
  void set_run_switch(RunSwitch *v) { run_switch_ = v; }
  void set_status_sensor(text_sensor::TextSensor *v) { status_ = v; }
#define STRESS_SENSOR(name) void set_##name##_sensor(sensor::Sensor *v) { name##_sensor_ = v; }
  STRESS_SENSOR(attempted) STRESS_SENSOR(sent) STRESS_SENSOR(send_errors)
  STRESS_SENSOR(window_full) STRESS_SENSOR(responses) STRESS_SENSOR(timeouts) STRESS_SENSOR(cancelled)
  STRESS_SENSOR(unmatched) STRESS_SENSOR(nxdomain) STRESS_SENSOR(servfail)
  STRESS_SENSOR(other_rcode) STRESS_SENSOR(truncated) STRESS_SENSOR(latency_mean)
  STRESS_SENSOR(latency_max)
#undef STRESS_SENSOR
  void setup() override;
  void loop() override;
  void dump_config() override;
  void set_running(bool run);
 protected:
  struct Pending { bool active; uint16_t id; uint16_t length; uint32_t sent_ms; uint8_t question[255]; };
  void send_query(uint32_t now);
  void receive_replies(uint32_t now);
  void publish();
  void finish(const char *status);
  uint32_t target_{0}, rate_{10}, duration_{30}, timeout_{5000};
  uint16_t port_{53}, query_type_{1}, max_in_flight_{32};
  std::string domain_;
  bool unique_names_{false}, running_{false};
  int socket_{-1};
  uint16_t next_id_{0}, in_flight_{0};
  uint32_t nonce_{0}, start_ms_{0}, last_publish_{0};
  int64_t next_send_us_{0};
  Pending pending_[128]{};
  uint32_t attempted_{0}, sent_{0}, send_errors_{0}, window_full_{0}, responses_{0};
  uint32_t timeouts_{0}, cancelled_{0}, unmatched_{0}, nxdomain_{0}, servfail_{0}, other_rcode_{0}, truncated_{0};
  uint64_t latency_sum_{0};
  uint32_t latency_max_{0};
  RunSwitch *run_switch_{nullptr};
  text_sensor::TextSensor *status_{nullptr};
#define STRESS_SENSOR(name) sensor::Sensor *name##_sensor_{nullptr};
  STRESS_SENSOR(attempted) STRESS_SENSOR(sent) STRESS_SENSOR(send_errors)
  STRESS_SENSOR(window_full) STRESS_SENSOR(responses) STRESS_SENSOR(timeouts) STRESS_SENSOR(cancelled)
  STRESS_SENSOR(unmatched) STRESS_SENSOR(nxdomain) STRESS_SENSOR(servfail)
  STRESS_SENSOR(other_rcode) STRESS_SENSOR(truncated) STRESS_SENSOR(latency_mean)
  STRESS_SENSOR(latency_max)
#undef STRESS_SENSOR
};
} }
