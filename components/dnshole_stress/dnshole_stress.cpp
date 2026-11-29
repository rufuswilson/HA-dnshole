#include "dnshole_stress.h"
#include "esphome/core/log.h"
#include "esphome/core/hal.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "lwip/sockets.h"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cmath>

namespace esphome { namespace dnshole_stress {
static const char *const TAG = "dnshole_stress";

void RunSwitch::write_state(bool state) { if (parent_) parent_->set_running(state); }
void Stress::setup() { run_switch_->report(false); if (status_) status_->publish_state("idle"); }
void Stress::dump_config() {
  ESP_LOGCONFIG(TAG, "DNS stress: %u q/s for %u s, max %u outstanding", rate_, duration_, max_in_flight_);
}

void Stress::set_running(bool run) {
  if (!run) { if (running_) finish("stopped"); else run_switch_->report(false); return; }
  if (running_) return;
  socket_ = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (socket_ < 0) { if (status_) status_->publish_state("socket error"); run_switch_->report(false); return; }
  sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_port = htons(port_); addr.sin_addr.s_addr = htonl(target_);
  if (connect(socket_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0 ||
      fcntl(socket_, F_SETFL, O_NONBLOCK) < 0) {
    close(socket_); socket_ = -1; if (status_) status_->publish_state("socket error"); run_switch_->report(false); return;
  }
  memset(pending_, 0, sizeof(pending_));
  attempted_ = sent_ = send_errors_ = window_full_ = responses_ = timeouts_ = cancelled_ = unmatched_ = 0;
  nxdomain_ = servfail_ = other_rcode_ = truncated_ = latency_max_ = 0; latency_sum_ = 0; in_flight_ = 0;
  nonce_ = esp_random(); next_id_ = static_cast<uint16_t>(esp_random());
  start_ms_ = last_publish_ = millis(); next_send_us_ = esp_timer_get_time(); running_ = true;
  if (status_) status_->publish_state("running");
  run_switch_->report(true);
  publish();
}

void Stress::send_query(uint32_t now) {
  ++attempted_;
  if (in_flight_ >= max_in_flight_) { ++window_full_; return; }
  Pending *slot = nullptr;
  for (auto &p : pending_) if (!p.active) { slot = &p; break; }
  if (!slot) { ++window_full_; return; }
  char name[254];
  if (unique_names_) snprintf(name, sizeof(name), "%08lx-%lu.%s", static_cast<unsigned long>(nonce_), static_cast<unsigned long>(attempted_), domain_.c_str());
  else snprintf(name, sizeof(name), "%s", domain_.c_str());
  uint8_t packet[267]{}; const uint16_t id = next_id_++;
  packet[0] = id >> 8; packet[1] = id; packet[2] = 1; packet[5] = 1;
  size_t pos = 12; const char *label = name;
  while (*label) {
    const char *dot = strchr(label, '.'); size_t len = dot ? static_cast<size_t>(dot - label) : strlen(label);
    packet[pos++] = static_cast<uint8_t>(len); memcpy(packet + pos, label, len); pos += len;
    if (!dot) break;
    label = dot + 1;
  }
  packet[pos++] = 0; packet[pos++] = 0; packet[pos++] = static_cast<uint8_t>(query_type_); packet[pos++] = 0; packet[pos++] = 1;
  if (send(socket_, packet, pos, 0) != static_cast<int>(pos)) { ++send_errors_; return; }
  slot->active = true; slot->id = id; slot->sent_ms = now; slot->length = pos - 12;
  memcpy(slot->question, packet + 12, slot->length); ++sent_; ++in_flight_;
}

void Stress::receive_replies(uint32_t now) {
  uint8_t packet[1232];
  for (int n = 0; n < 32; ++n) {
    int len = recv(socket_, packet, sizeof(packet), MSG_DONTWAIT);
    if (len < 0) break;
    if (len < 12 || !(packet[2] & 0x80) || (packet[2] & 0x78) || packet[4] != 0 || packet[5] != 1) { ++unmatched_; continue; }
    uint16_t id = (packet[0] << 8) | packet[1]; Pending *slot = nullptr;
    for (auto &p : pending_) if (p.active && p.id == id) { slot = &p; break; }
    if (!slot || len < 12 + slot->length || memcmp(packet + 12, slot->question, slot->length)) { ++unmatched_; continue; }
    slot->active = false; --in_flight_; ++responses_;
    uint32_t elapsed = now - slot->sent_ms; latency_sum_ += elapsed; if (elapsed > latency_max_) latency_max_ = elapsed;
    unsigned code = packet[3] & 15; if (code == 3) ++nxdomain_; else if (code == 2) ++servfail_; else if (code) ++other_rcode_;
    if (packet[2] & 2) ++truncated_;
  }
}

void Stress::loop() {
  if (!running_) return;
  uint32_t now = millis();
  for (auto &p : pending_) if (p.active && now - p.sent_ms >= timeout_) { p.active = false; --in_flight_; ++timeouts_; }
  receive_replies(now);
  if (now - start_ms_ < duration_ * 1000UL) {
    int64_t current = esp_timer_get_time();
    // ESPHome's loop can be slower than the requested spacing. Allow a small
    // bounded batch, but discard older backlog after a longer scheduling delay.
    const int64_t interval = 1000000 / rate_;
    if (current - next_send_us_ > 15 * interval) next_send_us_ = current - 15 * interval;
    for (int i = 0; i < 16 && current >= next_send_us_; ++i) {
      send_query(now); next_send_us_ += interval;
    }
  } else if (!in_flight_) { finish("complete"); return; }
  if (now - last_publish_ >= 1000) { publish(); last_publish_ = now; }
}

void Stress::finish(const char *state) {
  cancelled_ += in_flight_; in_flight_ = 0;
  close(socket_); socket_ = -1; running_ = false;
  if (status_) status_->publish_state(state);
  run_switch_->report(false);
  publish();
}
void Stress::publish() {
#define PUBLISH(name) if (name##_sensor_) name##_sensor_->publish_state(name##_)
  PUBLISH(attempted); PUBLISH(sent); PUBLISH(send_errors); PUBLISH(window_full); PUBLISH(responses);
  PUBLISH(timeouts); PUBLISH(cancelled); PUBLISH(unmatched); PUBLISH(nxdomain); PUBLISH(servfail); PUBLISH(other_rcode); PUBLISH(truncated);
#undef PUBLISH
  if (latency_mean_sensor_) latency_mean_sensor_->publish_state(responses_ ? static_cast<float>(latency_sum_) / responses_ : NAN);
  if (latency_max_sensor_) latency_max_sensor_->publish_state(responses_ ? static_cast<float>(latency_max_) : NAN);
}
} }
