# DNShole stress tester (experimental)

`dnshole_stress` is a separate ESPHome external component for a second ESP32. It sends bounded UDP DNS traffic directly to the configured IPv4 address. It does not depend on the DNShole dashboard, the normal `dnshole` component, or a separate Home Assistant app. The ESPHome native API exposes the run switch and optional result entities to Home Assistant.

This is an initial UDP-only tester. Configuration, including target, name, query type, rate and duration, is fixed at firmware build time. It does not yet provide TCP, EDNS, latency percentiles, runtime profile selection, or a controlled upstream resolver. It verifies the response header, transaction ID and echoed question, not the entire DNS answer or whether a reply is semantically correct. Hardware testing is still needed.

## Configuration

Use a dedicated tester and a test node on a trusted network. Point the node at a controlled local upstream when testing cache misses or saturation. Only generate unique names beneath a domain served by that upstream. For blocked testing, install a known blocked name in the node's list and keep filtering enabled. Adjust board and network configuration for your hardware.

```yaml
esphome:
  name: dnshole-stress
esp32:
  board: esp32-c3-devkitm-1
  framework:
    type: esp-idf
wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
api:
  reboot_timeout: 0s
logger:
external_components:
  - source: github://rufuswilson/HA-DNShole@development
    components: [dnshole_stress]

dnshole_stress:
  target: 192.168.1.20  # DNS node under test, not the dashboard
  port: 53
  domain: blocked.example.com  # Replace with a known test name
  query_type: A             # A or AAAA
  unique_names: false       # true prepends a per-run random label and sequence
  rate: 10                  # Maximum attempts per second
  duration: 30              # Seconds sending traffic
  timeout: 5000             # Milliseconds per request
  max_in_flight: 32
  run:
    name: Run DNS stress test
  status:
    name: DNS stress status
  attempted:
    name: DNS stress attempts
  sent:
    name: DNS stress sent
  send_errors:
    name: DNS stress send errors
  window_full:
    name: DNS stress window full
  responses:
    name: DNS stress responses
  timeouts:
    name: DNS stress timeouts
  cancelled:
    name: DNS stress cancelled
  unmatched:
    name: DNS stress unmatched
  nxdomain:
    name: DNS stress NXDOMAIN
  servfail:
    name: DNS stress SERVFAIL
  other_rcode:
    name: DNS stress other errors
  truncated:
    name: DNS stress truncated
  latency_mean:
    name: DNS stress mean latency
  latency_max:
    name: DNS stress maximum latency
```

Use a Git ref containing this component; `development` is an example and the component becomes available remotely only after changes are pushed to that ref. A local checkout can instead use the `components` directory as its external source. `components: [dnshole_stress]` selects only this external component. Select `[dnshole]` on the normal node. Two different Home Assistant apps can also be placed in separate repository directories and installed independently; this repository currently provides only the DNShole dashboard app.

`rate` is 1–200 attempts/s, `duration` 1–3600 seconds, `timeout` 100–30000 ms, and `max_in_flight` 1–128. Rate multiplied by duration must be at most 60000. Labels must be ASCII host-style labels; the configured domain can be at most 230 characters. A new run resets the results. Turn the switch off to stop early; after the sending period, the tester waits for outstanding replies or timeouts before completing. The switch turns off on completion.

## Interpreting results

The configured rate is a target, not a guarantee. The ESPHome loop emits up to 16 due attempts per iteration, which can create small bursts; it discards older backlog after a long delay. Use `sent` and the sending duration to calculate actual offered traffic. `attempted = sent + send_errors + window_full`; a full window is a tester-side skipped attempt, not a packet sent to the node. After a completed or stopped run, `sent = responses + timeouts + cancelled`. `cancelled` counts outstanding queries when manually stopped. A timeout is not proof that the node dropped a packet; the network, upstream and tester also contribute. The connected UDP socket accepts packets from the configured target, and unmatched includes malformed, late and duplicate packets received during a run. Responses arriving after the socket closes are not counted.

`nxdomain`, `servfail`, and `other_rcode` are subsets of responses; NOERROR is the remainder. `truncated` is independent of response code. NXDOMAIN alone does not prove a list match because an upstream can also return it. Latencies measure tester send-to-receive time in milliseconds, include network and loop scheduling, and are unavailable until the first matching response. Counts are published approximately once a second and at the end. ESPHome sensor values are floating point; this bounded run keeps integer counters below the precision limit.

Begin with a low rate and compare blocked, repeatedly queried allowed, and controlled unique allowed names in separate runs. Record node version, list size, cache configuration, actual sent rate, network and upstream latency. Increase load gradually, and verify high-rate findings with packet capture or an independent generator: the tester, Wi-Fi or ESPHome scheduling may saturate first. The normal node's concurrency is configurable; check its actual configuration when designing saturation tests.
