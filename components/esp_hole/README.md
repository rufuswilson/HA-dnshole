# Experimental ESPHome DNS component

This is an independently written prototype, not based on the original ESP-Hole source. It runs on ESP32 with ESP-IDF, validates an EHP2 blocklist in a data partition labelled `esphole`, filters DNS suffixes, and forwards other queries to one configured IPv4 resolver. A missing or invalid list causes **unfiltered forwarding**; a read failure drops the affected request and disables filtering until reboot. It has not been tested on hardware and is not ready for use as a network's only resolver.

Example (merge into a complete ESPHome board configuration):

```yaml
external_components:
  - source:
      type: local
      path: components

esp_hole:
  upstream: 192.168.1.1
  port: 53
```

Provide an ESP-IDF custom partition table with a data partition labelled `esphole`. Its size must hold the complete blob, up to 14 MiB. Provision the generated `.bin` at the partition's actual offset with a serial flasher while the device is stopped. Partition offsets and sizing depend on the board, firmware/OTA slots, and existing layout; no universal partition table is supplied. **Do not overwrite an existing installation without a backup and verified layout.** At boot the component validates the format in flash; the final EHP2 offset determines the blob length, and remaining partition bytes are ignored. There is no manifest download, SHA-256 verification, authenticated update, A/B slot, or runtime refresh. The provisioning operator must verify the blob digest independently. Use an independent upstream to avoid a resolver loop.

For a small test without a separate binary upload, declare a 64 KiB unencrypted partition and opt into first-boot provisioning:

```yaml
esp32:
  # Preserve the board's other esp32 settings here.
  partitions:
    - name: esphole
      type: data
      subtype: 0x40
      size: 0x10000

esp_hole:
  upstream: 1.1.1.1
  test_domains:
    - ads.example.com
    - tracking.example.net
```

Use a full serial factory flash when changing a partition layout and retain recovery access. Creating the partition changes the partition table and available firmware space; it can invalidate existing data. The seed supports 1–32 ASCII domains and at most 8192 encoded bytes. It is embedded in firmware and is written only if the entire 64 KiB partition is erased; existing or partially written data is never overwritten or erased. A valid existing list takes precedence, even if YAML changes. If a write is interrupted, manually recover or erase the dedicated partition before retrying. The seed is validated from flash before use. This is a test facility, not an updater or an atomic storage mechanism.

To report the actual partition table to a generator, add the following under `esp_hole:` (use a unique node name and the generator's literal LAN IPv4 address):

```yaml
  reporting:
    host: 192.168.1.2
    port: 8080
    node: esp-hole-dev
```

Reporting is optional. A separate task sends an unauthenticated HTTP partition report at startup and every five minutes. Restrict the generator port to a trusted network. Reports expose partition labels, addresses and sizes, can be spoofed, are held in generator memory only, and become stale after 15 minutes. The report includes the running firmware image length and its actual app partition when available; signed images are currently reported as unknown because signature padding can affect the true size. This running-image measurement does not predict whether a future OTA image fits. The dashboard compares the current artifact size to the actual `esphole` partition, but this is only an advisory size check: the component does not implement downloads, A/B slots, or safe updates. Any future updater must recheck its actual inactive slot before transferring or writing and verify the artifact. If a table has more than 32 entries or unsupported label characters, it is not reported.

Application-owned fixed limits: 14 MiB blob, 1,835,008 names, 253-byte names, 64 entries per block, two 513-byte packet buffers, three 254-byte storage buffers, one 254-byte query name buffer, one outstanding upstream query, 2-second upstream timeout, and one 8192-byte FreeRTOS DNS task stack. Optional reporting adds a separate 8192-byte task stack containing a bounded 4096-byte report buffer, one TCP socket, a three-second network deadline and a 32-partition limit. The blocklist and offset table stay in flash. ESPHome, FreeRTOS, logging, flash drivers, and lwIP allocate additional memory, including socket and network queues; these are not capped by this component. No per-query component heap allocation is made. Startup validation can take substantial time on large lists and runs in the worker task; measure this and task stack usage on the target.

Only UDP over IPv4 is supported. Queries must contain one uncompressed question and no additional records; EDNS, TCP, IPv6, larger packets and compressed questions are not supported. Blocked replies are NXDOMAIN. While an upstream query is pending, other requests wait in the network stack's bounded receive queue and may be dropped; oversized or invalid responses time out as SERVFAIL. UDP source and question are checked but this is not a hardened resolver. Restrict port access to trusted clients, keep a second resolver available, and test behavior on the actual hardware before use.

For a host-side C++ core check, compile `components/esp_hole/core.cpp` and `component_tests/core_test.cpp` together with a C++17 compiler, then run `python component_tests/run_core_test.py <path-to-test-executable>`. The fixture is generated by this project's EHP2 encoder. `component_tests/validate.yaml` is a minimal configuration for ESPHome schema and build checks; it is not a board deployment configuration.
