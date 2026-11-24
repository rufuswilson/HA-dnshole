# Experimental DNSHole ESPHome component

This is an independently written prototype, not based on the original ESP-Hole source. It runs on ESP32 with ESP-IDF, validates DHP2 blocklists in flash, filters DNS suffixes, and forwards other queries to configured IPv4 resolvers. A missing or invalid list causes **unfiltered forwarding**; a read failure drops the affected request and disables filtering until reboot. It has not been tested on hardware and is not ready for use as a network's only resolver.

Example (merge into a complete ESPHome board configuration with a suitable partition as described below):

```yaml
external_components:
  - source:
      type: local
      path: components

esphome:
  name: dnshole-dev

dnshole:
  host: 192.168.1.41  # Generator server's LAN IPv4 address
  ports:
    dns: 53
    update: 8080
    reporting: 8080
    refresh: 5354
  upstream: 1.1.1.1
```

The component uses `esphome.name` as the device identity in the dashboard, including the MAC suffix when `name_add_mac_suffix` is enabled. Use a unique name starting with a lowercase letter or digit. `host` is required and must be the generator's literal unicast IPv4 address; it enables list updates and reporting. Configurations without it fail validation. The port settings shown are defaults; omit individual entries or the entire `ports` block to use them.

| Purpose | Setting | Default | Direction |
| --- | --- | --- | --- |
| DNS | `ports.dns` | 53 | Clients and generator to device, UDP and TCP |
| List updates | `ports.update` | 8080 | Device to generator, TCP |
| Reports | `ports.reporting` | 8080 | Device to generator, TCP |
| On-demand refresh | `ports.refresh` | 5354 | Generator to device, UDP; range 1024–65535 |

The component constructs `http://<host>:<ports.update>/manifest.json`. By default updates and reports both use the app's 8080 TCP mapping. To use separate ports, configure the app's 8080/tcp update mapping and enable its optional 8081/tcp reporting mapping in Home Assistant's app network settings, then set `ports.update` and `ports.reporting` to the respective mapped host ports. Both app listeners serve updates and reports; the second mapping is disabled by default. The advertised URL must reach the update mapping, since the manifest uses it for blob URLs. DNS and refresh are device listeners; the device reports their ports to the generator for dashboard actions. The generator learns the device address from the report's source IP, so routing and firewalls must permit the return traffic. Earlier flat port settings and the previous `port`, `update_url` and nested `reporting` configuration are no longer supported.

`upstream` defaults to `1.1.1.1`; set it explicitly if you prefer another resolver. Configure one to four literal unicast IPv4 addresses. A single address also works in scalar form. Resolvers are tried in order for each query; a send failure, socket error or timeout triggers the next resolver. UDP uses a two-second timeout; each TCP attempt has a three-second deadline. A valid DNS response, including an error response, is returned immediately. If all resolvers fail, the client receives SERVFAIL. The maximum upstream wait is about two seconds per UDP resolver or three seconds per TCP resolver. Upstream DNS uses port 53.

Optional native ESPHome entities can be exposed to Home Assistant using the API integration. Add these settings to the existing `dnshole:` block:

```yaml
dnshole:
  upstream: 1.1.1.1
  status_dns:
    name: DNS UDP Listener Running
  status_filtering:
    name: DNS Blocking Operational
  queries_received:
    name: DNS Queries Received
  queries_blocked:
    name: DNS Queries Blocked
  filtering:
    name: Block Listed Domains
```

An empty published list contains no blocked domains and requires firmware with empty-list support. Older firmware rejects it and retains its previous list; update device firmware before relying on an empty list to disable blocking. Configure ESPHome's `api:` separately. DNS UDP Listener Running indicates that the UDP socket bound successfully, not that an upstream resolver is reachable. DNS Blocking Operational is on only when DNS is listening, blocking is enabled, and a validated list is available. The Block Listed Domains switch bypasses the list when off; queries are still forwarded. It defaults to on after each reboot. Counts are since boot: queries received counts supported, valid questions, while queries blocked counts list matches for which an NXDOMAIN response is attempted. Malformed packets and upstream retries are not counted. Counts are published approximately once a second, reset on reboot, and wrap at 2³²; ESPHome's floating-point sensor values lose single-query precision at high counts. Entities are optional and do not change the DNS protocol limitations described below.

Provide an ESP-IDF custom partition table with a data partition whose label starts with `dnshole` (for example, `dnshole_a`). Its size must hold the complete blob, up to 14 MiB. For manual provisioning, flash the generated `.bin` at the partition's actual offset while the device is stopped. Partition offsets and sizing depend on the board, firmware/OTA slots, and existing layout; no universal partition table is supplied. **Do not overwrite an existing installation without a backup and verified layout.** At boot the component validates the format in flash; the final DHP2 offset determines the blob length, and remaining partition bytes are ignored. The provisioning operator must verify a manually provisioned blob digest independently. Use an independent upstream to avoid a resolver loop.

To enable updates, provide an **unencrypted**, erase-aligned data partition whose name starts with `dnshole` and is large enough for the complete list. For rollback protection, provide a second matching partition with enough capacity, for example `dnshole_a` and `dnshole_b`. Configure `host` as in the example above.

The component polls at startup and hourly, retrying failures after one minute. It detects one or two data partitions whose labels start with `dnshole` (case-sensitive), sorts them by label, accepts format 2 manifests over HTTP, enforces the advertised length and actual target partition capacity, and verifies the SHA-256 and full format from flash before saving the active slot in NVS. With two slots, DNS continues using the previous list during an update, and boot can fall back to the previous committed list. **With only one slot, the updater overwrites the current list; filtering is disabled during the write, and a failure or power loss can leave the node forwarding without filtering until a later successful update.** The updater marks the slot invalid before erasing it, so an interrupted write is not activated on restart. Without saved slot metadata, an existing valid list in the first matching partition is adopted on the first update. More than two matching partitions are treated as an ambiguous configuration and list storage is disabled. Changing the partition table requires a verified full-flash migration and backup. Ensure NVS is retained across firmware updates. HTTP and its digest do not authenticate the publisher, so restrict distribution to a trusted network. The updater requires a Content-Length response and does not follow redirects or accept chunked transfers. A download has a five-minute deadline and five-second HTTP operation timeout. This functionality has not been tested on hardware.

ESP-IDF defaults to a limited number of sockets. For a starting point when using concurrency, merge the following into the board configuration and adjust it for other network services and available memory:

```yaml
esp32:
  framework:
    type: esp-idf
    sdkconfig_options:
      CONFIG_LWIP_MAX_SOCKETS: "24"
```

This limit is shared with all other network components and does not guarantee that the device has enough memory for every socket. Measure the actual workload on the target device.

For a small test without a separate binary upload, declare a 64 KiB unencrypted partition and opt into first-boot provisioning:

```yaml
esp32:
  # Preserve the board's other esp32 settings here.
  partitions:
    - name: dnshole
      type: data
      subtype: 0x40
      size: 0x10000

dnshole:
  upstream: 1.1.1.1
  host: 192.168.1.41  # Generator server's LAN IPv4 address
  test_domains:
    - ads.example.com
    - tracking.example.net
```

Use a full serial factory flash when changing a partition layout and retain recovery access. Creating the partition changes the partition table and available firmware space; it can invalidate existing data. The seed supports 1–32 ASCII domains and at most 8192 encoded bytes. It is embedded in firmware and is written only if the entire 64 KiB partition is erased; existing or partially written data is never overwritten or erased. A valid existing list takes precedence, even if YAML changes. If a write is interrupted, manually recover or erase the dedicated partition before retrying. The seed is validated from flash before use. This is a test facility, not an updater or an atomic storage mechanism.

A separate task sends an unauthenticated HTTP partition report at startup and every five minutes. It also listens on UDP port 5354 by default (configurable with `ports.refresh`) for report and list-check requests from the generator. The generator sends requests to the source IPv4 address of the latest report; routing, NAT and firewalls must allow the generator to reach that address and UDP port. A per-boot token included in the report reduces accidental requests but is sent over unauthenticated HTTP and is not authentication against someone on the network. Restrict both directions to a trusted network. Requests are best-effort: the dashboard counts datagrams sent, not device acknowledgements. A list-check request triggers the usual inactive-slot or single-slot update, including validation and the documented single-slot risk. Restrict the generator port to a trusted network. Reports include the SHA-256 of the currently active validated list when available and expose partition labels, addresses and sizes. They can be spoofed, are held in generator memory only, and become stale after 15 minutes. The dashboard shows the first 24 characters as the list version and compares the complete reported digest to the published digest. A matching current report is green, a different digest is red, an updating device shows a rotating icon, and a stale or missing report, absent digest or absent publication is unknown. The list-status icon can request a list check for that device; its tooltip shows the reported version and action. A separate drive icon shows whether the published artifact fits, including a warning when space is low. The dashboard also compares the current artifact size to the smallest matching data partition when one or two exist, but this is only an advisory size check: the updater independently checks the target slot and artifact before activation. If a table has more than 32 entries or unsupported label characters, it is not reported.

The report includes the running firmware image length when ESP-IDF can read its metadata. The dashboard shows it as a percentage of the active app partition capacity; the byte counts are in the tooltip. This length can exclude secure boot signature data and padding and does not establish whether a new firmware image will fit. The generator and node must both use this report format.

Application-owned fixed limits: 14 MiB blob, 1,835,008 names, 253-byte names, 64 entries per block, two shared 1233-byte UDP packet buffers and four 1233-byte in-flight UDP query buffers; two sets of TCP buffers, each with a 1232-byte query and a 16384-byte response; three 254-byte storage buffers; and a 254-byte query name buffer per active worker. The UDP task, TCP listener task, and each of two TCP worker tasks have 8192-byte FreeRTOS stacks. Each TCP worker serves one connection at a time, at most 16 queries per connection, with a three-second deadline to read or write each client message and for each upstream attempt. The updater adds a separate 12288-byte task stack and an HTTP client; reporting adds a separate 8192-byte task stack containing a bounded 4096-byte report buffer, one TCP socket, a three-second network deadline and a 32-partition limit. The blocklist and offset table stay in flash. ESPHome, FreeRTOS, logging, flash drivers, and lwIP allocate additional memory, including socket and network queues; these are not capped by this component. No per-query component heap allocation is made. Startup validation can take substantial time on large lists and runs in the worker task; measure this and task stack usage on the target.

UDP and TCP over IPv4 are supported. Queries must contain one uncompressed question and optionally one EDNS OPT record. EDNS version 0 options are passed to the upstream, and the advertised UDP response size is limited to 1232 bytes (at least 512); local replies include an OPT record and unsupported EDNS versions receive BADVERS. Queries over 1232 bytes, other additional records, IPv6 and compressed questions are not supported. Truncated UDP replies are passed to the client, which can retry over TCP. TCP responses larger than 16384 bytes, invalid replies and truncated TCP replies cause a retry with the next resolver; if none succeeds, the client receives SERVFAIL. Blocked replies are NXDOMAIN over either transport. A TCP connection is processed sequentially. Two TCP workers can serve two clients concurrently; up to two accepted connections can wait in the worker queue, and further accepted connections are closed when the queue is full. Four UDP upstream queries can be in flight at once, each on a separate socket; an additional forwarded query receives SERVFAIL when all slots are occupied. Blocked queries can still be answered locally. Socket exhaustion can reduce the effective capacity. Ensure the ESP-IDF lwIP socket limit accommodates these sockets as well as ESPHome, reporting, updates and other configured services; size it for the complete device configuration. DNS lookups share a mutex with list activation, so flash access is serialized. Source and question are checked but this is not a hardened resolver. DNS UDP Listener Running reports the UDP listener only and does not indicate whether TCP is available. Restrict port access to trusted clients, keep a second resolver available, and test behavior on the actual hardware before use.

For a host-side C++ core check, compile `components/dnshole/core.cpp` and `component_tests/core_test.cpp` together with a C++17 compiler, then run `python component_tests/run_core_test.py <path-to-test-executable>`. The fixture is generated by this project's DHP2 encoder. `component_tests/validate.yaml` is a minimal configuration for ESPHome schema and build checks; it is not a board deployment configuration.

The generator dashboard can send an A query to a selected, recently reporting device and show its DNS response. It uses the source IP address of the report and the reported DNS port. An NXDOMAIN response can come from either the device's blocklist or its upstream resolver.

For an integration check against a running component with an active list and a reachable upstream, run `python component_tests/dns_client_test.py <device-ip> <blocked-name> <allowed-name> [port]`. Choose an allowed name that resolves upstream. The check exercises A and AAAA questions with and without EDNS, including the DNSSEC OK flag. It sends real UDP and TCP packets. To check client fallback, add `--truncated-name <name>` with an allowed TXT name whose UDP reply has the TC flag set; the check then retries the query over TCP. For a socket-level test of framing and fallback, compile `components/dnshole/core.cpp`, `components/dnshole/dns_tcp.cpp`, and `component_tests/dns_tcp_test.cpp` together with a C++17 POSIX compiler and thread support, then run the executable. These checks do not replace testing with client resolver software or on target hardware.
