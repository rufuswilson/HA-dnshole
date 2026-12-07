# Experimental DNShole ESPHome component

It runs on ESP32 with ESP-IDF, validates compressed-name and FNV hash packages in flash, checks allowlist rules before blocking DNS suffixes, and forwards other queries to configured IPv4 resolvers. It is running on physical hardware in a real deployment; other boards and failure scenarios require their own validation. A missing or invalid list causes **unfiltered forwarding**; a read failure drops the affected request and disables filtering until reboot. Keep an independent DNS resolver available.

## Installation

Add the external component to a complete ESPHome configuration for an ESP32 using ESP-IDF. Automatic updates require a suitably sized `dnshole` data partition and network access to the DNShole Dashboard app. Use a component revision matching the app; the `stable` branch must contain that version.

```yaml
external_components:
  - source: github://rufuswilson/HA-DNShole@stable
    components: [dnshole]
```

For a local checkout, use this source instead, with the repository's `components` directory next to the ESPHome YAML file:

```yaml
external_components:
  - source:
      type: local
      path: components
```

Add the component settings to the same configuration:

```yaml
dnshole:
  host: 192.168.1.xxx  # Generator server's LAN IPv4 address
  publisher_public_key: !secret dnshole_publisher_public_key
  upstream:
    - 1.1.1.1
    - 1.0.0.1
```

See the [complete board example and setup guide](../../README.md#complete-board-example) for networking, partition configuration, and installation. The examples here are fragments, not complete device configurations.

The component is covered by the project's [PolyForm Noncommercial License 1.0.0](../../LICENSE); third-party dependencies have their own terms.

## Configuration and behavior

The publisher key is optional. With it, copy the key from the app's Publication details into `secrets.yaml` as `dnshole_publisher_public_key` and provision the firmware over a trusted channel. The node verifies manifest signatures and enforces replay protection. If the key is omitted, signature verification and replay protection are excluded from the component build; updates are unauthenticated and an attacker on the network can replace a manifest and its list. SHA-256 and list format checks still detect mismatches and malformed lists, but do not authenticate them. Back up the app data including `signing-key.pem` and `sequence.txt` together; losing the key requires provisioning a new key on every node using verification. Restoring an old sequence can cause those nodes to reject updates. Node NVS retains replay protection across firmware updates; clearing it loses that protection. Existing lists are not retroactively authenticated when verification is enabled.

After a failed list check, the node retries with exponential backoff and jitter: the first delay is 30–60 seconds, increasing to a maximum range of 30–60 minutes. A successful check resets the backoff and schedules the next check in 54–66 minutes. Each check fetches a fresh manifest, including when a previously advertised blob is no longer retained. Reports normally run every 4.5–5.5 minutes and retry with backoff and jitter after failures, starting at 15–30 seconds and reaching a maximum range of 7.5–15 minutes. On-demand requests and state changes can trigger checks or reports sooner.

The component uses `esphome.name` as the device identity in the dashboard, including the MAC suffix when `name_add_mac_suffix` is enabled. Use a unique name starting with a lowercase letter or digit. `host` is required and must be the generator's literal unicast IPv4 address; it enables list updates and reporting. Configurations without it fail validation. The port settings shown are defaults; omit individual entries or the entire `ports` block to use them.

| Purpose | Setting | Default | Direction |
| --- | --- | --- | --- |
| DNS | `ports.dns` | 53 | Clients and generator to device, UDP and TCP |
| List updates | `ports.update` | 8080 | Device to generator, TCP |
| Reports | `ports.reporting` | 8080 | Device to generator, TCP |
| On-demand refresh | `ports.refresh` | 5354 | Generator to device, UDP; range 1024–65535 |

The component constructs `http://<host>:<ports.update>/manifest.json`. By default updates and reports both use the app's 8080 TCP mapping. To use separate ports, configure the app's 8080/tcp update mapping and enable its optional 8081/tcp reporting mapping in Home Assistant's app network settings, then set `ports.update` and `ports.reporting` to the respective mapped host ports. Both app listeners serve updates and reports; the second mapping is disabled by default. The advertised URL must reach the update mapping, since the manifest uses it for blob URLs. DNS and refresh are device listeners; the device reports their ports to the generator for dashboard actions. The generator learns the device address from the report's source IP, so routing and firewalls must permit the return traffic. Earlier flat port settings and the previous `port`, `update_url` and nested `reporting` configuration are no longer supported.

Configure `concurrency.udp` (1�16, default 4) for simultaneous forwarded UDP queries and `concurrency.tcp` (1�8, default 2) for TCP workers. For example:

```yaml
dnshole:
  concurrency:
    udp: 8
    tcp: 4
```

The TCP queue also holds up to `concurrency.tcp` accepted connections. Increasing these limits consumes more memory and sockets: each TCP worker needs an 8 KiB task stack and a response buffer of up to 16 KiB, in addition to other allocations. Ensure the device has enough RAM and configure the ESP-IDF lwIP socket limit for all services. The reporting task starts before DNS tasks and runs at a higher FreeRTOS priority so it can report DNS capacity errors to the dashboard when it can start and reach it. If the internal DNS buffer allocation fails, the component logs the requested size and available internal memory and marks itself failed. DNS reserves one UDP listener socket and one upstream UDP socket per configured slot at startup, then starts only after the TCP queue and all configured workers and tasks are allocated. If socket reservation fails, the dashboard reports it when possible; increase the ESP-IDF lwIP socket limit or lower UDP concurrency. Before DNS starts, the component also temporarily allocates `3 * concurrency.tcp + 3` TCP sockets at once: one listener, active and queued clients, one upstream per worker, a transient accepted client, and one outgoing report. If this check fails, neither listener starts, and the device attempts to report the failure. These TCP sockets are released after the check because accepted and outgoing connections need fresh sockets; other services can consume resources later, so the check cannot guarantee runtime availability. The reporting listener and all other device services also need sockets. The reserved upstream sockets and their source ports are reused for subsequent queries. The component assigns a random DNS transaction ID to each forwarded UDP query and restores the client ID in the response; late queued datagrams are discarded before reuse. If any allocation fails, neither DNS listener starts; the component logs the failure, releases any partially created TCP workers and queue, and reports the error. Lower the concurrency values, rebuild and reinstall the firmware if this happens. Test the chosen values on the device.

The node also keeps up to 1,024 upstream DNS responses in a shared PSRAM cache for UDP and TCP. It checks the blocklist before using the cache, preserves the request ID, reduces record TTLs as they age, and expires each entry at the shortest record TTL. It caches positive IN A and AAAA responses containing only A, AAAA and CNAME records (and an option-free OPT record); queries with EDNS options, errors, negative answers, truncated or larger responses are forwarded normally. Entries are replaced in insertion order and discarded on reboot. At boot the node measures free PSRAM before caching the active list, then allocates the list first. It reserves 2.8 times the active list size from that measured space and divides the remainder by the size of a cache entry, capped at 1,024 entries (approximately 2.5 MiB). It then tries a contiguous allocation for that many entries, halving on failure and making a final attempt at 16 entries. If the budget cannot fit 16 entries or that allocation fails, the answer cache is disabled and queries are forwarded normally. With no active list, the reservation is zero. The node logs the selected capacity at startup. The reservation is based on the current list size; a later, larger list or other PSRAM use can still prevent a list update from being cached, in which case blocklist lookups fall back to flash as described below.

`upstream` defaults to `1.1.1.1`; set it explicitly if you prefer another resolver. Configure one to four literal unicast IPv4 addresses. A single address also works in scalar form. Resolvers are tried in order for each query; a send failure, socket error or timeout triggers the next resolver. UDP uses a two-second timeout; each TCP attempt has a three-second deadline. A valid DNS response, including an error response, is returned immediately. If all resolvers fail, the client receives SERVFAIL. The maximum upstream wait is about two seconds per UDP resolver or three seconds per TCP resolver. Upstream DNS uses port 53.

Optional native ESPHome entities can be exposed to Home Assistant using the API integration. Add these settings to the existing `dnshole:` block:

```yaml
dnshole:
  upstream: 1.1.1.1
  entities:
    status_dns: DNS UDP Listener Running
    status_filtering: DNS Blocking Operational
    queries_received: DNS Queries Received
    queries_blocked: DNS Queries Blocked
    filtering: Block Listed Domains
    list_installed: DNS List Installed
```

Each entity is optional and must be configured under `dnshole.entities`. The value can be the name as shown above, or a mapping with `name` and other standard ESPHome entity options, for example:

```yaml
  entities:
    queries_blocked:
      name: DNS Queries Blocked
      icon: mdi:shield-check
      entity_category: diagnostic
```

The component uses ESPHome's `request_http_client` and `include_builtin_idf_component` APIs. Configuration and code generation have been checked with ESPHome 2026.11.0.

An empty published list contains no blocked domains. Configure ESPHome's `api:` separately. DNS UDP Listener Running indicates that the UDP socket bound successfully, not that an upstream resolver is reachable. DNS Blocking Operational is on only when DNS is listening, blocking is enabled, and a validated list is available. The Block Listed Domains switch bypasses the list when off; queries are still forwarded. It defaults to on after each reboot. Counts are since boot: queries received counts supported, valid questions, while queries blocked counts list matches for which an NXDOMAIN response is attempted. Malformed packets and upstream retries are not counted. Counts are published approximately once a second, reset on reboot, and wrap at 2³²; ESPHome's floating-point sensor values lose single-query precision at high counts. Entities are optional and do not change the DNS protocol limitations described below.

To expose the list installation time in Home Assistant, configure the ESPHome API and add the optional entity:

```yaml
api:
  reboot_timeout: 0s

dnshole:
  host: 192.168.1.41
  publisher_public_key: !secret dnshole_publisher_public_key
  entities:
    list_installed: DNS List Installed
```

The optional text sensor shows the approximate installation time in UTC. The generator sends its current time with the manifest, and the node uses elapsed time to estimate when a newly downloaded list was validated and activated. No clock or time source is required on the node. The time depends on the generator host's clock and includes network latency; a manifest with a missing or invalid timestamp is rejected. The node stores the active and previous list times by digest in NVS. Manually provisioned lists have an unknown time. Checking an unchanged list or copying it to a second slot does not change its time. The time is advisory: NVS write failure or power loss between list activation and saving the time can leave it unknown or stale. The sensor is optional.

Provide an ESP-IDF custom partition table with one data partition whose label starts with `dnshole`. A list can use the partition's full erase-aligned capacity, up to 14 MiB. If the active and incoming lists each fit in a half-partition slot (rounded down to a 4096-byte boundary), they can be kept in independent flash regions. For manual provisioning, flash the generated `.bin` at the partition's actual offset while the device is stopped. Verify the layout and blob digest independently, retain backups, and use an independent upstream to avoid a resolver loop.

To enable updates, provide one **unencrypted**, erase-aligned data partition whose name starts with `dnshole` and is large enough for the erase-aligned list. Size it for two lists if flash rollback is required. Configure `host` as in the example above.

The node reports the unmet list-update prerequisites separately from physical slot capacity. It also reports the failure stage of a completed list update attempt; consult device logs for details within that stage. The dashboard shows specific reasons such as a missing, ambiguous, undersized or encrypted DNShole partition, an absent update URL, or an update task that could not start. The on-demand request listener is reported separately; automatic checks may work without it. Install matching app and component versions; older reports and saved device snapshots are rejected until devices report again. See [the report contract](../../NODE_REPORTS.md#update-prerequisites).

The component polls at startup and approximately hourly, with capped backoff after failures. It detects one `dnshole` data partition, verifies manifest, length, SHA-256 and list format, and records committed flash copies in NVS. If both lists fit separate half slots, the previous copy remains valid throughout the update and can be recovered after interruption. Otherwise the updater invalidates flash metadata before overwriting the partition. It retains the old list in PSRAM during the write when possible; without that cache DNS forwards requests without list filtering until a new list is validated. An interrupted in-place update can leave no persistent list after restart; the device forwards requests and retries. A failed in-place update may retain the old PSRAM list only until power loss or reboot. Multiple matching partitions disable storage. Keep NVS across updates, use a trusted network, and verify recovery on target hardware. HTTP transfers require Content-Length, have a five-minute deadline and five-second operation timeout, and do not follow redirects.

When the published list is unchanged and an independent half slot is available, the node initializes that slot from the active list if it does not already hold a committed valid rollback copy.

The dashboard shows erase-aligned flash reservations for both recorded copies and the remaining reclaimable space. This is unavailable during transfers. PSRAM usage includes total heap used and free, and the requested bytes allocated to both list copies, including temporary buffers. Heap used includes other allocations and allocator overhead. These snapshots can change immediately; reclaimable flash can contain invalid data and must be erased before reuse. Changing the partition table requires a verified full-flash migration and backup.

DNShole registers its socket requirements with ESPHome, which calculates `CONFIG_LWIP_MAX_SOCKETS` from the configured concurrency and other components that register their own requirements. DNShole budgets UDP slots and listeners, TCP workers, queued clients, the TCP listener, reporting, and one update connection. It also raises the separate TCP and UDP control-block defaults when registered requirements exceed the ESP-IDF defaults. Other services or unusual workloads can require additional sockets or control blocks. A user-specified `esp32.framework.sdkconfig_options.CONFIG_LWIP_MAX_SOCKETS` takes precedence; ESPHome warns if it is below the registered total. Explicit `CONFIG_LWIP_MAX_ACTIVE_TCP` and `CONFIG_LWIP_MAX_UDP_PCBS` settings also take precedence. A higher value can be set when needed:

```yaml
esp32:
  framework:
    type: esp-idf
    sdkconfig_options:
      CONFIG_LWIP_MAX_SOCKETS: "32"
```

The shared limit does not guarantee enough memory for every socket or account for unregistered consumers. The startup capacity check and testing on the target device remain necessary.

Use a full serial factory flash when changing a partition layout and retain recovery access. Creating the partition changes the partition table and available firmware space; it can invalidate existing data.

A separate task sends an unauthenticated HTTP partition report at startup and every five minutes. It also listens on UDP port 5354 by default (configurable with `ports.refresh`) for report and list-check requests from the generator. The generator sends requests to the source IPv4 address of the latest report; routing, NAT and firewalls must allow the generator to reach that address and UDP port. A per-boot token included in the report reduces accidental requests but is sent over unauthenticated HTTP and is not authentication against someone on the network. Restrict both directions to a trusted network. Requests are best-effort: the dashboard counts datagrams sent, not device acknowledgements. A list-check request triggers a list update and validation; if two independent flash slots do not fit, the update overwrites the partition in place. Restrict the generator port to a trusted network. Reports include the SHA-256 of the currently active validated list when available and expose partition labels, addresses and sizes. They can be spoofed and become stale after 15 minutes. The generator saves device snapshots and restores them as stale after a restart until devices report again. The dashboard shows the first 24 characters as the list version and compares the complete reported digest to the published digest. A matching current report is green, a different digest is red, an updating device shows a rotating icon, and a stale or missing report, absent digest or absent publication is unknown. The list-status icon can request a list check for that device; its tooltip shows the reported version and action. A separate drive icon shows whether the published artifact fits, including a warning when space is low. The dashboard compares the current artifact size to the reported maximum list capacity, but this is only an advisory size check: the updater independently checks the target slot and artifact before activation. If a table has more than 32 entries or unsupported label characters, it is not reported.

The dashboard shows total usable PSRAM alongside flash partitions. Its tooltip shows the largest contiguous free PSRAM block at report time; this snapshot is not a reservation.

The report includes the running firmware image length when ESP-IDF can read its metadata. The dashboard shows it as a percentage of the active app partition capacity; the byte counts are in the tooltip. This length can exclude secure boot signature data and padding and does not establish whether a new firmware image will fit. The generator and node must both use this report format.

The report also includes the active validated list's size and partition offset when available. The dashboard shows its percentage of the partition capacity; inactive list slots have unknown usage. A stale report displays the last reported percentage. Update both the dashboard and device firmware to enable this display.

Reports include the DNShole component version and the approximate installation time of the active list, when known. The timestamp is based on the generator's clock and is unavailable for lists without saved installation metadata. The dashboard compares the reported component version with the version bundled with the dashboard; an upgrade notice means newer component code is available in that dashboard release, not that an automatic firmware update will run. Firmware must be rebuilt and installed to update the component.

Application-owned fixed limits: 14 MiB blob, 1,835,008 names, 253-byte names, 64 entries per block, two shared 1233-byte UDP packet buffers and one 1233-byte in-flight UDP query buffer per configured UDP slot; one set of TCP buffers per configured worker, each with a 1232-byte query and a 16384-byte response; six 254-byte storage buffers per slot; and a 254-byte query name buffer per active worker. The UDP task, TCP listener task, and each configured TCP worker task have 8192-byte FreeRTOS stacks. Each TCP worker serves one connection at a time, at most 16 queries per connection, with a three-second deadline to read or write each client message and for each upstream attempt. The updater adds a separate 12288-byte task stack and an HTTP client; reporting adds a separate 8192-byte task stack containing a bounded 4096-byte report buffer, one TCP socket, a three-second network deadline and a 32-partition limit. The blocklist and offset table are durable in flash. If a single contiguous PSRAM allocation can hold the validated list, the node caches it there; otherwise it reads from flash. During an update, the new list is cached before activation if PSRAM can hold both lists. Otherwise the validated new list is activated from flash, the old cache is released, and the component retries caching the new list while DNS continues to use flash. If the retry fails, lookups continue from flash. DNS packet buffers are explicitly allocated in internal SRAM; failure to allocate them prevents DNS startup. Other ESPHome and lwIP allocations follow their own policies. ESPHome, FreeRTOS, logging, flash drivers, and lwIP allocate additional memory, including socket and network queues; these are not capped by this component. No per-query component heap allocation is made. Startup validation can take substantial time on large lists and runs in the worker task; measure this and task stack usage on the target.

UDP and TCP over IPv4 are supported. Queries must contain one uncompressed question and optionally one EDNS OPT record. EDNS version 0 options are passed to the upstream, and the advertised UDP response size is limited to 1232 bytes (at least 512); local replies include an OPT record and unsupported EDNS versions receive BADVERS. Queries over 1232 bytes, other additional records, IPv6 and compressed questions are not supported. Truncated UDP replies are passed to the client, which can retry over TCP. TCP responses larger than 16384 bytes, invalid replies and truncated TCP replies cause a retry with the next resolver; if none succeeds, the client receives SERVFAIL. Blocked replies are NXDOMAIN over either transport. A TCP connection is processed sequentially. By default two TCP workers can serve two clients concurrently; up to two accepted connections can wait in the worker queue, and further accepted connections are closed when the queue is full. By default four UDP upstream queries can be in flight at once, each on a separate socket; an additional forwarded query receives SERVFAIL when all slots are occupied. Blocked queries can still be answered locally. The upstream UDP sockets are reserved at startup; other operations, including TCP connections and reporting, can still fail if the remaining sockets or memory are exhausted. Ensure the ESP-IDF lwIP socket limit accommodates these sockets as well as ESPHome, reporting, updates and other configured services; size it for the complete device configuration. DNS lookups share a mutex with list activation, so flash access is serialized. Source and question are checked but this is not a hardened resolver. DNS UDP Listener Running reports the UDP listener only and does not indicate whether TCP is available. Restrict port access to trusted clients, keep a second resolver available, and test behavior on the actual hardware before use.

For a host-side DNS cache check, compile `components/dnshole/core.cpp` and `component_tests/dns_cache_test.cpp` together with a C++17 compiler and run the executable. For a host-side C++ core check, compile `components/dnshole/core.cpp` and `component_tests/core_test.cpp` together with a C++17 compiler, then run `python component_tests/run_core_test.py <path-to-test-executable>`. The fixture is generated by this project's DHP3 encoder. `component_tests/validate.yaml` is a minimal configuration for ESPHome schema and build checks; it is not a board deployment configuration.

The generator dashboard can send an A or AAAA query to a selected, recently reporting device and show its DNS response. It uses the source IP address of the report and the reported DNS port. Selecting Detailed also sends a separate UDP diagnostic request to the reported refresh port. The node checks its current filtering state and list under the list mutex and returns its decision and active list digest. The app checks the current published artifact for an exact or parent-domain match and compares its digest with the diagnostic result. The DNS query and diagnostic are separate requests, so their results can differ if state changes between them. An NXDOMAIN response can also come from the upstream resolver. Reports, diagnostic requests and responses are unauthenticated; restrict them to a trusted network. Source membership and exact allowlist entries are stored separately on the generator for the latest successful publication; they are collected on successful refresh.

For an integration check against a running component with an active list and a reachable upstream, run `python component_tests/dns_client_test.py <device-ip> <blocked-name> <allowed-name> [port]`. Choose an allowed name that resolves upstream. The check exercises A and AAAA questions with and without EDNS, including the DNSSEC OK flag. It sends real UDP and TCP packets. To check client fallback, add `--truncated-name <name>` with an allowed TXT name whose UDP reply has the TC flag set; the check then retries the query over TCP. For a socket-level test of framing and fallback, compile `components/dnshole/core.cpp`, `components/dnshole/dns_tcp.cpp`, and `component_tests/dns_tcp_test.cpp` together with a C++17 POSIX compiler and thread support, then run the executable. These checks do not replace testing with client resolver software or on target hardware.

A separate FreeRTOS watchdog monitors the UDP loop and TCP listener after they start, and monitors each TCP worker while it serves a client. It restarts the device after 60 seconds without UDP or listener progress, or 10 minutes on one TCP client. Initial list validation is not covered by this DNS watchdog; it may take substantial time. The watchdog detects stalled tasks, not unreachable upstreams or a resolver that returns incorrect answers. Test recovery on the target hardware.

When a validated list cannot be allocated in PSRAM because no sufficiently large block is available, the updater checks whether releasing its own DNS answer cache could make enough space. If so, it releases that cache and retries once, then rebuilds the answer cache only if memory permits. DNS forwarding remains available. If the active list has a valid flash copy, filtering can continue from flash while the list cache is rebuilt; a list held only in PSRAM is not discarded for this recovery. Other components own their allocations, so this is not a general PSRAM compaction and cannot guarantee a larger contiguous block.

For PSRAM caching, the board must have PSRAM and it must be enabled and initialized by the ESPHome board configuration. No PSRAM is required: allocation failure or insufficient contiguous space falls back to flash-backed lookups. A flash read failure instead disables filtering until reboot, as described above. The cache is rebuilt from flash after reboot and is never the persistent copy.

Configure `api.reboot_timeout: 0s` if the ESPHome API is enabled to avoid API-triggered reboots when Home Assistant is offline. Deploy at least two independent nodes and advertise both DNS addresses to clients for redundancy; test client failover.
