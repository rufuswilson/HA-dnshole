# ESP Hole ESPHome migration and implementation strategy

> **Direction update, 23 November 2026:** This document records the original migration proposal. Compatibility with the original ESP-Hole firmware and format is no longer a project requirement. Recommendations below to copy or port its source, replicate its fixtures, or test against an unmodified original node are superseded. Develop the ESPHome component independently, define and test this project's own protocol, and complete the provenance and licensing review in [PROVENANCE.md](PROVENANCE.md). The reliability, security, partition, OTA and testing guidance remains useful subject to validation for the new implementation.

ESP32 P4 DNS sinkhole and Home Assistant blocklist App

Implementation proposal  |  23 November 2026  |  Source baseline 4672e534910c44d85a7a6c1760688615b53df6da

## Executive overview

Build a Home Assistant App that generates the existing blocklist format, then port the DNS sinkhole to an ESPHome external component on an Ethernet connected ESP32 P4. Each node serves DNS and retains its last validated list locally, so Home Assistant or generator downtime does not stop DNS. ESPHome owns device lifecycle, encrypted native API entities, networking and firmware OTA; the component owns DNS, list lookup and list updates.

The first gate is a Home Assistant App that updates an unmodified upstream node. This tests the real format and distribution contract before firmware migration. Next, port the service incrementally, retain dual blocklist slots, and validate normal firmware OTA separately from any flash partition table change. Initial installation by serial is the recommended supported migration path until a specific in-place migration is proven on hardware.

Key decisions before implementation: obtain upstream code reuse permission, verify the exact board and memory configuration, capture the baseline behavior and performance, and agree a no-valid-list policy. The targets in this document are proposed release gates, not measured capabilities.

## Scope and verified baseline

- V1: ESP32 P4 Function EV Board reference hardware; ESP-IDF, Ethernet and UDP DNS over IPv4 and IPv6. The board, PHY pins, flash and PSRAM must be verified on the actual hardware. The upstream configuration targets IP101 and 32 MB flash and PSRAM; do not generalize that to every P4 board.
- In scope: an external component, App and format compatibility, native ESPHome entities, persistent A/B lists, device and App recovery, and documented rollout. A separately packaged container is a possible later option for Home Assistant Container users.
- Out of scope for the initial release: other chips and boards, cloud dependency, custom Home Assistant integration, generator firmware OTA, DNS over HTTPS or TLS, and feature parity for every upstream UI or alerting feature. TCP DNS requires a separate explicit product decision and implementation.

Evidence checked on 23 November 2026: upstream commit above; ESPHome 2026.11 documentation; current Home Assistant App documentation. Reconfirm versions at implementation and pin tested releases. ESPHome requires ESP-IDF for P4; Ethernet IP101 support exists, but that alone does not prove this board configuration works. Home Assistant Apps require Home Assistant OS in the supported installation model. [1–5]

## Architecture and ownership

| Layer | Responsibility and boundary |
| --- | --- |
| Sources and App | Fetch configured lists with bounded downloads; normalize, deduplicate, hash, sort, validate and publish a durable immutable artifact and manifest. Provide authenticated administration through Home Assistant ingress. |
| Distribution | Node polls a separately reachable LAN endpoint for manifest and binary. Ingress is for the human UI; ESP nodes cannot assume an ingress session. Define an advertised URL reachable by every node and an explicit trust model. |
| ESPHome P4 node | ESPHome initializes Ethernet, API, OTA and lifecycle. External component starts bounded DNS and update workers after network readiness, loads validated local state and publishes entity snapshots. |
| Home Assistant | ESPHome native integration discovers sensors, switches and buttons. HA availability is not required for DNS or for the node to use its stored list. |
| Network | Clients use the node as DNS server; configure an independent upstream resolver and optional local-domain upstream. Avoid any dependency loop through the node itself. |

Data flow: sources → App fetch and build → immutable manifest and blob → node inactive blocklist slot → validation → atomic activation → RAM lookup. DNS client → node UDP/53 → local block decision or configured upstream resolver. Native API carries status and controls; it does not carry the DNS data path.

## Source module mapping

| Upstream path | Migration action |
| --- | --- |
| main/dns_sinkhole.c | Extract parsing, filtering, forwarding and worker loop into testable services. Remove app_main and board Ethernet setup; ESPHome owns network initialization. Preserve behavior with golden packet tests; audit shared state and blocking calls. |
| main/blocklist.c and .h | Port slot read, verification, lookup and NVS metadata behind storage interface. Retain active reader safety, fallback and PSRAM allocation; add explicit failure states. |
| main/updater.c and .h | Port manifest polling and inactive-slot download with timeouts, validation and backoff; separate transport, verifier and activation. Expose update status to entities. |
| main/stats.c, node_id.c | Reuse counter and latency concepts; publish sampled ESPHome entities. Existing best-effort UDP reporting is optional and not required by the App. |
| main/fw_updater.c | Do not run the upstream firmware updater alongside ESPHome OTA. Preserve its recovery lessons and test ESPHome OTA explicitly. |
| generator-node/components/blocklist_pipeline | Candidate portable C core: parse, normalize, FNV-1a hash, generation and host tests. Retain test vectors and replace platform-specific SHA adapter; resolve rights before reuse. |
| generator-node/main fetch, artifact_store, http_serve | Use behavior and protocol as reference; implement host/container fetching, durable publication and HTTP serving with resource limits. The generator-node is embedded firmware, not an existing Home Assistant App. |
| partitions.csv and sdkconfig.defaults | Use as measured baseline, not a drop-in promise. Recalculate firmware slots and blocklist offsets for the actual ESPHome image and flash; verify bootloader, NVS and board settings. |

## Compatibility contract

At the pinned revision the node expects manifest format 1 with version, URL, size, count and SHA-256; size equals count × 8 and the upstream minimum is 10,000 domains. The blob is strictly ascending little-endian 64-bit FNV-1a domain hashes. Reproduce normalization, suffix matching, allowlist, parser behavior and hash vectors exactly; the hash-only representation has collision risk and is not a cryptographic identity. Capture exact existing wire examples and compatibility tests from code rather than assume stale comments describe present files. [1]

App publication must keep the manifest and referenced binary consistent across concurrent refreshes. Publish a content-addressed immutable binary first, fsync it and its directory, then atomically switch the manifest; retain prior binaries long enough for in-flight clients and retry. First verify whether the unmodified updater accepts the selected absolute URL and server behavior. If its fixed path or URL behavior prevents immutability, implement and test a compatible retention strategy rather than claim atomicity. Return 503 until a validated artifact exists.

## ESPHome component design

Provide schema validation for ESP32 P4, ESP-IDF, Ethernet, configured upstream IP, list endpoint, polling and limits. Fail compilation for unsupported variants or missing settings. Explicitly include required built-in ESP-IDF components when excluded by the selected ESPHome version. Avoid duplicating network, event loop and NVS ownership. Start workers only after connectivity; stop or rebind on network changes. Keep DNS independent of API connection and avoid blocking ESPHome loop; use bounded queues and well-defined locks across worker and API contexts. [2, 6]

| Entity | Semantics |
| --- | --- |
| Sensors | Total queries, blocked, forwarded, upstream failures, current list count and age, latency summary, free internal heap and PSRAM. Define units and reset behavior; publish at bounded intervals rather than per query. |
| Text and binary sensors | Active version, last successful update, last error, serving status and list validity. A stale list and a disconnected generator are distinct states. |
| Controls | Filtering enabled switch, refresh list button and reset statistics button. Filtering bypass must be visible; require an explicit default and persistence behavior. Buttons schedule work without blocking API callbacks. |
| Configuration | Upstream resolver and local domain route initially configured in YAML; list selection and allowlist belong in App configuration. Keep secrets out of logs and entity state. |

## DNS reliability and behavior

Establish packet-level baseline for A, AAAA, CNAME, local suffixes, blocked response codes, malformed packets, compression, EDNS, large and truncated replies. IPv6 client listener does not imply IPv6 upstream transport: upstream currently forwards via IPv4. Confirm retry, timeout and overload behavior against source. V1 UDP-only cannot promise complete DNS interoperability: TCP fallback is needed by some clients and DNSSEC or large answers. Make this limitation explicit and gate broad deployment on a TCP decision.

Use fixed bounds on packet buffers, outstanding upstream work, socket timeouts and retry rates; never put HTTP or flash operations in the DNS request path. Maintain last valid list through App outage, failed refresh, restart and upstream source failure. Choose and document behavior when neither slot validates: recommended availability-first bypass with a prominent invalid-list alarm; deployments requiring fail-closed should defer rollout until a tested policy is implemented. A resolver outage must fail promptly and visibly, not manufacture success.

## Dual slot blocklist transaction

- Boot: read both metadata records and verify version, length, digest, ordering and supported format. Select the committed valid slot; if invalid, try the other valid committed slot. Load the selected list into PSRAM, with allocation failure handled explicitly.
- Prepare: check manifest bounds, supported format, count floor and maximum, integer overflow, target slot capacity and version; download only into inactive slot with length and time limits. Compute SHA-256 while streaming and verify persisted bytes before commit.
- Commit: persist and validate metadata for the inactive slot, then atomically commit a small active-slot record. Use NVS semantics and a generation or commit marker validated under power loss. Swap the in-memory lookup pointer under a reader-safe protocol; retain the old buffer until no reader uses it.
- Recover: interrupt power during erase, each write phase, metadata, active marker and RAM swap. Reboot must select a fully valid old or new committed list, never a partial list. Do not erase the previous valid slot until it is needed for the next update.

The upstream table allocates 0x180000 bytes to each app slot and 0xe00000 bytes to each list slot, with NVS at 0x9000. This is a baseline only: the ESPHome build may exceed 1.5 MiB. Each list slot must accommodate 8 × maximum domain count plus any actual on-flash overhead; both slots, NVS, OTA metadata, alignment and image growth must fit physical flash. Check the generated partition table and both actual firmware binaries in CI and on hardware. [1]

## Firmware OTA and partition migration

Two independent A/B mechanisms exist: ESPHome app firmware slots and blocklist data slots. A normal firmware OTA writes the inactive app slot and must preserve the partition table, NVS and list ranges. Enable and test supported OTA rollback settings and define the health criteria before marking a new image valid; do not assume application rollback restores a changed partition table or list format. Keep old firmware able to read the retained data or provide a serial recovery plan.

Preferred first migration from upstream: record board identity and existing layout, back up configuration and list where feasible, provide an alternate DNS resolver, then serial-flash a tested complete ESPHome image and partition table. Re-provision network and secrets, restore or fetch a list, verify DNS, and only then move clients. This explicitly permits an unfiltered window before a valid list is present. Keep original binaries and serial recovery instructions.

For already-installed ESPHome devices, the documented ESPHome partition-table OTA procedure requires allow_partition_access enabled in a previously installed ESPHome firmware. An interruption can brick the device; moved NVS loses access to its previous contents. A remote table update is not a one-step migration from arbitrary upstream firmware and is not covered by normal app rollback. Only offer it after exact old/new offsets, non-overlap, bootloader and image fit, data movement, power-cut recovery, and a staged bridge build have been demonstrated on the same hardware; otherwise require serial access. Never change partitions during routine OTA. [3]

## App generation and operations

Package a Supervisor App with config schema, health endpoint, persistent data and backup/restore. Use Home Assistant ingress for administration and publish a distinct scoped LAN distribution port for nodes. Document bind address, firewall and reverse proxy requirements. Provide source selection, custom URLs, allowlist, refresh schedule, last success, source errors, counts, size, version and publication history. Use single-flight jobs and bounded parallel downloads; schedule jitter and exponential backoff. Preserve the last published artifact on any source, self-test, disk, or restart failure.

Prefer a fixed, literal LAN address for nodes and a bootstrap resolver independent of this sinkhole so generator DNS and list retrieval cannot deadlock. Make partial source failure policy explicit: default to retaining last good publication when a required source fails; permit optional sources only when clearly marked and report their omission. Verify restored artifact on startup. Provide a manual refresh and test against the original node before adding nonessential UI.

## Security and privacy

- Use encrypted native API and OTA credentials; keep secrets in supported secret storage and redact diagnostic output. Restrict UDP/53 to trusted networks to avoid exposing an open resolver, and apply rate and resource limits.
- SHA-256 detects corruption only when the manifest is trusted. Legacy upstream HTTP provides no publisher authentication: explicitly limit the compatibility milestone to an isolated trusted network. For new firmware use authenticated TLS with certificate validation or signed manifests with pinned keys, version and replay policy; validate the complete chain before deployment.
- Separate human ingress authentication from machine artifact access. Avoid exposing refresh or administration endpoints on the artifact port; if machine tokens are used protect them with TLS. Restrict redirects, protocols, address ranges, response size and timeouts for configured source URLs to reduce SSRF risk; require intentional opt-in for local URLs.
- Keep raw domain and client query logs off by default, use aggregate counters, document retention and access, and avoid placing credentials or per-client history in HA entity state. Scan image dependencies and rebuild regularly.
## Licensing and compatibility policy

The inspected root has no LICENSE file; absence of a license is not permission to copy, modify or redistribute. Obtain an explicit license or written grant from the upstream copyright holder before incorporating upstream code or publishing derivative images. Audit dependency and blocklist terms, attribution and redistribution rights separately; source URLs and generated hashes may have their own conditions. Record notices and a dependency inventory. This is an engineering release gate, not a legal opinion.

Pin an upstream commit, ESPHome release and ESP-IDF version; record HA OS, Supervisor, host architecture, board revision and partition layout in each test report. Test minimum supported and current releases before claiming a range. External components may require maintenance as ESPHome APIs and bundled IDF dependencies change. Publish a compatibility matrix, upgrade notes, security contact and versioned protocol contract.

## Stages milestones and acceptance criteria

| Milestone | Deliverable and exit gate |
| --- | --- |
| 0 Baseline and rights | Inventory board, flash, PSRAM, current partition table, config and source commit; capture DNS behavior and performance. Confirm license grant and identify source terms. Freeze protocol fixtures and recovery images. |
| 1 App and legacy node | Container generates format 1, publishes reachable manifest/blob and survives restart. An unmodified node downloads a fixture of at least 10,000 entries and blocks/forwards correctly. Bad size, hash, format or interrupted transfer retains previous list. Document exact measured evidence. |
| 2 ESPHome service | Build and serial flash the P4 reference board; ESPHome owns Ethernet and lifecycle. IPv4/IPv6 UDP tests match frozen baseline; App outage leaves DNS and last valid list working. Entities report real state. |
| 3 Resilience and OTA | A/B power-cut campaign, ordinary ESPHome OTA and rollback pass; reject oversized artifacts and firmware. Measure latency and memory during concurrent list update. Partition migration only released if its separate hardware gate passes. |
| 4 Pilot and release | Run at least 72 hours with realistic client traffic and repeated updates; no unexplained reset or corrupt activation. Restore App from backup and recover a node by serial. Resolve critical defects, document limitations and publish compatibility matrix. |

Planning estimate: 1–2 weeks baseline and App proof; 2–4 weeks port and entities; 2–3 weeks fault testing, OTA and pilot for one experienced engineer with hardware access. These are indicative effort ranges, not commitments; licensing, P4 Ethernet bring-up and migration proof can extend the critical path.

## Validation and test matrix

| Area | Method and pass condition |
| --- | --- |
| Format and build | Host unit tests: canonical inputs, normalization, hash vectors, little-endian encoding, sorting, uniqueness, size/count, digest, floor and malformed manifest. Cross-check App output with pinned original generator and real unmodified node. |
| DNS correctness | Packet corpus and dig from IPv4/IPv6: blocked and allowed domains, local routing, malformed and truncated packets, large EDNS replies, unsupported TCP. Match approved behavior; no crash or invalid response. |
| Failure injection | Cut power at every write/commit point, truncate/corrupt blob, exhaust flash/PSRAM, fail NVS, lose LAN or source. On reboot serve old or new verified list; expose error and recover on next successful update. |
| Concurrency and endurance | Replay normal and burst load while refreshing list and polling API; monitor p50/p95/p99, response errors, heap, stack and watchdog. Compare to upstream baseline; proposed gate p95 added latency ≤10 ms and ≥99.9% valid responses at agreed realistic load, excluding upstream outages. Tune only after baseline measurement. |
| OTA and recovery | Update both firmware directions, interrupt transfer and first boot, verify list and NVS survive. Test rollback and serial rescue; verify partition changes separately. Keep a second DNS resolver during every disruptive test. |
| App and security | Restart during build/publish, fill disk, fail required source, restore backup, concurrent requests and inaccessible advertised URL. Check authorization boundaries, TLS/signature validation, replay and SSRF controls; no failed build replaces last good artifact. |
| Compatibility | Exercise pinned ESPHome and supported HA OS versions on declared CPU architectures; compile unsupported chip configurations expecting rejection. Test board PHY link negotiation, static IP, IPv6 and reconnection on hardware. |

## Risk register

| Risk | Impact and mitigation |
| --- | --- |
| No reuse license | High / release blocker. Secure explicit grant before copying or publishing; otherwise seek a separately licensed implementation. |
| Image or list does not fit | High. Measure compiled image and list size early; reserve headroom, recalculate table and impose hard caps. |
| Partition update interruption | High. Default to serial migration, maintain alternate DNS and recovery images; gate any remote procedure on power-cut proof. |
| Unauthenticated legacy update | High. Restrict legacy test to isolated LAN; authenticated transport or signed manifests for the new node. |
| DNS regressions or TCP gaps | High. Golden packet corpus, baseline comparison, documented UDP-only limitation, separate resolver and staged pilot. |
| Memory and worker contention | Medium to high. PSRAM and internal heap budgets, bounded work, reader-safe swap, load and soak tests. |
| Generator or HA outage | Medium. Retain local valid list and independent upstream; persist App artifacts and verify restore. |
| Format drift or upstream change | Medium. Pin revisions, contract vectors, explicit format version and CI compatibility tests. |

## Rollout rollback and operating runbook

Pilot with one node on a test VLAN and independent DNS. Verify blocked, allowed, local and IPv6 client queries, entity status and App restart. Add a second independent node before changing DHCP or router DNS; do not assume clients always honor a preferred server. Keep prior resolver configuration and a serial cable available. Roll clients back by restoring DHCP/router DNS and renewing or waiting for leases; verify actual client resolution.

For a bad list, stop publication, republish a known-good immutable artifact with a new version and refresh nodes; if the node supports a separately tested local rollback, activate its verified prior slot. For a bad firmware release, use tested ESPHome rollback or reflash the prior compatible image; a previous image may not understand changed list metadata. For a broken partition table or boot failure, use serial recovery with the exact matching full image and table. Restore App backup and validate artifacts before exposing them.

## Recommended repository structure

```text
esp-hole-esphome/
  components/esp_hole/       schema, component, DNS, updater, storage, entities
  app/                       config.yaml, Dockerfile, service, UI and tests
  shared/protocol/            specification, vectors and reference fixtures
  examples/                  P4 board YAML and partition table
  tests/                     host, integration, packet and fault injection
  hardware/                  board profiles and serial recovery instructions
  docs/                      architecture, operations, compatibility and licensing
  .github/workflows/         build, host tests, image and hardware test reporting
  repository.yaml            Home Assistant App repository metadata
```

Keep protocol fixtures language neutral. Use a single shared library only where build integration and licensing permit; otherwise test both implementations against the same vectors. Separate a stable release tag for the ESPHome component from the App image while publishing a tested compatibility pair.

## Sources and verification

[1] ESP Hole source, inspected commit 4672e534910c44d85a7a6c1760688615b53df6da: <https://github.com/lad1337/esp-hole/tree/4672e534910c44d85a7a6c1760688615b53df6da>

[2] ESPHome ESP32 platform and custom partitions: <https://esphome.io/components/esp32/>

[3] ESPHome OTA and partition table update cautions: <https://esphome.io/components/ota/esphome/>

[4] ESPHome Ethernet and IP101: <https://esphome.io/components/ethernet/>

[5] Home Assistant Apps and installation types: <https://www.home-assistant.io/docs/apps-and-integrations/>

[6] ESPHome IDF component inclusion change: <https://developers.esphome.io/blog/2026/02/20/esp32-unused-built-in-idf-components-excluded-by-default/>

[7] Home Assistant App configuration and ingress: <https://contributors.home-assistant.io/apps/reference/configuration/> and <https://developers.home-assistant.io/docs/apps/presentation/>

[8] ESPHome external components: <https://esphome.io/components/external_components/>

This document is a design and verification plan. No firmware, App, hardware test or measured performance is claimed to have been implemented as part of its preparation.
