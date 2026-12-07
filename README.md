# DNShole Home Assistant App

DNShole generates blocklists in Home Assistant and distributes them to an ESPHome DNS component running on an ESP32. The app and component are running in a real Home Assistant Supervisor and ESP32 deployment. The project remains experimental; keep an independent DNS resolver available.

Install [DNShole Dashboard](app/README.md) by adding `https://github.com/rufuswilson/HA-DNShole` as a Home Assistant app repository. See [Configure and run](#configure-and-run) for setup instructions.

For testing on a separate ESP32, the experimental [DNShole stress tester](components/dnshole_stress/README.md) is an independently selectable ESPHome component. It does not require a separate Home Assistant app.

The project code is available under the [PolyForm Noncommercial License 1.0.0](LICENSE). It permits use, modification, and redistribution for permitted noncommercial purposes, subject to its terms. The license also permits use by certain nonprofit, educational, and government organizations. Third-party materials and blocklists have their own terms.

Required Notice: Copyright (c) DNShole contributors.

If you find DNShole useful, you can [support the project](https://wise.com/pay/me/cedricd38).

## Features

| Feature | What it does |
| --- | --- |
| DNS filtering | ESPHome nodes block listed domains and their subdomains; allowlist entries take precedence. |
| Blocklist management | Select HaGeZi or EasyList presets, add required or optional custom sources, and manage custom blocked and allowed domains in the dashboard. |
| List updates | Automatically or manually refresh and publish lists; nodes poll for updates and can be prompted to check. When both lists fit in separate flash slots, the previous list is retained for recovery. |
| Update verification | Nodes validate list format and SHA-256; an optional publisher key enables signed manifest verification and replay protection. |
| DNS forwarding | UDP and TCP over IPv4, A and AAAA queries, and ordered failover across up to four IPv4 upstream resolvers. |
| Monitoring and diagnostics | View device list status and partition capacity, test DNS queries, and expose optional ESPHome status, counters and filtering controls to Home Assistant. |
| Offline operation | Nodes keep serving DNS with their last valid list while the dashboard is offline, as long as their network and upstream DNS remain available. |

Device details show erase-aligned flash space reserved by recorded list copies and reclaimable partition space. During a transfer flash accounting is unavailable. PSRAM usage shows total heap used and free, plus requested bytes allocated to both list copies. The partition list shows total usable PSRAM, with the largest currently free contiguous block in its tooltip. Memory figures are snapshots and can change immediately.

## Missing features and limitations

These are current limitations, not a commitment to implement them. See the [component documentation](components/dnshole/README.md) for protocol and capacity limits.

| Feature | Current limitation |
| --- | --- |
| IPv6 DNS transport | Clients and upstream resolvers use IPv4 transport; AAAA queries over IPv4 are supported. |
| Full adblock rule syntax | Sources support hosts files, domain lists and exact `\|\|domain^` rules; exceptions and more complex adblock rules are ignored. |
| Authenticated device reports and requests | Reports and refresh requests are unauthenticated; restrict them and the distribution port to a trusted network. |
| Automatic ESPHome firmware upgrades | Updating the component requires rebuilding and installing the device firmware. |

## Minimal ESPHome configuration

This example uses a **WT32-ETH01 with 4 MiB of flash**. Replace `192.168.1.xxx` with the generator's reachable IPv4 address. The local source expects the repository's `components` directory next to the YAML file. For a different board, change the ESP32 board, flash size, Ethernet PHY and pins, and partition sizes to match the hardware; see [ESPHome's Ethernet documentation](https://esphome.io/components/ethernet/).

```yaml
external_components:
  - source:
      type: local
      path: components

esphome:
  name: dnshole
  name_add_mac_suffix: true

esp32:
  board: esp32dev
  flash_size: 4MB
  framework:
    type: esp-idf
    sdkconfig_options:
      CONFIG_LWIP_MAX_SOCKETS: "24"
  partitions:
    - name: dnshole
      type: data
      subtype: 0x40
      size: 2359296

ethernet:
  type: LAN8720
  mdc_pin: GPIO23
  mdio_pin: GPIO18
  clk:
    pin: GPIO0
    mode: CLK_EXT_IN
  phy_addr: 1
  power_pin: GPIO16

api:
  reboot_timeout: 0s

ota:
  - platform: esphome

dnshole:
  host: 192.168.1.xxx  # Generator server's LAN IPv4 address.
  publisher_public_key: !secret dnshole_publisher_public_key
  upstream:
    - 1.1.1.1
    - 1.0.0.1
```

Start the DNShole app and publish a list that fits the 2,359,296-byte list partition. Updates retain a flash rollback copy when both the old and new lists fit in separate 1,179,648-byte slots. Copy the publisher public key from the dashboard's **Publication details** into ESPHome's `secrets.yaml` as `dnshole_publisher_public_key`, then build and install the node firmware. The key enables signature verification and replay protection for updates. If you omit `publisher_public_key`, updates are unauthenticated and lack replay protection; anyone able to replace the manifest and list can supply an arbitrary list. This small partition is intended for testing and many real blocklists will not fit; use a device with more flash and a suitably sized layout for larger lists. Larger lists use the full partition and update in place without flash rollback. Changing a partition table requires a verified full-flash migration and backup.

## Complete board example

This complete example targets the **Waveshare ESP32-P4-Eth** and its wired Ethernet interface. It configures 32 MiB of flash; verify your board's flash capacity and layout before flashing. Install and start the DNShole app first, then publish a list in its dashboard. Copy this into an ESPHome YAML file and replace `host` with the generator's reachable IPv4 address. The Ethernet PHY and pins are specific to this board; check [ESPHome's board documentation](https://devices.esphome.io/devices/waveshare-esp32-p4-eth/) and change them for other ESP32-P4 boards. The repository's `stable` branch must contain the component version matching the app.

```yaml
esphome:
  name: dnshole
  name_add_mac_suffix: true

esp32:
  board: esp32-p4-evboard
  flash_size: 32MB
  framework:
    type: esp-idf
    advanced:
      enable_idf_experimental_features: true
    sdkconfig_options:
      CONFIG_LWIP_MAX_SOCKETS: "24"
  partitions:
    - name: dnshole
      type: data
      subtype: 0x40
      size: 0x1000000

ethernet:
  type: IP101
  mdc_pin: GPIO31
  mdio_pin: GPIO52
  power_pin: GPIO51
  clk:
    pin: GPIO50
    mode: CLK_EXT_IN
  phy_addr: 1

logger:
  hardware_uart: UART0

api:
  reboot_timeout: 0s

ota:
  - platform: esphome

external_components:
  - source: github://rufuswilson/HA-DNShole@stable
    components: [dnshole]

dnshole:
  id: dns_filter
  host: 192.168.1.41  # Replace with the generator's IP address.
  publisher_public_key: !secret dnshole_publisher_public_key
  upstream:
    - 1.1.1.1
    - 1.0.0.1
  ports:
    dns: 53
    update: 8080
    reporting: 8080
    refresh: 5354
  entities:
    status_dns: DNS UDP Listener Running
    status_filtering: DNS Blocking Operational
    queries_received: DNS Queries Received
    queries_blocked: DNS Queries Blocked
    filtering: Block Listed Domains
    list_installed: DNS List Installed
```

The port settings and entities are optional. The 16 MiB list partition provides two 8 MiB slots for update rollback when both the old and new lists fit. A larger list can use the partition in place without flash rollback, subject to the 14 MiB artifact limit. ESPHome requires the experimental ESP-IDF setting above for OTA with 32 MiB of flash. Other boards and larger lists require a layout sized for the actual flash, firmware and list. A partition-table change requires a verified full-flash migration and backup. Serial-flash the initial image, retain recovery access, and verify the device and DNS responses before using it as a resolver. Keep an independent resolver available. See the [component documentation](components/dnshole/README.md) for details.

## Configure and run

Add `https://github.com/rufuswilson/HA-DNShole` as a Home Assistant App repository. Install **DNShole Dashboard**, configure it, and start it. Home Assistant OS and Supervisor are required. Supervisor builds the app locally; no prebuilt image is provided.

The app configuration lists `aarch64`, `amd64`, and `armv7`, but a working installation does not verify every architecture or Supervisor version. Interrupted and corrupted transfers, signature and replay protection, and backup and restore also require verification on the target deployment; see [release work](DEVELOPMENT.md#release-work).

By default, the app detects the primary connected host IPv4 address and Home Assistant's mapped distribution port to form the advertised URL. The dashboard shows the published binary URL in Publication details. Configure each node's generator host and port to match an address it can reach. The app requires Supervisor network information (`hassio_api`) for automatic detection. The app configuration also controls the refresh interval, the number of recent publications retained, and whether private-network source URLs are allowed.

### Publisher public key secret definition

1. Back up the app data and each node's NVS, then update and start the app. Wait for a successful refresh to publish a signed manifest; if a refresh fails, the previous publication remains available.
2. Open **Publication details** in the dashboard and copy the publisher public key. Add it to ESPHome's `secrets.yaml` as `dnshole_publisher_public_key`, and add `publisher_public_key: !secret dnshole_publisher_public_key` under each node's `dnshole:` configuration.
3. Build and install the updated component firmware on each node through a trusted channel. Firmware with the key requires a valid signed manifest and enforces replay protection. Existing lists are not retroactively authenticated.

In ESPHome's `secrets.yaml`, use the complete lowercase key displayed by the dashboard, including its `04` prefix, as a quoted string:

```yaml
dnshole_publisher_public_key: "04..."
```

Replace `04...` with the entire displayed key; it is a placeholder, not a valid key.

The key is optional. Omitting `publisher_public_key` excludes signature verification and replay protection from the component build. Updates then have no publisher authentication, and anyone able to replace the manifest and list can supply an arbitrary list. SHA-256 and format checks still validate the downloaded data but do not establish its source. Configure the key to authenticate updates.

The app generates its signing key on first startup. Keep `signing-key.pem` and `sequence.txt` together in Supervisor backups and protect the private key. If the key is lost, a replacement key must be provisioned on every node. Restoring an older sequence can cause nodes to reject publications until the generator's sequence exceeds the value stored on the node. Clearing node NVS loses its replay-protection state. See the [component documentation](components/dnshole/README.md) and [manifest contract](BLOCKLIST_FORMAT.md) for details.

For VLANs, NAT, proxies, or other networks where the detected address is not reachable by nodes, set `advertised_url` in the Home Assistant app configuration to an HTTP origin such as `http://192.168.1.2:8080`. Set it to `auto` to resume detection. Existing explicitly configured URLs remain overrides. The update port is controlled by the 8080/tcp mapping in the Home Assistant app network settings. Updates and reports both use this port by default. For a separate reporting port, enable and map 8081/tcp in the same settings, and configure each component's `ports.reporting` to use its mapped host port. Both listeners serve the same endpoints. The advertised URL and `ports.update` must use an address and port reachable for updates. If automatic detection cannot identify one usable address or the 8080/tcp mapping is disabled, the dashboard reports an error and the previous publication remains available.

Open the ingress dashboard and expand **Lists & allowlist**. Select a HaGeZi or EasyList preset, add a required custom source, or enter custom domains to block, then choose **Save and refresh**. Clear all sources and custom blocked domains and save to publish an empty blocklist; devices will stop list-based blocking after they update. Custom sources can be required or optional; custom blocked domains and allowlist domains are entered one per line. Both apply to subdomains, and the allowlist takes precedence. All presets start off. List settings are stored in the app configuration folder, which Home Assistant can retain on uninstall.

Home Assistant removes private app data on uninstall even if the configuration folder is retained. This includes the signing key and publication sequence; restoring those from a backup is necessary to keep the existing publisher identity and replay-protection state. Otherwise, a new key must be provisioned on each node. Back up the key and sequence together as described above.

HaGeZi's Multi, Threat Intelligence and Gambling controls each permit one variant or `off`. Pro Plus and Ultimate are progressively more restrictive. Content and service lists can intentionally block those services. Consult [HaGeZi](https://github.com/hagezi/dns-blocklists) for descriptions, changes, and terms; presets use its live published lists and are maintained with app releases.

Each installation fetches its selected sources and generates a combined list for its own nodes; the project does not host blocklists or provide prebuilt list artifacts. HaGeZi states that its published lists are licensed under [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) and that a copy of the license must accompany redistribution. The generated artifact contains recoverable domain names. If you share it, review the terms of every included source and the obligations that apply to your circumstances. Other configured sources may have different terms. See [HaGeZi's licensing statement](https://github.com/hagezi/dns-blocklists/blob/main/README.md).

Choose sources whose terms permit your use. The app starts a refresh at startup and at the configured interval; the ingress panel displays the current manifest and last error and offers a manual refresh. Sources can be hosts files, domain lists, or exact `||domain^` rules. Exceptions and more complex adblock rules are ignored. Nodes check allowlisted domains and their descendants before block rules, so an allowlist match overrides any blocked parent or child. Other domains remain subject to the blocklist. After a successful publication, the app requests updates from compatible nodes. Requests are best-effort, and changes apply only after a node installs the new list. Use an independent DNS resolver for Home Assistant so source fetching does not depend on the sinkhole.

The LAN port serves `/manifest.json` and immutable `/blobs/<sha256>.bin` artifacts and accepts optional `POST /node-report` partition reports from nodes. It uses HTTP with signed publication manifests; reports and refresh requests are unauthenticated. Restrict it to an isolated trusted network with a firewall. Reports can be spoofed and must not authorize writes. Ingress is the administration interface; do not expose its internal port. Configure Supervisor backups to include app data. Source URLs must resolve to public addresses by default; private sources require explicit opt-in. Redirects are rejected. Downloads have a 32 MiB per-source limit and a 256 MiB aggregate limit, with up to 100 sources. Generation processes one source at a time, but large lists still require substantial memory. The compressed artifact must fit the node slot. Credentials in source URLs are not supported.

The ESPHome reporting configuration is described in [the component documentation](components/dnshole/README.md); see also the [node report contract](NODE_REPORTS.md). Nodes report the maximum list capacity for dashboard fit calculations and the storage mode used for the last update. Reports become stale after 15 minutes. Saved device snapshots are restored as stale after a generator restart until devices report again. A size fit is advisory, not proof that an update is safe. The component updater checks the destination and artifact integrity before activation. Two independent slots retain the previous list when both lists fit. In-place updates have no flash rollback; without an old PSRAM copy filtering is paused until a validated list is available.

The generator retains the previous manifest if a required source or build fails. Optional source failures are reported in the panel and omitted from that build. The panel shows the number of new domains contributed by each source in the latest attempt; overlaps and the source order affect those counts. The dashboard saves the time and source results of successful refreshes across restarts; the time is unknown until a successful refresh. It validates the saved artifact on startup and returns 503 for the manifest until one is available. The app retains the current artifact, the configured number of recent publications (default five), and blobs for at least seven days after they stop being current. A client holding an older manifest must fetch a fresh one. The dashboard shows the last 50 successful publications. Changes to the advertised address take effect on the next successful refresh; nodes must still be able to reach their configured generator endpoint.

Set `retain_publications` in the app configuration to a value from 1 to 50; it defaults to 5. Cleanup runs after successful publications and during scheduled refreshes, protecting the current blob, blobs in the configured number of recent successful publications, and blobs within the seven-day grace period. History records successes; the dashboard's current error describes a failed attempt. The generator retries failed scheduled refreshes with capped exponential backoff and jitter, and returns to the configured refresh interval after success.

The maximum artifact size is 14 MiB and the maximum list size is 1,835,008 domains. When sources are selected, they must supply at least 10,000 distinct domains before custom blocked domains are added and redundant descendants are removed. With no sources selected, custom blocked domains can still be published; clearing both produces an empty blocklist. The artifact must also fit the node's list partition.

## All DNShole component options

The following is a reference for the component's user-facing keys. Add it to a complete ESPHome configuration such as the examples above; the values shown are examples. Each entity and each port setting is optional. To use standard ESPHome entity options, provide a mapping with `name` and the desired options instead of a name string.

```yaml
dnshole:
  id: dns_filter
  host: 192.168.1.41  # Required: generator's reachable IPv4 address.
  publisher_public_key: !secret dnshole_publisher_public_key  # Optional; enables update authentication.
  upstream:           # Optional: one to four independent IPv4 resolvers.
    - 1.1.1.1
    - 8.8.8.8
  ports:              # Optional; defaults shown.
    dns: 53
    update: 8080
    reporting: 8080
    refresh: 5354
  concurrency:        # Optional; defaults shown.
    udp: 4
    tcp: 2
  entities:
    status_dns: DNS UDP Listener Running
    status_filtering: DNS Blocking Operational
    queries_received: DNS Queries Received
    queries_blocked: DNS Queries Blocked
    filtering: Block Listed Domains
    list_installed: DNS List Installed
```

For DNS redundancy, install at least two separately powered nodes and configure both addresses in your DHCP server or clients. Keep their upstream resolvers independent of the nodes and Home Assistant. Client failover behavior varies; verify it with your actual clients. Set `api.reboot_timeout: 0s` on each node so loss of Home Assistant does not cause API-triggered reboots. DNS and the last valid list remain available when the dashboard is offline, provided network and upstream DNS remain available.

The Lists & allowlist dashboard offers compressed names, FNV-1a 40-bit, and FNV-1a 64-bit packages. Upgrade the component firmware before selecting a hash package. Hash collisions can cause false blocks or false allows; 40-bit hashes have a greater collision risk. See [the package format](BLOCKLIST_FORMAT.md).
