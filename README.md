# DNSHole Home Assistant App

DNSHole generates blocklists in Home Assistant and distributes them to an ESPHome DNS component running on an ESP32. This is an experimental project: Home Assistant installation and hardware operation have not yet been verified, so keep an independent DNS resolver available.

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
    - name: dnshole_a
      type: data
      subtype: 0x40
      size: 0x10000
    - name: dnshole_b
      type: data
      subtype: 0x41
      size: 0x10000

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

ota:
  - platform: esphome

dnshole:
  host: 192.168.1.xxx  # Generator server's LAN IPv4 address.
  upstream:
    - 1.1.1.1
    - 1.0.0.1
```

Start the DNSHole app and publish a list that fits both 64 KiB list partitions. These small partitions are intended for testing and many real blocklists will not fit; use a device with more flash and a suitably sized layout for larger lists. The two slots allow rollback; a single slot may be used with the limitations described in the [component documentation](components/dnshole/README.md). Changing a partition table requires a verified full-flash migration and backup.

## Complete board example

This complete example targets the **Waveshare ESP32-P4-Eth** and its wired Ethernet interface. It configures 32 MiB of flash; verify your board's flash capacity and layout before flashing. Install and start the DNSHole app first, then publish a list in its dashboard. Copy this into an ESPHome YAML file and replace `host` with the generator's reachable IPv4 address. The Ethernet PHY and pins are specific to this board; check [ESPHome's board documentation](https://devices.esphome.io/devices/waveshare-esp32-p4-eth/) and change them for other ESP32-P4 boards. The repository's `stable` branch must contain the component version matching the app.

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
    - name: dnshole_a
      type: data
      subtype: 0x40
      size: 0x800000
    - name: dnshole_b
      type: data
      subtype: 0x41
      size: 0x800000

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

ota:
  - platform: esphome

external_components:
  - source: github://rufuswilson/HA-dnshole@stable
    components: [dnshole]

dnshole:
  id: dns_filter
  host: 192.168.1.41  # Replace with the generator's IP address.
  upstream:
    - 1.1.1.1
    - 1.0.0.1
  ports:
    dns: 53
    update: 8080
    reporting: 8080
    refresh: 5354
  entities:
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
    list_installed:
      name: DNS List Installed
```

The port settings and entities are optional. The two 8 MiB list slots provide update rollback; both must fit the generated list. ESPHome requires the experimental ESP-IDF setting above for OTA with 32 MiB of flash. Other boards and larger lists require a layout sized for the actual flash, firmware and list. A partition-table change requires a verified full-flash migration and backup. Serial-flash the initial image, retain recovery access, and verify the device and DNS responses before using it as a resolver. This prototype has not been tested on hardware; keep an independent resolver available. See the [component documentation](components/dnshole/README.md) for details.

## Configure and run

Add `https://github.com/rufuswilson/HA-dnshole` as a Home Assistant App repository. Install **DNSHole Dashboard**, configure it, and start it. Home Assistant OS and Supervisor are required. Supervisor builds the app locally; no prebuilt image is provided.

By default, the app detects the primary connected host IPv4 address and Home Assistant's mapped distribution port to form the advertised URL. The dashboard shows the published binary URL in Publication details. Configure each node's generator host and port to match an address it can reach. The app requires Supervisor network information (`hassio_api`) for automatic detection. The app configuration also controls the refresh interval and whether private-network source URLs are allowed.

For VLANs, NAT, proxies, or other networks where the detected address is not reachable by nodes, set `advertised_url` in the Home Assistant app configuration to an HTTP origin such as `http://192.168.1.2:8080`. Set it to `auto` to resume detection. Existing explicitly configured URLs remain overrides. The update port is controlled by the 8080/tcp mapping in the Home Assistant app network settings. Updates and reports both use this port by default. For a separate reporting port, enable and map 8081/tcp in the same settings, and configure each component's `ports.reporting` to use its mapped host port. Both listeners serve the same endpoints. The advertised URL and `ports.update` must use an address and port reachable for updates. If automatic detection cannot identify one usable address or the 8080/tcp mapping is disabled, the dashboard reports an error and the previous publication remains available.

Open the ingress dashboard and expand **Lists & allowlist**. Select a HaGeZi preset or add a required custom source, then choose **Save and refresh**. Clear all sources and save to publish an empty blocklist; devices with firmware that supports empty lists will stop list-based blocking after they update. Custom sources can be required or optional; allowlist domains are entered one per line. All presets start off. Settings are stored in app data and are included in app backups. Existing Home Assistant list settings are not imported.

HaGeZi's Multi, Threat Intelligence and Gambling controls each permit one variant or `off`. Pro Plus and Ultimate are progressively more restrictive. Content and service lists can intentionally block those services. Consult [HaGeZi](https://github.com/hagezi/dns-blocklists) for descriptions, changes, and terms; presets use its live published lists and are maintained with app releases.

Each installation fetches its selected sources and generates a combined list for its own nodes; the project does not host blocklists or provide prebuilt list artifacts. HaGeZi states that its published lists are licensed under [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) and that a copy of the license must accompany redistribution. The generated artifact contains recoverable domain names. If you share it, review the terms of every included source and the obligations that apply to your circumstances. Other configured sources may have different terms. See [HaGeZi's licensing statement](https://github.com/hagezi/dns-blocklists/blob/main/README.md).

Choose sources whose terms permit your use. The app starts a refresh at startup and at the configured interval; the ingress panel displays the current manifest and last error and offers a manual refresh. Sources can be hosts files, domain lists, or exact `||domain^` rules. Exceptions and more complex adblock rules are ignored. Allowlist entries remove exact domains from generation; because nodes match suffixes, an allowed subdomain is still blocked if its parent is present. Use an independent DNS resolver for Home Assistant so source fetching does not depend on the sinkhole.

The LAN port serves `/manifest.json` and immutable `/blobs/<sha256>.bin` artifacts and accepts optional `POST /node-report` partition reports from nodes. It is unauthenticated HTTP: restrict it to an isolated trusted network with a firewall. Reports can be spoofed and must not authorize writes. Ingress is the administration interface; do not expose its internal port. Configure Supervisor backups to include app data. Source URLs must resolve to public addresses by default; private sources require explicit opt-in. Redirects are rejected. Downloads have a 32 MiB per-source limit and a 256 MiB aggregate limit, with up to 100 sources. Generation processes one source at a time, but large lists still require substantial memory. The compressed artifact must fit the node slot. Credentials in source URLs are not supported.

The ESPHome reporting configuration is described in [the component documentation](components/dnshole/README.md). The dashboard compares the published artifact size against the smallest reported `dnshole*` data partition when a node has one or two matching partitions. Reports are held in memory, become stale after 15 minutes, and must be sent again after a generator restart. A size fit is advisory, not proof that an update is safe. The component updater checks the target slot and artifact integrity before activation. Two slots retain the previous list; with one slot, an interrupted or failed overwrite can leave filtering unavailable.

The generator retains the previous manifest if a required source or build fails. Optional source failures are reported in the panel and omitted from that build. The panel shows the number of new domains contributed by each source in the latest attempt; overlaps and the source order affect those counts. The dashboard saves the time and source results of successful refreshes across restarts; publications made before this feature show no recorded time until the next successful refresh. It validates the saved artifact on startup and returns 503 for the manifest until one is available. Immutable blobs are retained indefinitely for clients already holding a manifest; monitor disk use and remove old blobs only when no clients can still request them. Changes to the advertised address take effect on the next successful refresh; nodes must still be able to reach their configured generator endpoint.

The maximum artifact size is 14 MiB and the maximum list size is 1,835,008 domains. When sources are selected, the generator requires at least 10,000 domains; selecting no sources publishes an empty list. The artifact must also fit the node's list partition.

## All DNSHole component options

The following is a reference for the component's user-facing keys. Add it to a complete ESPHome configuration such as the examples above; the values shown are examples. Each entity and each port setting is optional. Standard ESPHome entity options may also be used.

```yaml
dnshole:
  id: dns_filter
  host: 192.168.1.41  # Required: generator's reachable IPv4 address.
  upstream:           # Optional: one to four independent IPv4 resolvers.
    - 1.1.1.1
    - 8.8.8.8
  ports:              # Optional; defaults shown.
    dns: 53
    update: 8080
    reporting: 8080
    refresh: 5354
  entities:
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
    list_installed:
      name: DNS List Installed
```
