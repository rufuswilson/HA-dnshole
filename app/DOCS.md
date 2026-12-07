# DNShole Dashboard documentation

## Installation and setup

DNShole requires Home Assistant OS or a supervised installation, and an ESP32 configured with the DNShole ESPHome component. The app is built locally by Supervisor.

1. Add `https://github.com/rufuswilson/HA-DNShole` as an app repository in **Settings > Apps > Install app > Repositories**.
2. Install and start **DNShole Dashboard**, then open its web interface.
3. Under **Lists & allowlist**, select a source or enter custom domains to block, then choose **Save and refresh**. All presets are initially off.
4. Configure your ESPHome device with the DNShole component and an address and port it can reach for the app. Copy the publisher public key from **Publication details** into ESPHome's `secrets.yaml`, and configure the component to use it.

See the [project setup guide and ESPHome examples](https://github.com/rufuswilson/HA-DNShole#configure-and-run) for the full procedure, board-specific configuration, and partition sizing. The published list must fit the dedicated list partition. If both old and new lists fit in separate half-partition slots, the previous flash copy is retained; otherwise the update overwrites flash in place. The project is experimental; keep an independent DNS resolver available.

## App configuration

List settings saved in the app configuration folder must contain `hagezi`, `easylist`, `sources`, `allowlist`, `blocklist`, and `package_type`. If an older `settings.json` lacks fields, stop the app and back up that file before updating. Add only the missing fields: use `{}` for `easylist`, `[]` for `blocklist`, and `"names"` for `package_type`; retain the existing selections and domains. The app rejects incomplete saved settings at startup and does not overwrite the file. New installations start with all fields present.

| Option | Default | Description |
| --- | --- | --- |
| `advertised_url` | `auto` | Detect the host IPv4 address and mapped port, or specify an HTTP origin reachable by devices, such as `http://192.168.1.2:8080`. |
| `refresh_hours` | `24` | Interval between scheduled refreshes, from 1 to 168 hours. |
| `retain_publications` | `5` | Number of recent successful publications to retain, from 1 to 50. |
| `allow_private_sources` | `false` | Allow blocklist sources on private networks when enabled. |

The dashboard manages sources, custom blocked domains, and allowlist entries. Enter custom domains one per line; they also apply to subdomains, and allowlist entries take precedence. The app also refreshes on startup. See the [project documentation](https://github.com/rufuswilson/HA-DNShole#configure-and-run) for source formats, limits, and retention details.

The domain checker uses a separate local database to explain source membership and allowlist entries for the latest successful publication. Source memberships are retained even when a domain occurs in multiple lists. The allowlist is also included in the published artifact for node-side enforcement. Existing publications gain provenance after a successful refresh. The database is stored in app data, is not sent to ESP32 nodes, and can require substantial disk space for large or overlapping lists. A refresh needs space for both the previous and new database. If database creation fails, the previous publication remains active. Older provenance is removed after a successful publication.

## Network and backups

Port `8080/tcp` serves updates and reports on the trusted LAN. Port `8081/tcp` is an optional separate reporting port. Reports and refresh requests are unauthenticated; restrict access to a trusted network. The dashboard is available through Home Assistant ingress.

The app creates a signing key and sequence for authenticated updates. Configure the publisher public key on each node; without it, updates are unauthenticated and lack replay protection. Back up the app's private data, including `signing-key.pem` and `sequence.txt`, together. Losing the key requires provisioning a new key on each node; restoring an older sequence can cause nodes to reject updates. Uninstalling removes private app data even when the configuration folder is retained.

## Features

| Feature | What it does |
| --- | --- |
| DNS filtering | ESPHome nodes block listed domains and their subdomains; allowlist entries take precedence. |
| Blocklist management | Select HaGeZi or EasyList presets, add required or optional custom sources, and manage custom blocked and allowed domains in the dashboard. |
| List updates | Automatically or manually refresh and publish lists; nodes poll for updates and can be prompted to check. Two flash slots retain a previous list for recovery when both lists fit. |
| Update verification | Nodes validate list format and SHA-256; an optional publisher key enables signed manifest verification and replay protection. |
| DNS forwarding | UDP and TCP over IPv4, A and AAAA queries, and ordered failover across up to four IPv4 upstream resolvers. |
| Monitoring and diagnostics | View device list status and partition capacity, test DNS queries, and expose optional ESPHome status, counters and filtering controls to Home Assistant. |
| Offline operation | Nodes keep serving DNS with their last valid list while the dashboard is offline, as long as their network and upstream DNS remain available. |

## Missing features and limitations

These are current limitations. See the [component documentation](https://github.com/rufuswilson/HA-DNShole/blob/stable/components/dnshole/README.md) for protocol and capacity limits.

| Feature | Current limitation |
| --- | --- |
| IPv6 DNS transport | Clients and upstream resolvers use IPv4 transport; AAAA queries over IPv4 are supported. |
| Full adblock rule syntax | Sources support hosts files, domain lists and exact `\|\|domain^` rules; exceptions and more complex adblock rules are ignored. |
| Authenticated device reports and requests | Reports and refresh requests are unauthenticated; restrict them and the distribution port to a trusted network. |
| Automatic ESPHome firmware upgrades | Updating the component requires rebuilding and installing the device firmware. |

## Troubleshooting

Check the app logs and the dashboard's publication status if a refresh fails. Required sources must succeed; failed optional sources can be omitted. If devices cannot download updates, check their configured host and port, the app's advertised URL, network access, and available partition space. For additional details, see the [project documentation](https://github.com/rufuswilson/HA-DNShole).

The dashboard remembers each reporting device by its ESPHome name and last reported IP across app restarts. Remembered reports are shown as stale until a new report arrives. A device is shown as likely offline when its last report is more than two hours old; this does not verify network reachability. **Refresh devices** sends a request to the last known address; if the address changed or the device restarted and changed its refresh token, the request may not reach it. The device will update its details when it next reports.

To remove a device from the dashboard, open its **Details** and select **Remove device**. A removed device appears again if it sends another report.

The Lists & allowlist page offers compressed names, FNV-1a 40-bit, and FNV-1a 64-bit packages. Upgrade the component firmware before choosing a hash package. Hash collisions may cause false blocks or false allows; 40-bit hashes have a greater collision risk.

Device details show unmet list-update prerequisites reported by current firmware. Slot capacity is reported separately from update availability. Install matching app and component versions; older device reports are rejected.
