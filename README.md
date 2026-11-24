# ESP-Hole Home Assistant App

This is an initial Home Assistant blocklist generator for a planned ESP32-P4 ESPHome DNS component. Compatibility with the original ESP-Hole project is no longer a requirement. The existing binary format is provisional and may change before a component is released. Home Assistant installation and hardware acceptance remain unverified; this is not a production release. The [original strategy](ESP_Hole_Migration_Strategy.md) is retained as historical context and its supersession notice describes the current direction.

## Configure and run

Publish this repository and add `https://github.com/rufuswilson/HA-esphole` as a Home Assistant App repository. Install **ESP-Hole Blocklist Generator**, configure it, and start it. Home Assistant OS and Supervisor are required. The source tree is built locally by Supervisor; no prebuilt image is provided.

Set `advertised_url` to the HTTP origin reachable from each node, for example `http://192.168.1.2:8080`, and configure the node's generator host and port to match. Configure at least one required source using `sources`, for example:

```yaml
advertised_url: http://192.168.1.2:8080
sources:
  - url: https://example.org/hosts.txt
    required: true
allowlist: []
refresh_hours: 24
allow_private_sources: false
```

Alternatively, enable `hagezi` options in the Home Assistant app configuration. All presets are off by default; each enabled preset is a required source. Custom sources can be combined with them. For example:

```yaml
hagezi:
  multi_list: "Pro"
  threat_list: "Mini"
  gambling_list: "off"
```

The full configuration form contains additional disabled options. HaGeZi's Multi, Threat Intelligence and Gambling controls each permit one variant or `off`. Home Assistant may show shorter lists as radio buttons. Pro Plus and Ultimate are progressively more restrictive. The Threat Intelligence Feed medium and mini presets can supplement a Multi tier. The full feed is not currently offered as a preset; its size needs evaluation against the new format limits. Content and service lists can intentionally block those services. Consult [HaGeZi](https://github.com/hagezi/dns-blocklists) for descriptions, changes, and terms; presets use its live published lists and are maintained with app releases.

HaGeZi states that its published lists are licensed under [GPL-3.0](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) and that a copy of the license must accompany redistribution. The app fetches the lists and creates a combined artifact; the obligations for sharing that artifact depend on the circumstances and need review. Other configured sources may have different terms. See [HaGeZi's licensing statement](https://github.com/hagezi/dns-blocklists/blob/main/README.md) and [PROVENANCE.md](PROVENANCE.md).

Home Assistant's app form uses the displayed group choice as its stored value. Labels in `HAGEZI["display"]` therefore form part of the configuration contract and should not be changed without a migration.

The repository's weekly catalog workflow checks HaGeZi for additions and missing files, then proposes changes in a pull request. New compatible-looking standalone lists are added disabled and require review; ambiguous group variants, exception lists, and oversized files are listed in `app/catalog_review.json` for manual classification. Existing entries are never removed automatically. A maintainer reviews and merges the proposal, updates group membership if needed, and bumps the app version and changelog. New choices reach the Home Assistant form through an app update; they do not appear immediately at runtime. The repository must allow GitHub Actions to create pull requests for this workflow to open them.

The URL above is illustrative; choose a source whose terms permit your use. The app starts a refresh at startup and at the configured interval; the ingress panel displays the current manifest and last error and offers a manual refresh. Sources can be hosts files, domain lists, or exact `||domain^` rules. Exceptions and more complex adblock rules are ignored. Allowlist entries remove exact domains from generation; because nodes match suffixes, an allowed subdomain is still blocked if its parent is present. Use an independent DNS resolver for Home Assistant so source fetching does not depend on the sinkhole.

The LAN port serves `/manifest.json` and immutable `/blobs/<sha256>.bin` artifacts and accepts optional `POST /node-report` partition reports from nodes. It is unauthenticated HTTP: restrict it to an isolated trusted network with a firewall. Reports can be spoofed and must not authorize writes. Ingress is the administration interface; do not expose its internal port. Configure Supervisor backups to include app data. Source URLs must resolve to public addresses by default; private sources require explicit opt-in. Redirects are rejected. Downloads have a 32 MiB per-source limit and a 256 MiB aggregate limit, with up to 100 sources. Generation processes one source at a time, but large lists still require substantial memory. The compressed artifact must fit the node slot. Credentials in source URLs are not supported.

The optional ESPHome reporting configuration is described in [the component documentation](components/esp_hole/README.md). The dashboard compares the published artifact size against each node's reported `esphole` partition and, when reported, the running firmware image size against its app partition; the latter does not predict whether a future OTA image fits. Reports are held in memory, become stale after 15 minutes, and must be sent again after a generator restart. A size fit is advisory, not proof that an update is safe. The current component cannot download a list: a future updater must check the actual inactive slot and artifact integrity itself before writing.

The generator retains the previous manifest if a required source or build fails. Optional source failures are reported in the panel and omitted from that build. The panel shows the number of new domains contributed by each source in the latest attempt; overlaps and the source order affect those counts. The dashboard saves the time and source results of successful refreshes across restarts; publications made before this feature show no recorded time until the next successful refresh. It validates the saved artifact on startup and returns 503 for the manifest until one is available. Immutable blobs are retained indefinitely for clients already holding a manifest; monitor disk use and remove old blobs only when no clients can still request them. Changing `advertised_url` takes effect on the next successful refresh.

## Development and remaining gates

An experimental independently written ESPHome DNS and flash-storage component is available in [components/esp_hole](components/esp_hole/README.md). It requires manual provisioning, has deliberately limited DNS support, and has not been verified on hardware.

Run `python -m unittest discover -s app/tests -v`. The generator publishes and restores only format 2, documented in [BLOCKLIST_FORMAT.md](BLOCKLIST_FORMAT.md), with prefix-compressed names for exact comparison. The provisional limits are 14 MiB per blob, 1,835,008 domains, and a minimum of 10,000 domains. The latter remains a generator safety policy. The final capacity depends on the component's flash layout. After upgrading from format 1, the manifest remains unavailable until a successful refresh publishes format 2; old blobs are not automatically deleted.

With Docker running, build with `docker build -t esphole-ha-test:local app` and run `python app/tests/docker_smoke.py`. The smoke test creates temporary containers and a private network, checks publication from a 10,000-domain fixture and the HTTP interfaces, then restarts the app with the source offline. It removes its test containers and network afterward. This exercises the image directly, not installation or authentication through Supervisor ingress.

Before release, complete the provenance and list-license review in [PROVENANCE.md](PROVENANCE.md), choose a license for this project, test the App on supported Supervisor versions and architectures, and test interrupted and corrupted transfers, restart, DNS behavior, and backup/restore with the new component. The current implementation has no publication history UI, backoff/jitter, or automated blob cleanup. SHA-256 does not authenticate the publisher.
