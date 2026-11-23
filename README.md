# ESP-Hole Home Assistant App

This is an initial implementation of milestone 1 from [the migration strategy](ESP_Hole_Migration_Strategy.md). It independently generates the format consumed by upstream ESP-Hole at commit `4672e534910c44d85a7a6c1760688615b53df6da`. Hardware acceptance, Home Assistant installation, and comparison with the upstream generator remain unverified; this is not a completed milestone or production release.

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

The URL above is illustrative; choose a source whose terms permit your use. The app starts a refresh at startup and at the configured interval; the ingress panel displays the current manifest and last error and offers a manual refresh. Sources can be hosts files, domain lists, or exact `||domain^` rules. Exceptions and more complex adblock rules are ignored. Allowlist entries remove exact domains from generation; because nodes match suffixes, an allowed subdomain is still blocked if its parent is present. Use an independent DNS resolver for Home Assistant so source fetching does not depend on the sinkhole.

The LAN port serves only `/manifest.json` and immutable `/blobs/<sha256>.bin` artifacts. It is unauthenticated HTTP: restrict it to an isolated trusted network with a firewall. Ingress is the administration interface; do not expose its internal port. Configure Supervisor backups to include app data. Source URLs must resolve to public addresses by default; private sources require explicit opt-in. Redirects are rejected. Downloads have a 32 MiB per-source limit and a 64 MiB aggregate limit, with up to 16 sources. Credentials in source URLs are not supported.

The generator retains the previous manifest if a required source or build fails. Optional source failures are reported in the panel and omitted from that build. It validates the saved artifact on startup and returns 503 for the manifest until one is available. Immutable blobs are retained indefinitely for clients already holding a manifest; monitor disk use and remove old blobs only when no clients can still request them. Changing `advertised_url` takes effect on the next successful refresh.

## Development and remaining gates

Run `python -m unittest discover -s app/tests -v`. The tests cover upstream hash vectors, representative parser cases, encoding, minimum count, restart verification, and failed refresh retention. The generated blob has sorted unique little-endian FNV-1a 64-bit hashes and the manifest contains format, version, URL, size, count and SHA-256. Its maximum count fits the upstream 14 MiB slot.

With Docker running, build with `docker build -t esphole-ha-test:local app` and run `python app/tests/docker_smoke.py`. The smoke test creates temporary containers and a private network, checks publication from a 10,000-domain fixture and the HTTP interfaces, then restarts the app with the source offline. It removes its test containers and network afterward. This exercises the image directly, not installation or authentication through Supervisor ingress.

Before release, obtain the upstream code reuse grant and review list terms, test the App on supported Supervisor versions and architectures, compare against the pinned original generator, and run the strategy's unmodified-node tests including interrupted and corrupted transfers, restart, DNS behavior, and backup/restore. The current implementation has no publication history UI, backoff/jitter, or automated blob cleanup. SHA-256 does not authenticate the publisher.
