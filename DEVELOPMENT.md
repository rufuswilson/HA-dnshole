# Development

DNShole is an experimental Home Assistant app and ESPHome component.

The generator publishes and restores format 2, documented in [BLOCKLIST_FORMAT.md](BLOCKLIST_FORMAT.md), with prefix-compressed names for exact comparison. The format and storage limits are provisional. The [component documentation](components/dnshole/README.md) describes its implementation limits and host and device integration checks.

## Tests

The release checks workflow runs on pushes and pull requests. It runs the app and dashboard tests, the Docker image smoke test, ESPHome 2026.11.0 configuration and code generation tests, and the host-side C++ core and DNS TCP checks. These checks do not build firmware or replace Supervisor and physical-device testing.

Run the app tests with:

```sh
python -m pip install cryptography==46.0.7
python -m unittest discover -s app/tests -v
node app/tests/dashboard_test.js
```

Run the component configuration tests with ESPHome 2026.11.0 installed:

```sh
python -m pip install esphome==2026.11.0
python -m unittest discover -s component_tests -v
```

The configuration tests skip when ESPHome is absent; install it before relying on their results. For the C++ core and DNS TCP checks, follow the commands in the [component documentation](components/dnshole/README.md).

With Docker running, build and run the app smoke test:

```sh
docker build -t dnshole-ha-test:local app
python app/tests/docker_smoke.py
```

The smoke test creates temporary containers and a private network, checks publication from a 10,000-domain fixture and the HTTP interfaces, then restarts the app with the source offline. It removes its test containers and network afterward. It exercises the image directly, not installation or authentication through Supervisor ingress.

## Catalog maintenance

The weekly catalog workflow checks HaGeZi for additions and missing files, then proposes changes in a pull request. New compatible-looking standalone lists are added disabled and require review; ambiguous group variants, exception lists, and oversized files are listed in `app/catalog_review.json` for manual classification. A maintainer reviews the proposal and bumps the app version and changelog. New choices reach the dashboard through an app update.

## Release work

When releasing a component change, update `COMPONENT_VERSION` in `components/dnshole/dnshole.h` and `LATEST_COMPONENT_VERSION` in `app/service.py` together. The app tests detect mismatches. The dashboard can only advertise component upgrades known to its own release.

Before release, test the app on supported Supervisor versions and architectures, and test interrupted and corrupted transfers, restart, DNS behavior, signed update verification, replay protection, and backup/restore with the component. Project code use is governed by [LICENSE](LICENSE). Reports and refresh requests remain unauthenticated.

### Rights review (24 November 2026)

The project distributes source code, not prebuilt app images, firmware, blocklists, or preloaded devices. Users build the app and firmware and generate lists for their own devices. Third-party dependencies and lists remain subject to their own terms; the project code license does not replace them. The app uses Python and an Alpine-based image; the component uses ESPHome, ESP-IDF, and their dependencies. The preset catalog references HaGeZi lists, which its publisher describes as GPL-3.0. Custom sources can have different terms. See the [README](README.md), [ESPHome license](https://github.com/esphome/esphome/blob/dev/LICENSE), and [HaGeZi licensing statement](https://github.com/hagezi/dns-blocklists#license).

The network-node artwork in `app/icon.svg`, its rendered PNG icon and logo, and the corresponding dashboard brand mark were created for this project and are dedicated to the public domain under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/). The `mdi:shield-check` identifier uses Home Assistant's separate icon system.
