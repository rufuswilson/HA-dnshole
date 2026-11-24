# Development

DNSHole is an experimental Home Assistant app and ESPHome component.

The generator publishes and restores format 2, documented in [BLOCKLIST_FORMAT.md](BLOCKLIST_FORMAT.md), with prefix-compressed names for exact comparison. The format and storage limits are provisional. The [component documentation](components/dnshole/README.md) describes its implementation limits and host and device integration checks.

## Tests

Run the app tests with:

```sh
python -m unittest discover -s app/tests -v
```

Run the component configuration tests with ESPHome installed:

```sh
python -m unittest discover -s component_tests -v
```

With Docker running, build and run the app smoke test:

```sh
docker build -t dnshole-ha-test:local app
python app/tests/docker_smoke.py
```

The smoke test creates temporary containers and a private network, checks publication from a 10,000-domain fixture and the HTTP interfaces, then restarts the app with the source offline. It removes its test containers and network afterward. It exercises the image directly, not installation or authentication through Supervisor ingress.

## Catalog maintenance

The weekly catalog workflow checks HaGeZi for additions and missing files, then proposes changes in a pull request. New compatible-looking standalone lists are added disabled and require review; ambiguous group variants, exception lists, and oversized files are listed in `app/catalog_review.json` for manual classification. A maintainer reviews the proposal and bumps the app version and changelog. New choices reach the dashboard through an app update.

## Release work

Before release, review the origin and licensing of project and third-party material, choose a license for this project, test the app on supported Supervisor versions and architectures, and test interrupted and corrupted transfers, restart, DNS behavior, and backup/restore with the component. The current implementation has no publication history UI, backoff/jitter, or automated blob cleanup. SHA-256 does not authenticate the publisher.
