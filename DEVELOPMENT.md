# Development

DNShole is an experimental Home Assistant app and ESPHome component.

The generator publishes and restores formats 3 (prefix-compressed names), 4 (FNV-1a 40-bit hashes), and 5 (FNV-1a 64-bit hashes), documented in [BLOCKLIST_FORMAT.md](BLOCKLIST_FORMAT.md). The format and storage limits are provisional. The [component documentation](components/dnshole/README.md) describes its implementation limits and host and device integration checks.

## Tests

The release checks workflow runs on pushes to `development` and `stable`, on pull requests, and when manually dispatched. New runs cancel older runs for the same pull request; push and manual runs are not canceled. It runs the app, dashboard, and maintenance-tool tests, the Docker image smoke test, ESPHome 2026.11.0 configuration and code generation tests, and the host-side C++ core, DNS cache, and DNS TCP checks. These checks do not build firmware or replace Supervisor and physical-device testing.

Run the app tests with:

```sh
python -m pip install cryptography==46.0.7
python -m unittest discover -s app/tests -v
python -m unittest discover -s tools/tests -v
node app/tests/dashboard_test.js
```

Run the component configuration tests with ESPHome 2026.11.0 installed:

```sh
python -m pip install esphome==2026.11.0
python -m unittest discover -s component_tests -v
```

The configuration tests skip when ESPHome is absent; install it before relying on their results. For the C++ core, DNS cache, and DNS TCP checks, follow the commands in the [component documentation](components/dnshole/README.md).

With Docker running, build and run the app smoke test:

```sh
docker build -t dnshole-ha-test:local app
python app/tests/docker_smoke.py
```

The smoke test creates temporary containers and a private network, checks publication from a 10,000-domain fixture and the HTTP interfaces, then restarts the app with the source offline. It removes its test containers and network afterward. It exercises the image directly, not installation or authentication through Supervisor ingress.

## Catalog maintenance

The weekly catalog workflow checks HaGeZi for additions and missing files, then proposes changes in a pull request to `development`. New compatible-looking standalone lists are added disabled and require review; ambiguous group variants, exception lists, and oversized files are listed in `app/catalog_review.json` for manual classification. Move entries to `ignored` in that file to keep them out of future discovery results; remove them from `ignored` to reconsider them. A maintainer reviews the proposal and records the changes in the next app release and changelog. New choices reach the dashboard through an app update.

## Release work

Keep `stable` as the default branch for released versions and use `development` to integrate changes. Make short-lived feature or fix branches from `development` and merge them into `development` through pull requests. Automated tests run throughout development; increment release versions when preparing a release, not for each feature pull request.

To prepare a release, update the changelog and app `version` in `app/config.yaml` for shipped app changes. For every component change, also increase `COMPONENT_VERSION` in `components/dnshole/dnshole.h`, set `LATEST_COMPONENT_VERSION` in `app/service.py` to match, and increase the app version. The app tests detect component/dashboard version mismatches. App-only changes do not require a component version increase. Document both versions and any migration steps in the release notes.

When a push to `development` increases the app version and all development checks pass, CI creates `release/<version>` (for example, `release/0.8.0`). It first commits stable app names on the new branch, without modifying `development`. The branch does not include later development commits automatically, and CI does not create a pull request. If checks failed on the version bump and a subsequent fix does not increase the version again, run the Release checks workflow manually on `development` with `create_release_branch` selected to create the branch after the checks pass. An existing branch is never overwritten; the job fails so its contents can be reviewed. Creating a branch requires Actions to be allowed to write repository contents and any branch rules to allow the push. GitHub does not trigger ordinary push workflows for pushes made with the default `GITHUB_TOKEN`; use the manual workflow in that case.

Test the release candidate, then open a pull request from the `release/*` branch to `stable`. The stable-name check rejects a PR whose resulting names are incorrect. For an existing branch created before name preparation was introduced, set the names in `repository.yaml` and `app/config.yaml` to `DNShole Apps` and `DNShole Dashboard`, respectively, then commit and push before opening its PR. Review and merge only when ready, and protect `stable` with pull requests and required checks. Prefer a merge commit for release pull requests to keep the shared branch history; after a squash merge, synchronize `stable` back into `development` before the next release, retaining the Development names. For an urgent fix, branch from `stable`, release the fix through a pull request, then merge or cherry-pick it into `development` as well.

CI compares pull requests targeting `stable` with their base and pushes to `stable` with their previous revision. Changes to distributed app files require a higher app version; component Python, C++ and header changes require a higher component version. Updating the dashboard's component-version constant is a distributed app change and therefore requires an app version bump too. Versions use numeric `MAJOR.MINOR.PATCH` ordering, and neither version may decrease. App tests, changelogs, catalog-maintenance tools, and component documentation do not by themselves require a bump. Version-only edits do not themselves trigger a bump. Pull requests targeting `development` do not run the release version comparison. New `stable` pushes without a previous revision and manual workflow runs skip it.

After all release checks pass on a push to `stable`, CI creates an annotated `vMAJOR.MINOR.PATCH` tag for the current app version if it is missing. This also recovers a missing tag when a follow-up fix succeeds after a failed release build. Tag jobs queue and refresh remote tags and `stable` before reconciling. An existing tag must have the same app version and point to either an ancestor of the checked commit or a descendant already on `stable`; this lets an older run finish if a newer run tagged first. CI never moves an existing tag. Tagging requires GitHub Actions to have permission to write repository contents. Pull requests and manual runs do not create tags. This creates a Git tag, not a GitHub Release, and does not replace the hardware and Supervisor checks below.

After tagging, publish a GitHub Release with the tested app and component versions, release notes, supported environments and any upgrade steps. Users who need reproducible ESPHome builds can use the release tag as the external component's Git ref instead of the moving `stable` branch.

Before release, test the app on supported Supervisor versions and architectures, and test interrupted and corrupted transfers, restart, DNS behavior, signed update verification, replay protection, and backup/restore with the component. Project code use is governed by [LICENSE](LICENSE). Reports and refresh requests remain unauthenticated.

### Rights review (24 November 2026)

The project distributes source code, not prebuilt app images, firmware, blocklists, or preloaded devices. Users build the app and firmware and generate lists for their own devices. Third-party dependencies and lists remain subject to their own terms; the project code license does not replace them. The app uses Python and an Alpine-based image; the component uses ESPHome, ESP-IDF, and their dependencies. The preset catalog references HaGeZi lists, which its publisher describes as GPL-3.0. Custom sources can have different terms. See the [README](README.md), [ESPHome license](https://github.com/esphome/esphome/blob/dev/LICENSE), and [HaGeZi licensing statement](https://github.com/hagezi/dns-blocklists#license).

The network-node artwork in `app/icon.svg`, its rendered PNG icon and logo, and the corresponding dashboard brand mark were created for this project and are dedicated to the public domain under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/). The `mdi:shield-check` identifier uses Home Assistant's separate icon system.
