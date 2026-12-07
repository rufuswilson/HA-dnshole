# Changelog

## 0.8.1

- Prepare release branches with stable names after checks pass, reject version downgrades, and recover missing release tags after a subsequent successful stable build.
- Install the app test dependency in the scheduled catalog workflow.

## 0.8.0

- Bump the app release version to 0.8.0; the component remains at 0.2.7.

## 0.7.10

- Identify the development app and repository by name, and restore stable names for release pull requests.
- Automatically create a release branch when the app version increases on development, and check stable app names in release pull requests.

## 0.7.9

- Require node report version 2 and the current diagnostics fields (component 0.2.7). Update the dashboard and all component firmware together; earlier device reports and saved snapshots are rejected until each device reports again.
- Require all current list-settings fields. Before updating, add any missing fields to an older saved `settings.json`; the app refuses to start with incomplete settings and leaves the file untouched.

## 0.7.8

- Wait for DNS UDP sockets to become ready instead of polling at a fixed interval, while continuing to check deadlines and yield under sustained traffic (component 0.2.6).
- Present domain-test results as separate list items for easier reading.

## 0.7.7

- Add a confirmation dialog when removing a device and refresh the device list after removal.
- Clarify list settings and device report documentation, and remove the obsolete Python prototype.
- Update the ESPHome component to 0.2.5, removing the prototype label from its startup log.

## 0.7.6

- Show waiting and processing states for each source during a list refresh, and retain completed and failed source results if the refresh stops.

## 0.7.5

- Allow lists to use the full erase-aligned partition, up to the format limit. When old and new lists cannot fit in separate half-partition slots, updates overwrite flash in place: a failed or interrupted update can leave no persistent list.
- Show flash reservation and reclaimable space, PSRAM usage and list-cache details, and the most recent update mode in device reports and dashboard details.
- Improve PSRAM allocation recovery for list caches. Update the dashboard before installing component 0.2.4 so it can accept the new report fields.

## 0.7.4

- Make UDP upstream query slots and TCP worker counts configurable in the ESPHome component, with automatic ESPHome socket budgeting, startup UDP socket reservation, a TCP and reporting socket capacity check, and diagnostics for allocation failures (component 0.2.3).
- Show DNS capacity errors on the dashboard when a device can report them. Update the dashboard before installing the new component firmware.
- Add a separate experimental ESPHome stress-testing component for generating bounded UDP DNS traffic from another ESP32.

## 0.7.3

- Require a valid sequence and a correctly formatted signature in all manifests, including when a device has no publisher key configured. The app verifies saved manifests and does not restore unsigned publications; a missing publisher key must be restored from backup if a manifest exists.
- Report more specific publisher key, signature, replay protection, and cryptographic errors to help diagnose failed updates.
- Tighten validation of device diagnostic capability reports, and document the project's features and limitations.
- Update the dashboard and ESPHome component together (component 0.2.2).

## 0.7.2

- Add optional FNV-1a 40-bit and 64-bit blocklist packages alongside compressed names. Hash collisions can cause false blocks or false allows, especially with 40-bit hashes; upgrade device firmware before selecting either hash format.
- Show update progress, failure stages, unmet prerequisites, partition encryption, and absent lists in device details. Improve dashboard status and allow remembered devices to be removed.
- Mark devices as likely offline after two hours without a report and improve list creation and refresh feedback.
- Update the device report protocol. Install dashboard 0.7.2 and component 0.2.1 together: older reports and saved device snapshots are rejected, and devices reappear after sending a current report. Install the dashboard before the firmware.

## 0.7.1

- Add optional EasyList and EasyPrivacy DNS presets from Firebog.
- Allow custom blocked domains and their subdomains, with allowlist entries taking precedence.
- Remember reporting devices and their last known addresses across app restarts, showing restored reports as stale until refreshed.
- Organize the dashboard into overview, domain test, and list settings views, with clearer device status and details.

## 0.7.0

- Require format 3 artifacts and a single list partition divided into two logical slots. Older layouts and saved settings require fresh provisioning.
- Enforce allowlist entries and their subdomains on devices, even when a parent domain is blocked.
- Add detailed domain tests showing the device's filtering decision, published-list matches, and source membership from the latest successful refresh.
- Cache validated lists and DNS answers in PSRAM when available, with flash-backed list lookups and normal forwarding as fallbacks.
- Monitor DNS tasks for stalls and restart the device if they stop making progress.
- Report logical-slot capacity and use it to show whether a published list fits each update slot.

## 0.6.6

- Add a project license notice and support link to the dashboard.
- Add Home Assistant app introduction and setup documentation, and clarify the app and ESPHome component documentation.
- Make the project code available under the PolyForm Noncommercial License 1.0.0.

## 0.6.5

- Add the full HaGeZi Threat Intelligence feed as a selectable list; its size may exceed some device partitions.

## 0.6.4

- Made publisher_public_key optional.
- Added the entities shorthand <key>: "<value>".

## 0.6.3

- Fixed some over the top refactoring.
- Improved dashboard UX.

## 0.6.2

- Show the active list installation time and DNShole component version on device cards, including an upgrade notice for versions older than the one bundled with the dashboard.

## 0.6.1

- Preserve dashboard list settings when uninstalling the app while keeping its configuration folder. Existing settings are migrated on startup.

## 0.6.0

- Sign manifests with ECDSA P-256 and verify them on nodes using a pinned publisher public key and persistent sequence-based replay protection. Configure the key and update each node's firmware; older firmware does not verify signatures.
- Add dashboard history for the last 50 successful publications, including source results.
- Automatically clean up old blobs while retaining the current artifact, a configurable number of recent publications (five by default), and a seven-day grace period. Clients holding older manifests must fetch a fresh one.
- Add capped exponential backoff and jitter for generator refreshes, node updates, and reports.
- Show the active list's partition usage percentage in device details.
- Replace the dashboard and app artwork with an original public-domain shield and network-node design.

## 0.5.6

- Rename the Home Assistant app to DNShole Dashboard.
- Initialize a newly added second list partition from the active list when the published list has not changed, preserving an existing rollback copy.
- Record the approximate list installation time using the generator's clock and expose it through an optional ESPHome entity.
- Group DNShole entity settings under `DNShole.entities`; flat entity settings are no longer supported.
- Require current ESPHome component APIs, node report fields, and manifest timestamps. Update the app and node firmware together.
- Remove the `test_domains` test seed option; lists are provisioned through the generator or manually.

## 0.5.5

- Improved dashboard UX.

## 0.5.4

- Show firmware image usage as a percentage of the running app partition.

## 0.5.3

- Made DNShole.host compulsory in configuration.
- Added bounded DNS concurrency.

## 0.5.2

- Rename the app and ESPHome component to DNShole, including configuration, partition labels, storage, and protocol identifiers. Existing installations require reprovisioning.
- Allow an empty source selection to publish an empty blocklist and disable list-based blocking on updated devices.
- Group source results and HaGeZi licensing information with list settings, and remove the duplicate distribution address card.
- Add an optional separately mapped LAN port for device reports; the existing port still supports both updates and reports.
- Group ESPHome component ports under `DNShole.ports` and use the ESPHome device name for reports. Earlier component port and node settings must be updated.

## 0.5.1

- Automatically detect the host IPv4 address and mapped distribution port, with an advertised URL override for custom networks.
- Show the detected or overridden address and any detection error in the dashboard.

## 0.5.0

- Move HaGeZi selections, custom sources, and the allowlist to the dashboard. Existing app list settings are not imported.

## 0.4.1

- Fixed bug in IPV4 byte ordering

## 0.4.0

- Add a dashboard DNS test for a selected reporting device and domain.
- Add EDNS support to the experimental DNS component, including UDP responses up to 1232 bytes and handling of unsupported EDNS versions. DNS clients can retry truncated UDP replies over TCP.
- Add DNS wire-level and UDP/TCP client compatibility checks.
- Add optional ESPHome entities for DNS and filtering status, query counts, and a filtering switch.
- Clarify the example names for DNS listener status, blocking status, query counts, and the blocking switch.
- Use `queries_received` and `queries_blocked` for counters, and `status_dns` and `status_filtering` for status entities.

## 0.3.9

- Show device update request progress, reported results, and a message when no new report arrives.
- Show each device in a separate card, with storage and clickable update-status icons in the upper-right corner.
- Add dashboard buttons to request fresh device reports and trigger a check for the currently published list on compatible devices.
- Show each device's active list version and whether it matches the published list.

## 0.3.8

- Fix ESPHome ESP-IDF builds by including the updater's HTTP client and JSON dependencies.

## 0.3.7

- Add experimental list updates that discover one or two `DNShole*` data partitions and validate downloads before activation. With two partitions, failed updates retain the previous list; a single partition is overwritten in place.
- Calculate reported list capacity from the smallest matching partition when one or two `DNShole*` data partitions are present.

## 0.3.6

- Remove firmware-size reporting and its dashboard indicator.

## 0.3.5

- Show blocklist and running firmware fit with colored status icons, warn when less than 10% capacity remains, mark unknown status in blue, and display sizes in MiB.

## 0.3.4

- Show reported device partition capacity and whether the current artifact fits. Reports are advisory and expire after 15 minutes.

## 0.3.3

- Animate the refresh arrows while a list is being refreshed, respecting reduced-motion preferences.

## 0.3.2

- Added HaGeZi license information and links to the configuration and dashboard.

## 0.3.1

- Added the dashboard's shield icon to the Home Assistant app listing and detail page.
- Replaced the status page with a responsive dashboard showing publication status, source results, and technical details.
- Added automatic, light, and dark appearance options and live refresh feedback.
- Save the last successful refresh time and source results across restarts.

## 0.3.0

- Added readable names for HaGeZi lists and group choices in the Home Assistant configuration form.
- Generate form labels and group choices from the HaGeZi catalog, including newly discovered lists.
- Renamed the Multi and Threat configuration keys to `multi_list` and `threat_list`. Group choices now store their displayed names, such as `Pro` and `Mini`, instead of list IDs.

## 0.2.1

- Removed Block List Project presets; HaGeZi and custom sources remain available.
- Added scheduled HaGeZi catalog discovery that proposes changes for review before an app release.
- Replaced the HaGeZi Multi, Threat Intelligence and Gambling switches with single-choice controls. Each offers one list variant or Off.
- Added descriptive labels for the controls in the Home Assistant configuration form.

## 0.2.0

- Added selectable Block List Project and HaGeZi lists alongside custom sources.
- Added per-source counts to the app's status panel and reduced memory use by processing sources one at a time.

## 0.1.0

- Initial release of the DNShole blocklist generator, with Home Assistant ingress and a separate LAN distribution endpoint.
