# Blocklist formats

This is a provisional generator-to-node contract. The app publishes and restores formats 3, 4, and 5. See [the component documentation](components/dnshole/README.md).

## Names and matching

The generator parses hosts files, domain lists and supported adblock rules as described in the README. Names are ASCII, lowercased, without a leading `*.` or trailing dot; Unicode must already be encoded as ASCII A-labels. Labels are 1–63 characters, beginning with an ASCII letter, digit or underscore and continuing with those characters or hyphen; names have at least two labels and at most 253 bytes. IP-shaped names and the generator's ignored-host list are excluded. Deduplicate canonical names before encoding. A node checks the allowlist first: an exact match or an allowed parent permits the query regardless of all block rules. Otherwise a blocked name or parent blocks it. The generator may remove blocked names covered by a blocked parent, without changing these decisions.

For storage, reverse the order of labels without reversing their bytes: `ads.example.com` becomes `com.example.ads`. Sort these transformed ASCII byte strings lexicographically, strictly ascending. A node should canonicalize DNS names consistently, compare complete decoded names exactly, and check the full query and each parent suffix at label boundaries. A stored parent blocks its descendants. The experimental node implements these lookup semantics.

## Binary layout

Format 3 starts with `DHP3`, then two little-endian 32-bit lengths for the blocklist and allowlist, followed by those two complete name sections in that order. Their lengths must match their decoded sizes and cover the complete artifact. The manifest count is the number of blocked names. An empty format-3 artifact is 44 bytes. Both sections must be validated before activation.

Each name section has this layout:

All integers are unsigned little-endian. No padding is present. Offsets and lengths count bytes.

| Bytes | Meaning |
| --- | --- |
| 4 | ASCII magic `DHP2` |
| 4 | Number of domains, `N` |
| 4 | Number of blocks, `B = ceil(N / 64)` |
| 4 × (`B` + 1) | Block offsets relative to the beginning of block data; first is zero and last is the length of the block data |
| remaining | Block data |

An empty section has zero domains, zero blocks, and one zero offset: its size is 16 bytes. Devices must support empty artifacts to accept this list and forward queries without list-based blocking. Each block holds 64 entries except the last, which holds the remainder. An entry consists of one byte of prefix length, one byte of suffix length, and the suffix bytes. Reconstruct the transformed name as the prefix of the previous name in the same block followed by the suffix. The first entry in each block has a zero prefix. A suffix is nonempty; reconstructed names must be valid canonical domains, in strictly increasing order across all blocks. Entries exactly fill their block. This allows independent block decoding and comparison with one reconstructed name buffer; block offsets also allow seeking directly to a block. A node can search block first names and then scan the chosen block; it must compare full names.

The manifest fields are `format` (integer 3, 4, or 5), `version` (the first 24 lowercase hex characters of the SHA-256, for display), `url`, `size` (bytes), `count` (blocked domains), `sha256` (the full 64-character lowercase digest), `sequence` (a monotonically increasing integer), and `signature` (lowercase hexadecimal DER ECDSA signature). The digest is the content identity. Count and byte size are independent; there is no `count × 8` relationship. Manifest count must equal the blocked section's count.

Signatures use ECDSA P-256 with SHA-256. The signed bytes are ASCII `DNShole-MANIFEST-1\n`, followed by decimal `sequence`, `format`, `size`, and `count`, lowercase `sha256`, and `url`, each followed by a newline. Nodes pin the generator's uncompressed P-256 public key, reject unsigned or modified manifests, and persist the highest verified sequence and payload digest in NVS; an identical sequence and payload can be retried. A different pinned key starts a new sequence. Preserve the publisher key and sequence together in backups. An older backup can result in rejected updates until its sequence exceeds the node's saved sequence; reinstalling a node's NVS loses replay protection. `served_at` is advisory and is not signed. Signed manifests do not provide confidentiality or availability.

The HTTP manifest response includes `served_at`, the generator host's current Unix time in UTC seconds when the response is made. It must be an integer between 946684800 and 253402300000 inclusive. It varies between responses and is not part of the persisted manifest or artifact digest. A node combines it with monotonic elapsed time to estimate when an update was activated and rejects missing or invalid values. The accuracy depends on the generator host clock and network latency.

The provisional limits are 14 MiB (14,680,064 bytes) for the whole blob, including header and offsets, and 1,835,008 domains. The app requires at least 10,000 domains when any source is selected, but permits an explicitly empty source selection. A future node must also enforce its actual slot capacity and resource limits. These limits require hardware validation before release.

## FNV hash packages (formats 4 and 5)

The dashboard can select compressed names (format 3), FNV-1a 40-bit (format 4), or FNV-1a 64-bit (format 5). Update node firmware before publishing either hash format. The signed manifest `format` identifies the package type and must match the binary header. Older firmware rejects the new formats.

The header is `DH40` or `DH64`, followed by little-endian 32-bit blocked and allowed counts. It is followed by the blocked hashes and then allowed hashes, each group strictly increasing as unsigned integers, stored little-endian in five or eight bytes per hash. The size is exactly 12 plus the total count times the hash width. Each count is bounded by 1,835,008 and the whole artifact by 14 MiB. Empty packages are 12 bytes.

Hash the canonical forward-order ASCII name using FNV-1a 64-bit: start at `0xcbf29ce484222325`, XOR each byte and multiply by `0x100000001b3`, reducing modulo 2^64 after each multiplication. For format 4 keep the low 40 bits. For example, `example.com` hashes to `576846634e2714c6` in hexadecimal. Nodes hash the full query and each parent suffix, and check allowed hashes before blocked hashes. The generator rejects collisions within each stored group. Hash collisions with other names can cause false blocks or false allows; the 40-bit option has a substantially greater collision risk. Hashes are not cryptographic and do not conceal list entries.

## Validation and update

Reject malformed headers, unsupported versions, integer overflows, inconsistent counts or sizes, out-of-range/non-increasing offsets, truncated records, invalid prefixes, empty suffixes, noncanonical names, duplicates, unsorted names and extra bytes. Enforce limits before allocating or writing. The generator validates its output and validates saved artifacts before restoring them.

All manifests must include a valid sequence and a lowercase hexadecimal signature, including when no publisher key is configured. The app verifies persisted manifests using its signing key and does not restore unsigned publications. When a publisher public key is configured, the experimental node updater verifies the signature and enforces replay protection before downloading. Without a key, these checks are excluded and updates are unauthenticated. In both modes it uses a length limit and timeouts, computes SHA-256 over exactly the advertised persisted bytes, validates the complete blob, and activates it only after success. When both lists fit independent half-partition slots, it retains the previous flash list on errors or interruption. Otherwise it overwrites in place after invalidating persistent metadata; a failed or interrupted update can leave no persistent list. Existing manually provisioned or previously committed lists are not retroactively authenticated.

## Optional partition reports

An opt-in node sends `POST /node-report` to the generator's LAN port. The JSON body requires `report_version: 1`, its ESPHome device name as `node`, `dns_port`, and `partitions`, a list of entries with `name`, numeric `type` and `subtype`, `offset`, `size` in bytes, and the boolean `encrypted` flag from ESP-IDF. The current app rejects unversioned reports and older saved device snapshots; install the corresponding app and component together. Devices will reappear after sending a current report. The generator accepts at most 32 partition entries per report, 8192 bytes per body, and 64 node identities. Reports become stale after 15 minutes, and a device is shown as likely offline when its last report is more than two hours old. This is inferred from the report timestamp, not a connectivity check. The node sends reports about every five minutes, using capped exponential backoff and jitter on failure. They are unauthenticated and may be spoofed; use an isolated trusted network.

Reports include `firmware`, either null when metadata is unavailable or an object with the running app partition's `offset` and the ESP-IDF image metadata `size` in bytes. The offset must identify a reported app partition and the size must fit within it. This image length can exclude secure boot signature data and padding; it is not an OTA fit check. The generator and node must both use this report format.

When a validated list is active, reports may include `list_storage`, an object with the active list partition's `offset` and the list's `size` in bytes. This field describes only the active list, not the total space reserved by all copies. A stale report shows the last reported value.

A report includes `update_state` (`idle`, `updating`, or `error`) and `list_sha256`: the full lowercase 64-character SHA-256 of the validated list, `absent` when no active list was selected, or null when unknown. The dashboard compares the complete digest with the published artifact and displays the first 24 characters as the version. A stale report or missing digest or publication has unknown status, except that a fresh report can identify an absent list without a publication. Reports are unauthenticated and can be spoofed. When the refresh listener is available, nodes include `refresh_port` (1024-65535), a 32-character lowercase hexadecimal `refresh_token`, and booleans `can_update` and `can_test_detail` together. Without the listener, these fields are omitted. The generator may send `DNSHOLE_REPORT_V1 ` or, when `can_update` is true, `DNSHOLE_UPDATE_V1 ` followed by that token as a UDP datagram to the report's source IPv4 address and advertised port. These requests are best-effort, not acknowledgements. The per-boot token is transmitted over unauthenticated HTTP and does not authenticate LAN peers; restrict both report and request traffic to a trusted network.

Reports require `update_error`: null during an update or after success, otherwise a failure-stage code. Codes include `prerequisites`, `manifest_fetch`, `manifest_read`, `manifest_invalid`, `publisher_key_invalid`, `manifest_signature`, `manifest_replay`, `replay_state_read`, `replay_state_write`, `manifest_crypto`, `list_too_large`, `metadata`, `active_list_read`, `slot_copy`, `list_fetch`, `list_transfer`, `list_hash`, `list_digest`, and `list_format`. A signature verification failure can indicate a wrong key or a modified manifest or signature; it cannot distinguish these causes. A stage can cover multiple causes; consult device logs for details. The code is a snapshot of the most recent completed attempt and is cleared when another attempt starts; it is not persisted across device restarts.

During an update, `update_progress` reports a `stage` of `checking`, `downloading`, `copying`, `verifying`, or `installing`. Downloading and copying also include an integer `percent` of bytes processed in that stage, not of the whole update; 100% does not mean validation and activation have succeeded. The component requests progress reports on stage changes and at most approximately every five seconds during transfer or copying, subject to reporting connectivity. It omits the field when no update is running. Update the dashboard before firmware that sends this field.

The `list_sha256` field can also contain the string `absent` when initialization found no valid active list. This describes the active list, not whether a list has ever existed. A valid empty list has a digest just like any other valid list. The field is null while initializing or if an active list's digest cannot be determined. Install the updated dashboard before firmware that sends `absent`.

Nodes report `list_slot_capacity`, the maximum usable list size (zero if a valid layout cannot be determined), independently of whether updates are available. Older firmware reports its half-partition slot capacity. The dashboard compares the artifact against the reported capacity, capped at the format's 14 MiB blob limit. Missing or stale reports, absent manifests and reports without exactly one matching partition have an unknown fit. This size comparison does not guarantee flash rollback, a successful update, authentication or list validity.

Newer nodes also report `psram_largest_free_block`, a snapshot of the largest contiguous free PSRAM allocation, and `list_update_mode`, an optional integer describing the most recent transfer: 0 unknown, 1 one flash copy without an old PSRAM cache, 2 two flash copies without an old cache, 3 one flash copy with an old PSRAM cache, 4 two flash copies with an old PSRAM cache, 5 one flash copy with old and new PSRAM caches, or 6 two flash copies with old and new PSRAM caches. The mode records observed allocations and can change on another update.

The optional `list_psram` object reports the active list cache's `size` and total usable PSRAM `capacity` in bytes. A zero capacity means no usable PSRAM; a zero size means the active list is not cached. This field excludes other PSRAM allocations and temporary update copies.

The optional `list_flash_space` object reports erase-aligned `capacity`, `reserved`, `reclaimable`, and the number of recorded committed `copies`. Reserved space includes both records; it is not a claim that each inactive copy has been revalidated since boot. Reclaimable space is unreserved, may contain stale or partially written data, and requires erasing before reuse. It is not necessarily contiguous. The field is null during transfers or when accounting is unavailable. The optional `psram_space` object reports heap `capacity`, total `used`, total `free`, requested bytes allocated for both list caches in `list`, and `largest_free`. An optional `copies` field counts currently allocated list buffers, including buffers being filled. Heap used includes allocator overhead and other consumers. Heap and list counters are sampled separately, so they can briefly differ during allocations. These are snapshots, not reservations.

### Update prerequisites

Reports require `update_prerequisites`, an array of unmet conditions. An empty array means the updater was started and its static prerequisites are satisfied; it does not guarantee that a network update will succeed. Possible codes are `initializing`, `update_url_missing`, `list_partition_missing`, `list_partition_ambiguous`, `invalid_slot_layout`, `list_partition_encrypted`, and `update_task_unavailable`. Several conditions can be reported together. Physical slot capacity is reported separately and may be nonzero even when a condition prevents updating. The report is a snapshot, and the refresh listener is separate: without it, automatic checks may work but on-demand requests are unavailable. The dashboard displays recognized reasons and preserves unknown codes.

## Example

For `example.com` and `ads.example.com`, the blocked name section in hexadecimal is:

```text
4448503202000000010000000000000013000000000b636f6d2e6578616d706c650b042e616473
```

The first entry is `com.example`; the second reuses 11 bytes and adds `.ads`.

Device reports may include `dns_capacity_error`: `none`, `dns_buffers`, `tcp_queue`, `tcp_workers`, `tcp_task`, `dns_task`, `udp_sockets`, or `tcp_sockets`. A failure indicates that configured DNS capacity could not be allocated at startup and neither DNS listener was started. Reports without this optional field have unknown capacity status. Reporting itself requires available memory and network access, so a device may be unable to report an allocation failure.
