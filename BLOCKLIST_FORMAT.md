# Blocklist format 2

This is a provisional generator-to-node contract. Format 2 stores domain names and replaces the incompatible format 1 array of 64-bit FNV-1a hashes. The app publishes and restores format 2 only; after an upgrade, it needs a successful refresh before an older format 1 publication becomes available in the new format. Old blobs are not automatically deleted. An experimental, manually provisioned ESPHome reader is described in [the component documentation](components/esp_hole/README.md).

## Names and matching

The generator parses hosts files, domain lists and supported adblock rules as described in the README. Names are ASCII, lowercased, without a leading `*.` or trailing dot; Unicode must already be encoded as ASCII A-labels. Labels are 1–63 characters, beginning with an ASCII letter, digit or underscore and continuing with those characters or hyphen; names have at least two labels and at most 253 bytes. IP-shaped names and the generator's ignored-host list are excluded. Deduplicate canonical names before encoding. An allowlist entry removes that exact name, not its descendants or ancestors.

For storage, reverse the order of labels without reversing their bytes: `ads.example.com` becomes `com.example.ads`. Sort these transformed ASCII byte strings lexicographically, strictly ascending. A node should canonicalize DNS names consistently, compare complete decoded names exactly, and check the full query and each parent suffix at label boundaries. A stored parent blocks its descendants even if a child was removed by the allowlist. The experimental node implements these lookup semantics.

## Binary layout

All integers are unsigned little-endian. No padding is present. Offsets and lengths count bytes.

| Bytes | Meaning |
| --- | --- |
| 4 | ASCII magic `EHP2` |
| 4 | Number of domains, `N` |
| 4 | Number of blocks, `B = ceil(N / 64)` |
| 4 × (`B` + 1) | Block offsets relative to the beginning of block data; first is zero and last is the length of the block data |
| remaining | Block data |

Each block holds 64 entries except the last, which holds the remainder. An entry consists of one byte of prefix length, one byte of suffix length, and the suffix bytes. Reconstruct the transformed name as the prefix of the previous name in the same block followed by the suffix. The first entry in each block has a zero prefix. A suffix is nonempty; reconstructed names must be valid canonical domains, in strictly increasing order across all blocks. Entries exactly fill their block. This allows independent block decoding and comparison with one reconstructed name buffer; block offsets also allow seeking directly to a block. A node can search block first names and then scan the chosen block; it must compare full names.

The manifest fields are `format` (integer 2), `version` (the first 24 lowercase hex characters of the SHA-256, for display), `url`, `size` (bytes), `count` (domains), and `sha256` (the full 64-character lowercase digest). The digest is the content identity. Count and byte size are independent; there is no `count × 8` relationship. Manifest count must equal the header count.

The provisional limits are 14 MiB (14,680,064 bytes) for the whole blob, including header and offsets, and 1,835,008 domains. The app currently requires at least 10,000 domains as a separate safety policy. A future node must also enforce its actual slot capacity and resource limits. These limits require hardware validation before release.

## Validation and update

Reject malformed headers, unsupported versions, integer overflows, inconsistent counts or sizes, out-of-range/non-increasing offsets, truncated records, invalid prefixes, empty suffixes, noncanonical names, duplicates, unsorted names and extra bytes. Enforce limits before allocating or writing. The generator validates its output and validates saved artifacts before restoring them.

The future node must download into an inactive slot with a length limit and timeouts, compute SHA-256 over exactly the advertised bytes, validate the complete persisted blob, and atomically activate it only after success. Retain the previous valid slot on errors or interruption. SHA-256 detects corruption against the manifest; the current HTTP distribution does not authenticate the publisher.

## Optional partition reports

An opt-in node sends `POST /node-report` to the generator's LAN port with a JSON body containing a configured `node` name and `partitions`, a list of entries with `name`, numeric `type` and `subtype`, `offset`, and `size` in bytes. The generator accepts at most 32 partition entries per report, 8192 bytes per body, and 64 node identities. Reports remain in memory and become stale after 15 minutes. The node sends reports every five minutes, retrying after 30 seconds on failure. They are unauthenticated and may be spoofed; use an isolated trusted network.

Optionally, `firmware` contains the `partition` label and `size` in bytes for the running firmware image. The label must identify an app partition in the same report. Old reports without this object remain supported. For signed images the experimental node omits this measurement because signature padding can make the metadata length smaller than the complete image. The running-image size is not a measurement of a future OTA update.

The dashboard compares the current artifact size with the reported data partition named `esphole`, capped at the format's 14 MiB blob limit. Missing or stale reports and absent manifests have an unknown fit. This reports only a size comparison, not the availability of an inactive slot, successful update, authentication, validity of the list or the node's current status. The component currently has no list downloader. A future updater must independently enforce the actual inactive-slot size, download limit and format constraints before writing; the dashboard report must never authorize an update.

## Example

For `example.com` and `ads.example.com`, the complete blob in hexadecimal is:

```text
4548503202000000010000000000000013000000000b636f6d2e6578616d706c650b042e616473
```

The first entry is `com.example`; the second reuses 11 bytes and adds `.ads`.
