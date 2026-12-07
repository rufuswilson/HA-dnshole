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

Signatures use ECDSA P-256 with SHA-256. The signed bytes are ASCII `DNShole-MANIFEST-1\n`, followed by decimal `sequence`, `format`, `size`, and `count`, lowercase `sha256`, and `url`, each followed by a newline. When configured with the generator's uncompressed P-256 public key, nodes verify the signature and persist the highest verified sequence and payload digest in NVS; an identical sequence and payload can be retried. Without a configured key, nodes do not verify signatures or enforce replay protection. A different pinned key starts a new sequence. Preserve the publisher key and sequence together in backups. An older backup can result in rejected updates until its sequence exceeds the node's saved sequence; reinstalling a node's NVS loses replay protection. `served_at` is advisory and is not signed. Signed manifests do not provide confidentiality or availability.

The HTTP manifest response includes `served_at`, the generator host's current Unix time in UTC seconds when the response is made. It must be an integer between 946684800 and 253402300000 inclusive. It varies between responses and is not part of the persisted manifest or artifact digest. A node combines it with monotonic elapsed time to estimate when an update was activated and rejects missing or invalid values. The accuracy depends on the generator host clock and network latency.

The provisional limits are 14 MiB (14,680,064 bytes) for the whole blob, including header and offsets, and 1,835,008 domains. When sources are selected, the app requires at least 10,000 distinct source domains before adding custom blocked domains and removing redundant descendants. With no sources selected, it also permits custom-only or empty blocklists. A future node must also enforce its actual slot capacity and resource limits. These limits require hardware validation before release.

## FNV hash packages (formats 4 and 5)

The dashboard can select compressed names (format 3), FNV-1a 40-bit (format 4), or FNV-1a 64-bit (format 5). Update node firmware before publishing either hash format. The signed manifest `format` identifies the package type and must match the binary header. Older firmware rejects the new formats.

The header is `DH40` or `DH64`, followed by little-endian 32-bit blocked and allowed counts. It is followed by the blocked hashes and then allowed hashes, each group strictly increasing as unsigned integers, stored little-endian in five or eight bytes per hash. The size is exactly 12 plus the total count times the hash width. Each count is bounded by 1,835,008 and the whole artifact by 14 MiB. Empty packages are 12 bytes.

Hash the canonical forward-order ASCII name using FNV-1a 64-bit: start at `0xcbf29ce484222325`, XOR each byte and multiply by `0x100000001b3`, reducing modulo 2^64 after each multiplication. For format 4 keep the low 40 bits. For example, `example.com` hashes to `576846634e2714c6` in hexadecimal. Nodes hash the full query and each parent suffix, and check allowed hashes before blocked hashes. The generator rejects collisions within each stored group. Hash collisions with other names can cause false blocks or false allows; the 40-bit option has a substantially greater collision risk. Hashes are not cryptographic and do not conceal list entries.

## Validation and update

Reject malformed headers, unsupported versions, integer overflows, inconsistent counts or sizes, out-of-range/non-increasing offsets, truncated records, invalid prefixes, empty suffixes, noncanonical names, duplicates, unsorted names and extra bytes. Enforce limits before allocating or writing. The generator validates its output and validates saved artifacts before restoring them.

All manifests must include a sequence and a syntactically valid lowercase hexadecimal signature, including when no publisher key is configured. The app verifies persisted manifests using its signing key and does not restore unsigned publications. When a publisher public key is configured, the experimental node updater verifies the signature and enforces replay protection before downloading. Without a key, these checks are excluded and updates are unauthenticated. In both modes it uses a length limit and timeouts, computes SHA-256 over exactly the advertised persisted bytes, validates the complete blob, and activates it only after success. When both lists fit independent half-partition slots, it retains the previous flash list on errors or interruption. Otherwise it overwrites in place after invalidating persistent metadata; a failed or interrupted update can leave no persistent list. Existing manually provisioned or previously committed lists are not retroactively authenticated.

## Example

For `example.com` and `ads.example.com`, the blocked name section in hexadecimal is:

```text
4448503202000000010000000000000013000000000b636f6d2e6578616d706c650b042e616473
```

The first entry is `com.example`; the second reuses 11 bytes and adds `.ads`.
