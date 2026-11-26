"""Format 3 artifacts with independently decodable compressed name sections."""
import struct

MAGIC = b"DHP2"
BLOCK_SIZE = 64
MAX_BLOB_SIZE = 0xE00000
MAX_COUNT = 0xE00000 // 8  # independent bound on generator memory and decode work
HEADER = struct.Struct("<4sII")
OFFSET = struct.Struct("<I")


def reverse_labels(name):
    return ".".join(reversed(name.split(".")))


def encode(domains):
    names = sorted(reverse_labels(name).encode("ascii") for name in domains)
    if len(names) > MAX_COUNT:
        raise ValueError("domain count outside format limits")
    blocks, offsets = bytearray(), [0]
    for start in range(0, len(names), BLOCK_SIZE):
        previous = b""
        for name in names[start:start + BLOCK_SIZE]:
            prefix = 0
            while prefix < min(len(previous), len(name)) and previous[prefix] == name[prefix]:
                prefix += 1
            suffix = name[prefix:]
            blocks.extend((prefix, len(suffix)))
            blocks.extend(suffix)
            previous = name
        offsets.append(len(blocks))
    header = HEADER.pack(MAGIC, len(names), len(offsets) - 1)
    blob = header + b"".join(OFFSET.pack(offset) for offset in offsets) + blocks
    if len(blob) > MAX_BLOB_SIZE:
        raise ValueError("list exceeds node slot capacity")
    return blob


def encode_with_allowlist(domains, allowlist):
    blocked, allowed = encode(domains), encode(allowlist)
    blob = struct.pack("<4sII", b"DHP3", len(blocked), len(allowed)) + blocked + allowed
    if len(blob) > MAX_BLOB_SIZE:
        raise ValueError("list exceeds node slot capacity")
    return blob


def sections(blob):
    if len(blob) < 12 or len(blob) > MAX_BLOB_SIZE:
        raise ValueError("invalid artifact size")
    magic, blocked_size, allowed_size = HEADER.unpack_from(blob)
    if magic != b"DHP3" or blocked_size < 16 or allowed_size < 16 or 12 + blocked_size + allowed_size != len(blob):
        raise ValueError("invalid artifact header")
    return blob[12:12 + blocked_size], blob[12 + blocked_size:]


def decode_sections(blob, normalize):
    blocked, allowed = sections(blob)
    return list(_decode_section(blocked, normalize)), list(_decode_section(allowed, normalize))


def decode(blob, normalize):
    """Validate the complete artifact and yield canonical, forward-order names."""
    blocked, allowed = sections(blob)
    yield from _decode_section(blocked, normalize)
    for _ in _decode_section(allowed, normalize):
        pass


def _decode_section(blob, normalize):
    if len(blob) < HEADER.size or len(blob) > MAX_BLOB_SIZE:
        raise ValueError("invalid artifact size")
    magic, count, block_count = HEADER.unpack_from(blob)
    if magic != MAGIC or not 0 <= count <= MAX_COUNT or block_count != (count + BLOCK_SIZE - 1) // BLOCK_SIZE:
        raise ValueError("invalid artifact header")
    data_start = HEADER.size + (block_count + 1) * OFFSET.size
    if data_start > len(blob):
        raise ValueError("truncated offsets")
    offsets = [OFFSET.unpack_from(blob, HEADER.size + i * OFFSET.size)[0] for i in range(block_count + 1)]
    if offsets[0] != 0 or offsets[-1] != len(blob) - data_start or any(a >= b for a, b in zip(offsets, offsets[1:])):
        raise ValueError("invalid block offsets")
    last = b""
    for block in range(block_count):
        pos, end = data_start + offsets[block], data_start + offsets[block + 1]
        previous = b""
        entries = min(BLOCK_SIZE, count - block * BLOCK_SIZE)
        for _ in range(entries):
            if pos + 2 > end:
                raise ValueError("truncated entry")
            prefix, length = blob[pos], blob[pos + 1]
            pos += 2
            if prefix > len(previous) or pos + length > end or not length:
                raise ValueError("invalid entry")
            name = previous[:prefix] + blob[pos:pos + length]
            pos += length
            if len(name) > 253 or (last and name <= last):
                raise ValueError("invalid name ordering")
            try:
                domain = reverse_labels(name.decode("ascii"))
            except UnicodeDecodeError as exc:
                raise ValueError("invalid name encoding") from exc
            if normalize(domain) != domain:
                raise ValueError("invalid canonical domain")
            yield domain
            previous = last = name
        if pos != end:
            raise ValueError("trailing block data")


def fnv1a(name, bits):
    value = 0xcbf29ce484222325
    for byte in name.encode("ascii"):
        value = ((value ^ byte) * 0x100000001b3) & 0xffffffffffffffff
    return value & ((1 << bits) - 1)


def encode_hashes(domains, allowlist, bits):
    if bits not in (40, 64):
        raise ValueError("unsupported hash width")
    width = bits // 8
    groups = []
    for names in (domains, allowlist):
        values = sorted(fnv1a(name, bits) for name in names)
        if len(values) > MAX_COUNT or len(set(values)) != len(values):
            raise ValueError("FNV collision or domain count limit exceeded")
        groups.append(values)
    blob = HEADER.pack(b"DH40" if bits == 40 else b"DH64", len(groups[0]), len(groups[1]))
    blob += b"".join(value.to_bytes(width, "little") for group in groups for value in group)
    if len(blob) > MAX_BLOB_SIZE:
        raise ValueError("list exceeds node slot capacity")
    return blob


def hash_sections(blob):
    if len(blob) < 12 or len(blob) > MAX_BLOB_SIZE:
        raise ValueError("invalid artifact size")
    magic, blocked, allowed = HEADER.unpack_from(blob)
    if magic not in (b"DH40", b"DH64") or max(blocked, allowed) > MAX_COUNT:
        raise ValueError("invalid hash header")
    width = 5 if magic == b"DH40" else 8
    if len(blob) != 12 + width * (blocked + allowed):
        raise ValueError("invalid hash size")
    groups, pos = [], 12
    for count in (blocked, allowed):
        values = [int.from_bytes(blob[i:i + width], "little") for i in range(pos, pos + count * width, width)]
        if any(a >= b for a, b in zip(values, values[1:])):
            raise ValueError("invalid hash ordering")
        groups.append(set(values))
        pos += count * width
    return width * 8, groups


def artifact_count(blob, normalize):
    if blob[:4] == b"DHP3":
        return sum(1 for _ in decode(blob, normalize))
    return len(hash_sections(blob)[1][0])


def matching_domains(blob, suffixes, normalize):
    if blob[:4] == b"DHP3":
        blocked, allowed = sections(blob)
        return (suffixes.intersection(_decode_section(blocked, normalize)),
                suffixes.intersection(_decode_section(allowed, normalize)))
    bits, groups = hash_sections(blob)
    return tuple({name for name in suffixes if fnv1a(name, bits) in group} for group in groups)
