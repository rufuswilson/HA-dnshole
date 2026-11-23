"""Format 2: independently decodable blocks of prefix-compressed names."""
import struct

MAGIC = b"EHP2"
BLOCK_SIZE = 64
MAX_BLOB_SIZE = 0xE00000
MAX_COUNT = 0xE00000 // 8  # independent bound on generator memory and decode work
HEADER = struct.Struct("<4sII")
OFFSET = struct.Struct("<I")


def reverse_labels(name):
    return ".".join(reversed(name.split(".")))


def encode(domains):
    names = sorted(reverse_labels(name).encode("ascii") for name in domains)
    if not names or len(names) > MAX_COUNT:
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


def decode(blob, normalize):
    """Validate the complete artifact and yield canonical, forward-order names."""
    if len(blob) < HEADER.size or len(blob) > MAX_BLOB_SIZE:
        raise ValueError("invalid artifact size")
    magic, count, block_count = HEADER.unpack_from(blob)
    if magic != MAGIC or not 1 <= count <= MAX_COUNT or block_count != (count + BLOCK_SIZE - 1) // BLOCK_SIZE:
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
