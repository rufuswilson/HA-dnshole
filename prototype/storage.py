"""Bounded, read-only format-2 storage prototype; no index is loaded into RAM."""
import struct

MAX_BLOB = 14 * 1024 * 1024
MAX_DOMAINS = 1_835_008
BLOCK = 64
MAX_NAME = 253


class InvalidStore(ValueError):
    pass


class Store:
    """Read a stable, seekable binary file. Validate before accepting queries.

    The caller must ensure the file cannot change during this object's lifetime.
    Concurrent lookups require separate file handles or external synchronization.
    """
    def __init__(self, file, expected_count=None):
        self.file = file
        file.seek(0, 2)
        self.size = file.tell()
        if not 20 <= self.size <= MAX_BLOB:
            raise InvalidStore('invalid size')
        magic, self.count, self.blocks = struct.unpack('<4sII', self._read(0, 12))
        if (magic != b'EHP2' or not 1 <= self.count <= MAX_DOMAINS
                or self.blocks != (self.count + BLOCK - 1) // BLOCK
                or (expected_count is not None and self.count != expected_count)):
            raise InvalidStore('invalid header')
        self.data = 12 + 4 * (self.blocks + 1)
        if self.data > self.size or self._offset(0) != 0 or self._offset(self.blocks) != self.size - self.data:
            raise InvalidStore('invalid offsets')
        last = b''
        for block in range(self.blocks):
            start, end = self._bounds(block)
            previous = b''
            for name, position in self._entries(block, start, end):
                if name <= last or not _canonical(name):
                    raise InvalidStore('invalid name or order')
                previous = last = name
            if position != end or not previous:
                raise InvalidStore('invalid block length')

    def _read(self, pos, length):
        if pos < 0 or length < 0 or pos + length > self.size:
            raise InvalidStore('read outside blob')
        self.file.seek(pos)
        result = self.file.read(length)
        if len(result) != length:
            raise InvalidStore('short read')
        return result

    def _offset(self, block):
        return struct.unpack('<I', self._read(12 + block * 4, 4))[0]

    def _bounds(self, block):
        start, end = self._offset(block), self._offset(block + 1)
        if start >= end or end > self.size - self.data:
            raise InvalidStore('invalid block offsets')
        return self.data + start, self.data + end

    def _entries(self, block, pos, end):
        previous = b''
        for _ in range(min(BLOCK, self.count - block * BLOCK)):
            if pos + 2 > end:
                raise InvalidStore('truncated record')
            prefix, length = self._read(pos, 2)
            pos += 2
            if prefix > len(previous) or not length or prefix + length > MAX_NAME or pos + length > end:
                raise InvalidStore('invalid record')
            previous = previous[:prefix] + self._read(pos, length)
            pos += length
            yield previous, pos

    def _contains(self, target):
        lo, hi = 0, self.blocks
        while lo < hi:
            mid = (lo + hi) // 2
            first = next(self._entries(mid, *self._bounds(mid)))[0]
            if first <= target:
                lo = mid + 1
            else:
                hi = mid
        if not lo:
            return False
        for name, _ in self._entries(lo - 1, *self._bounds(lo - 1)):
            if name >= target:
                return name == target
        return False

    def blocked(self, domain):
        labels = domain.lower().encode('ascii').split(b'.')
        if not _canonical(b'.'.join(reversed(labels))):
            return False
        for i in range(len(labels) - 1):
            if self._contains(b'.'.join(reversed(labels[i:]))):
                return True
        return False


def _canonical(name):
    labels = name.split(b'.')
    if len(name) > MAX_NAME or len(labels) < 2:
        return False
    for label in labels:
        if not 1 <= len(label) <= 63 or not (97 <= label[0] <= 122 or 48 <= label[0] <= 57 or label[0] == 95):
            return False
        if any(not (97 <= c <= 122 or 48 <= c <= 57 or c in (45, 95)) for c in label):
            return False
    # Generator excludes dotted IPv4-shaped names.
    forward = labels[::-1]
    if len(forward) == 4 and all(1 <= len(x) <= 3 and x.isdigit() for x in forward):
        return False
    return b'.'.join(forward) != b'localhost.localdomain'
