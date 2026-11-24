"""Build a small EHP2 seed from explicit configuration names."""
import re
import struct

MAX_SEED_DOMAINS = 32
MAX_SEED_BYTES = 8192
DOMAIN = re.compile(r"[a-z0-9_][a-z0-9_-]{0,62}(?:\.[a-z0-9_][a-z0-9_-]{0,62})+\Z", re.ASCII)
IP_SHAPE = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z", re.ASCII)


def encode_seed(values):
    if not 1 <= len(values) <= MAX_SEED_DOMAINS:
        raise ValueError("test_domains must contain between 1 and 32 names")
    names = []
    for value in values:
        if not isinstance(value, str) or not value.isascii():
            raise ValueError("test domains must be ASCII strings")
        name = value.lower()
        if (len(name) > 253 or not DOMAIN.fullmatch(name) or IP_SHAPE.fullmatch(name)
                or name == "localhost.localdomain"):
            raise ValueError("test domains must be canonical DNS names")
        names.append(".".join(reversed(name.split("."))).encode("ascii"))
    names.sort()
    if len(set(names)) != len(names):
        raise ValueError("test domains must be unique")
    data = bytearray()
    previous = b""
    for name in names:
        prefix = 0
        while prefix < min(len(name), len(previous)) and name[prefix] == previous[prefix]:
            prefix += 1
        suffix = name[prefix:]
        data.extend((prefix, len(suffix)))
        data.extend(suffix)
        previous = name
    blob = struct.pack("<4sIIII", b"EHP2", len(names), 1, 0, len(data)) + data
    if len(blob) > MAX_SEED_BYTES:
        raise ValueError("test blocklist exceeds 8192 bytes")
    return bytes(blob)
