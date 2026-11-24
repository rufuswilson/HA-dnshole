"""DNS datagram decision core. Socket management and forwarding are external."""
import struct

MAX_PACKET = 512


def decide(packet, store):
    """Return (action, payload): drop, forward original packet, or reply NXDOMAIN.

    Only ordinary uncompressed, single-question DNS queries without additional
    records are accepted. No I/O or DNS recursion is performed here.
    """
    if not 12 <= len(packet) <= MAX_PACKET:
        return 'drop', None
    ident, flags, qd, an, ns, ar = struct.unpack_from('!HHHHHH', packet)
    if flags & 0xF800 or flags & 0x0200 or (qd, an, ns, ar) != (1, 0, 0, 0):
        return 'drop', None
    pos = 12
    labels = []
    wire_length = 1
    while True:
        if pos >= len(packet):
            return 'drop', None
        length = packet[pos]
        pos += 1
        if not length:
            break
        if length > 63 or pos + length > len(packet):
            return 'drop', None
        wire_length += 1 + length
        if wire_length > 255:
            return 'drop', None
        label = packet[pos:pos + length]
        if any(c >= 128 for c in label):
            return 'drop', None
        labels.append(label.decode('ascii'))
        pos += length
    if pos + 4 != len(packet):
        return 'drop', None
    if store is None or not store.blocked('.'.join(labels)):
        return 'forward', packet
    # Preserve RD and CD; set QR and NXDOMAIN. No claim of recursion availability.
    response_flags = 0x8003 | (flags & 0x0110)
    return 'reply', struct.pack('!HHHHHH', ident, response_flags, 1, 0, 0, 0) + packet[12:]
