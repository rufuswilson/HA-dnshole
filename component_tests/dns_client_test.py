"""Exercise a running component using ordinary DNS wire queries over UDP.

Run: python component_tests/dns_client_test.py HOST BLOCKED_NAME ALLOWED_NAME [PORT] [--truncated-name NAME]
Use a blocked name from the active list and an allowed name known to resolve upstream.
"""
import argparse
import secrets
import socket
import struct
import sys
import unittest

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('host')
parser.add_argument('blocked')
parser.add_argument('allowed')
parser.add_argument('port', nargs='?', type=int, default=53)
parser.add_argument('--truncated-name', help='allowed TXT name whose UDP response has TC set')
args = parser.parse_args()
host, blocked, allowed, port = args.host, args.blocked, args.allowed, args.port
sys.argv = sys.argv[:1]


def query(name, kind, edns=False, dnssec=False, tcp=False):
    ident = secrets.randbits(16)
    labels = name.rstrip('.').split('.')
    question = b''.join(bytes([len(label)]) + label.encode('ascii') for label in labels) + b'\0' + struct.pack('!HH', kind, 1)
    opt = struct.pack('!BHHIH', 0, 41, 1232, 0x8000 if dnssec else 0, 0) if edns else b''
    packet = struct.pack('!HHHHHH', ident, 0x0100, 1, 0, 0, int(edns)) + question + opt
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(15)
        sock.connect((host, port))
        if tcp:
            sock.sendall(struct.pack('!H', len(packet)) + packet)
            def read_exact(size):
                result = bytearray()
                while len(result) < size:
                    part = sock.recv(size - len(result))
                    if not part:
                        raise AssertionError('TCP connection closed before complete response')
                    result.extend(part)
                return bytes(result)
            reply = read_exact(struct.unpack('!H', read_exact(2))[0])
        else:
            sock.send(packet)
            reply = sock.recv(65535)
    if len(reply) < 12 + len(question):
        raise AssertionError('short DNS reply')
    rid, flags, qd, an, ns, ar = struct.unpack('!HHHHHH', reply[:12])
    if rid != ident or not flags & 0x8000 or qd != 1 or reply[12:12 + len(question)] != question:
        raise AssertionError('response does not match query')
    return flags, an, ar, reply


class ClientTests(unittest.TestCase):
    def test_blocked_a_without_edns(self):
        flags, _, _, _ = query(blocked, 1)
        self.assertEqual(flags & 15, 3)

    def test_blocked_aaaa_with_edns_do(self):
        flags, _, ar, reply = query(blocked, 28, edns=True, dnssec=True)
        self.assertEqual(flags & 15, 3)
        self.assertEqual(ar, 1)
        self.assertEqual(reply[-11:-8], b'\0\0\x29')
        self.assertTrue(reply[-4] & 0x80)

    def test_allowed_a_with_edns(self):
        flags, answers, _, _ = query(allowed, 1, edns=True)
        self.assertEqual(flags & 15, 0)
        self.assertFalse(flags & 0x0200, 'test name should have a non-truncated answer')
        self.assertGreater(answers, 0)

    def test_blocked_tcp(self):
        flags, _, _, _ = query(blocked, 1, tcp=True)
        self.assertEqual(flags & 15, 3)

    def test_allowed_tcp(self):
        flags, answers, _, _ = query(allowed, 1, tcp=True)
        self.assertEqual(flags & 15, 0)
        self.assertFalse(flags & 0x0200)
        self.assertGreater(answers, 0)

    def test_truncated_udp_then_tcp(self):
        if not args.truncated_name:
            self.skipTest('provide --truncated-name for a large allowed TXT record')
        flags, _, _, _ = query(args.truncated_name, 16)
        self.assertTrue(flags & 0x0200, 'upstream must return a truncated UDP reply for this name')
        flags, answers, _, _ = query(args.truncated_name, 16, tcp=True)
        self.assertEqual(flags & 15, 0)
        self.assertFalse(flags & 0x0200)
        self.assertGreater(answers, 0)

    def test_allowed_aaaa_without_edns(self):
        flags, _, _, _ = query(allowed, 28)
        self.assertEqual(flags & 15, 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
