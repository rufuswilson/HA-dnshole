import io
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'prototype'), str(ROOT / 'app')]
import blocklist_format
from storage import Store, InvalidStore, MAX_BLOB
from dns import decide


def query(name, flags=0x0100):
    wire = b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.split('.')) + b'\0'
    return struct.pack('!HHHHHH', 123, flags, 1, 0, 0, 0) + wire + struct.pack('!HH', 1, 1)


class PrototypeTests(unittest.TestCase):
    def setUp(self):
        self.domains = {'example.com', 'ads.example.net'} | {f'host{i:03}.test.com' for i in range(140)}
        self.blob = blocklist_format.encode(self.domains)
        self.store = Store(io.BytesIO(self.blob), len(self.domains))

    def test_all_entries_and_suffixes(self):
        for domain in self.domains:
            self.assertTrue(self.store.blocked(domain.upper()), domain)
            self.assertTrue(self.store.blocked('child.' + domain), domain)
        for domain in ('notexample.com', 'example.net', 'host999.test.com', 'com', '1.2.3.4'):
            self.assertFalse(self.store.blocked(domain), domain)

    def test_dns_decisions(self):
        packet = query('WWW.Example.COM')
        action, response = decide(packet, self.store)
        self.assertEqual(action, 'reply')
        self.assertEqual(struct.unpack_from('!HHHHHH', response), (123, 0x8103, 1, 0, 0, 0))
        self.assertEqual(response[12:], packet[12:])
        allowed = query('good.example.net')
        self.assertEqual(decide(allowed, self.store), ('forward', allowed))
        self.assertEqual(decide(packet, None), ('forward', packet))

    def test_dns_rejects_unsupported_and_truncated(self):
        packet = query('example.com')
        for bad in (packet[:-1], packet + b'x', packet[:12] + b'\xc0\x0c' + packet[-4:],
                    packet[:10] + b'\x00\x01' + packet[12:], b'x' * 513,
                    query('example.com', 0x8000)):
            self.assertEqual(decide(bad, self.store), ('drop', None))

    def test_corrupt_storage_rejected(self):
        for bad in (self.blob[:-1], b'BAD!' + self.blob[4:], self.blob + b'x',
                    self.blob[:12] + b'\x01\x00\x00\x00' + self.blob[16:]):
            with self.assertRaises(InvalidStore):
                Store(io.BytesIO(bad))
        with self.assertRaises(InvalidStore):
            Store(io.BytesIO(self.blob), 1)
        with self.assertRaises(InvalidStore):
            Store(io.BytesIO(b'\0' * (MAX_BLOB + 1)))

    def test_corrupt_record_and_order_rejected(self):
        data_start = 12 + 4 * ((len(self.domains) + 63) // 64 + 1)
        bad = bytearray(self.blob)
        bad[data_start] = 1
        with self.assertRaises(InvalidStore):
            Store(io.BytesIO(bad))
        # Duplicate adjacent records violate strict ordering.
        duplicate = b'DHP2' + struct.pack('<II', 2, 1) + struct.pack('<II', 0, 12) + b'\x00\x07com.foo\x06\x01o'
        with self.assertRaises(InvalidStore):
            Store(io.BytesIO(duplicate))


if __name__ == '__main__':
    unittest.main()
