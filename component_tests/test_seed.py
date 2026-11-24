import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app"))
import blocklist_format
from service import normalize

spec = importlib.util.spec_from_file_location("fixture", ROOT / "components/esp_hole/fixture.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class SeedTests(unittest.TestCase):
    def test_format_roundtrip(self):
        blob = fixture.encode_seed(["Ads.Example.Com", "other.example.net"])
        self.assertEqual(set(blocklist_format.decode(blob, normalize)),
                         {"ads.example.com", "other.example.net"})
        self.assertLessEqual(len(blob), fixture.MAX_SEED_BYTES)

    def test_invalid_lists(self):
        for domains in ([], ["localhost"], ["1.2.3.4"], ["é.example"],
                        ["a.example", "A.example"], ["x.example"] * 33):
            with self.subTest(domains=domains), self.assertRaises(ValueError):
                fixture.encode_seed(domains)


if __name__ == "__main__":
    unittest.main()
