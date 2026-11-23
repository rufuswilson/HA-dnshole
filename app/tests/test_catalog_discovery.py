import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import discover_catalog


class DiscoveryTests(unittest.TestCase):
    def test_candidates_exclude_known_groups_and_oversized_files(self):
        files = [
            {"name": "pro-onlydomains.txt", "size": 100},
            {"name": "pro.new-onlydomains.txt", "size": 100},
            {"name": "new-list-onlydomains.txt", "size": 100},
            {"name": "new-allow-onlydomains.txt", "size": 100},
            {"name": "huge-onlydomains.txt", "size": 40 * 1024 * 1024},
        ]
        candidates, review = discover_catalog.discover(files, {"pro-onlydomains.txt"})
        self.assertEqual(candidates, {"upstream_new_list": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/new-list-onlydomains.txt"})
        self.assertEqual(review, ["huge-onlydomains.txt", "new-allow-onlydomains.txt", "pro.new-onlydomains.txt"])

    def test_update_preserves_existing_and_adds_disabled_options(self):
        root = Path(__file__).resolve().parents[2]
        config = (root / "app" / "config.yaml").read_text()
        new = discover_catalog.add_options(config, ["upstream_new_list"])
        self.assertIn("    upstream_new_list: false", new)
        self.assertIn("    upstream_new_list: bool", new)
        self.assertIn('    multi_list: "off"', new)
        self.assertEqual(discover_catalog.add_options(new, ["upstream_new_list"]), new)


if __name__ == "__main__":
    unittest.main()
