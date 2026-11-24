import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import discover_catalog


class DiscoveryTests(unittest.TestCase):
    def test_ignored_entries_are_preserved_and_not_discovered(self):
        ignored = ["new-list-onlydomains.txt", "spam-tlds-onlydomains.txt"]
        files = [{"name": name, "size": 100} for name in ignored]
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp)
            (app / "discovered_hagezi.json").write_text("{}", encoding="utf-8")
            (app / "catalog_review.json").write_text(json.dumps({"ignored": ignored}), encoding="utf-8")
            class Response:
                def __enter__(self): return self
                def __exit__(self, *args): pass
                def read(self, size): return json.dumps(files).encode()
            with patch.object(discover_catalog, "APP", app), patch.object(discover_catalog, "urlopen", return_value=Response()):
                discover_catalog.main()
            report = json.loads((app / "catalog_review.json").read_text(encoding="utf-8"))
            self.assertEqual(report["ignored"], ignored)
            self.assertEqual(report["requires_review"], [])
            self.assertEqual(json.loads((app / "discovered_hagezi.json").read_text(encoding="utf-8")), {})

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



if __name__ == "__main__":
    unittest.main()
