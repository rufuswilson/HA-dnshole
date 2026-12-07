"""Check stable name preparation without changing development files."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from prepare_release_names import prepare


class PrepareReleaseNamesTests(unittest.TestCase):
    def test_prepares_both_names_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app").mkdir()
            repo = root / "repository.yaml"
            app = root / "app/config.yaml"
            repo.write_text("name: DNShole Apps (Development)\n", encoding="utf-8")
            app.write_text('name: DNShole Dashboard (Development)\nversion: "0.8.0"\n', encoding="utf-8")
            prepare(root)
            prepare(root)
            self.assertEqual(repo.read_text(encoding="utf-8"), "name: DNShole Apps\n")
            self.assertEqual(app.read_text(encoding="utf-8"), 'name: DNShole Dashboard\nversion: "0.8.0"\n')

    def test_invalid_second_name_does_not_change_first_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app").mkdir()
            repo = root / "repository.yaml"
            original = "name: DNShole Apps (Development)\n"
            repo.write_text(original, encoding="utf-8")
            (root / "app/config.yaml").write_text("name: Unexpected\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                prepare(root)
            self.assertEqual(repo.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
