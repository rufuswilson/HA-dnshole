"""Exercise the public ESPHome port configuration when ESPHome is installed."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(importlib.util.find_spec("esphome"), "ESPHome is not installed")
class ConfigTest(unittest.TestCase):
    def validate(self, replacement, host="  host: 192.168.1.2\n"):
        root = Path(__file__).resolve().parent
        fixture = (root / "validate.yaml").read_text(encoding="utf-8")
        fixture = fixture.replace("path: ../components", "path: " + (root.parent / "components").as_posix())
        fixture = fixture.replace("  ports:\n    dns: 53\n    update: 8080\n    reporting: 8080\n    refresh: 5354\n", replacement)
        fixture = fixture.replace("  host: 192.168.1.2\n", host)
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.yaml"
            config.write_text(fixture, encoding="utf-8")
            return subprocess.run([sys.executable, "-m", "esphome", "config", str(config)],
                                  capture_output=True, text=True, encoding="utf-8")

    def test_defaults_and_independent_ports(self):
        defaults = self.validate("")
        self.assertEqual(defaults.returncode, 0, defaults.stderr)
        self.assertIn("    reporting: 8080", defaults.stdout)
        changed = self.validate("  ports:\n    update: 18080\n    reporting: 18081\n")
        self.assertEqual(changed.returncode, 0, changed.stderr)
        self.assertIn("    update: 18080", changed.stdout)
        self.assertIn("    reporting: 18081", changed.stdout)

    def test_rejects_missing_or_malformed_publisher_key(self):
        root = Path(__file__).resolve().parent
        fixture = (root / "validate.yaml").read_text(encoding="utf-8")
        key_line = next(line for line in fixture.splitlines(keepends=True) if "publisher_public_key:" in line)
        fixture = fixture.replace("path: ../components", "path: " + (root.parent / "components").as_posix())
        for value in ("", '  publisher_public_key: "deadbeef"\n'):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as tmp:
                config = Path(tmp) / "config.yaml"
                config.write_text(fixture.replace(key_line, value), encoding="utf-8")
                result = subprocess.run([sys.executable, "-m", "esphome", "config", str(config)], capture_output=True, text=True, encoding="utf-8")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("publisher_public_key", result.stdout + result.stderr)

    def test_rejects_invalid_refresh_and_flat_ports(self):
        for ports in ("  ports:\n    refresh: 53\n", "  reporting: 8080\n"):
            result = self.validate(ports)
            self.assertNotEqual(result.returncode, 0)

    def test_rejects_removed_test_domains_option(self):
        result = self.validate("  test_domains:\n    - ads.example.com\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("test_domains", result.stdout + result.stderr)

    def test_host_is_required_and_must_be_unicast_ipv4(self):
        for host in ("", "  host: 0.0.0.0\n", "  host: example.com\n"):
            with self.subTest(host=host):
                result = self.validate("", host=host)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("host", result.stdout + result.stderr)

    def test_installation_time_sensor_needs_no_clock(self):
        configured = self.validate("")
        self.assertEqual(configured.returncode, 0, configured.stderr)

    def test_grouped_entities_and_reject_flat_settings(self):
        grouped = self.validate("")
        self.assertEqual(grouped.returncode, 0, grouped.stderr)
        self.assertIn("  entities:", grouped.stdout)
        for key in ("status_dns", "status_filtering", "queries_received", "queries_blocked", "filtering", "list_installed"):
            with self.subTest(key=key):
                result = self.validate(f"  {key}:\n    name: Flat entity\n")
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
