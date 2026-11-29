"""Validate the standalone stress component with ESPHome when available."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


@unittest.skipUnless(importlib.util.find_spec('esphome'), 'ESPHome is not installed')
class StressConfigTest(unittest.TestCase):
    def run_config(self, extra='', command='config'):
        fixture = (ROOT / 'stress_validate.yaml').read_text(encoding='utf-8')
        fixture = fixture.replace('path: ../components', 'path: ' + (ROOT.parent / 'components').as_posix())
        if '  domain:' in extra:
            fixture = fixture.replace('  domain: ads.example.com\n', '')
        fixture += extra
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / 'config.yaml'
            config.write_text(fixture, encoding='utf-8')
            args = [sys.executable, '-m', 'esphome', command]
            if command == 'compile':
                args.append('--only-generate')
            return subprocess.run(args + [str(config)], capture_output=True, text=True, encoding='utf-8')

    def test_config_and_codegen(self):
        for command in ('config', 'compile'):
            result = self.run_config(command=command)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_rejects_bad_settings(self):
        for extra in ('  rate: 0\n', '  max_in_flight: 129\n', '  duration: 3600\n  rate: 200\n', '  domain: -bad.example\n'):
            with self.subTest(extra=extra):
                result = self.run_config(extra)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
