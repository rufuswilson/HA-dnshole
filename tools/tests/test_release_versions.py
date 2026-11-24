"""Exercise release checks against real Git revisions."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "check_release_versions.py"


class ReleaseVersionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        self.write("app/config.yaml", 'version: "0.6.4"\n')
        self.write("app/service.py", 'LATEST_COMPONENT_VERSION = "0.1.0"\n')
        self.write("components/dnshole/dnshole.h", 'COMPONENT_VERSION[] = "0.1.0";\n')
        self.write("components/dnshole/core.cpp", "// original\n")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, path, content):
        dest = self.root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "fixture", "--allow-empty")
        return self.git("rev-parse", "HEAD")

    def check(self):
        head = self.commit()
        return subprocess.run([sys.executable, str(SCRIPT), self.base, head], cwd=self.root, capture_output=True, text=True)

    def test_app_change_requires_increased_version(self):
        self.write("app/dashboard.html", "new dashboard")
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("App files changed", result.stderr)

    def test_component_change_requires_increased_version(self):
        self.write("components/dnshole/core.cpp", "// changed\n")
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Component files changed", result.stderr)

    def test_both_increased_versions_pass(self):
        self.write("app/config.yaml", 'version: "0.6.5"\n')
        self.write("app/service.py", 'LATEST_COMPONENT_VERSION = "0.1.1"\n')
        self.write("components/dnshole/dnshole.h", 'COMPONENT_VERSION[] = "0.1.1";\n')
        self.write("components/dnshole/core.cpp", "// changed\n")
        self.assertEqual(self.check().returncode, 0)

    def test_version_only_and_documentation_changes_do_not_require_bumps(self):
        self.write("app/config.yaml", 'version: "0.6.3"\n')
        self.write("components/dnshole/dnshole.h", 'COMPONENT_VERSION[] = "0.0.9";\n')
        self.write("components/dnshole/README.md", "documentation")
        self.write("app/tests/example.py", "test")
        self.assertEqual(self.check().returncode, 0)

    def test_changed_config_and_decreased_version_fail(self):
        self.write("app/config.yaml", 'version: "0.6.3"\nname: changed\n')
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("App files changed", result.stderr)

    def test_release_tag_only_for_an_increase(self):
        self.write("app/config.yaml", 'version: "0.6.5"\n')
        increased = self.commit()
        command = [sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); from check_release_versions import app_release_tag; print(app_release_tag(sys.argv[2], sys.argv[3]))", str(SCRIPT.parent)]
        def tag(base, head):
            return subprocess.run(command + [base, head], cwd=self.root, check=True, capture_output=True, text=True).stdout.strip()
        self.assertEqual(tag(self.base, increased), "v0.6.5")
        self.assertEqual(tag(increased, increased), "None")
        self.assertEqual(tag(increased, self.base), "None")


if __name__ == "__main__":
    unittest.main()
