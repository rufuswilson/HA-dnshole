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

    def commit(self, message="fixture"):
        self.git("add", ".")
        self.git("commit", "-qm", message, "--allow-empty")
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

    def test_documentation_changes_do_not_require_bumps(self):
        self.write("components/dnshole/README.md", "documentation")
        self.write("app/tests/example.py", "test")
        self.assertEqual(self.check().returncode, 0)

    def test_version_only_downgrades_fail(self):
        self.write("app/config.yaml", 'version: "0.6.3"\n')
        self.write("components/dnshole/dnshole.h", 'COMPONENT_VERSION[] = "0.0.9";\n')
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("App version decreased", result.stderr)
        self.assertIn("Component version decreased", result.stderr)

    def test_changed_config_and_decreased_version_fail(self):
        self.write("app/config.yaml", 'version: "0.6.3"\nname: changed\n')
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("App version decreased", result.stderr)

    def test_missing_tag_can_be_created_after_a_fix_and_existing_tags_are_preserved(self):
        self.write("app/config.yaml", 'version: "0.6.5"\n')
        self.commit()  # A release commit whose checks failed.
        self.write("app/service.py", "# subsequent fix\n")
        fixed = self.commit()
        script = SCRIPT.parent / "reconcile_release_tag.py"
        def tag(revision):
            return subprocess.run([sys.executable, str(script), revision], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(tag(fixed).stdout.strip(), "v0.6.5")
        self.git("tag", "-a", "v0.6.5", "-m", "release", fixed)
        later = self.commit()
        self.assertEqual(tag(later).stdout.strip(), "")
        result = tag(self.base)
        self.assertEqual(result.stdout.strip(), "v0.6.4")
        self.git("tag", "v0.6.4", fixed)
        result = tag(self.base)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to move it", result.stderr)

    def test_release_tag_only_for_an_increase(self):
        self.write("app/config.yaml", 'version: "0.6.5"\n')
        increased = self.commit()
        command = [sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); from check_release_versions import app_release_tag; print(app_release_tag(sys.argv[2], sys.argv[3]))", str(SCRIPT.parent)]
        def tag(base, head):
            return subprocess.run(command + [base, head], cwd=self.root, check=True, capture_output=True, text=True).stdout.strip()
        self.assertEqual(tag(self.base, increased), "v0.6.5")
        self.assertEqual(tag(increased, increased), "None")
        self.assertEqual(tag(increased, self.base), "None")

    def test_existing_tag_from_newer_stable_run_is_safe_but_other_branches_are_not(self):
        self.write("app/config.yaml", 'version: "0.6.5"\n')
        older = self.commit()
        newer = self.commit()
        self.git("tag", "-a", "v0.6.5", "-m", "release", newer)
        script = SCRIPT.parent / "reconcile_release_tag.py"

        def tag(revision):
            return subprocess.run([sys.executable, str(script), revision], cwd=self.root, capture_output=True, text=True)

        # A descendant tag must also be on the current stable branch.
        self.git("update-ref", "refs/remotes/origin/stable", older)
        self.assertNotEqual(tag(older).returncode, 0)
        self.git("update-ref", "refs/remotes/origin/stable", newer)
        result = tag(older)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "")
        self.assertEqual(self.git("rev-list", "-n", "1", "v0.6.5"), newer)

        # A tag on a divergent commit must still be rejected.
        self.git("checkout", "-qb", "other", older)
        divergent = self.commit("divergent fixture")
        self.assertNotEqual(divergent, newer)
        result = tag(divergent)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing to move it", result.stderr)


if __name__ == "__main__":
    unittest.main()
