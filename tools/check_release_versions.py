"""Require version increases for changes to distributed app and component files."""
import argparse
import re
import subprocess
import sys

APP_MAINTENANCE_FILES = {"app/discover_catalog.py", "app/catalog_review.json"}
APP_VERSION = re.compile(rb'^version:\s*["\']?(\d+\.\d+\.\d+)["\']?\s*$', re.MULTILINE)
COMPONENT_VERSION = re.compile(rb'COMPONENT_VERSION\[\]\s*=\s*"(\d+\.\d+\.\d+)"')


def git(*args):
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def blob(revision, path):
    result = subprocess.run(["git", "show", f"{revision}:{path}"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        return None
    return result.stdout


def version(revision, path, pattern):
    data = blob(revision, path)
    matches = pattern.findall(data or b"")
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one numeric MAJOR.MINOR.PATCH version in {revision}:{path}")
    return tuple(int(part) for part in matches[0].split(b"."))


def app_release_tag(base, head):
    before = version(base, "app/config.yaml", APP_VERSION)
    after = version(head, "app/config.yaml", APP_VERSION)
    return "v" + ".".join(map(str, after)) if after > before else None


def changed_content(base, head, path, pattern=None):
    before, after = blob(base, path), blob(head, path)
    if pattern and before is not None and after is not None:
        before, after = pattern.sub(b"VERSION", before), pattern.sub(b"VERSION", after)
    return before != after


def is_app_file(path):
    return (path.startswith("app/") and not path.startswith("app/tests/")
            and path not in APP_MAINTENANCE_FILES and not path.lower().endswith(".md"))


def check(base, head):
    paths = git("diff", "--name-only", "--no-renames", "-z", base, head).decode("utf-8").split("\0")
    app_changed = any(
        changed_content(base, head, path, APP_VERSION if path == "app/config.yaml" else None)
        for path in paths if is_app_file(path)
    )
    component_changed = any(
        changed_content(base, head, path, COMPONENT_VERSION if path == "components/dnshole/dnshole.h" else None)
        for path in paths if path.startswith("components/dnshole/") and path.endswith((".py", ".cpp", ".h"))
    )
    failures = []
    for name, changed, path, pattern in (
        ("App", app_changed, "app/config.yaml", APP_VERSION),
        ("Component", component_changed, "components/dnshole/dnshole.h", COMPONENT_VERSION),
    ):
        old, new = version(base, path, pattern), version(head, path, pattern)
        if new < old:
            failures.append(f"{name} version decreased in {path} ({old} -> {new}).")
        elif changed and new == old:
            failures.append(f"{name} files changed, but {path} version did not increase ({old} -> {new}).")
        else:
            print(f"{name}: {'files changed' if changed else 'no distributed file changes'}; version {old} -> {new}")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base")
    parser.add_argument("head")
    args = parser.parse_args()
    try:
        failures = check(args.base, args.head)
    except (subprocess.CalledProcessError, ValueError) as exc:
        print(f"Version check failed: {exc}", file=sys.stderr)
        return 1
    for failure in failures:
        print(failure, file=sys.stderr)
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
