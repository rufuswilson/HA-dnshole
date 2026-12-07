"""Prepare stable names on a release branch before its pull request is opened."""
from pathlib import Path


def prepare(root):
    updates = []
    for filename, name in (("repository.yaml", "DNShole Apps"),
                           ("app/config.yaml", "DNShole Dashboard")):
        path = root / filename
        content = path.read_text(encoding="utf-8")
        development, stable = f"name: {name} (Development)\n", f"name: {name}\n"
        if content.count(development) == 1 and content.count(stable) == 0:
            updates.append((path, content.replace(development, stable, 1)))
        elif content.count(stable) != 1 or content.count(development) != 0:
            raise ValueError(f"Unexpected name in {filename}")
    for path, content in updates:
        path.write_text(content, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    prepare(Path.cwd())
