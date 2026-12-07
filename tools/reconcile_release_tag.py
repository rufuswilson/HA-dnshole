"""Find the stable app tag to create, without moving an existing tag."""
import subprocess
import sys

from check_release_versions import APP_VERSION, version


def missing_tag(head):
    current = version(head, "app/config.yaml", APP_VERSION)
    tag = "v" + ".".join(map(str, current))
    ref = "refs/tags/" + tag
    exists = subprocess.run(["git", "show-ref", "--verify", "--quiet", ref]).returncode == 0
    if not exists:
        return tag
    def is_ancestor(older, newer):
        return subprocess.run(["git", "merge-base", "--is-ancestor", older, newer],
                              stderr=subprocess.PIPE).returncode == 0

    # A newer stable run may have created the tag before this run got the lock.
    related = (is_ancestor(ref, head) or
               (is_ancestor(head, ref) and is_ancestor(ref, "refs/remotes/origin/stable")))
    if not related or version(ref, "app/config.yaml", APP_VERSION) != current:
        raise ValueError(f"Tag {tag} exists outside the stable commit's history; refusing to move it")
    return None


if __name__ == "__main__":
    try:
        result = missing_tag(sys.argv[1])
        if result:
            print(result)
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
