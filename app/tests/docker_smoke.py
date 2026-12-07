"""End-to-end image smoke test; requires a running Docker daemon."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

IMAGE = os.environ.get("DNSHOLE_TEST_IMAGE", "dnshole-ha-test:local")
name = "dnshole-test-" + uuid.uuid4().hex[:10]
source, app = name + "-source", name + "-app"


def docker(*args, check=True):
    return subprocess.run(["docker", *args], check=check, text=True, capture_output=True)


def wait_for(url, expected=200):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == expected:
                    return response.read()
        except (OSError, urllib.error.URLError):
            time.sleep(0.5)
    raise RuntimeError("endpoint did not become ready: " + url)


def main():
    # TemporaryDirectory is inside the workspace so Docker Desktop can bind it.
    with tempfile.TemporaryDirectory(prefix=".docker-smoke-", dir=Path(__file__).resolve().parents[2]) as tmp:
        root = Path(tmp)
        (root / "fixture").mkdir()
        (root / "data").mkdir()
        (root / "app_config").mkdir()
        (root / "fixture" / "hosts.txt").write_text("".join(f"0.0.0.0 d{i}.example.com\n" for i in range(10000)), encoding="utf-8")
        config = {"advertised_url": "http://127.0.0.1:8080", "allow_private_sources": True, "refresh_hours": 24}
        (root / "data" / "artifacts").mkdir()
        settings = {"hagezi": {}, "easylist": {}, "blocklist": [], "package_type": "names", "sources": [{"url": f"http://{source}:8000/hosts.txt", "required": True}], "allowlist": []}
        (root / "app_config" / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
        (root / "data" / "options.json").write_text(json.dumps(config), encoding="utf-8")
        try:
            docker("network", "create", name)
            docker("run", "-d", "--name", source, "--network", name, "--mount", f"type=bind,src={root / 'fixture'},dst=/fixture,readonly", "--entrypoint", "python", IMAGE, "-m", "http.server", "8000", "--directory", "/fixture")
            docker("run", "-d", "--name", app, "--network", name, "-p", "127.0.0.1::8080", "-p", "127.0.0.1::8081", "-p", "127.0.0.1::8099", "--mount", f"type=bind,src={root / 'data'},dst=/data", "--mount", f"type=bind,src={root / 'app_config'},dst=/app_config", IMAGE)
            ports = {}
            for port in (8080, 8081, 8099):
                ports[port] = int(docker("port", app, str(port)).stdout.strip().rsplit(":", 1)[1])
            distribution = f"http://127.0.0.1:{ports[8080]}"
            admin = f"http://127.0.0.1:{ports[8099]}"
            manifest = json.loads(wait_for(distribution + "/manifest.json"))
            blob = wait_for(distribution + "/blobs/" + manifest["sha256"] + ".bin")
            assert manifest["format"] == 3 and manifest["count"] == 10000 and manifest["size"] == len(blob)
            assert hashlib.sha256(blob).hexdigest() == manifest["sha256"]
            report = json.dumps({"report_version": 2, "dns_capacity_error": "none", "psram_largest_free_block": 0, "list_update_mode": 0, "list_psram": {"size": 0, "capacity": 0}, "list_flash_space": None, "psram_space": {"capacity": 0, "used": 0, "free": 0, "list": 0, "largest_free": 0, "copies": 0}, "node": "smoke-test", "firmware": None, "dns_port": 53, "partitions": [], "list_sha256": None, "update_state": "idle", "update_error": None, "component_version": "0.2.0", "list_installed_at": 0, "list_slot_capacity": 0, "update_prerequisites": []}).encode()
            request = urllib.request.Request(f"http://127.0.0.1:{ports[8081]}/node-report", data=report, method="POST")
            with urllib.request.urlopen(request, timeout=2) as response:
                assert response.status == 204
            assert b"DNShole dashboard" in wait_for(admin + "/")
            assert wait_for(admin + "/health") == b"ok"
            docker("stop", source)
            docker("restart", app)
            # Docker can allocate a different host port on restart.
            distribution = "http://127.0.0.1:" + docker("port", app, "8080").stdout.strip().rsplit(":", 1)[1]
            restored = json.loads(wait_for(distribution + "/manifest.json"))
            # served_at is generated for each response, not part of the saved manifest.
            assert isinstance(restored.pop("served_at"), int)
            assert isinstance(manifest.pop("served_at"), int)
            assert restored == manifest
            print("PASS: image published 10,000 domains; LAN endpoints, ingress, and restart with source unavailable")
        finally:
            docker("rm", "-f", app, source, check=False)
            docker("network", "rm", name, check=False)


if __name__ == "__main__":
    main()
