"""Build and publish compressed domain names for this project's DNS component."""
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
from datetime import datetime, timezone
import re
import socket
import ssl
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from catalog import CATALOGS
import blocklist_format

MIN_COUNT = 10000
MAX_COUNT = 0xE00000 // 8
MAX_DOWNLOAD = 32 * 1024 * 1024
MAX_TOTAL_DOWNLOAD = 256 * 1024 * 1024
DOMAIN = re.compile(r"[a-z0-9_][a-z0-9_-]{0,62}(?:\.[a-z0-9_][a-z0-9_-]{0,62})+\Z", re.ASCII)
IP_SHAPE = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
IGNORED = set("localhost localhost.localdomain local broadcasthost ip6-localhost ip6-loopback ip6-localnet ip6-mcastprefix ip6-allnodes ip6-allrouters ip6-allhosts 0.0.0.0".split())


def normalize(token):
    token = token.strip().removesuffix(".").removeprefix("*.")
    if not token.isascii():
        return None
    token = token.lower()
    if len(token) > 253 or token in IGNORED or IP_SHAPE.fullmatch(token) or not DOMAIN.fullmatch(token):
        return None
    return token


def parse_line(line):
    if len(line.encode("utf-8")) > 2048:
        return []
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith(("!", "[", "@@")):
        return []
    if line.startswith("||"):
        body = line[2:-1]
        if not line.endswith("^") or any(c in body for c in "/^*$|"):
            return []
        tokens = [body]
    else:
        tokens = line.split()[:64]
        if tokens and (IP_SHAPE.fullmatch(tokens[0]) or ":" in tokens[0]):
            tokens = tokens[1:]
    return [d for token in tokens if (d := normalize(token))]


def add_lines(domains, lines, allowed):
    for line in lines:
        for domain in parse_line(line):
            # Exclusions are exact; a blocked parent can still affect a child
            # when a DNS client performs suffix matching.
            if domain not in allowed:
                domains.add(domain)
                if len(domains) > blocklist_format.MAX_COUNT:
                    raise ValueError("list exceeds domain count limit")


def finish_blob(domains):
    if len(domains) < MIN_COUNT:
        raise ValueError(f"only {len(domains)} domains; minimum is {MIN_COUNT}")
    return blocklist_format.encode(domains)


def build_blob(lines, allowlist):
    domains = set()
    add_lines(domains, lines, {normalize(x) for x in allowlist})
    return finish_blob(domains)


def configured_sources(config):
    sources = []
    if any((config.get("blocklist_project") or {}).values()):
        raise ValueError("Block List Project presets are no longer supported; update the source configuration")
    for provider, definition in CATALOGS.items():
        catalog = definition["lists"]
        selected = config.get(provider, {}) or {}
        groups = definition["groups"]
        grouped = {entry for entries in groups.values() for entry in entries}
        unknown = set(selected) - (set(catalog) - grouped) - set(groups)
        if unknown:
            raise ValueError(f"unknown {provider} selection: {', '.join(sorted(unknown))}")
        chosen = {}
        for group, choices in groups.items():
            value = selected.get(group, "off")
            matches = [choice for choice in choices if definition["display"][choice] == value]
            if value != "off" and len(matches) != 1:
                raise ValueError(f"invalid {provider} {group} selection: {value}")
            if value != "off":
                chosen[matches[0]] = group
        for name, url in catalog.items():
            if name in chosen or (name not in grouped and selected.get(name, False)):
                group_label = f"{definition['display'][chosen[name]]}: " if name in chosen else ""
                sources.append({"name": f"{provider}: {group_label}{definition['display'][name]}", "url": url, "required": True})
    for index, source in enumerate(config.get("sources", []), 1):
        sources.append({**source, "name": f"custom source {index}"})
    return sources


def fetch(url, allow_private):
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password or parts.fragment:
        raise ValueError("invalid source URL")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    addresses = socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)
    # Connect to the checked address itself to prevent DNS rebinding.
    permitted = [a for a in addresses if allow_private or ipaddress.ip_address(a[4][0]).is_global]
    if not permitted:
        raise ValueError("source resolves to a non-public address")
    address = permitted[0][4][0]
    sock = socket.create_connection((address, port), timeout=20)
    try:
        if parts.scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=parts.hostname)
        conn = http.client.HTTPConnection(parts.hostname, port, timeout=20)
        conn.sock = sock
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        conn.request("GET", target, headers={"Accept-Encoding": "identity", "User-Agent": "ESP-Hole-App/0.1"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"source returned HTTP {response.status} (redirects are disabled)")
        data = response.read(MAX_DOWNLOAD + 1)
        if len(data) > MAX_DOWNLOAD:
            raise ValueError("source exceeds download limit")
        if response.getheader("Content-Length") is not None and len(data) != int(response.getheader("Content-Length")):
            raise ValueError("source download was truncated")
        return data.decode("utf-8", "replace").splitlines()
    finally:
        sock.close()


def atomic_write(path, data):
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    # Linux directory fsync makes the rename durable across power loss.
    if os.name != "nt":
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class Generator:
    def __init__(self, config, directory):
        self.config, self.directory = config, Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.error = ""
        self.source_status = []
        self.source_results = []
        self.last_success = None
        self.manifest = None
        self.nodes = {}
        self.nodes_lock = threading.Lock()
        self.restore()

    def record_node(self, report):
        if not isinstance(report, dict) or not {"node", "partitions"} <= set(report) or set(report) - {"node", "partitions", "firmware"}:
            raise ValueError("invalid node report")
        node, partitions = report["node"], report["partitions"]
        if not isinstance(node, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", node):
            raise ValueError("invalid node name")
        if not isinstance(partitions, list) or len(partitions) > 32:
            raise ValueError("invalid partitions")
        clean, names = [], set()
        for part in partitions:
            if not isinstance(part, dict) or set(part) != {"name", "type", "subtype", "offset", "size"}:
                raise ValueError("invalid partition")
            name = part["name"]
            if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,16}", name) or name in names:
                raise ValueError("invalid partition name")
            if any(type(part[k]) is not int or not 0 <= part[k] <= limit for k, limit in
                   (("type", 255), ("subtype", 255), ("offset", 0xffffffff), ("size", 0xffffffff))):
                raise ValueError("invalid partition values")
            if part["size"] == 0 or part["offset"] + part["size"] > 0x100000000:
                raise ValueError("invalid partition bounds")
            clean.append(dict(part))
            names.add(name)
        firmware = report.get("firmware")
        if firmware is not None:
            if (not isinstance(firmware, dict) or set(firmware) != {"partition", "size"}
                    or not isinstance(firmware["partition"], str)
                    or type(firmware["size"]) is not int or not 1 <= firmware["size"] <= 0xffffffff
                    or not any(p["name"] == firmware["partition"] and p["type"] == 0 for p in clean)):
                raise ValueError("invalid firmware report")
            firmware = dict(firmware)
        with self.nodes_lock:
            if node not in self.nodes and len(self.nodes) >= 64:
                raise ValueError("node report limit reached")
            self.nodes[node] = {"node": node, "partitions": clean, "firmware": firmware,
                                "last_seen": datetime.now(timezone.utc).isoformat(),
                                "received": time.monotonic()}

    def node_status(self):
        now = time.monotonic()
        size = self.manifest["size"] if self.manifest else None
        with self.nodes_lock:
            nodes = [{**node, "firmware": dict(node["firmware"]) if node["firmware"] else None}
                     for node in self.nodes.values()]
        for node in nodes:
            node["stale"] = now - node.pop("received") > 900
            slots = [p["size"] for p in node["partitions"] if p["name"] == "esphole" and p["type"] == 1]
            node["capacity"] = slots[0] if len(slots) == 1 else None
            node["fits"] = (size <= min(node["capacity"], blocklist_format.MAX_BLOB_SIZE) if size is not None and node["capacity"] is not None
                            and not node["stale"] else None)
            firmware = node["firmware"]
            if firmware is not None:
                firmware["capacity"] = next(p["size"] for p in node["partitions"] if p["name"] == firmware["partition"] and p["type"] == 0)
                firmware["fits"] = firmware["size"] <= firmware["capacity"] if not node["stale"] else None
        return sorted(nodes, key=lambda node: node["node"])

    def restore(self):
        try:
            m = json.loads((self.directory / "manifest.json").read_text())
            digest = m["sha256"]
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("invalid digest")
            if (m["version"] != digest[:24] or not isinstance(m["url"], str) or
                not m["url"].endswith("/blobs/" + digest + ".bin") or
                type(m["count"]) is not int or type(m["size"]) is not int or
                not MIN_COUNT <= m["count"] <= MAX_COUNT or not 0 < m["size"] <= blocklist_format.MAX_BLOB_SIZE):
                raise ValueError("invalid manifest")
            if (self.directory / (digest + ".bin")).stat().st_size != m["size"]:
                raise ValueError("invalid artifact size")
            data = (self.directory / (digest + ".bin")).read_bytes()
            if m["size"] != len(data) or hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("invalid artifact")
            if type(m["format"]) is not int or m["format"] != 2:
                raise ValueError("unsupported format")
            if sum(1 for _ in blocklist_format.decode(data, normalize)) != m["count"]:
                raise ValueError("invalid domain count")
            self.manifest = m
            try:
                saved = json.loads((self.directory / "dashboard.json").read_text(encoding="utf-8"))
                if saved.get("sha256") == digest and isinstance(saved.get("last_success"), str):
                    self.last_success = saved["last_success"]
                    if isinstance(saved.get("sources"), list):
                        self.source_results = saved["sources"]
            except (OSError, ValueError, TypeError, AttributeError):
                pass
        except (OSError, ValueError, KeyError, TypeError, struct.error):
            self.error = "No validated artifact available"

    def refresh(self):
        if not self.lock.acquire(blocking=False):
            return False
        try:
            sources = configured_sources(self.config)
            if not sources or len(sources) > 100 or not any(s.get("required") for s in sources):
                raise ValueError("configure at least one required source")
            domains, warnings, statuses, results = set(), [], [], []
            allowed = {normalize(x) for x in self.config.get("allowlist", [])}
            total = 0
            for source in sources:
                try:
                    fetched = fetch(source["url"], self.config.get("allow_private_sources", False))
                except Exception as exc:
                    message = str(exc) or type(exc).__name__
                    results.append({"name": source["name"], "state": "error" if source.get("required") else "omitted", "detail": message})
                    self.source_results = list(results)
                    if source.get("required"):
                        self.source_status = statuses
                        raise ValueError(f"{source['name']} failed: {message}") from exc
                    warnings.append(f"{source['name']} omitted ({type(exc).__name__})")
                    continue
                total += sum(len(line.encode("utf-8")) + 1 for line in fetched)
                if total > MAX_TOTAL_DOWNLOAD:
                    raise ValueError(f"{source['name']}: combined sources exceed download limit")
                before = len(domains)
                try:
                    add_lines(domains, fetched, allowed)
                except ValueError as exc:
                    raise ValueError(f"{source['name']}: {exc}") from exc
                statuses.append(f"{source['name']}: {len(domains) - before} new domains")
                results.append({"name": source["name"], "state": "ok", "count": len(domains) - before})
                self.source_results = list(results)
            blob = finish_blob(domains)
            if sum(1 for _ in blocklist_format.decode(blob, normalize)) != len(domains):
                raise ValueError("artifact self-test failed")
            digest = hashlib.sha256(blob).hexdigest()
            base = self.config["advertised_url"].rstrip("/")
            url = base + "/blobs/" + digest + ".bin"
            parts = urlsplit(base)
            if parts.scheme != "http" or not parts.hostname or parts.username or parts.password or parts.path or parts.query or parts.fragment or len(url) >= 256:
                raise ValueError("advertised_url must be a short HTTP origin")
            m = {"format": 2, "version": digest[:24], "url": url, "size": len(blob), "count": len(domains), "sha256": digest}
            atomic_write(self.directory / (digest + ".bin"), blob)
            atomic_write(self.directory / "manifest.json", json.dumps(m).encode())
            self.manifest = m
            self.error = "; ".join(warnings)
            self.source_status = statuses
            self.source_results = results
            self.last_success = datetime.now(timezone.utc).isoformat()
            try:
                atomic_write(self.directory / "dashboard.json", json.dumps({"sha256": digest, "last_success": self.last_success, "sources": results}).encode())
            except OSError:
                self.error = "; ".join(filter(None, [self.error, "Could not save dashboard history"]))
            return True
        except Exception as exc:
            self.error = str(exc)
            return False
        finally:
            self.lock.release()


def handler(generator, admin=False):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, status, body, kind):
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store" if kind != "application/octet-stream" else "public, max-age=31536000, immutable")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if admin and self.path.split("?")[0].endswith("/health"):
                return self.send(200, b"ok", "text/plain")
            if admin and self.path.split("?")[0].endswith("/status"):
                status = {"manifest": generator.manifest, "error": generator.error, "refreshing": generator.lock.locked(), "last_success": generator.last_success, "sources": generator.source_results, "nodes": generator.node_status()}
                return self.send(200, json.dumps(status).encode(), "application/json")
            if admin:
                return self.send(200, Path(__file__).with_name("dashboard.html").read_bytes(), "text/html; charset=utf-8")
            if self.path == "/manifest.json" and generator.manifest:
                return self.send(200, json.dumps(generator.manifest).encode(), "application/json")
            match = re.fullmatch(r"/blobs/([0-9a-f]{64})\.bin", self.path)
            if match:
                try:
                    return self.send(200, (generator.directory / (match.group(1) + ".bin")).read_bytes(), "application/octet-stream")
                except OSError:
                    pass
            return self.send(503 if self.path == "/manifest.json" else 404, b"Unavailable", "text/plain")

        def do_POST(self):
            if not admin and self.path == "/node-report":
                try:
                    if self.headers.get("Transfer-Encoding") is not None:
                        raise ValueError("transfer encoding not supported")
                    raw_length = self.headers.get("Content-Length", "")
                    if not raw_length.isascii() or not raw_length.isdecimal() or not 1 <= int(raw_length) <= 8192:
                        raise ValueError("invalid report length")
                    self.connection.settimeout(3)
                    body = self.rfile.read(int(raw_length))
                    if len(body) != int(raw_length):
                        raise ValueError("incomplete report")
                    generator.record_node(json.loads(body))
                except (ValueError, UnicodeError, OSError, RecursionError):
                    return self.send(400, b"Invalid report", "text/plain")
                return self.send(204, b"", "text/plain")
            if admin and self.path.split("?")[0].endswith("/refresh"):
                threading.Thread(target=generator.refresh, daemon=True).start()
                self.send_response(303)
                self.send_header("Location", "./")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send(404, b"Not found", "text/plain")
    return Handler


def main():
    with open(os.environ.get("OPTIONS_PATH", "/data/options.json"), encoding="utf-8") as f:
        config = json.load(f)
    generator = Generator(config, os.environ.get("DATA_PATH", "/data/artifacts"))
    def scheduler():
        while True:
            generator.refresh()
            time.sleep(max(1, int(config.get("refresh_hours", 24))) * 3600)
    threading.Thread(target=scheduler, daemon=True).start()
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", 8080), handler(generator)).serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8099), handler(generator, True)).serve_forever()


if __name__ == "__main__":
    main()
