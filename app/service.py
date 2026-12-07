"""Build and publish compressed domain names for this project's DNS component."""
import hashlib
import http.client
import ipaddress
import json
import os
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone
import re
import random
import secrets
import socket
import sqlite3
import ssl
import struct
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from catalog import CATALOGS
import blocklist_format
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

MIN_COUNT = 10000
HISTORY_LIMIT = 50
RETAIN_RECENT = 5
BLOB_GRACE_SECONDS = 7 * 24 * 3600
# Keep in sync with COMPONENT_VERSION in components/dnshole/dnshole.h.
LATEST_COMPONENT_VERSION = "0.2.5"


def retry_delay(failures, base=60, cap=3600):
    """Equal jitter, bounded even after a long outage."""
    ceiling = min(cap, base * 2 ** min(max(0, failures - 1), 16))
    return random.uniform(ceiling / 2, ceiling)


def manifest_payload(m):
    return ("DNShole-MANIFEST-1\n{sequence}\n{format}\n{size}\n{count}\n{sha256}\n{url}\n".format(**m)).encode("ascii")


def signing_key(directory):
    path = directory / "signing-key.pem"
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except FileNotFoundError:
        manifest_path = directory / "manifest.json"
        if manifest_path.exists():
            raise RuntimeError("Publisher signing key is missing; restore it from backup")
        key = ec.generate_private_key(ec.SECP256R1())
        data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Invalid publisher signing key")
    return key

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


def add_lines(domains, lines, allowed, record=None):
    for line in lines:
        for domain in parse_line(line):
            if record is not None:
                record(domain)
            if domain not in allowed:
                domains.add(domain)
                if len(domains) > blocklist_format.MAX_COUNT:
                    raise ValueError("list exceeds domain count limit")


def finish_blob(domains, allowlist=(), minimum=None, package_type="names"):
    minimum = MIN_COUNT if minimum is None else minimum
    if len(domains) < minimum:
        raise ValueError(f"only {len(domains)} domains; minimum is {minimum}")
    # Check complete label suffixes after all sources and allowlist exclusions
    # have been applied. Nodes already match descendants of blocked names.
    redundant = set()
    for domain in domains:
        dot = domain.find(".")
        while dot != -1:
            if domain[dot + 1:] in domains:
                redundant.add(domain)
                break
            dot = domain.find(".", dot + 1)
    domains.difference_update(redundant)
    if package_type == "names":
        return blocklist_format.encode_with_allowlist(domains, allowlist)
    return blocklist_format.encode_hashes(domains, allowlist, {"fnv40": 40, "fnv64": 64}[package_type])


def build_blob(lines, allowlist):
    domains = set()
    add_lines(domains, lines, set())
    return finish_blob(domains, {name for x in allowlist if (name := normalize(x))})


def configured_sources(config):
    sources = []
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



def validate_settings(settings):
    if not isinstance(settings, dict) or not {"hagezi", "sources", "allowlist"} <= set(settings) or set(settings) - {"hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type"}:
        raise ValueError("Invalid settings")
    if settings.get("package_type", "names") not in ("names", "fnv40", "fnv64"):
        raise ValueError("Invalid package type")
    selected = settings["hagezi"]
    definition = CATALOGS["hagezi"]
    grouped = {item for choices in definition["groups"].values() for item in choices}
    if not isinstance(selected, dict):
        raise ValueError("Invalid HaGeZi selections")
    for key, value in selected.items():
        if key in definition["groups"]:
            if not isinstance(value, str):
                raise ValueError("Invalid HaGeZi selection")
        elif key not in definition["lists"] or key in grouped or type(value) is not bool:
            raise ValueError("Invalid HaGeZi selection")
    easylist = settings.get("easylist", {})
    if not isinstance(easylist, dict) or any(key not in CATALOGS["easylist"]["lists"] or type(value) is not bool for key, value in easylist.items()):
        raise ValueError("Invalid EasyList selection")
    sources, allowlist = settings["sources"], settings["allowlist"]
    if not isinstance(sources, list) or len(sources) > 100:
        raise ValueError("At most 100 custom sources are allowed")
    for source in sources:
        if not isinstance(source, dict) or set(source) != {"url", "required"} or type(source["required"]) is not bool or not isinstance(source["url"], str) or len(source["url"]) > 2048:
            raise ValueError("Invalid custom source")
        try:
            parts = urlsplit(source["url"])
            if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password or parts.fragment:
                raise ValueError()
            parts.port
        except ValueError:
            raise ValueError("Invalid custom source URL") from None
    if not isinstance(allowlist, list) or len(allowlist) > 10000 or any(not isinstance(x, str) or not normalize(x) for x in allowlist):
        raise ValueError("Invalid allowlist domain")
    blocklist = settings.get("blocklist", [])
    if not isinstance(blocklist, list) or len(blocklist) > 10000 or any(not isinstance(x, str) or not normalize(x) for x in blocklist):
        raise ValueError("Invalid blocklist domain")
    clean = {"hagezi": dict(selected), "sources": [dict(x) for x in sources], "allowlist": [normalize(x) for x in allowlist]}
    if "package_type" in settings:
        clean["package_type"] = settings["package_type"]
    if "blocklist" in settings:
        clean["blocklist"] = [normalize(x) for x in blocklist]
    if "easylist" in settings:
        clean["easylist"] = dict(easylist)
    expanded = configured_sources(clean)
    if len(expanded) > 100 or (expanded and not any(source["required"] for source in expanded)):
        raise ValueError("Select at least one required source, with at most 100 sources in total")
    return clean


def settings_digest(settings):
    return hashlib.sha256(json.dumps(settings, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def supervisor_data(path):
    token = os.environ.get("SUPERVISOR_TOKEN")
    if not token:
        raise ValueError("Supervisor token is unavailable")
    conn = http.client.HTTPConnection("supervisor", timeout=3)
    try:
        conn.request("GET", path, headers={"Authorization": "Bearer " + token})
        response = conn.getresponse()
        data = response.read(1024 * 1024 + 1)
        if response.status != 200 or len(data) > 1024 * 1024:
            raise ValueError("Supervisor request failed")
        result = json.loads(data)
        if not isinstance(result, dict) or result.get("result") != "ok" or not isinstance(result.get("data"), dict):
            raise ValueError("Invalid Supervisor response")
        return result["data"]
    except (OSError, http.client.HTTPException, UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError("Could not read network configuration from Supervisor") from exc
    finally:
        conn.close()


def validate_advertised_url(value):
    if not isinstance(value, str):
        raise ValueError("Advertised URL must be a short HTTP origin")
    base = value.rstrip("/")
    try:
        parts = urlsplit(base)
        port = parts.port
        if (parts.scheme != "http" or not parts.hostname or parts.username or parts.password or
                parts.path or parts.query or parts.fragment or any(c.isspace() for c in base) or
                (port is not None and not 1 <= port <= 65535) or len(base + "/blobs/" + "a" * 64 + ".bin") >= 256):
            raise ValueError()
    except ValueError:
        raise ValueError("Advertised URL must be a short HTTP origin") from None
    return base


def resolve_advertised_url(config):
    override = config.get("advertised_url", "auto")
    if override != "auto":
        return validate_advertised_url(override), "override"
    network = supervisor_data("/network/info")
    app = supervisor_data("/addons/self/info")
    mapping = app.get("network")
    port = mapping.get("8080/tcp") if isinstance(mapping, dict) else None
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("The distribution port mapping is disabled or unavailable in Home Assistant")
    interfaces = network.get("interfaces")
    if not isinstance(interfaces, list):
        raise ValueError("Supervisor did not provide network interfaces")
    candidates = []
    for interface in interfaces:
        if not isinstance(interface, dict) or interface.get("primary") is not True or interface.get("connected") is not True or interface.get("enabled") is not True:
            continue
        ipv4 = interface.get("ipv4")
        addresses = ipv4.get("address") if isinstance(ipv4, dict) else None
        if not isinstance(addresses, list):
            continue
        for value in addresses:
            try:
                ip = ipaddress.ip_interface(value).ip
                if ip.version == 4 and not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved):
                    candidates.append(str(ip))
            except (ValueError, TypeError):
                continue
    candidates = list(dict.fromkeys(candidates))
    if len(candidates) != 1:
        raise ValueError("Could not identify one usable IPv4 address on the primary interface; set an advertised URL override")
    return validate_advertised_url(f"http://{candidates[0]}:{port}"), "automatic"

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
        conn.request("GET", target, headers={"Accept-Encoding": "identity", "User-Agent": "DNShole-App/0.1"})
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


def atomic_write(path, data, private=False):
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        if private:
            os.chmod(tmp, 0o600)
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
    def __init__(self, config, directory, settings_directory=None):
        self.config, self.directory = config, Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.settings_directory = Path(settings_directory) if settings_directory is not None else self.directory
        self.settings_directory.mkdir(parents=True, exist_ok=True)
        self.signing_key = signing_key(self.directory)
        self.public_key = self.signing_key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex()
        self.lock = threading.Lock()
        self.settings = {"hagezi": config.get("hagezi", {}), "sources": config.get("sources", []), "allowlist": config.get("allowlist", [])}
        if "blocklist" in config:
            self.settings["blocklist"] = config["blocklist"]
        self.last_refresh_succeeded = None
        self.published_settings_digest = None
        try:
            saved = (self.settings_directory / "settings.json").read_text(encoding="utf-8")
            self.settings = validate_settings(json.loads(saved))
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            raise RuntimeError("Unable to load saved list settings") from exc
        self.error = ""
        self.source_status = []
        self.source_results = []
        self.last_success = None
        self.manifest = None
        self.history = []
        self.nodes = {}
        self.nodes_lock = threading.Lock()
        self.saved_nodes = {}
        self.restore_nodes()
        self.address_lock = threading.Lock()
        self.address_checked = 0
        self.address_status = {"url": None, "mode": "automatic", "error": None}
        self.restore()
        try:
            history = json.loads((self.directory / "history.json").read_text(encoding="utf-8"))
            if isinstance(history, list):
                self.history = [entry for entry in history if isinstance(entry, dict) and
                                isinstance(entry.get("sha256"), str) and
                                re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])][-HISTORY_LIMIT:]
        except (OSError, ValueError, TypeError):
            pass

    def cleanup_blobs(self):
        """Call with the publication lock held; never delete an active artifact."""
        recent = self.config.get("retain_publications", RETAIN_RECENT)
        protected = {entry["sha256"] for entry in self.history[-recent:]}
        if self.manifest:
            protected.add(self.manifest["sha256"])
        cutoff = time.time() - BLOB_GRACE_SECONDS
        for path in self.directory.glob("*.bin"):
            if not re.fullmatch(r"[0-9a-f]{64}\.bin", path.name) or path.stem in protected:
                continue
            try:
                if path.stat().st_mtime < cutoff:
                    path.unlink()
            except OSError:
                continue

    def advertised_address(self, force=False):
        with self.address_lock:
            if force or not self.address_checked or time.monotonic() - self.address_checked >= 30:
                mode = "automatic" if self.config.get("advertised_url", "auto") == "auto" else "override"
                try:
                    url, mode = resolve_advertised_url(self.config)
                    self.address_status = {"url": url, "mode": mode, "error": None}
                except ValueError as exc:
                    self.address_status = {"url": None, "mode": mode, "error": str(exc)}
                self.address_checked = time.monotonic()
            return dict(self.address_status)

    def save_settings(self, settings, start_refresh=False):
        clean = validate_settings(settings)
        if not self.lock.acquire(blocking=False):
            raise BlockingIOError("Wait for the current refresh to finish")
        try:
            atomic_write(self.settings_directory / "settings.json", json.dumps(clean, ensure_ascii=False).encode("utf-8"))
            self.settings = clean
            if start_refresh:
                threading.Thread(target=self.refresh, kwargs={"lock_held": True}, daemon=True).start()
                return
        except BaseException:
            self.lock.release()
            raise
        self.lock.release()

    def restore_nodes(self):
        try:
            saved = json.loads((self.settings_directory / "devices.json").read_text(encoding="utf-8"))
            if not isinstance(saved, list) or len(saved) > 64:
                return
            for entry in saved:
                try:
                    if not isinstance(entry, dict) or set(entry) != {"report", "peer", "last_seen"}:
                        continue
                    seen = datetime.fromisoformat(entry["last_seen"])
                    if seen.tzinfo is None:
                        continue
                    self.record_node(entry["report"], entry["peer"], persist=False)
                    node = self.nodes[entry["report"]["node"]]
                    node["last_seen"] = seen.isoformat()
                    # A saved report is a snapshot, not proof the device is online.
                    node["received"] = time.monotonic() - 901
                    self.saved_nodes[node["node"]] = entry
                except (ValueError, TypeError, KeyError, OverflowError):
                    continue
        except (OSError, ValueError, TypeError, RecursionError):
            pass

    def record_node(self, report, peer=None, persist=True):
        if not isinstance(report, dict) or not {"report_version", "node", "partitions", "dns_port", "firmware", "list_sha256", "update_state", "update_error", "component_version", "list_installed_at", "list_slot_capacity", "update_prerequisites"} <= set(report) or set(report) - {"report_version", "node", "partitions", "refresh_port", "refresh_token", "can_update", "can_test_detail", "list_sha256", "update_state", "update_error", "update_progress", "dns_port", "firmware", "list_storage", "component_version", "list_installed_at", "list_slot_capacity", "update_prerequisites", "dns_capacity_error", "psram_largest_free_block", "list_update_mode", "list_psram", "list_flash_space", "psram_space"}:
            raise ValueError("invalid node report")
        psram_space = report.get("psram_space")
        if psram_space is not None:
            fields = {"capacity", "used", "free", "list", "largest_free"}
            if (not isinstance(psram_space, dict) or not fields <= set(psram_space) or set(psram_space) - fields - {"copies"} or
                    any(type(psram_space[k]) is not int or not 0 <= psram_space[k] <= 0xffffffff for k in fields) or
                    ("copies" in psram_space and (type(psram_space["copies"]) is not int or not 0 <= psram_space["copies"] <= 4)) or
                    psram_space["used"] + psram_space["free"] != psram_space["capacity"] or
                    psram_space["list"] > psram_space["capacity"] or psram_space["largest_free"] > psram_space["free"]):
                raise ValueError("invalid PSRAM space")
            psram_space = dict(psram_space)
        list_psram = report.get("list_psram")
        if list_psram is not None:
            if (not isinstance(list_psram, dict) or set(list_psram) != {"size", "capacity"} or
                    any(type(list_psram[k]) is not int or not 0 <= list_psram[k] <= 0xffffffff for k in ("size", "capacity")) or
                    list_psram["size"] > list_psram["capacity"]):
                raise ValueError("invalid list PSRAM usage")
            list_psram = dict(list_psram)
        update_mode = report.get("list_update_mode")
        if update_mode is not None and (type(update_mode) is not int or not 0 <= update_mode <= 6):
            raise ValueError("invalid list update mode")
        psram = report.get("psram_largest_free_block")
        if psram is not None and (type(psram) is not int or not 0 <= psram <= 0xffffffff):
            raise ValueError("invalid PSRAM capacity")
        if type(report["report_version"]) is not int or report["report_version"] != 1:
            raise ValueError("unsupported node report version")
        capacity_error = report.get("dns_capacity_error")
        if capacity_error is not None and (not isinstance(capacity_error, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", capacity_error)):
            raise ValueError("invalid DNS capacity error")
        prerequisites = report["update_prerequisites"]
        if (not isinstance(prerequisites, list) or len(prerequisites) > 8 or
                any(not isinstance(reason, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", reason) for reason in prerequisites) or
                len(set(prerequisites)) != len(prerequisites)):
            raise ValueError("invalid update prerequisites")
        component_version = report["component_version"]
        if not isinstance(component_version, str) or not re.fullmatch(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})", component_version):
            raise ValueError("invalid component version")
        installed = report["list_installed_at"]
        if type(installed) is not int or not 0 <= installed <= 253402300799:
            raise ValueError("invalid list installation time")
        dns_port = report.get("dns_port")
        if type(dns_port) is not int or not 1 <= dns_port <= 65535:
            raise ValueError("invalid DNS port")
        node, partitions = report["node"], report["partitions"]
        update_state = report["update_state"]
        if update_state not in ("idle", "updating", "error"):
            raise ValueError("invalid update state")
        update_error = report.get("update_error")
        if update_error is not None and (not isinstance(update_error, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,47}", update_error) or update_state != "error"):
            raise ValueError("invalid update error")
        progress = report.get("update_progress")
        if progress is not None:
            if (update_state != "updating" or not isinstance(progress, dict) or
                    not {"stage"} <= set(progress) or set(progress) - {"stage", "percent"} or
                    progress["stage"] not in ("checking", "downloading", "copying", "verifying", "installing") or
                    ("percent" in progress and (progress["stage"] not in ("downloading", "copying") or
                     type(progress["percent"]) is not int or not 0 <= progress["percent"] <= 100))):
                raise ValueError("invalid update progress")
            progress = dict(progress)
        digest = report["list_sha256"]
        if digest is not None and (not isinstance(digest, str) or (digest != "absent" and not re.fullmatch(r"[0-9a-f]{64}", digest))):
            raise ValueError("invalid list digest")
        if digest == "absent" and report.get("list_storage") is not None:
            raise ValueError("absent list cannot have storage")
        refresh_port, refresh_token = report.get("refresh_port"), report.get("refresh_token")
        if ("can_test_detail" in report) != (refresh_port is not None) or ("can_test_detail" in report and type(report["can_test_detail"]) is not bool):
            raise ValueError("invalid diagnostic capability")
        if ("can_update" in report) != (refresh_port is not None) or ("can_update" in report and type(report["can_update"]) is not bool):
            raise ValueError("invalid update capability")
        if (refresh_port is None) != (refresh_token is None):
            raise ValueError("incomplete refresh endpoint")
        if refresh_port is not None and (type(refresh_port) is not int or not 1024 <= refresh_port <= 65535 or
                                         not isinstance(refresh_token, str) or not re.fullmatch(r"[0-9a-f]{32}", refresh_token)):
            raise ValueError("invalid refresh endpoint")
        try:
            address = ipaddress.ip_address(peer) if peer else None
            if address is not None and (address.version != 4 or address.is_multicast or address.is_unspecified):
                address = None
        except ValueError:
            address = None
        if not isinstance(node, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", node):
            raise ValueError("invalid node name")
        if not isinstance(partitions, list) or len(partitions) > 32:
            raise ValueError("invalid partitions")
        clean, names = [], set()
        for part in partitions:
            required = {"name", "type", "subtype", "offset", "size", "encrypted"}
            if (not isinstance(part, dict) or not required <= set(part) or
                    set(part) != required or type(part["encrypted"]) is not bool):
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
        slot_capacity = report["list_slot_capacity"]
        list_partitions = [p for p in clean if p["type"] == 1 and p["name"].startswith("dnshole")]
        flash_space = report.get("list_flash_space")
        if flash_space is not None:
            fields = {"capacity", "reserved", "reclaimable", "copies"}
            if (not isinstance(flash_space, dict) or set(flash_space) != fields or
                    any(type(flash_space[k]) is not int or not 0 <= flash_space[k] <= 0xffffffff for k in fields) or
                    len(list_partitions) != 1 or flash_space["capacity"] != slot_capacity or
                    flash_space["reserved"] + flash_space["reclaimable"] != flash_space["capacity"] or
                    flash_space["copies"] > 2 or not flash_space["capacity"]):
                raise ValueError("invalid flash space")
            flash_space = dict(flash_space)
        if (type(slot_capacity) is not int or not 0 <= slot_capacity <= 0xffffffff or
            (slot_capacity and (len(list_partitions) != 1 or slot_capacity > list_partitions[0]["size"]))):
            raise ValueError("invalid list slot capacity")
        firmware = report.get("firmware")
        if firmware is not None:
            if (not isinstance(firmware, dict) or set(firmware) != {"offset", "size"} or
                any(type(firmware[k]) is not int for k in ("offset", "size")) or
                not any(p["type"] == 0 and p["offset"] == firmware["offset"] and
                        0 < firmware["size"] <= p["size"] for p in clean)):
                raise ValueError("invalid firmware image")
            firmware = dict(firmware)
        list_storage = report.get("list_storage")
        if list_storage is not None:
            if (not isinstance(list_storage, dict) or set(list_storage) != {"offset", "size"} or
                any(type(list_storage[k]) is not int for k in ("offset", "size")) or
                not any(p["type"] == 1 and p["name"].startswith("dnshole") and
                        p["offset"] == list_storage["offset"] and 0 < list_storage["size"] <= p["size"]
                        for p in clean)):
                raise ValueError("invalid list storage")
            list_storage = dict(list_storage)
        with self.nodes_lock:
            if node not in self.nodes and len(self.nodes) >= 64:
                raise ValueError("node report limit reached")
            self.nodes[node] = {"node": node, "partitions": clean,
                                "last_seen": datetime.now(timezone.utc).isoformat(),
                                "received": time.monotonic(),
                                "dns_endpoint": (str(address), dns_port) if address else None,
                                "refresh_endpoint": (str(address), refresh_port, refresh_token) if address and refresh_port else None,
                                "can_test_detail": report.get("can_test_detail", False),
                                "update_supported": bool(report.get("can_update", False)) and not prerequisites,
                                "list_sha256": digest, "update_state": update_state, "update_error": update_error, "update_progress": progress, "firmware": firmware,
                                "list_storage": list_storage, "component_version": component_version,
                                "list_installed_at": installed or None, "list_slot_capacity": slot_capacity,
                                "update_prerequisites": list(prerequisites), "dns_capacity_error": capacity_error,
                                "psram_largest_free_block": psram, "list_update_mode": update_mode, "list_psram": list_psram,
                                "list_flash_space": flash_space, "psram_space": psram_space}
            if persist:
                self.saved_nodes[node] = {"report": report, "peer": str(address) if address else None,
                                          "last_seen": self.nodes[node]["last_seen"]}
                atomic_write(self.settings_directory / "devices.json",
                             json.dumps(list(self.saved_nodes.values())).encode("utf-8"), private=True)

    def remove_node(self, node):
        with self.nodes_lock:
            if node not in self.nodes:
                return False
            remaining = [entry for name, entry in self.saved_nodes.items() if name != node]
            atomic_write(self.settings_directory / "devices.json",
                         json.dumps(remaining).encode("utf-8"), private=True)
            self.saved_nodes.pop(node, None)
            self.nodes.pop(node, None)
            return True

    def node_status(self):
        now = time.monotonic()
        now_utc = datetime.now(timezone.utc)
        manifest = self.manifest
        size = manifest["size"] if manifest else None
        published = manifest.get("sha256") if manifest else None
        with self.nodes_lock:
            nodes = [dict(node) for node in self.nodes.values()]
        for node in nodes:
            node["stale"] = now - node.pop("received") > 900
            # Restored reports are deliberately marked stale, but their original
            # timestamp still determines whether the device may be offline.
            try:
                last_seen = datetime.fromisoformat(node["last_seen"])
                node["likely_offline"] = (last_seen.tzinfo is not None and
                                          (now_utc - last_seen).total_seconds() > 7200)
            except (KeyError, TypeError, ValueError):
                node["likely_offline"] = False
            dns_endpoint = node.pop("dns_endpoint")
            node["last_ip"] = dns_endpoint[0] if dns_endpoint else None
            node["can_test"] = bool(dns_endpoint) and not node["stale"] and node["dns_capacity_error"] in (None, "none")
            node["can_test_detail"] = node["can_test_detail"] and bool(node["refresh_endpoint"]) and not node["stale"] and node["dns_capacity_error"] in (None, "none")
            if node["stale"]:
                node["update_state"] = None
                node["update_error"] = None
                node["update_progress"] = None
            digest = node.get("list_sha256")
            node["list_status"] = ("unknown" if node["stale"] else "absent" if digest == "absent"
                                   else "unknown" if not digest or not published
                                   else "current" if digest == published else "obsolete")
            node["list_version"] = digest[:24] if digest and digest != "absent" else None
            version = node["component_version"]
            node["component_upgrade_available"] = (tuple(map(int, version.split("."))) < tuple(map(int, LATEST_COMPONENT_VERSION.split(".")))) if version else None
            node["latest_component_version"] = LATEST_COMPONENT_VERSION
            node["can_refresh"] = bool(node.pop("refresh_endpoint"))
            update_supported = node.pop("update_supported")
            node["can_update"] = node["can_refresh"] and update_supported
            slots = [p["size"] for p in node["partitions"] if p["name"].startswith("dnshole") and p["type"] == 1]
            reported_capacity = node["list_slot_capacity"]
            node["capacity"] = (reported_capacity or None) if len(slots) == 1 else None
            node["fits"] = (size <= min(node["capacity"], blocklist_format.MAX_BLOB_SIZE) if size is not None and node["capacity"] is not None
                            and not node["stale"] else None)
        return sorted(nodes, key=lambda node: node["node"])

    def test_domain(self, node_name, domain, query_type="A", detailed=False):
        if not isinstance(query_type, str) or query_type not in ("A", "AAAA"):
            raise ValueError("Query type must be A or AAAA")
        if not isinstance(domain, str) or len(domain) > 254 or domain.startswith("*."):
            raise ValueError("Enter a valid domain name")
        name = normalize(domain)
        if not name:
            raise ValueError("Enter a valid ASCII domain name")
        with self.nodes_lock:
            node = self.nodes.get(node_name)
            endpoint = node.get("dns_endpoint") if node and time.monotonic() - node["received"] <= 900 else None
            node_digest = node.get("list_sha256") if endpoint else None
            if node_digest == "absent":
                node_digest = None
            diagnostic_endpoint = node.get("refresh_endpoint") if endpoint and node.get("can_test_detail") else None
        if not endpoint:
            raise ValueError("Device is unavailable or its report is stale")
        ident = secrets.randbits(16)
        question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0" + struct.pack("!HH", {"A": 1, "AAAA": 28}[query_type], 1)
        packet = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + question
        result = {"domain": name}
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(15)
                sock.connect(endpoint)
                sock.send(packet)
                reply = sock.recv(65535)
            if len(reply) < 12 + len(question):
                raise ValueError("Invalid DNS response")
            rid, flags, qd, answers, _, _ = struct.unpack("!HHHHHH", reply[:12])
            if rid != ident or not flags & 0x8000 or flags & 0x7800 or qd != 1 or reply[12:12 + len(question)].lower() != question.lower():
                raise ValueError("DNS response did not match the query")
            result.update({"rcode": flags & 15, "answers": answers, "truncated": bool(flags & 0x0200)})
        except (OSError, ValueError) as exc:
            if not detailed:
                raise
            result["dns_error"] = str(exc) if isinstance(exc, ValueError) else "Device did not respond to the DNS query."
        if detailed:
            if not diagnostic_endpoint:
                result["diagnostic"] = {"error": "Detailed test is unavailable on this device."}
            else:
                try:
                    address, port, token = diagnostic_endpoint
                    nonce = secrets.token_hex(8)
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                        sock.settimeout(3)
                        sock.connect((address, port))
                        sock.send(f"DNSHOLE_TEST_V1 {token} {nonce} {name}".encode("ascii"))
                        response = sock.recv(256).decode("ascii")
                    parts = response.split(" ")
                    if (len(parts) != 4 or parts[0] != "DNSHOLE_TEST_V1" or parts[1] != nonce or
                            parts[2] not in ("blocked", "forwarded", "disabled", "no_list", "error") or
                            not re.fullmatch(r"-|[0-9a-f]{64}", parts[3])):
                        raise ValueError("Invalid diagnostic response")
                    node_digest = None if parts[3] == "-" else parts[3]
                    result["diagnostic"] = {"decision": parts[2], "list_sha256": node_digest}
                except (OSError, UnicodeError, ValueError):
                    result["diagnostic"] = {"error": "Device did not respond to the detailed test."}
            result["list_explanation"] = self.explain_published_domain(name, node_digest)
        return result

    def explain_published_domain(self, name, node_digest):
        """Inspect the published artifact; a node report is only a snapshot."""
        manifest = self.manifest
        if not manifest:
            return {"status": "unavailable"}
        digest = manifest["sha256"]
        try:
            blob = (self.directory / (digest + ".bin")).read_bytes()
            if len(blob) != manifest["size"] or hashlib.sha256(blob).hexdigest() != digest:
                raise ValueError("artifact digest mismatch")
            labels = name.split(".")
            suffixes = {".".join(labels[i:]) for i in range(len(labels) - 1)}
            matches, allow_matches = blocklist_format.matching_domains(blob, suffixes, normalize)
        except (OSError, ValueError):
            return {"status": "unavailable"}
        match = max(matches, key=len) if matches else None
        allowed_match = max(allow_matches, key=len) if allow_matches else None
        result = {"status": "allowed" if allowed_match else "matched" if match else "not_matched", "matched_domain": match, "allowed_domain": allowed_match,
                  "publication": digest, "device_list": "current" if node_digest == digest else "different" if node_digest else "unknown"}
        # Sequence, not digest: identical artifacts can have different source provenance.
        sequence = manifest.get("sequence")
        path = self.directory / (f"provenance-{sequence}.sqlite" if isinstance(sequence, int) else "provenance-unavailable")
        if path.is_file():
            try:
                with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
                    result["sources"] = [row[0] for row in db.execute("SELECT s.name FROM membership m JOIN source s ON s.id=m.source WHERE m.domain=? ORDER BY s.id", (match or name,))]
                    result["allowlisted"] = bool(allowed_match)
                    if match and match != name:
                        result["domain_sources"] = [row[0] for row in db.execute("SELECT s.name FROM membership m JOIN source s ON s.id=m.source WHERE m.domain=? ORDER BY s.id", (name,))]
            except sqlite3.Error:
                pass
        return result

    def request_node_reports(self, update=False, node_name=None):
        with self.nodes_lock:
            nodes = [node for name, node in self.nodes.items() if node_name is None or name == node_name]
            endpoints = [node.get("refresh_endpoint") if not update or node.get("update_supported") else None for node in nodes]
            total = len(endpoints)
        endpoints = [endpoint for endpoint in endpoints if endpoint]
        sent = failed = 0
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(1)
                for address, port, token in endpoints:
                    try:
                        sock.sendto((("DNSHOLE_UPDATE_V1 " if update else "DNSHOLE_REPORT_V1 ") + token).encode("ascii"), (address, port))
                        sent += 1
                    except OSError:
                        failed += 1
        except OSError:
            failed += len(endpoints) - sent - failed
        return {"requested": sent, "failed": failed, "unsupported": total - len(endpoints)}

    def restore(self):
        try:
            m = json.loads((self.directory / "manifest.json").read_text())
            digest = m["sha256"]
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("invalid digest")
            if (m["version"] != digest[:24] or not isinstance(m["url"], str) or
                not m["url"].endswith("/blobs/" + digest + ".bin") or
                type(m["count"]) is not int or type(m["size"]) is not int or
                not (0 <= m["count"] <= MAX_COUNT) or not 0 < m["size"] <= blocklist_format.MAX_BLOB_SIZE):
                raise ValueError("invalid manifest")
            if (self.directory / (digest + ".bin")).stat().st_size != m["size"]:
                raise ValueError("invalid artifact size")
            data = (self.directory / (digest + ".bin")).read_bytes()
            if m["size"] != len(data) or hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("invalid artifact")
            if type(m["format"]) is not int or (m["format"], data[:4]) not in ((3, b"DHP3"), (4, b"DH40"), (5, b"DH64")):
                raise ValueError("unsupported format")
            if type(m["sequence"]) is not int or not 1 <= m["sequence"] <= 9007199254740991:
                raise ValueError("invalid publication sequence")
            if not isinstance(m["signature"], str) or not re.fullmatch(r"(?:[0-9a-f]{2}){8,72}", m["signature"]):
                raise ValueError("invalid manifest signature")
            self.signing_key.public_key().verify(bytes.fromhex(m["signature"]), manifest_payload(m), ec.ECDSA(hashes.SHA256()))
            if blocklist_format.artifact_count(data, normalize) != m["count"]:
                raise ValueError("invalid domain count")
            self.manifest = m
            try:
                saved = json.loads((self.directory / "dashboard.json").read_text(encoding="utf-8"))
                if saved.get("sha256") == digest and isinstance(saved.get("last_success"), str):
                    self.last_success = saved["last_success"]
                    self.published_settings_digest = saved.get("settings_digest")
                    if isinstance(saved.get("sources"), list):
                        self.source_results = saved["sources"]
            except (OSError, ValueError, TypeError, AttributeError):
                pass
        except (OSError, ValueError, KeyError, TypeError, struct.error, InvalidSignature):
            self.error = "No validated artifact available"

    def refresh(self, lock_held=False):
        if not lock_held and not self.lock.acquire(blocking=False):
            return False
        self.last_refresh_succeeded = None
        provenance = None
        provenance_path = None
        try:
            settings = self.settings
            sources = configured_sources(settings)
            results = [{"name": source["name"], "state": "pending"} for source in sources]
            self.source_results = list(results)
            if len(sources) > 100 or (sources and not any(s.get("required") for s in sources)):
                raise ValueError("configure at least one required source")
            address = self.advertised_address(force=True)
            if address["error"]:
                raise ValueError(address["error"])
            domains, warnings, statuses = set(), [], []
            allowed = {normalize(x) for x in settings.get("allowlist", [])}
            fd, temporary = tempfile.mkstemp(prefix="provenance-", suffix=".tmp", dir=self.directory)
            os.close(fd)
            provenance_path = Path(temporary)
            provenance = sqlite3.connect(provenance_path)
            provenance.executescript("CREATE TABLE source (id INTEGER PRIMARY KEY, name TEXT NOT NULL); CREATE TABLE membership (domain TEXT NOT NULL, source INTEGER NOT NULL, PRIMARY KEY(domain, source)) WITHOUT ROWID; CREATE TABLE allowlist (domain TEXT PRIMARY KEY) WITHOUT ROWID;")
            provenance.executemany("INSERT INTO allowlist VALUES (?)", ((entry,) for entry in allowed if entry))
            total = 0
            for source_id, source in enumerate(sources):
                results[source_id] = {"name": source["name"], "state": "processing"}
                self.source_results = list(results)
                try:
                    fetched = fetch(source["url"], self.config.get("allow_private_sources", False))
                except Exception as exc:
                    message = str(exc) or type(exc).__name__
                    results[source_id] = {"name": source["name"], "state": "error" if source.get("required") else "omitted", "detail": message}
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
                    provenance.execute("INSERT INTO source VALUES (?, ?)", (source_id, source["name"]))
                    batch = []
                    def record(domain):
                        batch.append((domain, source_id))
                        if len(batch) >= 2048:
                            provenance.executemany("INSERT OR IGNORE INTO membership VALUES (?, ?)", batch)
                            batch.clear()
                    add_lines(domains, fetched, set(), record)
                    provenance.executemany("INSERT OR IGNORE INTO membership VALUES (?, ?)", batch)
                except ValueError as exc:
                    raise ValueError(f"{source['name']}: {exc}") from exc
                statuses.append(f"{source['name']}: {len(domains) - before} new domains")
                results[source_id] = {"name": source["name"], "state": "ok", "count": len(domains) - before}
                self.source_results = list(results)
            if sources and len(domains) < MIN_COUNT:
                raise ValueError(f"only {len(domains)} domains; minimum is {MIN_COUNT}")
            custom_domains = set(settings.get("blocklist", []))
            if custom_domains:
                source_id = len(sources)
                provenance.execute("INSERT INTO source VALUES (?, ?)", (source_id, "Custom domains"))
                provenance.executemany("INSERT INTO membership VALUES (?, ?)", ((domain, source_id) for domain in custom_domains))
                domains.update(custom_domains)
                if len(domains) > blocklist_format.MAX_COUNT:
                    raise ValueError("list exceeds domain count limit")
            blob = finish_blob(domains, allowed, minimum=0, package_type=settings.get("package_type", "names"))
            if blocklist_format.artifact_count(blob, normalize) != len(domains):
                raise ValueError("artifact self-test failed")
            digest = hashlib.sha256(blob).hexdigest()
            url = address["url"] + "/blobs/" + digest + ".bin"
            m = {"format": {"names": 3, "fnv40": 4, "fnv64": 5}[settings.get("package_type", "names")], "version": digest[:24], "url": url, "size": len(blob), "count": len(domains), "sha256": digest}
            try:
                sequence = int((self.directory / "sequence.txt").read_text()) + 1
            except FileNotFoundError:
                if self.manifest:
                    raise ValueError("Publication sequence is missing; restore it from backup")
                sequence = 1
            if self.manifest and sequence <= self.manifest["sequence"]:
                raise ValueError("Publication sequence moved backwards; restore a current backup")
            if not 1 <= sequence <= 9007199254740991:
                raise ValueError("Invalid publication sequence")
            provenance.commit()
            provenance.close()
            provenance = None
            os.replace(provenance_path, self.directory / f"provenance-{sequence}.sqlite")
            provenance_path = None
            atomic_write(self.directory / "sequence.txt", str(sequence).encode())
            m["sequence"] = sequence
            m["signature"] = self.signing_key.sign(manifest_payload(m), ec.ECDSA(hashes.SHA256())).hex()
            atomic_write(self.directory / (digest + ".bin"), blob)
            # Start the grace period when the previous manifest stops being served.
            if self.manifest and self.manifest["sha256"] != digest:
                os.utime(self.directory / (self.manifest["sha256"] + ".bin"), None)
            atomic_write(self.directory / "manifest.json", json.dumps(m).encode())
            self.manifest = m
            self.error = "; ".join(warnings)
            self.source_status = statuses
            self.source_results = results
            self.last_success = datetime.now(timezone.utc).isoformat()
            self.published_settings_digest = settings_digest(settings)
            try:
                atomic_write(self.directory / "dashboard.json", json.dumps({"sha256": digest, "last_success": self.last_success, "sources": results, "settings_digest": self.published_settings_digest}).encode())
                self.history = (self.history + [{"sha256": digest, "time": self.last_success, "size": len(blob), "count": len(domains), "sources": results}])[-HISTORY_LIMIT:]
                atomic_write(self.directory / "history.json", json.dumps(self.history).encode())
            except OSError:
                self.error = "; ".join(filter(None, [self.error, "Could not save dashboard history"]))
            self.cleanup_blobs()
            for old in self.directory.glob("provenance-*.sqlite"):
                if old.name != f"provenance-{sequence}.sqlite":
                    try:
                        old.unlink()
                    except OSError:
                        pass
            # Requests are best-effort; a successful publication remains valid
            # even when a node is offline or does not support on-demand updates.
            self.request_node_reports(update=True)
            self.last_refresh_succeeded = True
            return True
        except Exception as exc:
            self.error = str(exc)
            self.source_results = [
                {"name": result["name"], "state": "error", "detail": str(exc) or type(exc).__name__}
                if result["state"] == "processing" else result
                for result in self.source_results
            ]
            self.last_refresh_succeeded = False
            return False
        finally:
            if provenance is not None:
                provenance.close()
            if provenance_path is not None:
                try:
                    provenance_path.unlink(missing_ok=True)
                except OSError:
                    pass
            self.lock.release()


def handler(generator, admin=False):
    class Handler(BaseHTTPRequestHandler):
        def handle(self):
            try:
                super().handle()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.close_connection = True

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
            if admin and self.path.split("?")[0].endswith("/settings"):
                return self.send(200, json.dumps({"settings": generator.settings, "catalog": CATALOGS["hagezi"], "easylist_catalog": CATALOGS["easylist"]}).encode(), "application/json")
            if admin and self.path.split("?")[0].endswith("/status"):
                status = {"manifest": generator.manifest, "public_key": generator.public_key, "error": generator.error, "refreshing": generator.lock.locked(), "last_refresh_succeeded": generator.last_refresh_succeeded, "last_success": generator.last_success, "sources": generator.source_results, "history": generator.history, "nodes": generator.node_status(), "settings_published": (generator.published_settings_digest == settings_digest(generator.settings)) if generator.published_settings_digest else None, "advertised_address": generator.advertised_address()}
                return self.send(200, json.dumps(status).encode(), "application/json")
            if admin:
                return self.send(200, Path(__file__).with_name("dashboard.html").read_bytes(), "text/html; charset=utf-8")
            if self.path == "/manifest.json" and generator.manifest:
                return self.send(200, json.dumps({**generator.manifest, "served_at": int(time.time())}).encode(), "application/json")
            match = re.fullmatch(r"/blobs/([0-9a-f]{64})\.bin", self.path)
            if match:
                try:
                    return self.send(200, (generator.directory / (match.group(1) + ".bin")).read_bytes(), "application/octet-stream")
                except OSError:
                    pass
            return self.send(503 if self.path == "/manifest.json" else 404, b"Unavailable", "text/plain")

        def do_POST(self):
            if admin and self.path.split("?")[0].endswith("/settings"):
                try:
                    raw_length = self.headers.get("Content-Length", "")
                    if self.headers.get("Transfer-Encoding") is not None or not raw_length.isascii() or not raw_length.isdecimal() or not 1 <= int(raw_length) <= 262144:
                        raise ValueError("Invalid request length")
                    self.connection.settimeout(3)
                    body = self.rfile.read(int(raw_length))
                    if len(body) != int(raw_length):
                        raise ValueError("Incomplete request")
                    generator.save_settings(json.loads(body), start_refresh=True)
                except BlockingIOError as exc:
                    return self.send(409, json.dumps({"error": str(exc)}).encode(), "application/json")
                except (ValueError, UnicodeError, RecursionError) as exc:
                    return self.send(400, json.dumps({"error": str(exc)}).encode(), "application/json")
                except OSError:
                    return self.send(500, b'{"error":"Could not save settings"}', "application/json")
                return self.send(200, b'{"saved":true}', "application/json")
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
                    generator.record_node(json.loads(body), self.client_address[0])
                except (ValueError, UnicodeError, OSError, RecursionError):
                    return self.send(400, b"Invalid report", "text/plain")
                return self.send(204, b"", "text/plain")
            if admin and self.path.split("?")[0].endswith("/test-domain"):
                try:
                    raw_length = self.headers.get("Content-Length", "")
                    if (self.headers.get("Transfer-Encoding") is not None or not raw_length.isascii() or
                            not raw_length.isdecimal() or not 1 <= int(raw_length) <= 1024):
                        raise ValueError("Invalid request")
                    self.connection.settimeout(3)
                    body = self.rfile.read(int(raw_length))
                    if len(body) != int(raw_length):
                        raise ValueError("Incomplete request")
                    request = json.loads(body)
                    if (not isinstance(request, dict) or not {"node", "domain"} <= set(request) or set(request) - {"node", "domain", "type", "detailed"} or
                            type(request.get("detailed", False)) is not bool or
                            not isinstance(request["node"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", request["node"])):
                        raise ValueError("Invalid request")
                    result = generator.test_domain(request["node"], request["domain"], request.get("type", "A"), request.get("detailed", False))
                    return self.send(200, json.dumps(result).encode(), "application/json")
                except (ValueError, UnicodeError, RecursionError) as exc:
                    return self.send(400, json.dumps({"error": str(exc)}).encode(), "application/json")
                except OSError:
                    return self.send(502, b'{"error":"Device did not respond to the DNS query"}', "application/json")
            if admin and self.path.split("?")[0].endswith("/remove-device"):
                try:
                    raw_length = self.headers.get("Content-Length", "")
                    if (self.headers.get("Transfer-Encoding") is not None or not raw_length.isascii() or
                            not raw_length.isdecimal() or not 1 <= int(raw_length) <= 128):
                        raise ValueError("invalid request length")
                    self.connection.settimeout(3)
                    body = self.rfile.read(int(raw_length))
                    if len(body) != int(raw_length):
                        raise ValueError("incomplete request")
                    request = json.loads(body)
                    if (not isinstance(request, dict) or set(request) != {"node"} or
                            not isinstance(request["node"], str) or
                            not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", request["node"])):
                        raise ValueError("invalid node")
                    removed = generator.remove_node(request["node"])
                except (ValueError, UnicodeError, RecursionError):
                    return self.send(400, b'{"error":"Invalid request"}', "application/json")
                except OSError:
                    return self.send(500, b'{"error":"Could not remove device"}', "application/json")
                return self.send(200 if removed else 404, json.dumps({"removed": removed}).encode(), "application/json")
            if admin and self.path.split("?")[0].endswith("/update-device"):
                try:
                    raw_length = self.headers.get("Content-Length", "")
                    if (self.headers.get("Transfer-Encoding") is not None or not raw_length.isascii() or
                            not raw_length.isdecimal() or not 1 <= int(raw_length) <= 128):
                        raise ValueError("invalid request length")
                    self.connection.settimeout(3)
                    body = self.rfile.read(int(raw_length))
                    if len(body) != int(raw_length):
                        raise ValueError("incomplete request")
                    request = json.loads(body)
                    if (not isinstance(request, dict) or set(request) != {"node"} or
                            not isinstance(request["node"], str) or
                            not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", request["node"])):
                        raise ValueError("invalid node")
                except (ValueError, UnicodeError, OSError, RecursionError):
                    return self.send(400, b"Invalid request", "text/plain")
                result = generator.request_node_reports(update=True, node_name=request["node"])
                return self.send(200 if result["requested"] else 409, json.dumps(result).encode(), "application/json")
            if admin and self.path.split("?")[0].endswith("/update-devices"):
                result = generator.request_node_reports(update=True)
                return self.send(200, json.dumps(result).encode(), "application/json")
            if admin and self.path.split("?")[0].endswith("/refresh-devices"):
                result = generator.request_node_reports()
                return self.send(200, json.dumps(result).encode(), "application/json")
            if admin and self.path.split("?")[0].endswith("/refresh"):
                threading.Thread(target=generator.refresh, daemon=True).start()
                self.send_response(303)
                self.send_header("Location", "./")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send(404, b"Not found", "text/plain")
    return Handler


def create_lan_servers(generator, host="0.0.0.0", ports=(8080, 8081)):
    servers = []
    try:
        for port in ports:
            servers.append(ThreadingHTTPServer((host, port), handler(generator)))
    except OSError:
        for server in servers:
            server.server_close()
        raise
    return servers


def main():
    with open(os.environ.get("OPTIONS_PATH", "/data/options.json"), encoding="utf-8") as f:
        config = json.load(f)
    config = {key: config[key] for key in ("advertised_url", "allow_private_sources", "refresh_hours", "retain_publications") if key in config}
    generator = Generator(config, os.environ.get("DATA_PATH", "/data/artifacts"), os.environ.get("SETTINGS_PATH", "/app_config"))
    def scheduler():
        failures = 0
        while True:
            ok = generator.refresh()
            if generator.lock.acquire(blocking=False):
                try:
                    generator.cleanup_blobs()
                finally:
                    generator.lock.release()
            failures = 0 if ok else failures + 1
            interval = max(1, int(config.get("refresh_hours", 24))) * 3600
            time.sleep(random.uniform(interval * 0.9, interval * 1.1) if ok else retry_delay(failures, cap=min(interval, 3600)))
    threading.Thread(target=scheduler, daemon=True).start()
    for server in create_lan_servers(generator):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8099), handler(generator, True)).serve_forever()


if __name__ == "__main__":
    main()
