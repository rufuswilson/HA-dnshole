import hashlib
from datetime import datetime, timedelta, timezone
import json
import shutil
from pathlib import Path
import struct
import sys
import tempfile
import threading
import time
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import service
from catalog import CATALOGS, HAGEZI


NODE_STATUS = {"report_version": 2, "dns_capacity_error": "none", "psram_largest_free_block": 0, "list_update_mode": 0, "list_psram": {"size": 0, "capacity": 0}, "list_flash_space": None, "psram_space": {"capacity": 0, "used": 0, "free": 0, "list": 0, "largest_free": 0, "copies": 0}, "list_sha256": None, "update_state": "idle", "update_error": None,
               "component_version": "0.2.0", "list_installed_at": 0, "list_slot_capacity": 0,
               "update_prerequisites": []}


class ContractTests(unittest.TestCase):
    def test_fnv_packages_publish_restore_and_validate(self):
        fmt = service.blocklist_format
        self.assertEqual(fmt.fnv1a("example.com", 64), 0x576846634e2714c6)
        for kind, version in (("fnv40", 4), ("fnv64", 5)):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                g = service.Generator({"advertised_url": "http://example.com:8080"}, tmp)
                g.save_settings({"hagezi": {}, "easylist": {}, "sources": [], "blocklist": ["example.com"],
                                 "allowlist": ["safe.example.com"], "package_type": kind})
                self.assertTrue(g.refresh(), g.error)
                self.assertEqual(g.manifest["format"], version)
                self.assertEqual(g.explain_published_domain("child.example.com", None)["status"], "matched")
                self.assertEqual(g.explain_published_domain("safe.example.com", None)["status"], "allowed")
                self.assertEqual(service.Generator({"advertised_url": "http://example.com:8080"}, tmp).manifest, g.manifest)
                blob = (Path(tmp) / (g.manifest["sha256"] + ".bin")).read_bytes()
                with self.assertRaises(ValueError):
                    fmt.hash_sections(blob[:-1])

    def test_easylist_settings_expand_and_survive_restart(self):
        settings = {"hagezi": {}, "easylist": {"ads": True, "privacy": True}, "sources": [], "allowlist": [], "blocklist": [], "package_type": "names"}
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            g.save_settings(settings)
            self.assertEqual(service.Generator({}, tmp).settings, service.validate_settings(settings))
            sources = service.configured_sources(settings)
            self.assertEqual([source["url"] for source in sources], list(CATALOGS["easylist"]["lists"].values()))
            with self.assertRaises(ValueError):
                service.validate_settings({**settings, "easylist": {"ads": "true"}})
            with self.assertRaises(ValueError):
                service.validate_settings({**settings, "easylist": {"unknown": True}})

    def test_custom_blocklist_publication_and_restart(self):
        settings = {"hagezi": {}, "easylist": {}, "package_type": "names", "sources": [], "allowlist": ["safe.ads.example.com"],
                    "blocklist": ["ADS.Example.COM.", "child.ads.example.com", "other.example.org"]}
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({"advertised_url": "http://example.com:8080"}, tmp)
            g.save_settings(settings)
            self.assertEqual(g.settings["blocklist"][0], "ads.example.com")
            with patch.object(g, "request_node_reports") as request:
                self.assertTrue(g.refresh(), g.error)
                request.assert_called_once_with(update=True)
            self.assertEqual(g.manifest["count"], 2)
            result = g.explain_published_domain("child.ads.example.com", None)
            self.assertEqual(result["status"], "matched")
            self.assertEqual(result["sources"], ["Custom domains"])
            self.assertEqual(g.explain_published_domain("safe.ads.example.com", None)["status"], "allowed")
            restored = service.Generator({"advertised_url": "http://example.com:8080"}, tmp)
            self.assertEqual(restored.settings, g.settings)
            self.assertEqual(restored.manifest["sha256"], g.manifest["sha256"])
            for invalid in (["bad domain"], "example.com", ["example.com"] * 10001):
                with self.assertRaises(ValueError):
                    g.save_settings({**settings, "blocklist": invalid})

    def test_custom_domains_do_not_bypass_source_minimum(self):
        config = {"advertised_url": "http://example.com:8080", "sources": [
            {"url": "https://one.example/list", "required": True}],
            "blocklist": ["manual.example.com"]}
        with tempfile.TemporaryDirectory() as tmp, patch.object(service, "MIN_COUNT", 2):
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            with patch.object(service, "fetch", return_value=["one.example.com"]):
                self.assertFalse(g.refresh())
                self.assertIn("minimum is 2", g.error)

    def test_parent_domain_reduction_across_sources_and_allowlist(self):
        config = {"advertised_url": "http://example.com:8080", "sources": [
            {"url": "https://one.example/list", "required": True},
            {"url": "https://two.example/list", "required": True}],
            "allowlist": ["allowed.example.org"]}
        source_lines = [
            ["Deep.Child.Example.com.", "notexample.com", "child.allowed.example.org"],
            ["example.com", "child.example.com", "allowed.example.org"],
        ]
        with tempfile.TemporaryDirectory() as tmp, patch.object(service, "MIN_COUNT", 1):
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            with patch.object(service, "fetch", side_effect=source_lines):
                self.assertTrue(g.refresh(), g.error)
            blob = (Path(tmp) / (g.manifest["sha256"] + ".bin")).read_bytes()
            names = set(service.blocklist_format.decode(blob, service.normalize))
            self.assertEqual(names, {"example.com", "notexample.com", "allowed.example.org"})
            self.assertEqual(g.manifest["count"], len(names))
            self.assertEqual(g.history[-1]["count"], len(names))
            result = g.explain_published_domain("deep.child.example.com", g.manifest["sha256"])
            self.assertEqual(result["matched_domain"], "example.com")
            self.assertEqual(result["domain_sources"], ["custom source 1"])
            self.assertEqual(result["sources"], ["custom source 2"])

            # The minimum applies to accepted input, before redundant names are removed.
            with patch.object(service, "MIN_COUNT", 2):
                reduced = service.build_blob(["example.com", "sub.example.com"], [])
            self.assertEqual(list(service.blocklist_format.decode(reduced, service.normalize)), ["example.com"])

    def test_allowlisted_subdomain_preserves_block_rules_and_requests_update(self):
        config = {"advertised_url": "http://example.com:8080", "sources": [
            {"url": "https://one.example/list", "required": True}],
            "allowlist": ["Allowed.Sub.Example.COM."]}
        lines = ["example.com", "sub.example.com", "allowed.sub.example.com",
                 "child.allowed.sub.example.com", "sibling.sub.example.com", "notexample.com"]
        with tempfile.TemporaryDirectory() as tmp, patch.object(service, "MIN_COUNT", 1):
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            with patch.object(service, "fetch", return_value=lines), patch.object(g, "request_node_reports") as request:
                self.assertTrue(g.refresh(), g.error)
                request.assert_called_once_with(update=True)
            blob = (Path(tmp) / (g.manifest["sha256"] + ".bin")).read_bytes()
            blocked, allowed = service.blocklist_format.decode_sections(blob, service.normalize)
            self.assertEqual(set(blocked), {"example.com", "notexample.com"})
            self.assertEqual(allowed, ["allowed.sub.example.com"])
            self.assertEqual(g.explain_published_domain("child.allowed.sub.example.com", None)["status"], "allowed")
            self.assertEqual(g.explain_published_domain("sibling.sub.example.com", None)["status"], "matched")
            with patch.object(service, "fetch", side_effect=OSError("offline")), patch.object(g, "request_node_reports") as request:
                self.assertFalse(g.refresh())
                request.assert_not_called()

    def test_signed_publications_increment_and_detect_tampering(self):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({"advertised_url": "http://192.168.1.2:8080"}, tmp)
            self.assertTrue(g.refresh(), g.error)
            manifest = g.manifest.copy()
            g.signing_key.public_key().verify(bytes.fromhex(manifest["signature"]), service.manifest_payload(manifest), ec.ECDSA(hashes.SHA256()))
            with self.assertRaises(InvalidSignature):
                g.signing_key.public_key().verify(bytes.fromhex(manifest["signature"]), service.manifest_payload({**manifest, "size": 17}), ec.ECDSA(hashes.SHA256()))
            restored = service.Generator({"advertised_url": "http://192.168.1.2:8080"}, tmp)
            self.assertEqual(restored.public_key, g.public_key)
            self.assertTrue(restored.refresh(), restored.error)
            self.assertGreater(restored.manifest["sequence"], manifest["sequence"])
            (Path(tmp) / "sequence.txt").unlink()
            self.assertFalse(restored.refresh())
            (Path(tmp) / "signing-key.pem").unlink()
            with self.assertRaisesRegex(RuntimeError, "signing key is missing"):
                service.Generator({"advertised_url": "http://192.168.1.2:8080"}, tmp)

    def test_restore_rejects_unsigned_or_invalid_manifests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = {"advertised_url": "http://192.168.1.2:8080"}
            g = service.Generator(config, tmp)
            self.assertTrue(g.refresh(), g.error)
            manifest = g.manifest
            for changes in ({"signature": None}, {"signature": "AA" * 32}, {"sequence": None}):
                (root / "manifest.json").write_text(json.dumps({**manifest, **changes}))
                self.assertIsNone(service.Generator(config, tmp).manifest)
            for field in ("signature", "sequence"):
                (root / "manifest.json").write_text(json.dumps({k: v for k, v in manifest.items() if k != field}))
                self.assertIsNone(service.Generator(config, tmp).manifest)
            (root / "signing-key.pem").unlink()
            with self.assertRaisesRegex(RuntimeError, "signing key is missing"):
                service.Generator(config, tmp)

    def test_retention_preserves_current_recent_and_grace_period(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({"advertised_url": "http://192.168.1.2:8080", "retain_publications": 1}, tmp)
            self.assertTrue(g.refresh(), g.error)
            old = Path(tmp) / ("a" * 64 + ".bin")
            recent = Path(tmp) / ("b" * 64 + ".bin")
            fresh = Path(tmp) / ("c" * 64 + ".bin")
            for path in (old, recent, fresh):
                path.write_bytes(b"x")
            past = time.time() - service.BLOB_GRACE_SECONDS - 60
            os.utime(old, (past, past)); os.utime(recent, (past, past))
            g.history = [{"sha256": recent.stem}]
            g.cleanup_blobs()
            self.assertFalse(old.exists())
            self.assertTrue(recent.exists())
            self.assertTrue(fresh.exists())
            self.assertTrue((Path(tmp) / (g.manifest["sha256"] + ".bin")).exists())

    def test_detect_address_and_port_and_override(self):
        network = {"interfaces": [{"primary": True, "enabled": True, "connected": True, "ipv4": {"address": ["192.168.5.9/24"]}},
                                  {"primary": False, "enabled": True, "connected": True, "ipv4": {"address": ["10.0.0.1/24"]}}]}
        app = {"network": {"8080/tcp": 9123}}
        with patch.object(service, "supervisor_data", side_effect=lambda path: network if path == "/network/info" else app) as call:
            self.assertEqual(service.resolve_advertised_url({}), ("http://192.168.5.9:9123", "automatic"))
            self.assertEqual(call.call_count, 2)
            app["network"]["8080/tcp"] = None
            with self.assertRaisesRegex(ValueError, "port mapping"):
                service.resolve_advertised_url({})
            app["network"]["8080/tcp"] = 8080
            network["interfaces"][0]["ipv4"]["address"].append("192.168.5.10/24")
            with self.assertRaisesRegex(ValueError, "one usable IPv4"):
                service.resolve_advertised_url({})
        with patch.object(service, "supervisor_data", side_effect=AssertionError("override must not query Supervisor")):
            self.assertEqual(service.resolve_advertised_url({"advertised_url": "http://dns.example:9999/"}), ("http://dns.example:9999", "override"))
            for bad in ("https://example.com", "http://example.com:99999", "http://user@example.com", "http://example.com/path"):
                with self.assertRaises(ValueError):
                    service.resolve_advertised_url({"advertised_url": bad})

    def test_automatic_address_changes_and_detection_failure_preserves_publication(self):
        config = {"advertised_url": "auto", "sources": [{"url": "https://example.com", "required": True}]}
        lines = [f"d{i}.example.com" for i in range(10000)]
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            with patch.object(service, "fetch", return_value=lines), patch.object(service, "resolve_advertised_url") as resolve:
                resolve.return_value = ("http://192.168.1.2:8080", "automatic")
                self.assertTrue(g.refresh(), g.error)
                resolve.return_value = ("http://192.168.1.3:9999", "automatic")
                self.assertTrue(g.refresh(), g.error)
                self.assertTrue(g.manifest["url"].startswith("http://192.168.1.3:9999/blobs/"))
                previous = g.manifest
                resolve.side_effect = ValueError("detection failed")
                self.assertFalse(g.refresh())
                self.assertEqual(g.error, "detection failed")
                self.assertEqual(g.advertised_address()["error"], "detection failed")
                self.assertEqual(g.manifest, previous)
                self.assertEqual(json.loads((Path(tmp) / "manifest.json").read_text()), previous)

    def test_supervisor_authentication_and_invalid_responses(self):
        response = Mock(status=200)
        response.read.return_value = json.dumps({"result": "ok", "data": {"network": {"8080/tcp": 9999}}}).encode()
        conn = Mock()
        conn.getresponse.return_value = response
        with patch.dict(service.os.environ, {"SUPERVISOR_TOKEN": "test-token"}), patch.object(service.http.client, "HTTPConnection", return_value=conn):
            self.assertEqual(service.supervisor_data("/addons/self/info")["network"]["8080/tcp"], 9999)
            conn.request.assert_called_once_with("GET", "/addons/self/info", headers={"Authorization": "Bearer test-token"})
            response.status = 403
            with self.assertRaisesRegex(ValueError, "Supervisor"):
                service.supervisor_data("/network/info")

    def test_empty_selection_publishes_and_restores_empty_list(self):
        config = {"advertised_url": "http://example.com:8080", "sources": [{"url": "https://example.com/list", "required": True}]}
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            with patch.object(service, "fetch", return_value=[f"d{i}.example.com" for i in range(10000)]):
                self.assertTrue(g.refresh(), g.error)
            g.save_settings({"hagezi": {}, "easylist": {}, "sources": [], "allowlist": [], "blocklist": [], "package_type": "names"})
            with patch.object(service, "fetch", side_effect=AssertionError("empty selection must not download")):
                self.assertTrue(g.refresh(), g.error)
            manifest = g.manifest
            self.assertEqual((manifest["count"], manifest["size"]), (0, 44))
            blob = (Path(tmp) / (manifest["sha256"] + ".bin")).read_bytes()
            self.assertEqual(service.blocklist_format.decode_sections(blob, service.normalize), ([], []))
            self.assertEqual(list(service.blocklist_format.decode(blob, service.normalize)), [])
            restored = service.Generator(config, tmp)
            self.assertEqual(restored.manifest, manifest)
            self.assertEqual(restored.settings, g.settings)
            for invalid in (blob[:-1], blob + b"x", blob[:12] + b"\x01\x00\x00\x00"):
                with self.assertRaises(ValueError):
                    list(service.blocklist_format.decode(invalid, service.normalize))
            g.save_settings({"hagezi": {"fake": True}, "easylist": {}, "sources": [], "allowlist": [], "blocklist": [], "package_type": "names"})
            with patch.object(service, "fetch", return_value=[]):
                self.assertFalse(g.refresh())
            self.assertEqual(g.manifest, manifest)

    def test_client_disconnect_during_response(self):
        handler_class = service.handler(None)
        for stage in ("headers", "body"):
            for error in (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                with self.subTest(stage=stage, error=error):
                    request = handler_class.__new__(handler_class)
                    request.send_response = Mock()
                    request.send_header = Mock()
                    request.end_headers = Mock(side_effect=error if stage == "headers" else None)
                    request.wfile = Mock()
                    if stage == "body":
                        request.wfile.write.side_effect = error
                    with patch.object(service.BaseHTTPRequestHandler, "handle", lambda self: self.send(503, b"Unavailable", "text/plain")):
                        request.handle()
                    self.assertTrue(request.close_connection)

        request = handler_class.__new__(handler_class)
        with patch.object(service.BaseHTTPRequestHandler, "handle", side_effect=OSError("unexpected")):
            with self.assertRaisesRegex(OSError, "unexpected"):
                request.handle()

    def test_settings_persistence_validation_and_failed_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({"advertised_url": "http://example.com"}, tmp)
            settings = {"hagezi": {"multi_list": "Pro"}, "easylist": {}, "sources": [], "allowlist": ["Example.COM."], "blocklist": [], "package_type": "names"}
            g.save_settings(settings)
            self.assertEqual(g.settings["allowlist"], ["example.com"])
            restored = service.Generator({"advertised_url": "http://example.com"}, tmp)
            self.assertEqual(restored.settings, g.settings)
            with self.assertRaises(ValueError):
                g.save_settings({"hagezi": {"fake": "false"}, "easylist": {}, "sources": [], "allowlist": [], "blocklist": [], "package_type": "names"})
            with self.assertRaises(ValueError):
                g.save_settings({"hagezi": {}, "easylist": {}, "sources": [{"url": "http://user:pass@example.com", "required": True}], "allowlist": [], "blocklist": [], "package_type": "names"})
            g.lock.acquire()
            try:
                with self.assertRaises(BlockingIOError):
                    g.save_settings(settings)
            finally:
                g.lock.release()
            g.manifest = {"version": "previous"}
            with patch.object(service, "fetch", side_effect=OSError("unavailable")):
                self.assertFalse(g.refresh())
            self.assertEqual(g.manifest, {"version": "previous"})
            self.assertEqual(service.Generator({}, tmp).settings, g.settings)

    def test_settings_admin_only_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            admin = service.ThreadingHTTPServer(("127.0.0.1", 0), service.handler(g, True))
            public = service.ThreadingHTTPServer(("127.0.0.1", 0), service.handler(g))
            threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (admin, public)]
            for thread in threads:
                thread.start()
            try:
                admin_url = f"http://127.0.0.1:{admin.server_port}/ingress/settings"
                with urlopen(admin_url) as response:
                    self.assertIn("multi_list", json.load(response)["catalog"]["groups"])
                with self.assertRaises(HTTPError) as error:
                    urlopen(f"http://127.0.0.1:{public.server_port}/settings")
                self.assertEqual(error.exception.code, 404)
                invalid = Request(admin_url, data=json.dumps({"hagezi": {"fake": "invalid"}, "easylist": {}, "sources": [], "allowlist": [], "blocklist": [], "package_type": "names"}).encode(), method="POST")
                with self.assertRaises(HTTPError) as error:
                    urlopen(invalid)
                self.assertEqual(error.exception.code, 400)
                self.assertFalse((Path(tmp) / "settings.json").exists())
                valid = Request(admin_url, data=json.dumps({"hagezi": {"fake": True}, "easylist": {}, "sources": [], "allowlist": [], "blocklist": [], "package_type": "names"}).encode(), method="POST")
                with patch.object(service, "fetch", side_effect=OSError("unavailable")):
                    with urlopen(valid) as response:
                        self.assertTrue(json.load(response)["saved"])
                    with g.lock:
                        pass
                self.assertTrue((Path(tmp) / "settings.json").exists())
            finally:
                for server in (admin, public):
                    server.shutdown(); server.server_close()
                for thread in threads:
                    thread.join()

    def test_incomplete_settings_are_rejected_without_overwriting_saved_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            g = service.Generator({}, root)
            complete = dict(g.settings)
            g.save_settings(complete)
            saved_path = root / "settings.json"
            saved = saved_path.read_bytes()
            for field in complete:
                incomplete = {key: value for key, value in complete.items() if key != field}
                with self.subTest(missing=field):
                    with self.assertRaises(ValueError):
                        g.save_settings(incomplete)
                    self.assertEqual(saved_path.read_bytes(), saved)
                    self.assertEqual(g.settings, complete)
                    saved_path.write_text(json.dumps(incomplete), encoding="utf-8")
                    with self.assertRaisesRegex(RuntimeError, "Unable to load saved list settings"):
                        service.Generator({}, root)
                    self.assertEqual(json.loads(saved_path.read_text(encoding="utf-8")), incomplete)
                    saved_path.write_bytes(saved)

            server = service.ThreadingHTTPServer(("127.0.0.1", 0), service.handler(g, True))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                incomplete = {key: value for key, value in complete.items() if key != "package_type"}
                request = Request(f"http://127.0.0.1:{server.server_port}/settings",
                                  data=json.dumps(incomplete).encode(), method="POST")
                with self.assertRaises(HTTPError) as error:
                    urlopen(request)
                self.assertEqual(error.exception.code, 400)
                self.assertEqual(saved_path.read_bytes(), saved)
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_list_settings_are_not_loaded_from_app_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({"hagezi": {"fake": True}, "blocklist": ["ads.example.com"]}, tmp)
            self.assertEqual(g.settings, {"hagezi": {}, "easylist": {}, "sources": [],
                                          "allowlist": [], "blocklist": [], "package_type": "names"})

    def test_retained_settings_are_available_after_reinstall(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            config = Path(tmp) / "app_config"
            settings = {"hagezi": {"multi_list": "Pro", "fake": True}, "easylist": {}, "blocklist": [], "package_type": "names",
                        "sources": [{"url": "https://example.com/list", "required": True}],
                        "allowlist": ["example.com"]}
            service.Generator({}, data, config).save_settings(settings)
            # Supervisor removes private app data but retains the public config folder.
            shutil.rmtree(data)
            restored = service.Generator({}, data, config)
            admin = service.ThreadingHTTPServer(("127.0.0.1", 0), service.handler(restored, True))
            thread = threading.Thread(target=admin.serve_forever, daemon=True)
            thread.start()
            try:
                with urlopen(f"http://127.0.0.1:{admin.server_port}/ingress/settings") as response:
                    self.assertEqual(json.load(response)["settings"], service.validate_settings(settings))
                self.assertEqual(len(service.configured_sources(restored.settings)), 3)
            finally:
                admin.shutdown()
                admin.server_close()
                thread.join()

    def test_settings_are_loaded_only_from_config_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, config = Path(tmp) / "data", Path(tmp) / "app_config"
            service.Generator({}, data).save_settings({"hagezi": {"popup_ads": True}, "easylist": {}, "sources": [], "allowlist": [], "blocklist": [], "package_type": "names"})
            self.assertEqual(service.Generator({}, data, config).settings["hagezi"], {})

    def test_domain_query_and_admin_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp, service.socket.socket(service.socket.AF_INET, service.socket.SOCK_DGRAM) as dns:
            dns.bind(("127.0.0.1", 0))
            dns.settimeout(3)
            g = service.Generator({}, tmp)
            g.record_node({**NODE_STATUS, "node": "device", "firmware": None, "dns_port": dns.getsockname()[1], "partitions": []}, "127.0.0.1")
            with self.assertRaises(ValueError):
                g.record_node({"node": "no-port", "partitions": []}, "127.0.0.1")
            self.assertNotIn("dns_endpoint", g.node_status()[0])
            server = service.ThreadingHTTPServer(("127.0.0.1", 0), service.handler(g, True))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            def answer():
                for expected_type in (1, 28):
                    packet, peer = dns.recvfrom(1024)
                    self.assertEqual(struct.unpack("!HH", packet[-4:]), (expected_type, 1))
                    dns.sendto(packet[:2] + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + packet[12:], peer)
            responder = threading.Thread(target=answer, daemon=True)
            responder.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/ingress/test-domain"
                request = lambda data: Request(url, data=json.dumps(data).encode(), method="POST")
                with urlopen(request({"node": "device", "domain": "Example.COM."})) as response:
                    self.assertEqual(json.load(response), {"domain": "example.com", "rcode": 3, "answers": 0, "truncated": False})
                with urlopen(request({"node": "device", "domain": "example.com", "type": "AAAA"})) as response:
                    self.assertEqual(json.load(response)["rcode"], 3)
                for data in ({"node": "device", "domain": "*.example.com"}, {"node": "missing", "domain": "example.com"},
                             {"node": "device", "domain": "example.com", "type": "MX"},
                             {"node": "device", "domain": "example.com", "type": None}):
                    with self.assertRaises(HTTPError) as error:
                        urlopen(request(data))
                    self.assertEqual(error.exception.code, 400)
                g.nodes["device"]["received"] -= 901
                self.assertFalse(next(n for n in g.node_status() if n["node"] == "device")["can_test"])
                with self.assertRaises(ValueError):
                    g.test_domain("device", "example.com")
                with self.assertRaises(ValueError):
                    g.record_node({**NODE_STATUS, "node": "bad", "firmware": None, "dns_port": 0, "partitions": []}, "127.0.0.1")
            finally:
                responder.join(); server.shutdown(); server.server_close(); thread.join()

    def test_detailed_domain_query(self):
        with tempfile.TemporaryDirectory() as tmp, service.socket.socket(service.socket.AF_INET, service.socket.SOCK_DGRAM) as dns, service.socket.socket(service.socket.AF_INET, service.socket.SOCK_DGRAM) as diag:
            dns.bind(("127.0.0.1", 0)); diag.bind(("127.0.0.1", 0))
            dns.settimeout(3); diag.settimeout(3)
            g = service.Generator({}, tmp)
            g.record_node({**NODE_STATUS, "node": "device", "firmware": None, "dns_port": dns.getsockname()[1], "partitions": [], "refresh_port": diag.getsockname()[1], "refresh_token": "a" * 32, "can_update": False, "can_test_detail": True}, "127.0.0.1")
            def respond():
                for invalid in (False, True):
                    packet, peer = dns.recvfrom(1024)
                    dns.sendto(packet[:2] + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + packet[12:], peer)
                    request, peer = diag.recvfrom(1024)
                    prefix, token, nonce, domain = request.decode().split(" ")
                    self.assertEqual((prefix, token, domain), ("DNSHOLE_TEST_V1", "a" * 32, "ads.example.com"))
                    diag.sendto(f"DNSHOLE_TEST_V1 {'0' * 16 if invalid else nonce} blocked {'b' * 64}".encode(), peer)
            thread = threading.Thread(target=respond, daemon=True); thread.start()
            try:
                result = g.test_domain("device", "ads.example.com", detailed=True)
                self.assertEqual(result["diagnostic"], {"decision": "blocked", "list_sha256": "b" * 64})
                self.assertEqual(g.test_domain("device", "ads.example.com", detailed=True)["diagnostic"], {"error": "Device did not respond to the detailed test."})
            finally:
                thread.join()

    def test_published_domain_explanation(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            blob = service.blocklist_format.encode_with_allowlist({"example.com", "sub.example.com", "other.net"}, set())
            digest = service.hashlib.sha256(blob).hexdigest()
            (g.directory / (digest + ".bin")).write_bytes(blob)
            g.manifest = {"sha256": digest, "size": len(blob)}
            result = g.explain_published_domain("deep.sub.example.com", digest)
            self.assertEqual(result["matched_domain"], "sub.example.com")
            self.assertEqual(result["device_list"], "current")
            self.assertEqual(g.explain_published_domain("example.com", "f" * 64)["device_list"], "different")
            self.assertEqual(g.explain_published_domain("unrelated.com", None)["status"], "not_matched")
            (g.directory / (digest + ".bin")).write_bytes(b"corrupt")
            self.assertEqual(g.explain_published_domain("example.com", digest)["status"], "unavailable")

    def test_provenance_tracks_overlaps_allowlist_and_publication(self):
        config = {"advertised_url": "http://example.com:8080", "sources": [
            {"url": "https://one.example/list", "required": True},
            {"url": "https://two.example/list", "required": True}],
            "allowlist": ["child.example.com"]}
        lines = [f"d{i}.example.net" for i in range(10000)] + ["example.com", "child.example.com"]
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            with patch.object(service, "fetch", return_value=lines):
                self.assertTrue(g.refresh(), g.error)
            digest = g.manifest["sha256"]
            result = g.explain_published_domain("child.example.com", digest)
            self.assertEqual(result["matched_domain"], "example.com")
            self.assertEqual(result["status"], "allowed")
            self.assertEqual(result["sources"], ["custom source 1", "custom source 2"])
            self.assertTrue(result["allowlisted"])
            restored = service.Generator(config, tmp)
            self.assertEqual(restored.explain_published_domain("child.example.com", digest)["sources"], result["sources"])
            previous = g.manifest.copy()
            with patch.object(service, "fetch", side_effect=OSError("offline")):
                self.assertFalse(g.refresh())
            self.assertEqual(g.manifest, previous)
            self.assertEqual(g.explain_published_domain("child.example.com", digest)["sources"], result["sources"])

    def test_partition_reports_and_feasibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            g.manifest = {"size": 100}
            def report(name, size):
                return {**NODE_STATUS, "node": name, "firmware": None, "dns_port": 53, "partitions": [{"name": "dnshole", "type": 1,
                        "subtype": 64, "offset": 65536, "size": size, "encrypted": False}]}
            split = {**report("split", 8192), "list_slot_capacity": 4096}
            g.record_node(split)
            with self.assertRaises(ValueError):
                g.record_node({key: value for key, value in split.items() if key != "list_slot_capacity"})
            self.assertEqual(g.node_status()[0]["capacity"], 4096)
            self.assertTrue(g.node_status()[0]["fits"])
            g.manifest = {"size": 4097}
            self.assertFalse(g.node_status()[0]["fits"])
            g.record_node({**split, "list_slot_capacity": 8192})
            self.assertTrue(g.node_status()[0]["fits"])
            for invalid in (-1, True, 8193):
                with self.subTest(capacity=invalid), self.assertRaises(ValueError):
                    g.record_node({**split, "list_slot_capacity": invalid})
            g.record_node({**split, "list_slot_capacity": 0})
            self.assertIsNone(g.node_status()[0]["fits"])
            g.record_node({**split, "list_slot_capacity": 0,
                           "partitions": split["partitions"] + [{**split["partitions"][0], "name": "dnshole_b"}]})
            self.assertIsNone(g.node_status()[0]["fits"])
            g.nodes["split"]["received"] -= 901
            self.assertIsNone(g.node_status()[0]["fits"])
            for invalid in ({**NODE_STATUS, "node": "<unsafe>", "firmware": None, "dns_port": 53, "partitions": []},
                            {**NODE_STATUS, "node": "node", "firmware": None, "dns_port": 53, "partitions": [{"name": "x"}]},
                            {**NODE_STATUS, "node": "node", "firmware": None, "dns_port": 53, "partitions": report("node", 0)["partitions"]},
                            {**NODE_STATUS, "node": "node", "firmware": None, "dns_port": 53, "partitions": [report("node", 1)["partitions"][0]] * 33}):
                with self.assertRaises(ValueError):
                    g.record_node(invalid)

    def test_psram_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            report = {**NODE_STATUS, "node": "device", "dns_port": 53, "partitions": [], "firmware": None}
            g.record_node(report)
            self.assertEqual(g.node_status()[0]["psram_largest_free_block"], 0)
            for size in (0, 1024, 0xffffffff):
                g.record_node({**report, "psram_largest_free_block": size})
                self.assertEqual(g.node_status()[0]["psram_largest_free_block"], size)
            for invalid in (-1, True, 0x100000000, "1024"):
                with self.subTest(psram=invalid), self.assertRaises(ValueError):
                    g.record_node({**report, "psram_largest_free_block": invalid})
            for mode in range(7):
                g.record_node({**report, "list_update_mode": mode})
                self.assertEqual(g.node_status()[0]["list_update_mode"], mode)
            for invalid in (-1, 7, True, "1"):
                with self.subTest(mode=invalid), self.assertRaises(ValueError):
                    g.record_node({**report, "list_update_mode": invalid})
            for usage in ({"size": 0, "capacity": 0}, {"size": 71, "capacity": 100}):
                g.record_node({**report, "list_psram": usage})
                self.assertEqual(g.node_status()[0]["list_psram"], usage)
            for invalid in ({}, {"size": 1, "capacity": 0}, {"size": True, "capacity": 1},
                            {"size": -1, "capacity": 1}, {"size": 1, "capacity": 2, "extra": 0}):
                with self.subTest(usage=invalid), self.assertRaises(ValueError):
                    g.record_node({**report, "list_psram": invalid})

    def test_storage_space_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            part = {"name": "dnshole", "type": 1, "subtype": 64, "offset": 65536, "size": 8192, "encrypted": False}
            report = {**NODE_STATUS, "node": "device", "dns_port": 53, "firmware": None, "partitions": [part], "list_slot_capacity": 8192}
            flash = {"capacity": 8192, "reserved": 4096, "reclaimable": 4096, "copies": 1}
            psram = {"capacity": 1000, "used": 600, "free": 400, "list": 450, "largest_free": 350, "copies": 1}
            g.record_node({**report, "list_flash_space": flash, "psram_space": psram})
            self.assertEqual(g.node_status()[0]["list_flash_space"], flash)
            self.assertEqual(g.node_status()[0]["psram_space"], psram)
            g.record_node({**report, "psram_space": {**psram, "copies": 2}})
            self.assertEqual(g.node_status()[0]["psram_space"]["copies"], 2)
            for count in (-1, True, 5, "2"):
                with self.subTest(count=count), self.assertRaises(ValueError):
                    g.record_node({**report, "psram_space": {**psram, "copies": count}})
            for bad in ({**flash, "reserved": 8192}, {**flash, "copies": 3}, {**flash, "capacity": 4096}, {**flash, "copies": True}):
                with self.subTest(flash=bad), self.assertRaises(ValueError):
                    g.record_node({**report, "list_flash_space": bad})
            for bad in ({**psram, "free": 500}, {**psram, "largest_free": 401}, {**psram, "list": 1001}, {**psram, "used": True}):
                with self.subTest(psram=bad), self.assertRaises(ValueError):
                    g.record_node({**report, "psram_space": bad})
            g.record_node({**report, "list_flash_space": None})
            self.assertIsNone(g.node_status()[0]["list_flash_space"])

    def test_firmware_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            report = {**NODE_STATUS, "node": "device", "dns_port": 53, "partitions": [
                {"name": "ota_0", "type": 0, "subtype": 16, "offset": 65536, "size": 4096, "encrypted": False}],
                "firmware": {"offset": 65536, "size": 2048}}
            g.record_node(report)
            self.assertEqual(g.node_status()[0]["firmware"], {"offset": 65536, "size": 2048})
            for invalid in ({}, {"offset": 65536, "size": 0}, {"offset": 65536, "size": 4097},
                            {"offset": 1, "size": 100}, {"offset": 65536, "size": True}):
                with self.subTest(firmware=invalid), self.assertRaises(ValueError):
                    g.record_node({**report, "firmware": invalid})
            g.record_node({**report, "firmware": None})
            self.assertIsNone(g.node_status()[0]["firmware"])
            with self.assertRaises(ValueError):
                g.record_node({k: v for k, v in report.items() if k != "firmware"})

    def test_component_version_and_list_installation_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            report = {**NODE_STATUS, "node": "device", "firmware": None, "dns_port": 53, "partitions": [],
                      "component_version": "0.1.0", "list_installed_at": 1767225600}
            for version, expected in (("0.1.0", True), ("0.2.4", True), ("0.2.5", True), ("0.2.6", True), ("0.2.7", False), ("0.10.0", False)):
                with self.subTest(version=version):
                    g.record_node({**report, "component_version": version})
                    node = g.node_status()[0]
                    self.assertEqual(node["component_upgrade_available"], expected)
                    self.assertEqual(node["list_installed_at"], 1767225600)
            for invalid in (True, -1, 253402300800, "123"):
                with self.subTest(installed=invalid), self.assertRaises(ValueError):
                    g.record_node({**report, "list_installed_at": invalid})
            for invalid in (None, "1.0", "01.0.0", "1.0.0-beta", 1):
                with self.subTest(version=invalid), self.assertRaises(ValueError):
                    g.record_node({**report, "component_version": invalid})
            g.record_node({**report, "list_installed_at": 0})
            self.assertIsNone(g.node_status()[0]["list_installed_at"])

    def test_dashboard_component_version_matches_firmware(self):
        header = (Path(__file__).resolve().parents[2] / "components/dnshole/dnshole.h").read_text(encoding="utf-8")
        self.assertIn(f'COMPONENT_VERSION[] = "{service.LATEST_COMPONENT_VERSION}"', header)

    def test_list_storage_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            report = {**NODE_STATUS, "node": "device", "dns_port": 53, "firmware": None,
                      "partitions": [{"name": "dnshole_a", "type": 1, "subtype": 64, "offset": 4096, "size": 1024, "encrypted": False}]}
            g.record_node({**report, "list_storage": {"offset": 4096, "size": 669}})
            self.assertEqual(g.node_status()[0]["list_storage"], {"offset": 4096, "size": 669})
            for invalid in ({}, {"offset": 4096, "size": 0}, {"offset": 4096, "size": 1025},
                            {"offset": 1, "size": 10}, {"offset": 4096, "size": True}):
                with self.subTest(list_storage=invalid), self.assertRaises(ValueError):
                    g.record_node({**report, "list_storage": invalid})
            g.record_node(report)
            self.assertIsNone(g.node_status()[0]["list_storage"])

    def test_partition_prefix_capacity(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            g.manifest = {"size": 100}
            def part(name, size, kind=1):
                return {"name": name, "type": kind, "subtype": 64, "offset": 65536, "size": size, "encrypted": False}
            g.record_node({**NODE_STATUS, "node": "one", "firmware": None, "dns_port": 53, "list_slot_capacity": 110, "partitions": [part("dnshole_a", 220), part("dnshole_app", 1, 0)]})
            g.record_node({**NODE_STATUS, "node": "two", "firmware": None, "dns_port": 53, "partitions": [part("dnshole_a", 200), part("dnshole_b", 90)]})
            g.record_node({**NODE_STATUS, "node": "many", "firmware": None, "dns_port": 53, "partitions": [part("dnshole_a", 200), part("dnshole_b", 200), part("dnshole_c", 200)]})
            g.record_node({**NODE_STATUS, "node": "case", "firmware": None, "dns_port": 53, "partitions": [part("DNShole_a", 200)]})
            statuses = {n["node"]: n for n in g.node_status()}
            self.assertIsNone(statuses["case"]["capacity"])
            self.assertEqual(statuses["one"]["capacity"], 110)
            self.assertTrue(statuses["one"]["fits"])
            self.assertIsNone(statuses["two"]["capacity"])
            self.assertIsNone(statuses["two"]["fits"])
            self.assertIsNone(statuses["many"]["capacity"])
            self.assertIsNone(statuses["many"]["fits"])

    def test_both_lan_ports_serve_updates_and_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            g.manifest = {"size": 1, "sha256": "ab" * 32}
            servers = service.create_lan_servers(g, "127.0.0.1", (0, 0))
            threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
            for thread in threads:
                thread.start()
            try:
                for index, server in enumerate(servers):
                    base = f"http://127.0.0.1:{server.server_port}"
                    with urlopen(base + "/manifest.json") as response:
                        manifest = json.load(response)
                        served_at = manifest.pop("served_at")
                        self.assertLessEqual(abs(served_at - int(time.time())), 5)
                        self.assertEqual(manifest, g.manifest)
                        self.assertNotIn("served_at", g.manifest)
                    body = json.dumps({**NODE_STATUS, "node": f"node-{index}", "firmware": None, "dns_port": 53, "partitions": []}).encode()
                    with urlopen(Request(base + "/node-report", data=body, method="POST")) as response:
                        self.assertEqual(response.status, 204)
                self.assertEqual(len(g.node_status()), 2)
            finally:
                for server in servers:
                    server.shutdown()
                    server.server_close()
                for thread in threads:
                    thread.join()

    def test_partition_report_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            server = service.ThreadingHTTPServer(("127.0.0.1", 0), service.handler(g))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/node-report"
                body = json.dumps({**NODE_STATUS, "node": "esp-a", "firmware": None, "dns_port": 53, "list_slot_capacity": 32768, "partitions": [{"name": "dnshole", "type": 1,
                                   "subtype": 64, "offset": 65536, "size": 65536, "encrypted": False}]}).encode()
                with urlopen(Request(url, data=body, method="POST")) as response:
                    self.assertEqual(response.status, 204)
                self.assertEqual(g.node_status()[0]["capacity"], 32768)
                for bad in (b'{}', b'x' * 8193):
                    with self.assertRaises(HTTPError) as error:
                        urlopen(Request(url, data=bad, method="POST"))
                    self.assertEqual(error.exception.code, 400)
            finally:
                server.shutdown(); server.server_close(); thread.join()

    def test_device_list_version_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            current, old = "ab" * 32, "cd" * 32
            g.manifest = {"size": 100, "sha256": current}
            for name, digest in (("current", current), ("old", old), ("stale", current), ("none", None)):
                g.record_node({**NODE_STATUS, "node": name, "firmware": None, "dns_port": 53, "partitions": [], "list_sha256": digest})
            g.record_node({**NODE_STATUS, "node": "busy", "firmware": None, "dns_port": 53, "partitions": [], "list_sha256": current, "update_state": "updating"})
            g.nodes["stale"]["received"] -= 901
            nodes = {node["node"]: node for node in g.node_status()}
            self.assertEqual(nodes["current"]["list_status"], "current")
            self.assertEqual(nodes["current"]["list_version"], current[:24])
            self.assertEqual(nodes["old"]["list_status"], "obsolete")
            self.assertEqual(nodes["busy"]["update_state"], "updating")
            for name in ("none", "stale"):
                self.assertEqual(nodes[name]["list_status"], "unknown")
            for field in NODE_STATUS:
                report = {**NODE_STATUS, "node": "missing-field", "firmware": None, "dns_port": 53, "partitions": []}
                del report[field]
                with self.assertRaises(ValueError):
                    g.record_node(report)
            g.manifest = None
            self.assertEqual(next(n for n in g.node_status() if n["node"] == "current")["list_status"], "unknown")
            with self.assertRaises(ValueError):
                g.record_node({**NODE_STATUS, "node": "bad", "firmware": None, "dns_port": 53, "partitions": [], "update_state": "working"})
            for invalid in ("x" * 64, "A" * 64, "aa", 42):
                with self.assertRaises(ValueError):
                    g.record_node({**NODE_STATUS, "node": "bad", "firmware": None, "dns_port": 53, "partitions": [], "list_sha256": invalid})

    def test_report_update_prerequisites_and_slot_capacity(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            g.manifest = {"size": 100, "sha256": "a" * 64}
            report = {**NODE_STATUS, "node": "device", "firmware": None, "dns_port": 53,
                      "partitions": [{"name": "dnshole", "type": 1, "subtype": 0, "offset": 4096, "size": 8192, "encrypted": False}],
                      "list_slot_capacity": 4096, "refresh_port": 5354, "refresh_token": "a" * 32,
                      "can_update": False, "can_test_detail": True, "update_prerequisites": ["list_partition_encrypted", "update_task_unavailable"]}
            g.record_node(report, "127.0.0.1")
            node = g.node_status()[0]
            self.assertEqual(node["update_prerequisites"], ["list_partition_encrypted", "update_task_unavailable"])
            self.assertEqual(node["capacity"], 4096)
            self.assertTrue(node["fits"])
            self.assertFalse(node["can_update"])
            g.record_node({**report, "can_update": True}, "127.0.0.1")
            self.assertFalse(g.node_status()[0]["can_update"])
            self.assertEqual(g.request_node_reports(update=True), {"requested": 0, "failed": 0, "unsupported": 1})
            restored = service.Generator({}, tmp).node_status()[0]
            self.assertTrue(restored["stale"])
            self.assertEqual(restored["update_prerequisites"], node["update_prerequisites"])
            for invalid in ("missing", ["bad reason"], ["same", "same"], ["x"] * 9, [1], ["A"], True):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    g.record_node({**report, "update_prerequisites": invalid})
            with self.assertRaises(ValueError):
                g.record_node({key: value for key, value in report.items() if key != "update_prerequisites"})
            for field in ("dns_capacity_error", "psram_largest_free_block", "list_update_mode", "list_psram", "list_flash_space", "psram_space"):
                with self.subTest(missing=field), self.assertRaises(ValueError):
                    g.record_node({key: value for key, value in report.items() if key != field})
            for field in ("dns_capacity_error", "psram_largest_free_block", "list_update_mode", "list_psram", "psram_space"):
                with self.subTest(null=field), self.assertRaises(ValueError):
                    g.record_node({**report, field: None})
            for invalid in (None, True, 0, 1, "2"):
                with self.subTest(version=invalid), self.assertRaises(ValueError):
                    g.record_node({**report, "report_version": invalid})

    def test_dns_capacity_error_is_validated_and_persisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            report = {**NODE_STATUS, "node": "device", "firmware": None, "dns_port": 53, "partitions": []}
            for error in ("none", "dns_buffers", "tcp_queue", "tcp_workers", "tcp_task", "udp_sockets", "tcp_sockets", "future_error"):
                with self.subTest(error=error):
                    g.record_node({**report, "dns_capacity_error": error}, "127.0.0.1")
                    node = g.node_status()[0]
                    self.assertEqual(node["dns_capacity_error"], error)
                    self.assertEqual(node["can_test"], error == "none")
                    self.assertEqual(service.Generator({}, tmp).node_status()[0]["dns_capacity_error"], error)
            for error in (True, 2, "bad reason", "X"):
                with self.subTest(error=error), self.assertRaises(ValueError):
                    g.record_node({**report, "dns_capacity_error": error})
            g.record_node(report)
            self.assertEqual(g.node_status()[0]["dns_capacity_error"], "none")

    def test_on_demand_device_requests(self):
        with tempfile.TemporaryDirectory() as tmp, service.socket.socket(service.socket.AF_INET, service.socket.SOCK_DGRAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.settimeout(2)
            token = "ab" * 16
            report = {**NODE_STATUS, "node": "new", "firmware": None, "dns_port": 53, "partitions": [], "refresh_port": listener.getsockname()[1],
                      "refresh_token": token, "can_update": True, "can_test_detail": True}
            g = service.Generator({}, tmp)
            g.record_node(report, "127.0.0.1")
            g.record_node({**NODE_STATUS, "node": "no-listener", "firmware": None, "dns_port": 53, "partitions": []}, "127.0.0.1")
            self.assertEqual(g.request_node_reports(), {"requested": 1, "failed": 0, "unsupported": 1})
            self.assertEqual(listener.recv(100), ("DNSHOLE_REPORT_V1 " + token).encode())
            self.assertEqual(g.request_node_reports(update=True), {"requested": 1, "failed": 0, "unsupported": 1})
            self.assertEqual(listener.recv(100), ("DNSHOLE_UPDATE_V1 " + token).encode())
            g.record_node({**report, "node": "other", "refresh_port": 43210, "refresh_token": "cd" * 16}, "127.0.0.1")
            with patch.object(service.socket, "socket") as socket_factory:
                sock = socket_factory.return_value.__enter__.return_value
                self.assertEqual(g.request_node_reports(update=True, node_name="new"),
                                 {"requested": 1, "failed": 0, "unsupported": 0})
                sock.sendto.assert_called_once_with(("DNSHOLE_UPDATE_V1 " + token).encode(),
                                                    ("127.0.0.1", listener.getsockname()[1]))
            node = next(n for n in g.node_status() if n["node"] == "new")
            self.assertTrue(node["can_refresh"])
            self.assertTrue(node["can_update"])
            self.assertNotIn("refresh_endpoint", node)
            self.assertNotIn(token, json.dumps(node))
            g.record_node({**report, "can_test_detail": False}, "127.0.0.1")
            self.assertFalse(next(n for n in g.node_status() if n["node"] == "new")["can_test_detail"])
            for bad in ({**report, "refresh_token": "bad"}, {**report, "refresh_port": 53},
                        {**report, "can_update": "true"}, {**report, "can_test_detail": "true"},
                        {key: value for key, value in report.items() if key != "can_update"},
                        {key: value for key, value in report.items() if key != "can_test_detail"},
                        {**NODE_STATUS, "node": "bad", "firmware": None, "dns_port": 53, "partitions": [], "can_test_detail": True}):
                with self.assertRaises(ValueError):
                    g.record_node(bad, "127.0.0.1")

    def test_offline_uses_report_timestamp_and_survives_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            report = {**NODE_STATUS, "node": "device", "firmware": None, "dns_port": 53, "partitions": []}
            g.record_node(report, "127.0.0.1")
            fixed = datetime.now(timezone.utc)

            class FrozenDateTime(datetime):
                @classmethod
                def now(cls, tz=None):
                    return fixed

            g.nodes["device"]["received"] -= 901
            with patch.object(service, "datetime", FrozenDateTime):
                g.nodes["device"]["last_seen"] = (fixed - timedelta(hours=2)).isoformat()
                self.assertTrue(g.node_status()[0]["stale"])
                self.assertFalse(g.node_status()[0]["likely_offline"])
                old = (fixed - timedelta(hours=2, seconds=1)).isoformat()
                g.nodes["device"]["last_seen"] = old
                self.assertTrue(g.node_status()[0]["likely_offline"])
                saved_path = Path(tmp) / "devices.json"
                saved = json.loads(saved_path.read_text())
                saved[0]["last_seen"] = old
                saved_path.write_text(json.dumps(saved))
                restored = service.Generator({}, tmp).node_status()[0]
                self.assertTrue(restored["stale"])
                self.assertTrue(restored["likely_offline"])

    def test_remembered_devices_survive_restart_and_refresh(self):
        with tempfile.TemporaryDirectory() as tmp, service.socket.socket(service.socket.AF_INET, service.socket.SOCK_DGRAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.settimeout(2)
            token = "ab" * 16
            report = {**NODE_STATUS, "node": "device", "firmware": None, "dns_port": 53, "partitions": [],
                      "refresh_port": listener.getsockname()[1], "refresh_token": token, "can_update": True, "can_test_detail": True}
            g = service.Generator({}, tmp)
            g.record_node(report, "127.0.0.1")
            last_seen = g.node_status()[0]["last_seen"]
            restored = service.Generator({}, tmp)
            node = restored.node_status()[0]
            self.assertEqual((node["node"], node["last_ip"], node["last_seen"]), ("device", "127.0.0.1", last_seen))
            self.assertTrue(node["stale"])
            self.assertFalse(node["likely_offline"])
            self.assertFalse(node["can_test"])
            self.assertNotIn(token, json.dumps(node))
            self.assertEqual(restored.request_node_reports()["requested"], 1)
            self.assertEqual(listener.recv(100), ("DNSHOLE_REPORT_V1 " + token).encode())
            restored.record_node(report, "127.0.0.2")
            self.assertEqual(service.Generator({}, tmp).node_status()[0]["last_ip"], "127.0.0.2")

    def test_device_requests_through_admin_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp, service.socket.socket(service.socket.AF_INET, service.socket.SOCK_DGRAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.settimeout(2)
            g = service.Generator({}, tmp)
            server = service.ThreadingHTTPServer(("127.0.0.1", 0), service.handler(g))
            admin = service.ThreadingHTTPServer(("127.0.0.1", 0), service.handler(g, True))
            threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (server, admin)]
            for thread in threads:
                thread.start()
            try:
                token = "01" * 16
                report = {**NODE_STATUS, "node": "node", "firmware": None, "dns_port": 53, "partitions": [], "refresh_port": listener.getsockname()[1],
                          "refresh_token": token, "can_update": True, "can_test_detail": True}
                report_url = f"http://127.0.0.1:{server.server_port}/node-report"
                with urlopen(Request(report_url, data=json.dumps(report).encode(), method="POST")) as response:
                    self.assertEqual(response.status, 204)
                base = f"http://127.0.0.1:{admin.server_port}/ingress/token/"
                with urlopen(Request(base + "update-devices", data=b"", method="POST")) as response:
                    self.assertEqual(json.load(response)["requested"], 1)
                self.assertEqual(listener.recv(100), ("DNSHOLE_UPDATE_V1 " + token).encode())
                with urlopen(Request(base + "update-device", data=json.dumps({"node": "node"}).encode(), method="POST")) as response:
                    self.assertEqual(json.load(response)["requested"], 1)
                self.assertEqual(listener.recv(100), ("DNSHOLE_UPDATE_V1 " + token).encode())
                with self.assertRaises(HTTPError) as missing:
                    urlopen(Request(base + "update-device", data=b'{"node":"missing"}', method="POST"))
                self.assertEqual(missing.exception.code, 409)
                with self.assertRaises(HTTPError) as invalid:
                    urlopen(Request(base + "update-device", data=b'{"node":"../bad"}', method="POST"))
                self.assertEqual(invalid.exception.code, 400)
                with urlopen(base + "status") as response:
                    self.assertNotIn(token, response.read().decode())
                with self.assertRaises(HTTPError) as public_remove:
                    urlopen(Request(f"http://127.0.0.1:{server.server_port}/remove-device", data=b'{"node":"node"}', method="POST"))
                self.assertEqual(public_remove.exception.code, 404)
                with self.assertRaises(HTTPError) as invalid_remove:
                    urlopen(Request(base + "remove-device", data=b'{"node":"../bad"}', method="POST"))
                self.assertEqual(invalid_remove.exception.code, 400)
                with patch.object(service, "atomic_write", side_effect=OSError("disk full")):
                    with self.assertRaises(HTTPError) as failed_remove:
                        urlopen(Request(base + "remove-device", data=b'{"node":"node"}', method="POST"))
                    self.assertEqual(failed_remove.exception.code, 500)
                self.assertEqual(len(g.node_status()), 1)
                with urlopen(Request(base + "remove-device", data=b'{"node":"node"}', method="POST")) as response:
                    self.assertTrue(json.load(response)["removed"])
                self.assertEqual(g.node_status(), [])
                self.assertEqual(service.Generator({}, tmp).node_status(), [])
                with self.assertRaises(HTTPError) as missing_remove:
                    urlopen(Request(base + "remove-device", data=b'{"node":"node"}', method="POST"))
                self.assertEqual(missing_remove.exception.code, 404)
                with urlopen(Request(report_url, data=json.dumps(report).encode(), method="POST")) as response:
                    self.assertEqual(response.status, 204)
                self.assertEqual(len(g.node_status()), 1)
            finally:
                for s in (server, admin):
                    s.shutdown(); s.server_close()
                for thread in threads:
                    thread.join()

    def test_list_digest_distinguishes_absent_empty_and_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            empty_digest = hashlib.sha256(service.blocklist_format.encode_with_allowlist([], set())).hexdigest()
            g.manifest = {"sha256": empty_digest, "size": 44}
            base = {**NODE_STATUS, "node": "node", "partitions": [], "dns_port": 53, "firmware": None}
            g.record_node({**base, "list_sha256": "absent"}, persist=False)
            self.assertEqual(g.node_status()[0]["list_status"], "absent")
            g.manifest = None
            self.assertEqual(g.node_status()[0]["list_status"], "absent")
            g.manifest = {"sha256": empty_digest, "size": 44}
            g.record_node({**base, "list_sha256": empty_digest}, persist=False)
            self.assertEqual(g.node_status()[0]["list_status"], "current")
            g.record_node(base, persist=False)
            self.assertEqual(g.node_status()[0]["list_status"], "unknown")
            g.record_node({**base, "list_sha256": "absent"}, persist=False)
            g.nodes["node"]["received"] -= 901
            self.assertEqual(g.node_status()[0]["list_status"], "unknown")
            for invalid in (0, "false", [], "ABSENT"):
                with self.assertRaises(ValueError):
                    g.record_node({**base, "list_sha256": invalid}, persist=False)
            with self.assertRaises(ValueError):
                g.record_node({**base, "list_sha256": "absent", "list_storage": {"offset": 1, "size": 1}}, persist=False)

    def test_update_progress_is_validated_and_hidden_when_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            base = {**NODE_STATUS, "node": "node", "partitions": [], "dns_port": 53,
                    "firmware": None, "update_state": "updating"}
            for progress in ({"stage": "checking"}, {"stage": "verifying"},
                             {"stage": "downloading", "percent": 0}, {"stage": "copying", "percent": 100}):
                g.record_node({**base, "update_progress": progress}, persist=False)
                self.assertEqual(g.node_status()[0]["update_progress"], progress)
            g.nodes["node"]["received"] -= 901
            self.assertIsNone(g.node_status()[0]["update_progress"])
            for bad in ({}, {"stage": "other"}, {"stage": "checking", "percent": 1},
                        {"stage": "downloading", "percent": -1}, {"stage": "copying", "percent": 101},
                        {"stage": "copying", "percent": True}, {"stage": "verifying", "extra": 1}):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    g.record_node({**base, "update_progress": bad}, persist=False)
            with self.assertRaises(ValueError):
                g.record_node({**base, "update_state": "idle", "update_progress": {"stage": "checking"}}, persist=False)

    def test_update_failure_reason_is_validated_saved_and_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            report = {**NODE_STATUS, "node": "node", "partitions": [], "dns_port": 53, "firmware": None,
                      "update_state": "error", "update_error": "manifest_fetch"}
            g.record_node(report, "127.0.0.1")
            self.assertEqual(g.node_status()[0]["update_error"], "manifest_fetch")
            restored = service.Generator({}, tmp)
            self.assertIsNone(restored.node_status()[0]["update_error"])
            self.assertEqual(restored.saved_nodes["node"]["report"]["update_error"], "manifest_fetch")
            for code in ("publisher_key_invalid", "manifest_signature", "manifest_replay",
                         "replay_state_read", "replay_state_write", "manifest_crypto"):
                with self.subTest(code=code):
                    g.record_node({**report, "update_error": code}, persist=False)
                    self.assertEqual(g.node_status()[0]["update_error"], code)
            for bad in ("bad reason", "", "A", 1, "a" * 49):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    g.record_node({**report, "update_error": bad})
            for state in ("idle", "updating"):
                with self.assertRaises(ValueError):
                    g.record_node({**report, "update_state": state})
                g.record_node({**report, "update_state": state, "update_error": None})
                self.assertIsNone(g.node_status()[0]["update_error"])
            g.record_node({**report, "update_error": "future_reason"})
            self.assertEqual(g.node_status()[0]["update_error"], "future_reason")

    def test_partition_encryption_is_required_validated_and_restored(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            partition = {"name": "dnshole", "type": 1, "subtype": 64, "offset": 4096, "size": 8192}
            report = {**NODE_STATUS, "node": "node", "partitions": [partition], "dns_port": 53, "firmware": None}
            with self.assertRaises(ValueError):
                g.record_node(report, "127.0.0.1")
            for flag in (True, False):
                report["partitions"] = [{**partition, "encrypted": flag}]
                g.record_node(report, "127.0.0.1")
                self.assertIs(g.node_status()[0]["partitions"][0]["encrypted"], flag)
                self.assertIs(service.Generator({}, tmp).node_status()[0]["partitions"][0]["encrypted"], flag)
            for flag in (None, 1, "true"):
                report["partitions"] = [{**partition, "encrypted": flag}]
                with self.assertRaises(ValueError):
                    g.record_node(report, "127.0.0.1")

    def test_unknown_report_fields_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator({}, tmp)
            with self.assertRaises(ValueError):
                g.record_node({**NODE_STATUS, "node": "node", "partitions": [], "dns_port": 53, "firmware": None, "extra": 1})

    def test_catalog_sources_are_selected(self):
        config = {"hagezi": {"multi_list": "Pro"},
                  "sources": [{"url": "https://example.com/custom", "required": False}]}
        sources = service.configured_sources(config)
        self.assertEqual([s["name"] for s in sources], ["hagezi: Multi Protection: Pro", "custom source 1"])
        self.assertTrue(sources[0]["required"])
        self.assertEqual(len(service.configured_sources({"sources": config["sources"]})), 1)
        with self.assertRaises(ValueError):
            service.configured_sources({"hagezi": {"unknown": True}})

    def test_selected_catalog_sources_and_failure_retention(self):
        config = {"advertised_url": "http://192.168.1.2:8080", "hagezi": {"multi_list": "Pro", "threat_list": "Mini"}}
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            values = [[f"d{i}.example.com" for i in range(10000)], ["d0.example.com", "extra.example.com"]]
            with patch.object(service, "fetch", side_effect=values):
                self.assertTrue(g.refresh(), g.error)
            original = g.manifest
            self.assertEqual(original["count"], 10001)
            self.assertIn("hagezi: Threat Intelligence: Mini: 1 new domains", g.source_status)
            with patch.object(service, "fetch", side_effect=[values[0], OSError("unavailable")]):
                self.assertFalse(g.refresh())
            self.assertIn("hagezi: Threat Intelligence: Mini", g.error)
            self.assertEqual(g.manifest, original)

    def test_source_results_track_progress_and_failure(self):
        config = {"advertised_url": "http://192.168.1.2:8080", "sources": [
            {"url": "https://example.com/one", "required": True},
            {"url": "https://example.com/two", "required": True},
            {"url": "https://example.com/three", "required": True},
        ]}
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            snapshots = []
            def fetch_source(*args):
                snapshots.append([dict(result) for result in g.source_results])
                if len(snapshots) == 2:
                    raise OSError("unavailable")
                return [f"d{i}.example.com" for i in range(10000)]
            with patch.object(service, "fetch", side_effect=fetch_source):
                self.assertFalse(g.refresh())
            self.assertEqual([r["state"] for r in snapshots[0]], ["processing", "pending", "pending"])
            self.assertEqual([r["state"] for r in snapshots[1]], ["ok", "processing", "pending"])
            self.assertEqual(snapshots[1][0]["count"], 10000)
            self.assertEqual([r["state"] for r in g.source_results], ["ok", "error", "pending"])

    def test_catalog_dashboard_options(self):
        for definition in CATALOGS.values():
            self.assertEqual(set(definition["lists"]) | set(definition["groups"]), set(definition["display"]))
            self.assertTrue({item for choices in definition["groups"].values() for item in choices} <= set(definition["lists"]))

    def test_hagezi_dropdown_choices(self):
        full_tif = service.configured_sources({"hagezi": {"threat_list": "Full"}})
        self.assertEqual(full_tif[0]["url"], "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif-onlydomains.txt")
        self.assertEqual(service.configured_sources({"hagezi": {"multi_list": "off", "threat_list": "off", "gambling_list": "off"}}), [])
        for group, choices in HAGEZI["groups"].items():
            for choice in choices:
                sources = service.configured_sources({"hagezi": {group: HAGEZI["display"][choice]}})
                self.assertEqual([s["name"] for s in sources], ["hagezi: " + HAGEZI["display"][group] + ": " + HAGEZI["display"][choice]])
            with self.assertRaisesRegex(ValueError, "invalid hagezi"):
                service.configured_sources({"hagezi": {group: "invalid"}})
        with self.assertRaisesRegex(ValueError, "unknown hagezi selection"):
            service.configured_sources({"hagezi": {"multi_pro": True}})

    def test_groups_work_for_other_providers(self):
        example = {"lists": {"a": "https://example.com/a", "b": "https://example.com/b"}, "groups": {"choice": ("a", "b")}, "display": {"a": "A", "b": "B", "choice": "Choice"}}
        with patch.dict(service.CATALOGS, {"example": example}):
            sources = service.configured_sources({"example": {"choice": "B"}})
            self.assertEqual([source["name"] for source in sources], ["example: Choice: B"])
            with self.assertRaisesRegex(ValueError, "invalid example choice"):
                service.configured_sources({"example": {"choice": "wrong"}})

    def test_parser(self):
        for line in ("0.0.0.0 ADS.EXAMPLE.COM # comment", "*.ads.example.com.", "||ads.example.com^"):
            self.assertEqual(service.parse_line(line), ["ads.example.com"])
        for line in ("@@||ads.example.com^", "||ads.example.com^$third-party", "203.0.113.5", "müller.example.com", "K.example.com"):
            self.assertEqual(service.parse_line(line), [])

    def test_binary_and_floor(self):
        with self.assertRaises(ValueError):
            service.build_blob(["a.example.com"], [])
        domains = [f"d{i}.example.com" for i in range(10001)]
        blob = service.build_blob(domains + domains, [domains[0]])
        values = list(service.blocklist_format.decode(blob, service.normalize))
        self.assertEqual(len(values), 10001)
        self.assertEqual(len(set(values)), len(values))
        self.assertIn(domains[0], values)
        self.assertEqual(service.blocklist_format.decode_sections(blob, service.normalize)[1], [domains[0]])
        self.assertIn(domains[1], values)

    def test_format_vector_and_malformed_artifacts(self):
        fmt = service.blocklist_format
        section = fmt.encode({"example.com", "ads.example.com"})
        blob = fmt.encode_with_allowlist({"example.com", "ads.example.com"}, set())
        self.assertEqual(section.hex(), "4448503202000000010000000000000013000000000b636f6d2e6578616d706c650b042e616473")
        self.assertEqual(list(fmt.decode(blob, service.normalize)), ["example.com", "ads.example.com"])
        for bad in (blob[:-1], blob + b"x", section, blob[:12] + b"\x01" + blob[13:], blob[:24] + b"\x01" + blob[25:]):
            with self.assertRaises(ValueError):
                list(fmt.decode(bad, service.normalize))

    def test_publish_restart_and_failed_refresh(self):
        config = {"advertised_url": "http://192.168.1.2:8080", "sources": [{"url": "https://example.com", "required": True}]}
        lines = [f"d{i}.example.com" for i in range(10000)]
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            with patch.object(service, "fetch", return_value=lines):
                self.assertTrue(g.refresh(), g.error)
            m = g.manifest
            blob = (Path(tmp) / (m["sha256"] + ".bin")).read_bytes()
            self.assertEqual(hashlib.sha256(blob).hexdigest(), m["sha256"])
            restored = service.Generator(config, tmp)
            self.assertEqual(restored.manifest, m)
            self.assertEqual(restored.last_success, g.last_success)
            self.assertEqual(restored.source_results, g.source_results)
            with patch.object(service, "fetch", side_effect=OSError("failure")):
                self.assertFalse(g.refresh())
            self.assertEqual(json.loads((Path(tmp) / "manifest.json").read_text()), m)
            self.assertEqual(service.Generator(config, tmp).last_success, g.last_success)
            (Path(tmp) / (m["sha256"] + ".bin")).write_bytes(blob[:-1])
            self.assertIsNone(service.Generator(config, tmp).manifest)

    def test_legacy_artifact_is_rejected_until_new_publication(self):
        config = {"advertised_url": "http://192.168.1.2:8080", "sources": [{"url": "https://example.com", "required": True}]}
        legacy = b"".join(struct.pack("<Q", i) for i in range(10000))
        digest = hashlib.sha256(legacy).hexdigest()
        manifest = {"format": 1, "version": digest[:24], "url": "http://192.168.1.2:8080/blobs/" + digest + ".bin", "size": len(legacy), "count": 10000, "sha256": digest}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            service.Generator(config, tmp)
            (root / (digest + ".bin")).write_bytes(legacy)
            (root / "manifest.json").write_text(json.dumps(manifest))
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            self.assertIsNone(g.manifest)
            self.assertEqual((root / (digest + ".bin")).read_bytes(), legacy)
            with patch.object(service, "fetch", return_value=[f"d{i}.example.com" for i in range(10000)]):
                self.assertTrue(g.refresh(), g.error)
            self.assertEqual(g.manifest["format"], 3)
            self.assertEqual(service.Generator(config, tmp).manifest, g.manifest)

    def test_distribution_http(self):
        config = {"advertised_url": "http://127.0.0.1:8080", "sources": [{"url": "http://example.com", "required": True}]}
        with tempfile.TemporaryDirectory() as tmp:
            g = service.Generator(config, tmp)
            g.save_settings({**g.settings, **{key: config[key] for key in ("hagezi", "easylist", "sources", "allowlist", "blocklist", "package_type") if key in config}})
            server = service.ThreadingHTTPServer(("127.0.0.1", 0), service.handler(g))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch.object(service, "fetch", return_value=[f"d{i}.example.com" for i in range(10000)]):
                    self.assertTrue(g.refresh(), g.error)
                root = f"http://127.0.0.1:{server.server_port}"
                with urlopen(root + "/manifest.json") as response:
                    manifest = json.load(response)
                self.assertIsInstance(manifest.pop("served_at"), int)
                with urlopen(root + "/blobs/" + manifest["sha256"] + ".bin") as response:
                    blob = response.read()
                self.assertEqual(len(blob), manifest["size"])
                self.assertEqual(hashlib.sha256(blob).hexdigest(), manifest["sha256"])
                admin = service.ThreadingHTTPServer(("127.0.0.1", 0), service.handler(g, True))
                admin_thread = threading.Thread(target=admin.serve_forever, daemon=True)
                admin_thread.start()
                try:
                    admin_root = f"http://127.0.0.1:{admin.server_port}/ingress/token"
                    with urlopen(admin_root + "/status") as response:
                        status = json.load(response)
                    self.assertEqual(status["manifest"], manifest)
                    self.assertEqual(status["sources"][0]["count"], 10000)
                    self.assertIsNotNone(status["last_success"])
                    with urlopen(admin_root + "/") as response:
                        page = response.read()
                        self.assertIn(b"<h1>Dashboard</h1>", page)
                        self.assertIn(b"HaGeZi lists are published under GPL-3.0", page)
                        self.assertIn(b"https://github.com/hagezi/dns-blocklists/blob/main/LICENSE", page)
                finally:
                    admin.shutdown()
                    admin.server_close()
                    admin_thread.join()
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


if __name__ == "__main__":
    unittest.main()
