"""Regression tests for the CTF Bridge V3 runner's safety/recovery primitives."""
import importlib.util
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

BRIDGE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BRIDGE_DIR))
# The runner imports this module from its separately cloned repository at runtime.
# Unit tests exercise bridge control logic without importing/executing lab tooling.
sys.modules.setdefault("cyber_static", types.ModuleType("cyber_static"))

spec = importlib.util.spec_from_file_location("bridge_v3", BRIDGE_DIR / "bridge_v3.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class VersionTests(unittest.TestCase):
    def test_semantic_versions_are_compared_numerically(self):
        self.assertGreater(bridge._version_tuple("3.33.1"), bridge._version_tuple("3.9.9"))
        self.assertEqual(bridge._version_tuple("invalid"), (0, 0, 0))


class GitRecoveryTests(unittest.TestCase):
    def test_transient_git_errors_are_classified(self):
        self.assertTrue(bridge._git_transient(SimpleNamespace(
            stderr="fatal: unable to access: Could not resolve host", stdout=""
        )))
        self.assertFalse(bridge._git_transient(SimpleNamespace(
            stderr="fatal: refusing to merge unrelated histories", stdout=""
        )))

    def test_divergence_counts_are_parsed(self):
        with mock.patch.object(bridge, "git_private", return_value=SimpleNamespace(
            returncode=0, stdout="3\t2\n", stderr=""
        )):
            self.assertEqual(bridge.git_divergence(True), (3, 2))

    def test_divergence_is_never_rebased_or_reset_automatically(self):
        with mock.patch.object(bridge, "git_retry", return_value=SimpleNamespace(
            returncode=0, stdout="", stderr=""
        )), mock.patch.object(bridge, "git_divergence", return_value=(2, 3)):
            with self.assertRaisesRegex(RuntimeError, "divergente"):
                bridge.sync_repository(True, allow_push=True)

    def test_public_local_commits_are_preserved_not_pushed(self):
        with mock.patch.object(bridge, "git_retry", return_value=SimpleNamespace(
            returncode=0, stdout="", stderr=""
        )), mock.patch.object(bridge, "git_divergence", return_value=(0, 2)):
            state = bridge.sync_repository(False)
        self.assertEqual(state["status"], "local_ahead_preserved")

    def test_private_local_commits_can_be_pushed_when_remote_has_no_new_commits(self):
        with mock.patch.object(bridge, "git_retry", return_value=SimpleNamespace(
            returncode=0, stdout="", stderr=""
        )) as retry, mock.patch.object(bridge, "git_divergence", return_value=(0, 1)):
            state = bridge.sync_repository(True, allow_push=True)
        self.assertEqual(state["status"], "synced")
        self.assertTrue(any(call.args[1:3] == ("push", "origin") for call in retry.call_args_list))


class TaskValidationTests(unittest.TestCase):
    def test_valid_selftest_task(self):
        task = {"schema_version": 1, "task_id": "unit-test-1", "type": "selftest_v3", "params": {}}
        tid, kind, params = bridge.validate_task(task, Path("unit-test-1.json"))
        self.assertEqual((tid, kind, params), ("unit-test-1", "selftest_v3", {}))

    def test_unknown_top_level_field_is_rejected(self):
        task = {"schema_version": 1, "task_id": "unit-test-2", "type": "selftest_v3",
                "params": {}, "command": "must never execute"}
        with self.assertRaisesRegex(ValueError, "Campos superiores"):
            bridge.validate_task(task, Path("unit-test-2.json"))

    def test_task_filename_must_match_identifier(self):
        task = {"schema_version": 1, "task_id": "unit-test-3", "type": "selftest_v3", "params": {}}
        with self.assertRaisesRegex(ValueError, "no coincide"):
            bridge.validate_task(task, Path("different-name.json"))

    def test_handler_parameters_are_allowlisted(self):
        task = {"schema_version": 1, "task_id": "unit-test-4", "type": "selftest_v3",
                "params": {"path": "/etc/passwd"}}
        with self.assertRaisesRegex(ValueError, "Parámetros no permitidos"):
            bridge.validate_task(task, Path("unit-test-4.json"))


class HostHeaderTests(unittest.TestCase):
    def test_host_header_uses_scheme_specific_default_port(self):
        self.assertEqual(bridge.host_header_value("https", "chals.tropicalhunters.com", 443),
                         "chals.tropicalhunters.com")
        self.assertEqual(bridge.host_header_value("http", "chals.tropicalhunters.com", 80),
                         "chals.tropicalhunters.com")
        self.assertEqual(bridge.host_header_value("http", "chals.tropicalhunters.com", 443),
                         "chals.tropicalhunters.com:443")
        self.assertEqual(bridge.host_header_value("https", "chals.tropicalhunters.com", 80),
                         "chals.tropicalhunters.com:80")


class DynamicAllowlistTests(unittest.TestCase):
    def test_private_allowlist_accepts_multiple_domains_and_subdomains(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "allowed-domains.json"
            config_path.write_text(json.dumps({
                "schema_version": 1,
                "allowed_domains": ["tropicalhunters.com", "example.org"],
                "allow_subdomains": True,
                "allow_all_ports": True
            }), encoding="utf-8")
            with mock.patch.object(bridge, "ALLOWLIST_CONFIG", config_path):
                self.assertTrue(bridge.is_authorized_host("chals.tropicalhunters.com"))
                self.assertTrue(bridge.is_authorized_host("lab.example.org"))
                self.assertFalse(bridge.is_authorized_host("evil-example.org"))

    def test_missing_or_invalid_allowlist_fails_closed(self):
        with mock.patch.object(bridge, "ALLOWLIST_CONFIG", Path("/nonexistent/bridge-allowlist.json")):
            self.assertFalse(bridge.is_authorized_host("tropicalhunters.com"))

    def test_allowlist_rejects_ip_addresses_and_invalid_domains(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "allowed-domains.json"
            config_path.write_text(json.dumps({
                "schema_version": 1,
                "allowed_domains": ["127.0.0.1"],
                "allow_subdomains": True,
                "allow_all_ports": True
            }), encoding="utf-8")
            with mock.patch.object(bridge, "ALLOWLIST_CONFIG", config_path):
                self.assertFalse(bridge.is_authorized_host("127.0.0.1"))
                self.assertEqual(bridge.load_authorized_host_suffixes(), ())


class NetworkScopeTests(unittest.TestCase):
    def test_authorized_ctf_subdomain_allows_custom_port(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "allowed-domains.json"
            config_path.write_text(json.dumps({
                "schema_version": 1,
                "allowed_domains": ["tropicalhunters.com"],
                "allow_subdomains": True,
                "allow_all_ports": True
            }), encoding="utf-8")
            with mock.patch.object(bridge, "ALLOWLIST_CONFIG", config_path):
                self.assertEqual(
                    bridge.checked_http_url("https://chals.tropicalhunters.com:9012/"),
                    "https://chals.tropicalhunters.com:9012/"
                )

    def test_unlisted_public_domain_is_rejected_before_dns(self):
        with self.assertRaisesRegex(ValueError, "allowlist"):
            bridge.checked_http_url("https://example.com:9012/")
        with self.assertRaisesRegex(ValueError, "allowlist"):
            bridge.checked_download_url("https://example.com/file")

    def test_lookalike_domain_suffix_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "allowlist"):
            bridge.checked_http_url("https://evil-tropicalhunters.com:9012/")


class RedactionTests(unittest.TestCase):
    def test_http_preview_redacts_authorization_and_secret_values(self):
        sample = "Authorization: Bearer token-123 password=hunter2 api_key=abc123"
        redacted = bridge.redact_http_text(sample)
        self.assertNotIn("token-123", redacted)
        self.assertNotIn("hunter2", redacted)
        self.assertNotIn("abc123", redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_http_preview_redacts_private_key_blocks(self):
        sample = "before -----BEGIN PRIVATE KEY----- secret-material -----END PRIVATE KEY----- after"
        redacted = bridge.redact_http_text(sample)
        self.assertNotIn("secret-material", redacted)
        self.assertIn("[PRIVATE KEY REDACTED]", redacted)


    def test_download_file_preview_uses_credential_redaction(self):
        import tempfile
        from urllib.parse import urlsplit

        response = mock.Mock()
        response.status = 200
        response.getheader.side_effect = lambda name, default=None: {
            "Content-Type": "text/plain",
            "Content-Length": None
        }.get(name, default)
        response.read.side_effect = [
            b"Authorization: Bearer token-123\npassword=hunter2 api_key=abc123\nTH{unit_test_flag}", b""
        ]
        connection = mock.Mock()
        connection.getresponse.return_value = response

        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(bridge, "WORKSPACE", Path(directory)), \
                 mock.patch.object(
                     bridge, "checked_download_url",
                     return_value=(urlsplit("https://chals.tropicalhunters.com/sample.txt"),
                                   "chals.tropicalhunters.com", 443, ["93.184.216.34"])
                 ), \
                 mock.patch.object(bridge, "PinnedHTTPSConnection", return_value=connection):
                result = bridge.download_file({"url": "https://chals.tropicalhunters.com/sample.txt"})

        preview = result["text_preview"]
        self.assertNotIn("token-123", preview)
        self.assertNotIn("hunter2", preview)
        self.assertNotIn("abc123", preview)
        self.assertEqual(result["flag_candidates"], ["TH{unit_test_flag}"])


class FilesystemSafetyTests(unittest.TestCase):
    def test_atomic_private_write_refuses_overwrite(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "result.json"
            bridge._atomic_private_write(target, "first")
            self.assertEqual(target.read_text(encoding="utf-8"), "first")
            with self.assertRaises(FileExistsError):
                bridge._atomic_private_write(target, "second")
            self.assertEqual(target.read_text(encoding="utf-8"), "first")


if __name__ == "__main__":
    unittest.main(verbosity=2)
