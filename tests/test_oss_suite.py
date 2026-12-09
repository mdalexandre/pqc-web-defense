"""Unit, SSRF, TLS wire-parser, and seeded-defect tests for pqc-web-defense OSS release."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pqcd import core  # noqa: E402
from pqcd import tls_probe  # noqa: E402


class TestOssPqcWebDefense(unittest.TestCase):
    def test_public_hostname_validation_and_ssrf_blocks(self) -> None:
        self.assertEqual(tls_probe.validate_public_hostname("Sincllm.COM."), "sincllm.com")
        for bad in (
            "",
            "localhost",
            "metadata.google.internal",
            "service.local",
            "127.0.0.1",
            "169.254.169.254",
            "example.com; rm -rf /",
            "example.com\nX-Inject: 1",
        ):
            with self.assertRaises(ValueError):
                tls_probe.validate_public_hostname(bad)

    def test_tls_client_hello_and_hrr_parser_detects_x25519mlkem768(self) -> None:
        ch = tls_probe.build_tls13_pqc_client_hello("example.com")
        self.assertEqual(ch[0], 0x16)  # TLS Handshake
        self.assertIn(b"example.com", ch)
        self.assertIn(struct.pack("!H", 0x11EC), ch)

        # Synthetic RFC 8446 HelloRetryRequest selecting TLS 1.3 (0x0304) + X25519MLKEM768 (0x11ec)
        ext_sv = struct.pack("!HHH", 0x002B, 2, 0x0304)
        ext_ks = struct.pack("!HHH", 0x0033, 2, 0x11EC)
        exts = ext_sv + ext_ks
        sh_body = (
            struct.pack("!H", 0x0303)
            + tls_probe.HRR_RANDOM
            + b"\x00"
            + struct.pack("!HB", 0x1302, 0x00)
            + struct.pack("!H", len(exts))
            + exts
        )
        hs = struct.pack("!B", 0x02) + len(sh_body).to_bytes(3, "big") + sh_body
        rec = struct.pack("!BHH", 0x16, 0x0303, len(hs)) + hs

        parsed = tls_probe.parse_server_hello_record(rec)
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["tls13"])
        self.assertTrue(parsed["hello_retry_request"])
        self.assertEqual(parsed["negotiated_group"], "X25519MLKEM768")
        self.assertTrue(parsed["pqc_hybrid_negotiated"])

    def test_a3_audit_passes_clean_oss_repo(self) -> None:
        res = core.a3_audit_repo(str(REPO_ROOT))
        self.assertTrue(res["ok"], f"OSS repo A3 findings: {res['findings']}")
        self.assertEqual(res["verdict"], "PASS")

    def test_a3_audit_catches_seeded_shortcuts(self) -> None:
        seeds = [
            ("ring.c", "static void *spec_" + "ring[8];\n", "A3_SPECULATIVE_SECRET_RING"),
            ("abi.c", "typedef struct " + "_object { long rc; } PyObject;\n", "A3_HANDROLLED_CPYTHON_ABI"),
            ("jit.py", 'C = ["gcc", "-' + 'shared", "-' + 'fPIC", "a.c"]\n', "A3_RUNTIME_GCC_JIT"),
            ("cache.py", "_priv_" + "fast[1] = b'x'\n", "A3_UNSYNC_ID_KEY_CACHE"),
            ("memo.py", "def f(self): return self._" + "vcache\n", "A3_TOKEN_VERIFY_MEMO"),
            ("weak.py", "import hashlib\nhashlib." + "md5(b'a')\n", "A3_WEAK_CRYPTO"),
            ("pem.py", 'P = "-----BEGIN RSA ' + 'PRIVATE KEY-----"\n', "A3_LITERAL_PRIVATE_KEY"),
        ]
        for fname, code, rule in seeds:
            with self.subTest(rule=rule):
                with tempfile.TemporaryDirectory(prefix="oss_seed_") as td:
                    (Path(td) / fname).write_text(code, encoding="utf-8")
                    res = core.a3_audit_repo(td)
                    self.assertEqual(res["verdict"], "FAIL_CLOSED")
                    self.assertIn(rule, {f["rule_id"] for f in res["findings"]})

    def test_blind_audit_uses_isolated_child_pid(self) -> None:
        res = core.run_blind_audit(str(REPO_ROOT))
        self.assertTrue(res["ok"])
        self.assertNotEqual(res["auditor_pid"], res["parent_pid"])

    def test_render_edge_bundle_enforces_hardening(self) -> None:
        res = core.render_edge_bundle("example.com")
        self.assertTrue(res["ok"])
        self.assertIn("ssl_early_data off;", res["artifacts"]["nginx_pqc.conf"])
        self.assertIn("X25519MLKEM768", res["artifacts"]["nginx_pqc.conf"])
        self.assertIn("x25519mlkem768", res["artifacts"]["Caddyfile"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
