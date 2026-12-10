#!/usr/bin/env python3
"""10-second zero-dependency demo: SSRF policy, RFC 8446 PQC wire parser, CycloneDX 1.6 CBOM & SARIF 2.1.0."""
from __future__ import annotations

import json
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pqc_defense.fleet_scan import (
    GROUP_X25519_MLKEM768,
    HRR_RANDOM,
    build_cbom,
    build_sarif,
    check_tls_regression,
    parse_tls_server_hello_pqc,
    validate_target_policy,
)


def _sample_hrr(group_id: int) -> bytes:
    exts = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2, group_id)
    body = b"\x03\x03" + HRR_RANDOM + b"\x00" + struct.pack("!H", 0x1301) + b"\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def main() -> int:
    ssrf_blocked, ssrf_reason = validate_target_policy("::ffff:127.0.0.1", 443)
    optin_ok, _ = validate_target_policy("10.20.1.5", 8443, allow_private_cidrs=("10.20.0.0/16",))
    parsed = parse_tls_server_hello_pqc(_sample_hrr(GROUP_X25519_MLKEM768))

    baseline = build_cbom(
        [{"host": "api.example.com", "port": 443, "tls13": True, "group_name": "X25519MLKEM768", "pqc_hybrid": True}],
        timestamp="2026-12-09T18:00:00Z",
    )
    regressed = build_cbom(
        [{"host": "api.example.com", "port": 443, "tls13": True, "group_name": "X25519", "pqc_hybrid": False}],
        timestamp="2026-12-09T19:00:00Z",
    )
    reg = check_tls_regression(baseline, regressed)
    sarif = build_sarif([
        {"rule_id": "PQC-TLS-REGRESSION", "severity": "HIGH", "file": "api.example.com:443", "line": 1, "message": "Downgraded from X25519MLKEM768 to X25519"}
    ])

    out = {
        "ssrf_ipv6_mapped_blocked": not ssrf_blocked,
        "ssrf_reason": ssrf_reason,
        "optin_cidr_allowed": optin_ok,
        "parsed_hrr_pqc": parsed,
        "cbom_format": f"{baseline['bomFormat']} {baseline['specVersion']}",
        "ci_regression_caught": not reg["ok"],
        "sarif_version": sarif["version"],
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    assert not ssrf_blocked and optin_ok and parsed["pqc_hybrid"] and not reg["ok"]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
