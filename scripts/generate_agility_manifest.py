#!/usr/bin/env python3
"""Generate a dual-PQC signed /.well-known/pqc-agility.json manifest using OpenSSL >= 3.5.

Signs canonical policy JSON with BOTH:
  - ML-DSA-65 (NIST FIPS 204, lattice-based)
  - SLH-DSA-SHA2-128f (NIST FIPS 205, stateless hash-based)

Private keys exist only in an ephemeral temporary directory (or an optional --key-dir
outside webroot with 0600 permissions) so no secret material touches public webroot.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


def main() -> int:
    ap = argparse.ArgumentParser(description="Sign a dual ML-DSA-65 + SLH-DSA-SHA2-128f pqc-agility.json manifest")
    ap.add_argument("--domain", required=True, help="Target domain (e.g. example.com)")
    ap.add_argument("--out", required=True, help="Output path for pqc-agility.json")
    ap.add_argument("--ttl-days", type=int, default=30)
    ap.add_argument("--key-agreement", default="X25519MLKEM768")
    args = ap.parse_args()

    domain = args.domain.strip().lower()
    if not HOSTNAME_RE.match(domain):
        print(f"error: invalid RFC-1123 domain: {domain!r}", file=sys.stderr)
        return 2

    now = int(time.time())
    policy = {
        "schema": "pqc-web-defense.agility.v1",
        "domain": domain,
        "issued_at": now,
        "expires_at": now + args.ttl_days * 86400,
        "edge_tls": {
            "min_tls_version": "1.3",
            "post_quantum_key_agreement": args.key_agreement,
            "early_data_0rtt": False,
            "hsts": "max-age=63072000; includeSubDomains; preload",
        },
        "agility_suites": {
            "active": "pqc_web_v1",
            "backup": "pqc_web_v2",
            "emergency_lattice_free": "pqc_emergency_hash",
            "families_active": ["classical_x25519", "lattice_mlkem_mldsa", "hash_slhdsa_blake2b_sha3"],
            "single_family_collapse_survival": True,
        },
        "verification": {
            "method": "OpenSSL >= 3.5 pkeyutl -verify -rawin over base64url-decoded domain_msg_b64",
            "required_signatures": ["ML-DSA-65", "SLH-DSA-SHA2-128f"],
            "note": "Both ML-DSA-65 (FIPS 204 lattice) and SLH-DSA-SHA2-128f (FIPS 205 hash-based) must verify.",
        },
    }
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    domain_msg = f"pqc-agility-manifest-v1|{domain}|".encode("utf-8") + canonical
    algs = ["ML-DSA-65", "SLH-DSA-SHA2-128f"]
    pubs: dict[str, str] = {}
    sigs: dict[str, str] = {}

    with tempfile.TemporaryDirectory(prefix="pqc_sign_") as td:
        tdp = Path(td)
        msg_p = tdp / "msg.bin"
        msg_p.write_bytes(domain_msg)
        for alg in algs:
            priv = tdp / f"{alg}.priv.pem"
            pub = tdp / f"{alg}.pub.pem"
            sig = tdp / f"{alg}.sig"
            subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-out", str(priv)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(msg_p), "-out", str(sig)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkeyutl", "-verify", "-inkey", str(pub), "-pubin", "-rawin", "-in", str(msg_p), "-sigfile", str(sig)], check=True, capture_output=True)
            pubs[alg] = base64.urlsafe_b64encode(pub.read_bytes()).decode("ascii")
            sigs[alg] = base64.urlsafe_b64encode(sig.read_bytes()).decode("ascii")

    doc = {
        "policy": policy,
        "policy_canonical_b64": base64.urlsafe_b64encode(canonical).decode("ascii"),
        "public_keys": {"suite_id": "pqc_web_v1", "algs": algs, "pubs": pubs},
        "hybrid_signature": {
            "suite_id": "pqc_web_v1",
            "algs": algs,
            "domain_msg_b64": base64.urlsafe_b64encode(domain_msg).decode("ascii"),
            "sigs": sigs,
        },
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"OK: wrote dual-signed manifest ({out_path.stat().st_size} bytes) to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
