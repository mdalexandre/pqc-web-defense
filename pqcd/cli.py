"""Portable CLI entrypoint for pqc-web-defense (pqcd)."""
from __future__ import annotations

import argparse
import json
import os
import sys

from pqcd import core
from pqcd.tls_probe import probe_tls_pqc


def _emit(payload: dict) -> int:
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if payload.get("ok", False) else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pqcd", description="Audited Post-Quantum & Crypto-Agile Web Defense CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_tls = sub.add_parser("probe-tls", help="Pure-Python RFC 8446 TLS 1.3 X25519MLKEM768 wire probe")
    p_tls.add_argument("--domain", required=True)
    p_tls.add_argument("--timeout", type=float, default=5.0)

    p_disc = sub.add_parser("discover", help="Probe live HTTPS headers, TLS 1.3 X25519MLKEM768, and defense gaps")
    p_disc.add_argument("--domain", required=True)
    p_disc.add_argument("--timeout", type=int, default=8)

    p_ver = sub.add_parser("verify-live", help="Grade live website PQC posture and /.well-known/pqc-agility.json")
    p_ver.add_argument("--domain", required=True)
    p_ver.add_argument("--timeout", type=int, default=10)

    p_aud = sub.add_parser("a3-audit", help="Fail-closed static A3 anti-shortcut and memory-safety audit")
    p_aud.add_argument("--target", required=True)
    p_aud.add_argument("--with-pid", action="store_true")

    p_blind = sub.add_parser("blind-audit", help="Isolated OS child-process A3 audit with Merkle receipt")
    p_blind.add_argument("--target", required=True)

    p_edge = sub.add_parser("render-edge", help="Render RFC-1123-validated Caddy and Nginx PQC edge configs")
    p_edge.add_argument("--domain", required=True)

    args = p.parse_args(argv)
    if args.cmd == "probe-tls":
        return _emit(probe_tls_pqc(args.domain, timeout_s=args.timeout))
    if args.cmd == "discover":
        return _emit(core.discover_surface(args.domain, timeout_s=args.timeout))
    if args.cmd == "verify-live":
        return _emit(core.verify_live_site(args.domain, timeout_s=args.timeout))
    if args.cmd == "a3-audit":
        res = core.a3_audit_repo(args.target)
        if args.with_pid:
            res["auditor_pid"] = os.getpid()
        return _emit(res)
    if args.cmd == "blind-audit":
        return _emit(core.run_blind_audit(args.target))
    if args.cmd == "render-edge":
        return _emit(core.render_edge_bundle(args.domain))
    return 2


if __name__ == "__main__":
    sys.exit(main())
