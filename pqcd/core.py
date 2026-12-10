"""Portable PQC Web Defense core engine (stdlib-only, SSRF-safe, zero custom crypto)."""
from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from pqcd.tls_probe import probe_tls_pqc, resolve_public_ips, validate_public_hostname

VERSION = "2.0.0"
OPENSSL_BIN = shutil.which("openssl") or "/usr/bin/openssl"

_A3_C_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "A3_SPECULATIVE_SECRET_RING",
        "HIGH",
        re.compile(r"\b(?:spec_ring|pre_ring|pre_dsk_e|pre_dsk_k|spec_take)\b"),
        "Speculative secret/private-key ring holds plaintext shared secrets or recipient private keys in global RAM.",
    ),
    (
        "A3_HANDROLLED_CPYTHON_ABI",
        "HIGH",
        re.compile(r"typedef\s+struct\s+_object\b|\bPyDict_AddWatcher\b"),
        "Hand-rolled CPython internal PyObject struct or weak internal dict-watcher ABI without <Python.h>.",
    ),
    (
        "A3_PROCESS_AFFINITY_MUTATION",
        "MEDIUM",
        re.compile(r"\b(?:sched_setaffinity|pthread_setaffinity_np|SYS_sched_setattr|uclamp_boost_self)\b"),
        "Library globally mutates web worker CPU affinity or DVFS utilization clamps.",
    ),
    (
        "A3_ATFORK_UNSAFE_FREE",
        "MEDIUM",
        re.compile(r"atfork_child[\s\S]{0,400}EVP_PKEY_free"),
        "Non-async-signal-safe EVP_PKEY_free called inside pthread_atfork child handler.",
    ),
)

_A3_PY_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "A3_RUNTIME_GCC_JIT",
        "HIGH",
        re.compile(r"""["']-shared["'][\s\S]{0,120}["']-fPIC["']|["']-fPIC["'][\s\S]{0,120}["']-shared["']"""),
        "Runtime C compiler invocation building .so shared libraries at Python import time.",
    ),
    (
        "A3_UNSYNC_ID_KEY_CACHE",
        "HIGH",
        re.compile(r"\b_priv_fast\s*\[|\b_ct_memo\s*\[|\b_pub_fast\s*\["),
        "Unsynchronized global dict cache (or id()-keyed private-key front memo) outside lock.",
    ),
    (
        "A3_TOKEN_VERIFY_MEMO",
        "MEDIUM",
        re.compile(r"\bself\._vcache\b|\b_make[_]fast_verifier\b"),
        "Token verification result memoization skips per-call cryptographic MAC verification.",
    ),
    (
        "A3_WEAK_CRYPTO",
        "HIGH",
        re.compile(r"\bhashlib\.md5\b|\bhashlib\.sha1\b|\bMODE[_]ECB\b|\bARC[4]\b"),
        "Weak or broken cryptographic primitive referenced.",
    ),
    (
        "A3_LITERAL_PRIVATE_KEY",
        "CRITICAL",
        re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"),
        "Literal private-key PEM header embedded in repository source.",
    ),
    (
        "A3_OPENSSL_EVP_MD_CTX_REUSE",
        "CRITICAL",
        re.compile(r"(?s)(?:_tls_md_ctx|_tls\.md_ctx)[\s\S]{0,600}EVP_Digest(?:Sign|Verify)Init_ex"),
        "Thread-local EVP_MD_CTX reused across EVP_DigestSignInit_ex/EVP_DigestVerifyInit_ex without EVP_MD_CTX_reset (OpenSSL 3/4 cross-family signature forgery risk; Exp #40 defect).",
    ),
)


def _openssl_version_info() -> dict[str, Any]:
    if not Path(OPENSSL_BIN).is_file():
        return {"ok": False, "version": "", "supports_pqc_cli": False}
    proc = subprocess.run([OPENSSL_BIN, "version"], capture_output=True, text=True, timeout=5, shell=False)
    ver = (proc.stdout or "").strip()
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", ver)
    supports_pqc = bool(m and (int(m.group(1)) > 3 or (int(m.group(1)) == 3 and int(m.group(2)) >= 5)))
    return {"ok": proc.returncode == 0, "version": ver, "supports_pqc_cli": supports_pqc}


def discover_surface(domain: str, timeout_s: int = 8) -> dict[str, Any]:
    host = validate_public_hostname(domain)
    resolve_public_ips(host, 443)  # SSRF fail-closed gate before any HTTP request
    tls_info = probe_tls_pqc(host, timeout_s=min(float(timeout_s), 6.0))

    url = f"https://{host}/"
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, method=method, headers={"User-Agent": "pqc-web-defense-check/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                http_status = int(resp.status)
                headers = {k.lower(): v for k, v in resp.headers.items()}
                error = ""
                break
        except urllib.error.HTTPError as exc:
            http_status = int(exc.code)
            headers = {k.lower(): v for k, v in exc.headers.items()}
            if http_status == 405 and method == "HEAD":
                continue
            break
        except Exception as exc:
            error = str(exc)
            break

    gaps: list[str] = []
    if not tls_info.get("pqc_hybrid_negotiated"):
        gaps.append("NO_PQC_HYBRID_KEY_EXCHANGE")
    hsts = headers.get("strict-transport-security", "")
    m_age = re.search(r"max-age=(\d+)", hsts)
    if not m_age or int(m_age.group(1)) < 63072000:
        gaps.append("HSTS_BELOW_2Y_OR_MISSING")
    if headers.get("x-frame-options", "").upper() not in ("DENY", "SAMEORIGIN"):
        gaps.append("MISSING_X_FRAME_OPTIONS")
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        gaps.append("MISSING_X_CONTENT_TYPE_OPTIONS")
    if "x-pqc-agility-manifest" not in headers:
        gaps.append("MISSING_X_PQC_AGILITY_MANIFEST_HEADER")

    return {
        "ok": http_status in (200, 301, 302, 308) and not error,
        "domain": host,
        "http_status": http_status,
        "server": headers.get("server", ""),
        "security_headers": {
            k: headers.get(k, "")
            for k in (
                "strict-transport-security",
                "x-frame-options",
                "x-content-type-options",
                "x-pqc-defense-suite",
                "x-pqc-agility-manifest",
            )
        },
        "tls": tls_info,
        "gaps": gaps,
        "error": error,
    }


def a3_audit_repo(target_dir: str) -> dict[str, Any]:
    root = Path(target_dir).resolve()
    if not root.is_dir():
        return {"ok": False, "verdict": "FAIL_CLOSED", "error": f"directory not found: {root}", "findings": []}

    findings: list[dict[str, Any]] = []
    scanned = 0
    h = hashlib.sha256()
    skip_dirs = {".git", "__pycache__", ".venv", "venv", "node_modules"}

    for dp, dirs, fnames in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
        for fn in sorted(fnames):
            p = Path(dp) / fn
            if p.suffix.lower() not in (".py", ".c", ".h", ".js"):
                continue
            rel = str(p.relative_to(root))
            raw = p.read_bytes()
            scanned += 1
            h.update(f"{rel}:{hashlib.sha256(raw).hexdigest()}\n".encode("utf-8"))
            txt = raw.decode("utf-8", errors="replace")

            if p.suffix.lower() == ".py":
                try:
                    ast.parse(txt, filename=rel)
                except SyntaxError as exc:
                    findings.append({
                        "rule_id": "A3_PY_SYNTAX_ERROR",
                        "severity": "CRITICAL",
                        "file": rel,
                        "line": exc.lineno or 1,
                        "detail": str(exc),
                    })
                for rule_id, sev, pat, desc in _A3_PY_RULES:
                    if rule_id == "A3_OPENSSL_EVP_MD_CTX_REUSE" and "EVP_MD_CTX_reset" in txt:
                        continue
                    for m in pat.finditer(txt):
                        findings.append({
                            "rule_id": rule_id,
                            "severity": sev,
                            "file": rel,
                            "line": txt.count("\n", 0, m.start()) + 1,
                            "detail": desc,
                        })
            elif p.suffix.lower() in (".c", ".h"):
                for rule_id, sev, pat, desc in _A3_C_RULES:
                    for m in pat.finditer(txt):
                        findings.append({
                            "rule_id": rule_id,
                            "severity": sev,
                            "file": rel,
                            "line": txt.count("\n", 0, m.start()) + 1,
                            "detail": desc,
                        })

    sev_counts: dict[str, int] = {}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    blocking = sum(1 for f in findings if f["severity"] in ("CRITICAL", "HIGH", "MEDIUM"))
    verdict = "PASS" if blocking == 0 else "FAIL_CLOSED"
    return {
        "ok": verdict == "PASS",
        "verdict": verdict,
        "target": str(root),
        "files_scanned": scanned,
        "merkle_root": h.hexdigest(),
        "severity_counts": sev_counts,
        "finding_count": len(findings),
        "findings": findings,
    }


def render_edge_bundle(domain: str = "example.com") -> dict[str, Any]:
    host = validate_public_hostname(domain)
    caddyfile = """__DOMAIN__ {
    tls {
        protocols tls1.3
        curves x25519mlkem768 x25519
    }
    header {
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Referrer-Policy "strict-origin-when-cross-origin"
        X-PQC-Defense-Suite "X25519MLKEM768+pqc_web_v1"
        X-PQC-Agility-Manifest "/.well-known/pqc-agility.json"
    }
    reverse_proxy 127.0.0.1:8080
}
""".replace("__DOMAIN__", host)

    nginx_conf = """server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name __DOMAIN__;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
    ssl_prefer_server_ciphers off;
    ssl_session_tickets off;
    ssl_early_data off;

    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header X-PQC-Defense-Suite "X25519MLKEM768+pqc_web_v1" always;
    add_header X-PQC-Agility-Manifest "/.well-known/pqc-agility.json" always;

    location = /.well-known/pqc-agility.json {
        default_type "application/json; charset=utf-8";
        try_files $uri =404;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
""".replace("__DOMAIN__", host)

    return {
        "ok": True,
        "domain": host,
        "artifacts": {"Caddyfile": caddyfile, "nginx_pqc.conf": nginx_conf},
    }


def verify_live_site(domain: str, timeout_s: int = 10) -> dict[str, Any]:
    host = validate_public_hostname(domain)
    surf = discover_surface(host, timeout_s=timeout_s)
    manifest_url = f"https://{host}/.well-known/pqc-agility.json"
    req = urllib.request.Request(manifest_url, headers={"User-Agent": "pqc-web-defense-check/1.0"})
    m_status = 0
    m_error = ""
    sig_verify: dict[str, Any] = {}
    ossl = _openssl_version_info()

    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            m_status = int(resp.status)
            raw = resp.read(262144)  # cap at 256 KiB
        data = json.loads(raw.decode("utf-8"))
        pubs = data.get("public_keys", {}).get("pubs", {})
        sigs = data.get("hybrid_signature", {}).get("sigs", {})
        dmsg_b64 = data.get("hybrid_signature", {}).get("domain_msg_b64", "")
        if ossl["supports_pqc_cli"] and dmsg_b64:
            dmsg = base64.urlsafe_b64decode(dmsg_b64.encode("ascii"))
            with tempfile.TemporaryDirectory(prefix="pqcd_v_") as td:
                mp = Path(td) / "msg.bin"
                mp.write_bytes(dmsg)
                for alg in ("ML-DSA-65", "SLH-DSA-SHA2-128f"):
                    if alg not in pubs or alg not in sigs:
                        sig_verify[alg] = False
                        continue
                    pp = Path(td) / f"{alg}.pub"
                    sp = Path(td) / f"{alg}.sig"
                    pp.write_bytes(base64.urlsafe_b64decode(pubs[alg].encode("ascii")))
                    sp.write_bytes(base64.urlsafe_b64decode(sigs[alg].encode("ascii")))
                    proc = subprocess.run(
                        [OPENSSL_BIN, "pkeyutl", "-verify", "-inkey", str(pp), "-pubin", "-rawin", "-in", str(mp), "-sigfile", str(sp)],
                        capture_output=True,
                        timeout=10,
                        shell=False,
                    )
                    sig_verify[alg] = proc.returncode == 0
        else:
            sig_verify = {
                "present_algs": sorted(sigs.keys()),
                "has_mldsa": any(k.startswith("ML-DSA") for k in sigs),
                "has_slhdsa": any(k.startswith("SLH-DSA") for k in sigs),
                "local_openssl_supports_pqc_verify": False,
            }
    except urllib.error.HTTPError as exc:
        m_status = int(exc.code)
        m_error = f"HTTP {exc.code}"
    except Exception as exc:
        m_error = str(exc)

    pqc_tls = bool(surf.get("tls", {}).get("pqc_hybrid_negotiated"))
    has_dual = (
        m_status == 200
        and not m_error
        and (
            all(sig_verify.get(a) is True for a in ("ML-DSA-65", "SLH-DSA-SHA2-128f"))
            if ossl["supports_pqc_cli"]
            else bool(sig_verify.get("has_mldsa") and sig_verify.get("has_slhdsa"))
        )
    )
    score = 0
    if surf.get("tls", {}).get("tls13"):
        score += 20
    if pqc_tls:
        score += 50
    hsts_val = surf.get("security_headers", {}).get("strict-transport-security", "")
    m_hsts = re.search(r"max-age=(\d+)", hsts_val)
    if m_hsts and int(m_hsts.group(1)) >= 31536000:
        score += 15
    if "MISSING_X_FRAME_OPTIONS" not in surf["gaps"] and "MISSING_X_CONTENT_TYPE_OPTIONS" not in surf["gaps"]:
        score += 15
    elif "MISSING_X_FRAME_OPTIONS" not in surf["gaps"] or "MISSING_X_CONTENT_TYPE_OPTIONS" not in surf["gaps"]:
        score += 8

    if score >= 90 and has_dual:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 50:
        grade = "C"
    elif score >= 30:
        grade = "D"
    else:
        grade = "F"
    return {
        "ok": surf["ok"] and pqc_tls,
        "domain": host,
        "score": score,
        "grade": grade,
        "agility_bonus": has_dual,
        "surface": surf,
        "manifest_url": manifest_url,
        "manifest_http_status": m_status,
        "manifest_error": m_error,
        "signature_verification": sig_verify,
    }


def run_blind_audit(target_dir: str) -> dict[str, Any]:
    parent_pid = os.getpid()
    pkg_root = str(Path(__file__).resolve().parents[1])
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{pkg_root}:{env.get('PYTHONPATH', '')}" if env.get("PYTHONPATH") else pkg_root
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "pqcd.cli", "a3-audit", "--target", str(Path(target_dir).resolve()), "--with-pid"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        shell=False,
    )
    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        return {"ok": False, "verdict": "FAIL_CLOSED", "parent_pid": parent_pid, "auditor_pid": -1, "error": (proc.stderr or "empty")[:250]}
    res = json.loads(proc.stdout)
    res["parent_pid"] = parent_pid
    if res.get("auditor_pid") == parent_pid:
        res["ok"] = False
        res["verdict"] = "FAIL_CLOSED"
        res["error"] = "PROCESS_ISOLATION_VIOLATED"
    return res
