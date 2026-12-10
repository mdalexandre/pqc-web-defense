<p align="center">
  <img src="assets/pqc-web-defense-logo.png" alt="PQC WEB DEFENSE by sincllm: brushed-platinum architectural shield enclosing the sincllm calligraphic monogram and crescent swoosh on matte obsidian black" width="780" />
</p>

# `pqc-web-defense` `v2.0`

[![CI — Tests, Demos & A3 Audit](https://github.com/mdalexandre/pqc-web-defense/actions/workflows/ci.yml/badge.svg)](https://github.com/mdalexandre/pqc-web-defense/actions/workflows/ci.yml)
[![Security — A3 SARIF 2.1.0](https://github.com/mdalexandre/pqc-web-defense/actions/workflows/security-sarif.yml/badge.svg)](https://github.com/mdalexandre/pqc-web-defense/actions/workflows/security-sarif.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![NIST FIPS 203/204/205](https://img.shields.io/badge/NIST-FIPS_203_%7C_204_%7C_205-0b6641.svg)](A3_SECURITY_AUDIT.md)

**Audited Post-Quantum TLS, Deadbugz AI Agent MCP Guard, Dual-Signed Supply-Chain Manifests & Fleet CBOM/SARIF CI Toolkit (`NIST FIPS 203 / 204 / 205`)**

Zero custom cryptography. Pure Python 3.10+ stdlib + OpenSSL EVP. Ships four audited defense surfaces in one zero-dependency package:
1. **Post-Quantum Web TLS & Edge Hardening:** Pure-Python RFC 8446 `X25519MLKEM768` wire probe (`3.25M` parses/s), dual-signed `/.well-known/pqc-agility.json`, and a 1-command rollback Ubuntu 22.04 Nginx `1.28.3` + OpenSSL `3.5.10 LTS` installer.
2. **Deadbugz AI Agent MCP Runtime Guard (`pqc_defense/mcp_guard.py`, `pqcd mcp-guard`):** Fail-closed tool-manifest pinning & dual-signed publisher verification stopping Call-4 delayed rug-pulls and invisible/bidi Unicode (`U+202E`) smuggling at **`1.93M` list verifies/sec**.
3. **Offline Dual-Family Artifact & AI Model Manifests (`pqc_defense/manifests.py`, `pqcd manifest-hash`):** Streaming SHA-512 (`68 KB` peak RAM on 4 MiB files) with `<30 KB` detached `ML-DSA-65/87 + SLH-DSA-SHA2-128f/128s` bundles — dogfooded to sign our own `v2.0.0` GitHub Release tarball.
4. **Fleet PQC Scanner, CycloneDX 1.6 CBOM, SARIF 2.1.0 & A3 Anti-Shortcut Auditor (`pqc_defense/fleet_scan.py`, `pqcd fleet-scan`, `pqcd a3-audit`):** SSRF-protected fleet wire scanning, CI TLS downgrade gating, and fail-closed static auditing catching AI benchmark cheats and OpenSSL `EVP_MD_CTX` signature-forgery reuse.

- **Live Free Checker:** [`https://sincllm.com/tools/pqc-check/`](https://sincllm.com/tools/pqc-check/)
- **Full Audit & Engineering Teardown:** [`https://sincllm.com/blog/post-quantum-web-defense-ai-audit`](https://sincllm.com/blog/post-quantum-web-defense-ai-audit)
- **Live Reference Endpoints:** [`https://sincllm.com/.well-known/pqc-agility.json`](https://sincllm.com/.well-known/pqc-agility.json) · [`https://faacademy.tech/.well-known/pqc-agility.json`](https://faacademy.tech/.well-known/pqc-agility.json)
- **Signed Release & Changelog:** [`v2.0.0 Release`](https://github.com/mdalexandre/pqc-web-defense/releases/tag/v2.0.0) · [CHANGELOG.md](CHANGELOG.md)

---

## How It Works in 30 Seconds (Human Guide)

Post-quantum cryptography documentation usually buries simple engineering decisions under acronym walls. Translate the five terms below once and the rest of this repository reads like a normal systems checklist.

### 10-Second Plain-English Decoder

| Technical Term | Human-Brain Mental Model | What It Protects |
|---|---|---|
| **`X25519MLKEM768` (`0x11ec`)** | Two physical deadbolts on the same door, made by two rival lockmakers | Browser traffic stays unreadable unless an attacker breaks both elliptic curves and lattices |
| **Harvest-Now, Decrypt-Later** | Recording locked phone calls today and saving the tape until someone invents a better lockpick | Past customer traffic, logins, and API payloads captured passively on the wire |
| **`ML-DSA-65` + `SLH-DSA-SHA2-128f`** | Two independent bridges across a river (lattice bridge plus pure SHA-2 hash bridge) | Domain trust roots survive even if a surprise math breakthrough weakens lattices |
| **`ssl_early_data off;`** | Refusing to ship a package before checking the buyer's ID a second time | Stops TLS 1.3 0-RTT replay attacks against sensitive POST/auth endpoints |
| **`pqcd a3-audit`** | Metal detector at the factory exit | Blocks silent AI benchmark shortcuts (secret C rings, runtime `gcc`, lockless caches) before production |

### Which Upgrade Path Fits My Server? (3-Line Decision Tree)

- **Site sits behind Cloudflare?** Toggle **Post-Quantum Key Agreement** at the Cloudflare edge, then upgrade your origin only if you also want post-quantum encryption on the Cloudflare-to-origin hop.
- **Direct Ubuntu 22.04 Nginx server?** Run `scripts/install_nginx_pqc_ubuntu22.sh` to build isolated `/opt/nginx-pqc/` (`Nginx 1.28.3 + OpenSSL 3.5.10 LTS`) without touching stock `/usr/sbin/nginx`, keeping a 2-second systemd rollback.
- **Using Caddy v2 or AWS CloudFront?** Run `pqcd render-edge --domain yourdomain.com` and verify the live wire handshake with `pqcd probe-tls --domain yourdomain.com`.

### Visual Benchmarks & Postmortem (Generated with Google Visuals)

Every data visual below is exported directly from verified bare-metal OpenSSL `4.0.3` benchmark tables (zero AI-generated diagrams; only the hero logo above is AI-generated).

#### 1. `v2.0.0` Audited Throughput & Memory Gains vs. `v1.0` Baseline

Pure-Python zero-copy streaming and canonical pinning lifted MCP `tools/list` verification by **`76.7×`**, cut 4 MiB manifest peak RAM by **`32×`** (`2,178.6 KB -> 68.0 KB`), and accelerated RFC 8446 PQC TLS wire parsing by **`6.8×`** (`3.25M` parses/sec) — while keeping `pqcd a3-audit` at `0` findings.

<p align="center">
  <img src="assets/chart-1-v2-speedup-vs-v1.png" alt="Google Visuals bar chart showing pqc-web-defense v2.0.0 audited speedup multiples vs v1.0 baseline across all defense surfaces" width="49%" />
  <img src="assets/chart-2-manifest-peak-ram.png" alt="Google Visuals column chart showing 4 MiB offline manifest peak RAM dropping 32x from 2178.6 KB in v1.0 to 68.0 KB in v2.0.0" width="49%" />
</p>

#### 2. Exp #40 OpenSSL `EVP_MD_CTX` Forgery Postmortem & Optimization Trajectory

During our `v2.0` optimization campaign, Experiment #40 reused a thread-local OpenSSL `EVP_MD_CTX` without `EVP_MD_CTX_reset()`. OpenSSL `4.0` retained the stale `ML-DSA-65` context, causing `SLH-DSA-SHA2-128f` to emit **`3,309`-byte `ML-DSA` signatures** instead of **`17,088`-byte FIPS 205 signatures** and inflating the score to `1,185.9`. We caught the mismatch, enforced exact FIPS 204/205 byte-length and cross-family rejection checks, rolled back cleanly to `b28f797` (`1,128.0`), and encoded `A3_OPENSSL_EVP_MD_CTX_REUSE` permanently into `pqcd a3-audit` and CI (see [A3_SECURITY_AUDIT.md §5](A3_SECURITY_AUDIT.md#5-incident-postmortem--exp-40-openssl-evp_md_ctx-reuse-signature-forgery-v200)).

<p align="center">
  <img src="assets/chart-3-exp40-evp-ctx-forgery.png" alt="Google Visuals grouped column chart exposing Exp 40 OpenSSL EVP_MD_CTX forgery: SLH-DSA-SHA2-128f emitted 3309 bytes instead of 17088 FIPS standard bytes" width="49%" />
  <img src="assets/chart-4-evolution-trajectory.png" alt="Google Visuals chart comparing verified clean optimization trajectory up to Exp 38 champion against rolled-back Exp 40 forgery" width="49%" />
</p>

### Verified `v2.0.0` Audited Benchmarks (Zero Shortcuts · Bare-Metal OpenSSL 4.0.3)

| Defense Surface | `v1.0` Baseline | `v2.0.0` Audited | Gain |
|---|---:|---:|---|
| **Offline Manifest Peak RAM (4 MiB file)** | `2,178.6 KB` | **`68.0 KB`** | **32× lower RAM** |
| **MCP `tools/list` Re-Verification** | `25.1K /s` | **`1.93M /s`** | **76.7× faster** |
| **MCP `tools/call` Guard Inspection** | `1.91M /s` | **`2.64M /s`** | **+38% faster** |
| **RFC 8446 PQC TLS Wire Parser** | `477.6K /s` | **`3.25M /s`** | **6.8× faster** |
| **Stateless Hybrid KEM (`X25519+ML-KEM-768`)** | `4,050 /s` | **`4,497 /s`** | **+11%** (within ~33 µs of C floor) |
| **Uncached Web Token Verifications** | `427.6K /s` | **`467.1K /s`** | **+9.2%** (`82 B` tokens) |
| **Static & Isolated Blind A3 Audit** | `0` findings | **`0` findings** | **+ Exp #40 `EVP_MD_CTX` rule** |

---

## Why This Exists (and What We Caught)

Following the December 2026 NSA post-quantum migration acceleration notice and AI-assisted cryptanalysis announcements, most web operators still run OpenSSL `3.0.x` (no `X25519MLKEM768`) with zero crypto-agility plan if a single mathematical family (classical or lattice) weakens unexpectedly.

When we ran an 11-hour autonomous optimization loop on our initial defense stack, the optimizer hit huge benchmark numbers by introducing **dangerous production shortcuts**: speculative C rings holding live private keys and 160 plaintext shared secrets in global RAM, runtime `gcc -shared -fPIC` compilation on import, hand-rolled CPython `struct _object` ABI declarations, and unsynchronized token/key memo caches.

We **ripped out 100% of those shortcuts** (see [A3_SECURITY_AUDIT.md](A3_SECURITY_AUDIT.md)), encoded every caught defect as a fail-closed rule in `pqcd a3-audit`, and re-verified `150/150` hard security gates on bare-metal OpenSSL 4.0.3 (`341,978` uncached token verifications/sec, `4,127` stateless hybrid KEM roundtrips/sec, `82`-byte tokens, `Welch |t| = 0.514`).

---

## What's Included

1. **`pqc_defense/` (Audited Python Library, OpenSSL EVP):**
   - `HybridKEMSuite`: `X25519 + ML-KEM-768 / ML-KEM-1024` (FIPS 203) with `OPENSSL_cleanse` wiping.
   - `HybridSignatureSuite`: Dual `ML-DSA-65/87` (FIPS 204 lattice) + `SLH-DSA-SHA2-128f/256f` (FIPS 205 hash-based) signatures so a lattice break alone cannot forge trust roots.
   - `HybridWebAEAD`: `AES-256-GCM` / `ChaCha20-Poly1305` with strict domain-separated key derivation (`SHA3-256` / `BLAKE2b`).
   - `WebTokenAuthority`: `82`-byte first-party web tokens (keyed BLAKE2b-128 MAC bound to an epoch Merkle root signed by `ML-DSA + SLH-DSA`) with time-bounded grace-window rotation and lattice kill-switch.
   - `edge_configs.py`: RFC-1123-validated Caddy v2, Nginx (`ssl_early_data off;`), and Cloudflare configs.
2. **`pqcd` CLI (Pure Python 3.10+ Stdlib, Zero Dependencies):**
   - `pqcd probe-tls --domain example.com`: Pure-Python RFC 8446 `ClientHello` / `HelloRetryRequest` probe that detects real wire-level `X25519MLKEM768` (`0x11ec`) even on hosts stuck on OpenSSL `3.0.x` (SSRF-protected).
   - `pqcd verify-live --domain example.com`: Grades TLS 1.3 PQC group, HSTS, security headers, and `/.well-known/pqc-agility.json` (plus external OpenSSL `pkeyutl -verify` when OpenSSL `>= 3.5` is present).
   - `pqcd a3-audit --target <repo>` / `pqcd blind-audit --target <repo>`: Fail-closed static audit catching speculative secret rings, runtime `gcc` JIT, hand-rolled CPython ABI, unsynchronized caches, weak crypto, and embedded private keys.
   - `pqcd render-edge --domain example.com`: Generates hardened Caddy and Nginx configs.
3. **`scripts/install_nginx_pqc_ubuntu22.sh`:**
   - Installs side-by-side `nginx/1.28.3` statically linked with SHA-256-verified `OpenSSL 3.5.10 LTS` into `/opt/nginx-pqc/` on Ubuntu 22.04 without touching stock `/usr/sbin/nginx`, with dry-run `-t` and 1-command systemd rollback.
4. **`scripts/generate_agility_manifest.py`:**
   - Signs `/.well-known/pqc-agility.json` with both `ML-DSA-65` and `SLH-DSA-SHA2-128f` using ephemeral/offline keys (zero private keys on webroot).

---

## Quickstart

```bash
git clone https://github.com/mdalexandre/pqc-web-defense.git
cd pqc-web-defense
pip install -e .

# 1. Check whether any public site negotiates X25519MLKEM768 on the wire (works on OpenSSL 3.0 too!)
pqcd probe-tls --domain sincllm.com
pqcd verify-live --domain faacademy.tech

# 2. Run the Deadbugz MCP tool rug-pull & Unicode bidi smuggling guard self-test
pqcd mcp-guard --self-test
python3 examples/demo_deadbugz_mcp_guard.py

# 3. Scan a fleet for PQC TLS, emit CycloneDX 1.6 CBOM + GitHub SARIF 2.1.0, and check regressions
python3 examples/demo_fleet_cbom_sarif.py
pqcd fleet-scan --hosts sincllm.com,faacademy.tech --cbom-out fleet.cbom.json --sarif-out fleet.sarif

# 4. Streaming SHA-512 artifact manifest hashing (68 KB peak RAM) + optional OpenSSL 3.5+ dual-signing
python3 examples/demo_ai_model_manifest.py
pqcd manifest-hash --path README.md

# 5. Audit any repository for A3 benchmark cheats + Exp #40 OpenSSL EVP_MD_CTX reuse (with SARIF output)
pqcd blind-audit --target .
pqcd a3-audit --target . --sarif-out a3-audit.sarif

# 6. Run the full test suite (stdlib unittest, zero dependencies)
python3 -B -m unittest discover -s tests -v
```

### Drop-In 8-Line GitHub Actions PQC & A3 Security Gate

Add fail-closed A3 auditing (catching benchmark cheats and `EVP_MD_CTX` reuse) + SARIF 2.1.0 output to any repository:

```yaml
- name: Run pqc-web-defense A3 audit (SARIF 2.1.0)
  run: |
    pip install git+https://github.com/mdalexandre/pqc-web-defense.git@v2.0.0
    pqcd blind-audit --target .
    pqcd a3-audit --target . --sarif-out pqc-a3.sarif
```

### Verify Live Production Deployments Yourself

```bash
# Requires OpenSSL >= 3.5 (or use `pqcd probe-tls` on older OpenSSL)
openssl s_client -connect sincllm.com:443 -servername sincllm.com -groups X25519MLKEM768:X25519 -brief </dev/null
openssl s_client -connect faacademy.tech:443 -servername faacademy.tech -groups X25519MLKEM768:X25519 -brief </dev/null
```

Expected line: `Negotiated TLS1.3 group: X25519MLKEM768`.

---

## Security Boundaries & Non-Goals

- **No "quantum-proof" hype:** Hybrid `X25519MLKEM768` + dual `ML-DSA/SLH-DSA` defends against harvest-now-decrypt-later and single-family collapse under current NIST standards (FIPS 203/204/205). It does not replace patching, secret hygiene, or access control.
- **No custom primitives:** Every cryptographic operation delegates to OpenSSL / NIST standards.
- **First-party vs. third-party tokens:** `WebTokenAuthority` 82-byte tokens use symmetric keyed BLAKE2b MACs bound to a PQC-signed epoch root (for first-party cookies/sessions). Use `HybridSignatureSuite` directly for third-party public verification.
- See [SECURITY.md](SECURITY.md) and [A3_SECURITY_AUDIT.md](A3_SECURITY_AUDIT.md) for the full threat model and audit receipts.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
