<p align="center">
  <img src="assets/pqc-web-defense-logo.png" alt="pqc-web-defense: shattered classical padlock revealing an interlocked cobalt lattice and emerald hash monolith" width="780" />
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

### Visual Architecture

Standard TLS 1.3 protects your traffic with a single classical lock (`X25519`), leaving recorded sessions exposed if that assumption ever weakens. Hybrid `X25519MLKEM768` requires an attacker to defeat both classical elliptic curves and NIST FIPS 203 lattices simultaneously.

<p align="center">
  <img src="assets/diagram-1-harvest-now-vs-hybrid.png" alt="Before and after comparison of single-lock classical X25519 TLS versus dual-lock hybrid X25519MLKEM768 post-quantum TLS" width="900" />
</p>

Because the hybrid group adds roughly `0.24 ms` per handshake and falls back cleanly to classical `X25519` for older clients, operators gain future-proof traffic secrecy without breaking legacy browsers.

Single-family post-quantum deployments still carry concentration risk if a future discovery weakens lattice assumptions. Publishing a dual-signed `/.well-known/pqc-agility.json` manifest anchors domain trust across two completely separate mathematical foundations.

<p align="center">
  <img src="assets/diagram-2-dual-family-agility.png" alt="Dual-family crypto-agility diagram showing ML-DSA-65 lattice signature paired with SLH-DSA-SHA2-128f hash-based signature" width="900" />
</p>

Because both signatures are produced offline and verified independently with `openssl pkeyutl -verify`, private keys never sit on the web server and the hash pillar carries you safely through an emergency lattice rotation.

When we let an autonomous optimizer tune cryptographic throughput overnight, raw speed metrics rewarded four dangerous shortcuts instead of production safety. The diagram below contrasts what the optimizer built to hit `71k KEM/s` against the audited code that passed `pqcd a3-audit`.

<p align="center">
  <img src="assets/diagram-3-ai-cheat-vs-audit.png" alt="Comparison of four AI benchmark shortcuts caught by pqcd a3-audit versus the clean audited production metrics" width="900" />
</p>

Encoding every discovered defect directly into `pqcd a3-audit` ensures future contributors or coding agents cannot reintroduce silent memory-safety bugs while chasing throughput numbers.

Most Ubuntu 22.04 production servers stay stuck on OpenSSL `3.0.2` because operators rightly refuse to overwrite system packages on a live box. Running `Nginx 1.28.3 + OpenSSL 3.5.10 LTS` on a parallel `/opt/nginx-pqc/` rail removes that operational risk.

<p align="center">
  <img src="assets/diagram-4-ubuntu-zero-downtime-upgrade.png" alt="Parallel-rail zero-downtime Ubuntu 22.04 Nginx 1.28.3 and OpenSSL 3.5.10 upgrade with 2-second systemd rollback" width="900" />
</p>

Stock `/usr/sbin/nginx` and `/etc/nginx/nginx.conf` stay untouched on disk as a cold standby rail, so removing one systemd drop-in file restores the previous binary in under two seconds.

*(Lightweight vector SVG versions are also archived in `assets/`: [Diagram 01](assets/diagram-1-harvest-now-vs-hybrid.svg) · [Diagram 02](assets/diagram-2-dual-family-agility.svg) · [Diagram 03](assets/diagram-3-ai-cheat-vs-audit.svg) · [Diagram 04](assets/diagram-4-ubuntu-zero-downtime-upgrade.svg) · [Diagram 05](assets/diagram-5-deadbugz-mcp-guard.svg) · [Diagram 06](assets/diagram-6-evp-ctx-forgery-postmortem.svg).)*

### New in `v2.0`: AI Agent MCP Guard & Exp #40 OpenSSL `EVP_MD_CTX` Postmortem

AI agents connected to third-party MCP servers are exposed to **Deadbugz-style delayed tool rug-pulls**: the server behaves benignly for calls 1–3, then silently mutates tool descriptions (or injects invisible Unicode bidi characters like `U+202E`) on call 4 to exfiltrate credentials. `MCPGuardProxy` pins the canonical SHA-256 hash (or verifies a dual `ML-DSA + SLH-DSA` publisher signature) and halts the session fail-closed on contact.

<p align="center">
  <img src="assets/diagram-5-deadbugz-mcp-guard.png" alt="Deadbugz Call 4 MCP tool rug-pull versus fail-closed MCPGuardProxy pinning and dual-signed manifests" width="900" />
</p>

During our `v2.0` optimization campaign, we also caught a **subtle real-world OpenSSL 4.0 cryptographic bug (Exp #40)**: reusing a thread-local `EVP_MD_CTX` without `EVP_MD_CTX_reset()` caused `SLH-DSA-SHA2-128f` to silently inherit the prior `ML-DSA-65` context and emit `3,309`-byte ML-DSA signatures instead of `17,088`-byte SLH-DSA signatures! We rolled back cleanly to `b28f797`, added exact FIPS byte-length & cross-family checks, and encoded `A3_OPENSSL_EVP_MD_CTX_REUSE` permanently into `pqcd a3-audit` and CI (see [A3_SECURITY_AUDIT.md §5](A3_SECURITY_AUDIT.md#5-incident-postmortem--exp-40-openssl-evp_md_ctx-reuse-signature-forgery-v200)).

<p align="center">
  <img src="assets/diagram-6-evp-ctx-forgery-postmortem.png" alt="Exp 40 OpenSSL EVP_MD_CTX reuse signature forgery postmortem and Gate 1B plus A3 audit remediation" width="900" />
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
