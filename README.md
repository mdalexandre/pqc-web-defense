<p align="center">
  <img src="assets/pqc-web-defense-logo.png" alt="pqc-web-defense: shattered classical padlock revealing an interlocked cobalt lattice and emerald hash monolith" width="780" />
</p>

# `pqc-web-defense`

**Audited Post-Quantum & Crypto-Agile Web Defense Toolkit (`NIST FIPS 203 / 204 / 205`)**

Zero custom cryptography. Pure Python stdlib + OpenSSL EVP. Includes a pure-Python RFC 8446 `X25519MLKEM768` wire probe, dual-signed (`ML-DSA-65 + SLH-DSA-SHA2-128f`) agility manifest generator, fail-closed A3 anti-shortcut auditor, and a 1-command rollback Ubuntu 22.04 side-by-side Nginx `1.28.3` + OpenSSL `3.5.10 LTS` installer.

- **Live Free Checker:** [`https://sincllm.com/tools/pqc-check/`](https://sincllm.com/tools/pqc-check/)
- **Full Audit & Engineering Teardown:** [`https://sincllm.com/blog/post-quantum-web-defense-ai-audit`](https://sincllm.com/blog/post-quantum-web-defense-ai-audit)
- **Live Reference Endpoints:** [`https://sincllm.com/.well-known/pqc-agility.json`](https://sincllm.com/.well-known/pqc-agility.json) · [`https://faacademy.tech/.well-known/pqc-agility.json`](https://faacademy.tech/.well-known/pqc-agility.json)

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

# 2. Audit any repository for A3 benchmark-cheating / memory-safety defects
pqcd blind-audit --target .

# 3. Generate RFC-1123-validated Nginx + Caddy PQC configs
pqcd render-edge --domain example.com

# 4. Run the test suite (stdlib unittest, zero dependencies)
python3 -m unittest discover -s tests -v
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
