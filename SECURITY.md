# Security Policy

## Cryptographic Design Principles

1. **Zero Custom Primitives:** `pqc-web-defense` never implements custom cryptographic ciphers, curves, or lattice math. Every primitive delegates to audited NIST / IETF standards via OpenSSL (`X25519`, `ML-KEM-768/1024`, `ML-DSA-65/87`, `SLH-DSA-SHA2-128f/256f`, `AES-256-GCM`, `ChaCha20-Poly1305`, `SHA3-256`, `BLAKE2b`).
2. **Defense in Depth Across Independent Mathematical Families:** Live agility manifests require **both** a lattice signature (`ML-DSA-65`, FIPS 204) and a stateless hash-based signature (`SLH-DSA-SHA2-128f`, FIPS 205), so a sudden mathematical break in lattice assumptions alone does not forge trust roots.
3. **Zero Private Keys on Public Web Roots:** Generate and store `ML-DSA` / `SLH-DSA` signing keys offline or in a restricted KMS (`0600` outside webroot). Only public keys and detached signatures belong in `/.well-known/pqc-agility.json`.
4. **SSRF-Safe Network Probing:** `pqcd.tls_probe` enforces strict RFC-1123 hostname validation and resolves DNS prior to connecting, rejecting all loopback, RFC 1918 private, link-local, carrier-grade NAT, multicast, and reserved IP ranges (`ipaddress.ip_address(ip).is_global` must be `True`).
5. **No Custom C Extensions or Runtime Compilation:** See [A3_SECURITY_AUDIT.md](A3_SECURITY_AUDIT.md) for the exact custom C shortcuts (`spec_ring`, runtime `gcc`, hand-rolled `PyObject` ABI) that were caught and permanently banned by `pqcd a3-audit`.

## Explicit Scope Limits

- **Per-Request 82-Byte Web Tokens (`WebTokenAuthority`):** Authenticated with a symmetric keyed BLAKE2b-128 MAC (RFC 7693) bound to an epoch Merkle root signed by `ML-DSA + SLH-DSA`. Designed for first-party cookies/sessions where the verifying server shares epoch authority. For third-party public verification, use `HybridSignatureSuite` directly.
- **No Unbreakable Claims:** Post-quantum hybrid TLS (`X25519MLKEM768`) protects against harvest-now-decrypt-later attacks against classical key exchange under current NIST standards; it does not replace patching, key rotation, or access controls.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `mdalexandre/pqc-web-defense` or email `security@sincllm.com`. Include reproduction steps, affected file and line numbers, and expected vs. observed behavior. Do not open public issues for unpatched vulnerabilities.
