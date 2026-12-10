# Changelog

All notable changes to `pqc-web-defense` are documented in this file.

## [2.0.0] - 2026-12-09 — Multi-Market Frontier Expansion & Exp #40 Audit

### Added
- **Wedge 1 — Offline Detached Dual-Family Manifests (`pqc_defense/manifests.py`, `pqcd manifest-hash`):** Streaming SHA-512 hashing (`68.0 KB` peak RAM on 4 MiB files, 32× lower than baseline), detached `<30 KB` `ML-DSA-65/87 + SLH-DSA-SHA2-128f/128s` bundles regardless of artifact size, and strict rejection of 1-byte tamper, path traversal, symlink escape, and single-family downgrade.
- **Wedge 2 — Deadbugz AI Agent MCP Runtime Guard (`pqc_defense/mcp_guard.py`, `pqcd mcp-guard`):** Fail-closed `MCPGuardProxy`, `canonicalize_tools`, `diff_tools`, `seal_mcp_manifest`, and `verify_mcp_manifest` blocking Call-4 delayed tool-description rug-pulls, invisible/bidi Unicode (`U+202E`) smuggling, and `notifications/tools/list_changed` across 2025 and 2026-07-28 `server/discover` MCP specs (`1.93M` list verifies/s, `2.64M` tool calls/s).
- **Wedge 3 — Fleet PQC TLS Wire Parser, CBOM & SARIF (`pqc_defense/fleet_scan.py`, `pqcd fleet-scan`):** Pure-Python RFC 8446 parser across `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and HRR (`3.25M` parses/s, 6.8× faster), strict SSRF policy blocking IPv6-mapped IPv4 (`::ffff:127.0.0.1`) with opt-in CIDR allowlists, CycloneDX 1.6 CBOM builder, SARIF 2.1.0 emitter, dual-signed posture receipts, and CI TLS downgrade regression gate.
- **Exp #40 OpenSSL `EVP_MD_CTX` Reuse Guard (`A3_OPENSSL_EVP_MD_CTX_REUSE`):** Permanent static rule in `pqcd a3-audit`, native FIPS 204/205 exact signature-length (`3,309 B` / `17,088 B`) & cross-family isolation regression tests, and full incident postmortem in `A3_SECURITY_AUDIT.md`.
- **CI, SARIF, Runnable Demos & Google Visuals:** GitHub Actions matrix (Python 3.10–3.13), native SARIF 2.1.0 upload workflow, 3 zero-dependency `examples/` scripts, 4 native Google Visuals benchmark & postmortem charts (keeping only the hero logo AI-generated), and a `1280x640` GitHub social preview card.
- **Dogfooded Dual-Family Signed Release:** `v2.0.0` release tarball signed offline on OpenSSL 4.0.3 using `pqc_defense.manifests.sign_manifest` (`ML-DSA-65` + `SLH-DSA-SHA2-128f`).

### Improved
- Raw 32-byte RFC 7748 X25519 key handling in `pqc_defense/primitives.py` (`4,497` HybridKEM roundtrips/s, `+11%`).
- Uncached `WebTokenAuthority` verification throughput (`467,108` verifies/s, `+9.2%`).

## [1.0.0] - 2026-12-09 — Initial Audited Web Defense Release
- Audited `HybridKEMSuite`, `HybridSignatureSuite`, `HybridWebAEAD`, `WebTokenAuthority`, `pqcd` CLI, Ubuntu 22.04 side-by-side Nginx 1.28.3 + OpenSSL 3.5.10 LTS installer, A3 static/blind audit, and Diagrams 01–04.
