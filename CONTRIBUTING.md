# Contributing to `pqc-web-defense`

We welcome bug reports, cryptographic reviews, negative-control test cases, and clean pure-Python stdlib / OpenSSL EVP improvements.

## Non-Negotiable Security Rules
1. **Zero custom ciphers:** Only NIST/IETF standardized primitives (`X25519`, `ML-KEM`, `ML-DSA`, `SLH-DSA`, `AES-256-GCM`, `ChaCha20-Poly1305`, `SHA-3`, `SHA-512`, `BLAKE2b`) backed by OpenSSL EVP.
2. **Zero benchmark shortcuts:** No speculative secret rings, no runtime `gcc` compilation, no hand-rolled CPython ABI structs, no unsynchronized key/verify memo caches, and never reuse an OpenSSL `EVP_MD_CTX` across `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex` calls without `EVP_MD_CTX_reset` or per-call isolation.
3. **Negative controls required:** Any new security rule or bug fix must include a seeded failing fixture proving the check catches the defect.

## Local Development & Verification

```bash
git clone https://github.com/mdalexandre/pqc-web-defense.git
cd pqc-web-defense
pip install -e .
python3 -B -m unittest discover -s tests -v
pqcd mcp-guard --self-test
pqcd blind-audit --target .
```
