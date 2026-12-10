## Summary
- What changed and why?

## Security & Verification Checklist
- [ ] Zero custom cryptographic primitives added (OpenSSL EVP / NIST standards only)
- [ ] Zero `shell=True`, `os.system()`, `eval()`, `exec()`, or runtime C compilation
- [ ] `python3 -B -m unittest discover -s tests -v` passes
- [ ] `pqcd blind-audit --target .` returns `verdict: PASS` (`0` findings)
- [ ] Any cryptographic bug fix includes a failing negative-control regression test
