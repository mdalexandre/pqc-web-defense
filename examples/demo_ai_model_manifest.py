#!/usr/bin/env python3
"""10-second demo: streaming SHA-512 artifact hashing (68 KB peak RAM) + optional OpenSSL 3.5+ dual-family signing."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pqc_defense.manifests import hash_file_sha512
from pqc_defense.primitives import HAS_LIBCRYPTO


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        shard = Path(td) / "model-weights-001.bin"
        shard.write_bytes(os.urandom(2 * 1024 * 1024))
        tracemalloc.start()
        digest, size = hash_file_sha512(shard)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        out = {
            "artifact": shard.name,
            "size_bytes": size,
            "sha512_prefix": digest[:32] + "...",
            "peak_ram_kb": round(peak_bytes / 1024.0, 2),
            "native_openssl_pqc_ready": HAS_LIBCRYPTO,
        }
        if HAS_LIBCRYPTO:
            from pqc_defense.combiner import HybridSignatureSuite
            from pqc_defense.manifests import sign_manifest, verify_manifest

            suite = HybridSignatureSuite("pqc-sig-v3", ("ML-DSA-65", "SLH-DSA-SHA2-128f"))
            pub, priv = suite.keygen()
            signed = sign_manifest(priv, Path(td), artifact_type="ai-model-weights", suite=suite)
            out["dual_signed_bundle_bytes"] = len(json.dumps(signed, separators=(",", ":")).encode("utf-8"))
            out["dual_signature_verified"] = verify_manifest(pub, signed, Path(td), suite=suite, strict_files=True)

        print(json.dumps(out, indent=2, sort_keys=True))
        assert size == 2 * 1024 * 1024 and len(digest) == 128
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
