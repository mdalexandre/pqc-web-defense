"""Hybrid PQC web AEAD: HybridKEMSuite (X25519 + ML-KEM-768) + OpenSSL AES-256-GCM / ChaCha20-Poly1305.

Construction (KEM-DEM):
  1. `HybridKEMSuite.encap` yields a QROM-combined shared secret bound to every
     constituent ciphertext, public key, and the suite_id.
  2. A 256-bit DEM key is derived with HMAC-SHA3-256 (HKDF-expand style) under a
     label binding suite_id + AEAD algorithm.
  3. The AEAD AAD is a length-prefixed transcript of the label, suite_id, AEAD
     algorithm, the full KEM ciphertext set, and the caller `aad`.
  4. A fresh random 96-bit nonce is drawn per `seal` from `secrets`.

Any bit-flip in ciphertext, tag, nonce, aad, or a KEM ciphertext makes `open`
raise `ValueError` (fail closed; no unauthenticated plaintext is released).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

from pqc_defense.combiner import HybridKEMSuite, _b64d, _b64e, _len_prefixed
from pqc_defense.primitives import (
    AEAD_NONCE_BYTES,
    ALLOWED_AEADS,
    aead_decrypt,
    aead_encrypt,
    zeroize,
)

_KDF_LABEL = b"PQCWD-V2-HYBRID-AEAD-KEY"
_AAD_LABEL = b"PQCWD-V2-HYBRID-AEAD-AAD"


class HybridWebAEAD:
    """Hybrid post-quantum authenticated encryption for web payloads."""

    def __init__(
        self,
        suite_id: str = "hyb_aead_v2",
        kem_algs: tuple[str, ...] = ("X25519", "ML-KEM-768"),
        aead_alg: str = "AES-256-GCM",
    ) -> None:
        if aead_alg not in ALLOWED_AEADS:
            raise ValueError(f"unsupported AEAD algorithm: {aead_alg}")
        self.suite_id = suite_id
        self.aead_alg = aead_alg
        self.kem = HybridKEMSuite(suite_id, tuple(kem_algs))

    # ------------------------------------------------------------------
    def keygen(self) -> tuple[dict[str, Any], dict[str, Any]]:
        return self.kem.keygen()

    def _context(self) -> bytes:
        return _len_prefixed([_KDF_LABEL, self.suite_id.encode("utf-8"), self.aead_alg.encode("ascii")])

    def _dem_key(self, shared_secret: bytes) -> bytearray:
        return bytearray(hmac.new(shared_secret, self._context() + b"\x01", hashlib.sha3_256).digest())

    def _aad(self, cts: dict[str, str], aad: bytes) -> bytes:
        return _len_prefixed([
            _AAD_LABEL,
            self.suite_id.encode("utf-8"),
            self.aead_alg.encode("ascii"),
            *[a.encode("utf-8") + b"=" + cts[a].encode("ascii") for a in self.kem.kem_algs],
            bytes(aad),
        ])

    # ------------------------------------------------------------------
    def seal(self, pub_bundle: dict[str, Any], plaintext: bytes, aad: bytes = b"") -> dict[str, Any]:
        if not isinstance(plaintext, (bytes, bytearray)) or not isinstance(aad, (bytes, bytearray)):
            raise TypeError("plaintext and aad must be bytes")
        env = self.kem.encap(pub_bundle, context=self._context())
        ss = bytearray(env.pop("shared_secret"))
        key = self._dem_key(bytes(ss))
        zeroize(ss)
        nonce = secrets.token_bytes(AEAD_NONCE_BYTES)
        try:
            ct, tag = aead_encrypt(self.aead_alg, bytes(key), nonce, bytes(plaintext), self._aad(env["cts"], aad))
        finally:
            zeroize(key)
        return {
            "suite_id": self.suite_id,
            "aead": self.aead_alg,
            "kem": env,
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ct),
            "tag": _b64e(tag),
        }

    def open(self, priv_bundle: dict[str, Any], box: dict[str, Any], aad: bytes = b"") -> bytes:
        try:
            if not isinstance(box, dict) or not isinstance(aad, (bytes, bytearray)):
                raise ValueError("malformed box")
            if box.get("suite_id") != self.suite_id or box.get("aead") != self.aead_alg:
                raise ValueError("suite/aead downgrade or mismatch")
            env = box.get("kem")
            if not isinstance(env, dict) or not isinstance(env.get("cts"), dict):
                raise ValueError("malformed KEM envelope")
            if set(env["cts"].keys()) != set(self.kem.kem_algs):
                raise ValueError("KEM component mismatch")
            nonce = _b64d(box.get("nonce"))
            ct = _b64d(box.get("ciphertext")) if box.get("ciphertext") != "" else b""
            tag = _b64d(box.get("tag"))
            ss = bytearray(self.kem.decap(priv_bundle, env, context=self._context()))
            key = self._dem_key(bytes(ss))
            zeroize(ss)
            try:
                return aead_decrypt(self.aead_alg, bytes(key), nonce, ct, tag, self._aad(env["cts"], aad))
            finally:
                zeroize(key)
        except ValueError:
            raise
        except Exception as exc:  # fail closed on any parser/type error
            raise ValueError("AEAD box rejected") from exc
