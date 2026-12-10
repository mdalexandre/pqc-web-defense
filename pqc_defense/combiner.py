"""Multi-family hybrid KEM and signature combiners with QROM transcript binding (A3 Audited)."""
from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Any

from pqc_defense.primitives import (
    _b64d_canonical,
    kem_decap,
    kem_encap,
    kem_keygen,
    sig_keygen,
    sig_sign,
    sig_verify,
)


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _b64d(txt: str) -> bytes:
    return _b64d_canonical(txt)


def _len_prefixed(chunks: list[bytes]) -> bytes:
    out = bytearray()
    for ch in chunks:
        out.extend(len(ch).to_bytes(4, "big"))
        out.extend(ch)
    return bytes(out)


def _qrom_combine(
    suite_id: str,
    context: bytes,
    algs: tuple[str, ...],
    secrets: list[bytes],
    ciphertexts: list[bytes],
    pubkeys: list[bytes],
) -> bytes:
    """Dual-PRF QROM-safe combiner binding all secrets, ciphertexts, public keys, and suite_id."""
    domain = b"PQC-WEB-DEFENSE-COMBINER-V1"
    transcript = _len_prefixed([
        domain,
        suite_id.encode("utf-8"),
        context,
        *[a.encode("utf-8") for a in algs],
        *secrets,
        *ciphertexts,
        *pubkeys,
    ])
    h1 = hashlib.sha3_256(transcript).digest()
    h2 = hashlib.sha256(domain + transcript).digest()
    return hashlib.shake_256(h1 + h2 + suite_id.encode("utf-8")).digest(32)


class HybridKEMSuite:
    """Combines multiple independent KEM families so breaking any single family does not leak the key."""

    def __init__(self, suite_id: str, kem_algs: tuple[str, ...] = ("X25519", "ML-KEM-768")) -> None:
        if len(kem_algs) < 2:
            raise ValueError("HybridKEMSuite requires at least 2 KEM algorithms")
        self.suite_id = suite_id
        self.kem_algs = tuple(kem_algs)
        self._kem_algs_list = list(self.kem_algs)

    def keygen(self) -> tuple[dict[str, Any], dict[str, Any]]:
        pubs: dict[str, str] = {}
        privs: dict[str, str] = {}
        for alg in self.kem_algs:
            pub_b, priv_b = kem_keygen(alg)
            pubs[alg] = _b64e(pub_b)
            privs[alg] = _b64e(priv_b)
        return (
            {"suite_id": self.suite_id, "algs": list(self.kem_algs), "pubs": pubs},
            {"suite_id": self.suite_id, "algs": list(self.kem_algs), "privs": privs, "pubs": pubs},
        )

    def encap(self, pub_bundle: dict[str, Any], context: bytes = b"") -> dict[str, Any]:
        if pub_bundle.get("suite_id") != self.suite_id:
            raise ValueError("suite_id mismatch")
        pubs_map = pub_bundle.get("pubs", {})
        pk_list = [_b64d(pubs_map[alg]) for alg in self.kem_algs]
        ct_list: list[bytes] = []
        secrets: list[bytes] = []
        for alg, pk in zip(self.kem_algs, pk_list):
            ct, ss = kem_encap(alg, pk)
            ct_list.append(ct)
            secrets.append(ss)
        cts = {alg: _b64e(ct) for alg, ct in zip(self.kem_algs, ct_list)}
        combined = _qrom_combine(self.suite_id, bytes(context), self.kem_algs, secrets, ct_list, pk_list)
        return {
            "suite_id": self.suite_id,
            "algs": list(self.kem_algs),
            "cts": cts,
            "shared_secret": combined,
        }

    def decap(self, priv_bundle: dict[str, Any], envelope: dict[str, Any], context: bytes = b"") -> bytes:
        if envelope.get("suite_id") != self.suite_id or priv_bundle.get("suite_id") != self.suite_id:
            raise ValueError("suite_id mismatch")
        if list(envelope.get("algs", [])) != self._kem_algs_list:
            raise ValueError("algorithm downgrade or mismatch")
        privs_map = priv_bundle.get("privs", {})
        pubs_map = priv_bundle.get("pubs", {})
        cts_map = envelope.get("cts", {})
        for alg in self.kem_algs:
            if alg not in cts_map:
                raise ValueError(f"missing ciphertext component for {alg}")
        sk_list = [_b64d(privs_map[alg]) for alg in self.kem_algs]
        pk_list = [_b64d(pubs_map[alg]) for alg in self.kem_algs]
        ct_list = [_b64d(cts_map[alg]) for alg in self.kem_algs]
        secrets = [kem_decap(alg, sk, ct) for alg, sk, ct in zip(self.kem_algs, sk_list, ct_list)]
        return _qrom_combine(self.suite_id, bytes(context), self.kem_algs, secrets, ct_list, pk_list)


class HybridSignatureSuite:
    """Combines independent signature families (e.g., lattice ML-DSA + hash-based SLH-DSA)."""

    def __init__(self, suite_id: str, sig_algs: tuple[str, ...] = ("ML-DSA-65", "SLH-DSA-SHA2-128f")) -> None:
        if len(sig_algs) < 2:
            raise ValueError("HybridSignatureSuite requires at least 2 signature algorithms")
        self.suite_id = suite_id
        self.sig_algs = tuple(sig_algs)

    def _domain_msg(self, msg: bytes, context: bytes) -> bytes:
        return _len_prefixed([
            b"PQC-WEB-DEFENSE-SIG-V1",
            self.suite_id.encode("utf-8"),
            ",".join(self.sig_algs).encode("utf-8"),
            context,
            msg,
        ])

    def keygen(self) -> tuple[dict[str, Any], dict[str, Any]]:
        pubs: dict[str, str] = {}
        privs: dict[str, str] = {}
        for alg in self.sig_algs:
            pub_b, priv_b = sig_keygen(alg)
            pubs[alg] = _b64e(pub_b)
            privs[alg] = _b64e(priv_b)
        return (
            {"suite_id": self.suite_id, "algs": list(self.sig_algs), "pubs": pubs},
            {"suite_id": self.suite_id, "algs": list(self.sig_algs), "privs": privs, "pubs": pubs},
        )

    def sign(
        self,
        priv_bundle: dict[str, Any],
        msg: bytes,
        context: bytes = b"",
        *,
        detached: bool = False,
    ) -> dict[str, Any]:
        if priv_bundle.get("suite_id") != self.suite_id:
            raise ValueError("suite_id mismatch")
        dmsg = self._domain_msg(msg, context)
        sigs: dict[str, str] = {}
        for alg in self.sig_algs:
            sk = _b64d(priv_bundle["privs"][alg])
            sigs[alg] = _b64e(sig_sign(alg, sk, dmsg))
        bundle: dict[str, Any] = {
            "suite_id": self.suite_id,
            "algs": list(self.sig_algs),
            "sigs": sigs,
            "detached": bool(detached),
        }
        if not detached:
            bundle["domain_msg_b64"] = _b64e(dmsg)
        return bundle

    def verify(self, pub_bundle: dict[str, Any], msg: bytes, sig_bundle: dict[str, Any], context: bytes = b"") -> bool:
        if not isinstance(sig_bundle, dict) or not isinstance(pub_bundle, dict):
            return False
        if sig_bundle.get("suite_id") != self.suite_id or pub_bundle.get("suite_id") != self.suite_id:
            return False
        if list(sig_bundle.get("algs", [])) != list(self.sig_algs):
            return False
        sigs = sig_bundle.get("sigs")
        pubs = pub_bundle.get("pubs")
        if not isinstance(sigs, dict) or not isinstance(pubs, dict):
            return False
        if set(sigs.keys()) != set(self.sig_algs):
            return False
        dmsg = self._domain_msg(msg, context)
        if "domain_msg_b64" in sig_bundle:
            try:
                claimed_dmsg = _b64d(sig_bundle["domain_msg_b64"])
            except Exception:
                return False
            if not hmac.compare_digest(claimed_dmsg, dmsg):
                return False
        all_ok = True
        for alg in self.sig_algs:
            try:
                pk = _b64d(pubs[alg])
                sg = _b64d(sigs[alg])
                ok = sig_verify(alg, pk, dmsg, sg)
            except Exception:
                ok = False
            all_ok = all_ok and ok
        return bool(all_ok)
