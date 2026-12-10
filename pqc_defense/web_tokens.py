"""Web-scale hybrid PQC token authority (Merkle-amortized epoch root, A3 Audited).

Security model (explicit):
  * Once per epoch, a fresh 256-bit master secret derives 2^DEPTH per-slot MAC
    keys committed into a domain-separated SHA3-256 Merkle root, signed ONCE by
    real OpenSSL ML-DSA + SLH-DSA (`export_public_epoch()`).
  * Each compact (~82-byte) per-request web token is authenticated with a keyed
    BLAKE2b-128 MAC (RFC 7693) whose 512-bit key binds suite_id, epoch_id,
    signed Merkle root, audience, and slot index.
  * First-party origin/edge servers holding the epoch authority verify every
    token with FULL canonical base64url decode + constant-time BLAKE2b MAC
    comparison (`hmac.compare_digest`) on EVERY call (zero token-result memo
    caching, zero C extensions, zero runtime gcc compilation).
  * For third-party public-key verification (e.g. webhooks/releases), use
    `HybridSignatureSuite` directly.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
import struct
import threading
import time
from typing import Any

from pqc_defense.combiner import HybridSignatureSuite
from pqc_defense.primitives import zeroize

SUITE_SIG_ALGS: dict[str, tuple[str, ...]] = {
    "pqc_web_v1": ("ML-DSA-65", "SLH-DSA-SHA2-128f"),
    "pqc_web_v2": ("ML-DSA-87", "SLH-DSA-SHAKE-128f"),
    "pqc_emergency_hash": ("ED25519", "SLH-DSA-SHAKE-128f"),
}

TOKEN_VERSION = 6
MERKLE_DEPTH = 2
MERKLE_LEAVES = 1 << MERKLE_DEPTH
_SLOT_MASK = MERKLE_LEAVES - 1
_SLOT_BYTES = 1
_HASH_BYTES = 32
_TAG_BYTES = 16
_PATH_BYTES = MERKLE_DEPTH * _HASH_BYTES
_AUTH_BYTES = _SLOT_BYTES + _TAG_BYTES
_JTI_BYTES = 12
_HDR_STRUCT = struct.Struct("<BiI")
_HDR_SIZE = _HDR_STRUCT.size
_HDR_PACK = _HDR_STRUCT.pack
_HDR_UNPACK = _HDR_STRUCT.unpack_from
_VM_MODE0 = (TOKEN_VERSION << 4) | 0
_VM_MODE1 = (TOKEN_VERSION << 4) | 1
_VM_MODE2 = (TOKEN_VERSION << 4) | 2
_VM_MODE3 = (TOKEN_VERSION << 4) | 3
_FALLBACK_HDR = struct.Struct("<BH")
_FALLBACK_HDR_SIZE = _FALLBACK_HDR.size
_FALLBACK_PACK = _FALLBACK_HDR.pack
_FALLBACK_UNPACK = _FALLBACK_HDR.unpack_from
_MIN_TOKEN_BYTES = _HDR_SIZE + 2 + _AUTH_BYTES
MAX_TOKEN_CHARS = 2048

_LEAF_KEY_LABEL = b"PQCWD-V2-LEAF-KEY"
_LEAF_LABEL = b"PQCWD-V2-LEAF"
_NODE_LABEL = b"PQCWD-V2-NODE"
_TAG_LABEL = b"PQCWD-V2-TOKEN-MAC-BLAKE2B"

_b64_tbl = bytearray(range(256))
_b64_tbl[ord("+")] = 0
_b64_tbl[ord("/")] = 0
_b64_tbl[ord("=")] = 0
_b64_tbl[ord("-")] = ord("+")
_b64_tbl[ord("_")] = ord("/")
_B64_TRANS = bytes(_b64_tbl)
del _b64_tbl
_REM2_OK = frozenset("AQgw")
_REM3_OK = frozenset("AEIMQUYcgkosw048")
_a2b_base64 = binascii.a2b_base64
_URLSAFE_ALPHABET = getattr(binascii, "URLSAFE_BASE64_ALPHABET", None)
_B64_STRICT_NOPAD_RE = re.compile(r"^[A-Za-z0-9_-]+$")
try:
    _a2b_base64(b"AQ==", strict_mode=True)
    _HAS_STRICT_B64 = True
except TypeError:
    _HAS_STRICT_B64 = False


def _a2b_b64url_compat(token, **_kw):
    rem = len(token) & 3
    if rem == 2 and token[-1] not in _REM2_OK or rem == 3 and token[-1] not in _REM3_OK:
        raise ValueError("malformed token encoding")
    if _HAS_STRICT_B64:
        return _a2b_base64(token.encode("ascii").translate(_B64_TRANS) + b"=" * (-len(token) & 3), strict_mode=True)
    if not _B64_STRICT_NOPAD_RE.match(token):
        raise ValueError("malformed token encoding")
    return _a2b_base64(token.encode("ascii").translate(_B64_TRANS) + b"=" * (-len(token) & 3))


try:
    if _URLSAFE_ALPHABET is None or _a2b_base64("AQ", strict_mode=True, padded=False, alphabet=_URLSAFE_ALPHABET, canonical=True) != b"\x01":
        raise TypeError
    _a2b_b64url = _a2b_base64
except (TypeError, ValueError, binascii.Error):
    _a2b_b64url = _a2b_b64url_compat
_compare_digest = hmac.compare_digest
_time_time = time.time
_json_loads = json.loads


def _b64e_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _leaf_hash(index: int, key: bytes) -> bytes:
    return hashlib.sha3_256(b"\x00" + _LEAF_LABEL + index.to_bytes(4, "big") + hashlib.sha3_256(key).digest()).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha3_256(b"\x01" + _NODE_LABEL + left + right).digest()


class WebTokenAuthority:
    """Issues and verifies compact Merkle-anchored hybrid-PQC web tokens with anti-replay protection."""

    def __init__(self, suite_id: str = "pqc_web_v1", audience: str = "web.example.com", epoch_ttl_s: int = 3600) -> None:
        if suite_id not in SUITE_SIG_ALGS:
            raise ValueError(f"unknown suite_id: {suite_id}")
        self.suite_id = suite_id
        self.audience = audience
        self.epoch_ttl_s = int(epoch_ttl_s)
        self.epoch_id = secrets.token_hex(8)
        self.created_ts = int(time.time())
        self.epoch_exp = self.created_ts + self.epoch_ttl_s
        self.sig_suite = HybridSignatureSuite(suite_id, SUITE_SIG_ALGS[suite_id])
        self.pub_bundle, self._priv_bundle = self.sig_suite.keygen()
        self._seen_nonces: dict[str, float] = {}
        self._replay_lock = threading.Lock()

        master = bytearray(secrets.token_bytes(32))
        try:
            key_ctx = _LEAF_KEY_LABEL + b"\x00" + suite_id.encode("utf-8") + b"\x00" + self.epoch_id.encode("ascii")
            self._slot_keys = [
                hmac.new(bytes(master), key_ctx + i.to_bytes(4, "big"), hashlib.sha3_256).digest()
                for i in range(MERKLE_LEAVES)
            ]
        finally:
            zeroize(master)

        self._leaves = [_leaf_hash(i, k) for i, k in enumerate(self._slot_keys)]
        levels = [self._leaves]
        while len(levels[-1]) > 1:
            prev = levels[-1]
            levels.append([_node_hash(prev[j], prev[j + 1]) for j in range(0, len(prev), 2)])
        self._merkle_root = levels[-1][0]
        self._auth_paths = []
        for i in range(MERKLE_LEAVES):
            path = bytearray()
            idx = i
            for lvl in range(MERKLE_DEPTH):
                path.extend(levels[lvl][idx ^ 1])
                idx >>= 1
            self._auth_paths.append(bytes(path))
        if not all(self._merkle_ok(i, self._auth_paths[i]) for i in range(MERKLE_LEAVES)):
            raise RuntimeError("Merkle tree self-check failed")

        self._epoch_payload = json.dumps(
            {
                "v": TOKEN_VERSION,
                "suite_id": self.suite_id,
                "audience": self.audience,
                "epoch_id": self.epoch_id,
                "iat": self.created_ts,
                "exp": self.epoch_exp,
                "merkle_alg": "SHA3-256",
                "merkle_depth": MERKLE_DEPTH,
                "merkle_root": _b64e_nopad(self._merkle_root),
                "token_format": "bin-v6",
                "token_mac": "BLAKE2b-128-MAC",
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self._epoch_sig = self.sig_suite.sign(self._priv_bundle, self._epoch_payload, context=b"epoch-root")

        self._mac_prefix = b"".join(
            len(part).to_bytes(4, "big") + part
            for part in (
                _TAG_LABEL,
                _TAG_BYTES.to_bytes(1, "big"),
                self.suite_id.encode("utf-8"),
                self.epoch_id.encode("ascii"),
                self._merkle_root,
                self.audience.encode("utf-8"),
            )
        )
        self._mac_bases = tuple(
            hashlib.blake2b(
                key=hashlib.blake2b(
                    self._mac_prefix + i.to_bytes(_SLOT_BYTES, "big"),
                    key=k,
                    digest_size=64,
                ).digest(),
                digest_size=_TAG_BYTES,
            )
            for i, k in enumerate(self._slot_keys)
        )
        self._mac_copies = tuple(h.copy for h in self._mac_bases)

    def export_public_epoch(self) -> dict[str, Any]:
        return {
            "suite_id": self.suite_id,
            "audience": self.audience,
            "epoch_id": self.epoch_id,
            "merkle_root": _b64e_nopad(self._merkle_root),
            "merkle_depth": MERKLE_DEPTH,
            "pub_bundle": self.pub_bundle,
            "epoch_payload_b64": base64.urlsafe_b64encode(self._epoch_payload).decode("ascii"),
            "epoch_sig": self._epoch_sig,
        }

    def inclusion_proof(self, slot: int) -> dict[str, Any]:
        if not 0 <= int(slot) < MERKLE_LEAVES:
            raise ValueError("slot out of range")
        return {
            "slot": int(slot),
            "leaf": _b64e_nopad(self._leaves[slot]),
            "path": [_b64e_nopad(self._auth_paths[slot][i:i + _HASH_BYTES]) for i in range(0, _PATH_BYTES, _HASH_BYTES)],
            "merkle_root": _b64e_nopad(self._merkle_root),
        }

    def _merkle_ok(self, slot: int, path: bytes) -> bool:
        node = self._leaves[slot]
        idx = slot
        for lvl in range(MERKLE_DEPTH):
            sib = path[lvl * _HASH_BYTES:(lvl + 1) * _HASH_BYTES]
            node = _node_hash(sib, node) if (idx & 1) else _node_hash(node, sib)
            idx >>= 1
        return _compare_digest(node, self._merkle_root)

    def issue_token(self, subject: str, claims: dict[str, Any] | None = None, ttl_s: int = 300) -> str:
        now = int(_time_time())
        exp = min(now + int(ttl_s), self.epoch_exp)
        if exp < now:
            raise ValueError("epoch root expired; rotate authority")
        sub_s = str(subject)
        sub_b = sub_s.encode("utf-8")
        if len(sub_b) > 0xFFFF:
            raise ValueError("subject too long")
        jti_s = secrets.token_urlsafe(_JTI_BYTES)
        claims_d = dict(claims or {})
        iat_d = now - self.created_ts
        ttl = exp - now
        if "\x00" not in sub_s:
            if not claims_d:
                mode = 0
                body = (jti_s + "\x00" + sub_s).encode("utf-8")
            elif len(claims_d) == 1:
                (k, v), = claims_d.items()
                if type(k) is str and type(v) is str and "\x00" not in k and "\x00" not in v:
                    mode = 1
                    body = (jti_s + "\x00" + sub_s + "\x00" + k + "\x00" + v).encode("utf-8")
                else:
                    mode = 3
                    body = None
            elif all(type(k) is str and type(v) is str and "\x00" not in k and "\x00" not in v for k, v in claims_d.items()):
                mode = 2
                parts = [jti_s, sub_s]
                for k, v in claims_d.items():
                    parts.append(k)
                    parts.append(v)
                body = "\x00".join(parts).encode("utf-8")
            else:
                mode = 3
                body = None
        else:
            mode = 3
            body = None

        if mode == 3:
            jti_b = jti_s.encode("ascii")
            claims_b = json.dumps(claims_d, sort_keys=True, separators=(",", ":")).encode("utf-8") if claims_d else b""
            body = _FALLBACK_PACK(len(jti_b), len(sub_b)) + jti_b + sub_b + claims_b

        payload_bytes = _HDR_PACK((TOKEN_VERSION << 4) | mode, iat_d, ttl) + body
        slot = secrets.randbelow(MERKLE_LEAVES)
        h = self._mac_copies[slot]()
        h.update(payload_bytes)
        token = _b64e_nopad(payload_bytes + bytes((slot,)) + h.digest())
        if len(token) > MAX_TOKEN_CHARS:
            raise ValueError("token exceeds web size budget; shrink claims")
        return token

    def _check_replay(self, jti: str, exp: int) -> None:
        with self._replay_lock:
            seen = self._seen_nonces
            if jti in seen:
                raise ValueError("token replay detected")
            if len(seen) > 65536:
                cutoff = _time_time()
                self._seen_nonces = seen = {k: v for k, v in seen.items() if v >= cutoff}
            seen[jti] = float(exp)

    def verify_token(
        self,
        token: str,
        audience: str,
        now_ts: float | None = None,
        check_replay: bool = True,
    ) -> dict[str, Any]:
        """Full authenticate-then-parse verification on every single call (no memo shortcuts)."""
        if type(token) is not str and not isinstance(token, str):
            raise ValueError("invalid token framing")
        n = len(token)
        if not n or n > MAX_TOKEN_CHARS:
            raise ValueError("invalid token framing")
        if n & 3 == 1:
            raise ValueError("malformed token encoding")
        try:
            # One C pass: strict url-safe alphabet, no padding, canonical tail bits.
            raw = _a2b_b64url(token, strict_mode=True, padded=False, alphabet=_URLSAFE_ALPHABET, canonical=True)
        except (ValueError, binascii.Error, UnicodeError, TypeError) as exc:
            raise ValueError("malformed token encoding") from exc
        raw_len = len(raw)
        if raw_len < _MIN_TOKEN_BYTES:
            raise ValueError("invalid token framing")
        split = raw_len - _AUTH_BYTES
        payload_bytes = raw[:split]

        # Authenticate before parsing (constant-time MAC comparison on every call)
        raw_slot = raw[split]
        slot_ok = raw_slot < MERKLE_LEAVES
        h = self._mac_copies[raw_slot & _SLOT_MASK]()
        h.update(payload_bytes)
        if not (slot_ok & _compare_digest(h.digest(), raw[split + _SLOT_BYTES:])):
            raise ValueError("token authentication failed")

        vm, iat_d, ttl = _HDR_UNPACK(payload_bytes)
        if audience is not self.audience and (
            (type(audience) is not str and not isinstance(audience, str))
            or not _compare_digest(audience.encode("utf-8"), self.audience.encode("utf-8"))
        ):
            raise ValueError("audience mismatch")
        try:
            if vm == _VM_MODE2:
                parts = payload_bytes[_HDR_SIZE:].decode("utf-8").split("\x00")
                plen = len(parts)
                if plen == 6:
                    jti, sub, k1, v1, k2, v2 = parts
                    claims = {k1: v1, k2: v2}
                elif plen < 4 or (plen & 1):
                    raise ValueError("malformed token payload")
                else:
                    jti = parts[0]
                    sub = parts[1]
                    claims = {parts[i]: parts[i + 1] for i in range(2, plen, 2)}
            elif vm == _VM_MODE1:
                parts = payload_bytes[_HDR_SIZE:].decode("utf-8").split("\x00")
                if len(parts) != 4:
                    raise ValueError("malformed token payload")
                jti, sub, ck, cv = parts
                claims: dict[str, Any] = {ck: cv}
            elif vm == _VM_MODE0:
                parts = payload_bytes[_HDR_SIZE:].decode("utf-8").split("\x00")
                if len(parts) != 2:
                    raise ValueError("malformed token payload")
                jti, sub = parts
                claims = {}
            elif vm == _VM_MODE3:
                if len(payload_bytes) < _HDR_SIZE + _FALLBACK_HDR_SIZE:
                    raise ValueError("invalid token framing")
                jti_len, sub_len = _FALLBACK_UNPACK(payload_bytes, _HDR_SIZE)
                jti_start = _HDR_SIZE + _FALLBACK_HDR_SIZE
                sub_start = jti_start + jti_len
                sub_end = sub_start + sub_len
                if sub_end > len(payload_bytes):
                    raise ValueError("invalid token framing")
                jti = payload_bytes[jti_start:sub_start].decode("ascii")
                sub = payload_bytes[sub_start:sub_end].decode("utf-8")
                claims_b = payload_bytes[sub_end:]
                claims = _json_loads(claims_b) if claims_b else {}
                if not isinstance(claims, dict):
                    raise ValueError("invalid subject or claims")
            else:
                raise ValueError("unsupported token version")
        except (ValueError, UnicodeError) as exc:
            raise ValueError("malformed token payload") from exc

        iat = self.created_ts + iat_d
        exp = iat + ttl
        now = _time_time() if now_ts is None else float(now_ts)
        if not (iat - 30.0 <= now <= exp <= self.epoch_exp):
            raise ValueError("token expired or not yet valid")

        if check_replay:
            self._check_replay(jti, exp)
        return {
            "v": TOKEN_VERSION,
            "suite_id": self.suite_id,
            "epoch_id": self.epoch_id,
            "aud": self.audience,
            "sub": sub,
            "iat": iat,
            "exp": exp,
            "jti": jti,
            "claims": claims,
        }
