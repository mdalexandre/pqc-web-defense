"""Real NIST FIPS 203/204/205 & classical primitives via OpenSSL libcrypto (A3 Audited).

Zero custom cryptography, zero runtime C compilation, zero background threads,
zero speculative secret rings, and zero unsynchronized caches.
Uses direct system libcrypto EVP calls via ctypes (OpenSSL >= 3.5/4.0 for PQC,
OpenSSL >= 3.0 for AEAD) with SHA-256-keyed thread-safe LRU key handles and
OPENSSL_cleanse zeroization on secret scratch buffers.
"""
from __future__ import annotations

import binascii
import ctypes
import ctypes.util
import hashlib
import re
import shutil
import subprocess
import tempfile
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

OPENSSL_BIN = shutil.which("openssl") or "/usr/bin/openssl"

ALLOWED_KEMS = frozenset({
    "X25519",
    "X448",
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "X25519MLKEM768",
    "X448MLKEM1024",
})

ALLOWED_SIGS = frozenset({
    "ED25519",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
})

LIBCRYPTO_PATH = "/usr/lib64/libcrypto.so.4"


def _load_libcrypto() -> tuple[ctypes.CDLL | None, str | None]:
    for cand in (LIBCRYPTO_PATH, "libcrypto.so.4", "libcrypto.so.3", ctypes.util.find_library("crypto")):
        if not cand:
            continue
        try:
            return ctypes.CDLL(cand), str(cand)
        except OSError:
            continue
    return None, None


_lc, _loaded_libcrypto = _load_libcrypto()
_vp = ctypes.c_void_p
_sz = ctypes.c_size_t


def _bind(name: str, restype, argtypes) -> None:
    fn = getattr(_lc, name)
    fn.restype = restype
    fn.argtypes = argtypes


HAS_LIBCRYPTO_AEAD = False
HAS_LIBCRYPTO = False

try:
    if _lc is None:
        raise OSError("libcrypto not found")
    _bind("OpenSSL_version_num", ctypes.c_ulong, [])
    _bind("ERR_clear_error", None, [])
    _bind("OPENSSL_cleanse", None, [_vp, _sz])
    _bind("EVP_CIPHER_fetch", _vp, [_vp, ctypes.c_char_p, ctypes.c_char_p])
    _bind("EVP_CIPHER_free", None, [_vp])
    _bind("EVP_CIPHER_CTX_new", _vp, [])
    _bind("EVP_CIPHER_CTX_free", None, [_vp])
    _bind("EVP_CIPHER_CTX_ctrl", ctypes.c_int, [_vp, ctypes.c_int, ctypes.c_int, _vp])
    _bind("EVP_EncryptInit_ex2", ctypes.c_int, [_vp, _vp, ctypes.c_char_p, ctypes.c_char_p, _vp])
    _bind("EVP_DecryptInit_ex2", ctypes.c_int, [_vp, _vp, ctypes.c_char_p, ctypes.c_char_p, _vp])
    _bind("EVP_EncryptUpdate", ctypes.c_int,
          [_vp, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int])
    _bind("EVP_DecryptUpdate", ctypes.c_int,
          [_vp, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int])
    _bind("EVP_EncryptFinal_ex", ctypes.c_int, [_vp, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)])
    _bind("EVP_DecryptFinal_ex", ctypes.c_int, [_vp, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)])
    _ver_num = int(_lc.OpenSSL_version_num())
    HAS_LIBCRYPTO_AEAD = _ver_num >= 0x30000000

    _bind("BIO_new_mem_buf", _vp, [ctypes.c_char_p, ctypes.c_int])
    _bind("BIO_s_mem", _vp, [])
    _bind("BIO_new", _vp, [_vp])
    _bind("BIO_free", ctypes.c_int, [_vp])
    _bind("BIO_ctrl", ctypes.c_long, [_vp, ctypes.c_int, ctypes.c_long, _vp])
    _bind("PEM_read_bio_PrivateKey", _vp, [_vp, _vp, _vp, _vp])
    _bind("PEM_read_bio_PUBKEY", _vp, [_vp, _vp, _vp, _vp])
    _bind("PEM_write_bio_PrivateKey", ctypes.c_int, [_vp, _vp, _vp, _vp, ctypes.c_int, _vp, _vp])
    _bind("PEM_write_bio_PUBKEY", ctypes.c_int, [_vp, _vp])
    _bind("EVP_PKEY_free", None, [_vp])
    _bind("EVP_PKEY_get_raw_public_key", ctypes.c_int, [_vp, ctypes.c_char_p, ctypes.POINTER(_sz)])
    _bind("EVP_PKEY_new_raw_public_key_ex", _vp, [_vp, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, _sz])
    _bind("EVP_PKEY_is_a", ctypes.c_int, [_vp, ctypes.c_char_p])
    _bind("EVP_PKEY_CTX_new_from_name", _vp, [_vp, ctypes.c_char_p, ctypes.c_char_p])
    _bind("EVP_PKEY_CTX_new_from_pkey", _vp, [_vp, _vp, ctypes.c_char_p])
    _bind("EVP_PKEY_CTX_free", None, [_vp])
    _bind("EVP_PKEY_keygen_init", ctypes.c_int, [_vp])
    _bind("EVP_PKEY_generate", ctypes.c_int, [_vp, ctypes.POINTER(_vp)])
    _bind("EVP_PKEY_encapsulate_init", ctypes.c_int, [_vp, _vp])
    _bind("EVP_PKEY_encapsulate", ctypes.c_int,
          [_vp, ctypes.c_char_p, ctypes.POINTER(_sz), ctypes.c_char_p, ctypes.POINTER(_sz)])
    _bind("EVP_PKEY_decapsulate_init", ctypes.c_int, [_vp, _vp])
    _bind("EVP_PKEY_decapsulate", ctypes.c_int,
          [_vp, ctypes.c_char_p, ctypes.POINTER(_sz), ctypes.c_char_p, _sz])
    _bind("EVP_PKEY_derive_init", ctypes.c_int, [_vp])
    _bind("EVP_PKEY_derive_set_peer", ctypes.c_int, [_vp, _vp])
    _bind("EVP_PKEY_derive", ctypes.c_int, [_vp, ctypes.c_char_p, ctypes.POINTER(_sz)])
    _bind("EVP_MD_CTX_new", _vp, [])
    _bind("EVP_MD_CTX_free", None, [_vp])
    _bind("EVP_DigestSignInit_ex", ctypes.c_int, [_vp, _vp, ctypes.c_char_p, _vp, ctypes.c_char_p, _vp, _vp])
    _bind("EVP_DigestSign", ctypes.c_int,
          [_vp, ctypes.c_char_p, ctypes.POINTER(_sz), ctypes.c_char_p, _sz])
    _bind("EVP_DigestVerifyInit_ex", ctypes.c_int, [_vp, _vp, ctypes.c_char_p, _vp, ctypes.c_char_p, _vp, _vp])
    _bind("EVP_DigestVerify", ctypes.c_int, [_vp, ctypes.c_char_p, _sz, ctypes.c_char_p, _sz])
    HAS_LIBCRYPTO = _ver_num >= 0x30500000
except (OSError, AttributeError):
    HAS_LIBCRYPTO = False

_BIO_CTRL_INFO = 3  # BIO_get_mem_data


class _PKey:
    """Owned EVP_PKEY* handle; freed on GC."""

    __slots__ = ("ptr",)

    def __init__(self, ptr: int) -> None:
        self.ptr = ptr

    def __del__(self) -> None:
        if self.ptr and _lc is not None:
            _lc.EVP_PKEY_free(self.ptr)
            self.ptr = None


# Strictly thread-safe, SHA-256-digest-keyed LRU caches (raw private-key PEM bytes
# are never stored as dict keys or values).
_CACHE_MAX = 256
_cache: "OrderedDict[tuple[bool, bytes], _PKey]" = OrderedDict()
_cache_lock = threading.Lock()

_b64_pad_tbl = bytearray(range(256))
_b64_pad_tbl[ord("+")] = 0
_b64_pad_tbl[ord("/")] = 0
_b64_pad_tbl[ord("-")] = ord("+")
_b64_pad_tbl[ord("_")] = ord("/")
_B64_TRANS_PAD = bytes(_b64_pad_tbl)
del _b64_pad_tbl
_PAD1_OK = frozenset("AEIMQUYcgkosw048")
_PAD2_OK = frozenset("AQgw")
_a2b_base64 = binascii.a2b_base64
_B64_STRICT_PAD_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
try:
    _a2b_base64(b"AQ==", strict_mode=True)
    _HAS_STRICT_B64 = True
except TypeError:
    _HAS_STRICT_B64 = False


def _b64d_canonical(txt: str) -> bytes:
    """Strict canonical padded URL-safe base64 decode in one C pass (raises ValueError)."""
    if not isinstance(txt, str) or not txt:
        raise ValueError("invalid base64 field")
    n = len(txt)
    if n & 3:
        raise ValueError("non-canonical base64 encoding")
    if txt[-1] == "=":
        if txt[-2] == "=":
            if txt[-3] not in _PAD2_OK:
                raise ValueError("non-canonical base64 encoding")
        elif txt[-2] not in _PAD1_OK:
            raise ValueError("non-canonical base64 encoding")
    try:
        if _HAS_STRICT_B64:
            return _a2b_base64(txt.encode("ascii").translate(_B64_TRANS_PAD), strict_mode=True)
        if not _B64_STRICT_PAD_RE.match(txt):
            raise ValueError("non-canonical base64 encoding")
        return _a2b_base64(txt.encode("ascii").translate(_B64_TRANS_PAD))
    except (binascii.Error, UnicodeError) as exc:
        raise ValueError("non-canonical base64 encoding") from exc


def zeroize(buf: bytearray | memoryview | ctypes.Array) -> None:
    """Best-effort wipe of mutable secret buffers via OPENSSL_cleanse (fallback: overwrite)."""
    if buf is None:
        return
    if isinstance(buf, ctypes.Array):
        n = ctypes.sizeof(buf)
        if n and HAS_LIBCRYPTO_AEAD and _lc is not None:
            _lc.OPENSSL_cleanse(ctypes.addressof(buf), n)
        else:
            ctypes.memset(ctypes.addressof(buf), 0, n)
        return
    mv = memoryview(buf).cast("B")
    n = mv.nbytes
    if not n:
        return
    if mv.readonly:
        raise TypeError("zeroize requires a mutable buffer (bytearray/memoryview)")
    if HAS_LIBCRYPTO_AEAD and _lc is not None:
        cbuf = (ctypes.c_char * n).from_buffer(mv)
        _lc.OPENSSL_cleanse(ctypes.addressof(cbuf), n)
        del cbuf
    else:
        mv[:] = bytes(n)


def clear_key_cache() -> None:
    """Drop all cached EVP_PKEY handles (e.g., on shutdown or key rotation)."""
    with _cache_lock:
        _cache.clear()


def _parse_pem(pem: bytes, private: bool) -> _PKey | None:
    bio = _lc.BIO_new_mem_buf(pem, len(pem))
    if not bio:
        return None
    try:
        fn = _lc.PEM_read_bio_PrivateKey if private else _lc.PEM_read_bio_PUBKEY
        ptr = fn(bio, None, None, None)
    finally:
        _lc.BIO_free(bio)
    if not ptr:
        _lc.ERR_clear_error()
        return None
    return _PKey(ptr)


def _load_pkey(pem: bytes, private: bool, alg: str) -> _PKey | None:
    """Parse a PEM key (LRU-cached by SHA-256 digest under lock) and enforce its algorithm."""
    if not isinstance(pem, (bytes, bytearray)) or not pem:
        return None
    pem = bytes(pem)
    key = (private, hashlib.sha256(pem).digest())
    with _cache_lock:
        pk = _cache.get(key)
        if pk is not None:
            _cache.move_to_end(key)
    if pk is None:
        pk = _parse_pem(pem, private)
        if pk is None:
            return None
        with _cache_lock:
            _cache[key] = pk
            while len(_cache) > _CACHE_MAX:
                _cache.popitem(last=False)
    if _lc.EVP_PKEY_is_a(pk.ptr, alg.encode("ascii")) != 1:
        return None
    return pk


def _bio_pem(writer) -> bytes:
    bio = _lc.BIO_new(_lc.BIO_s_mem())
    if not bio:
        raise RuntimeError("BIO_new failed")
    try:
        if writer(bio) != 1:
            raise RuntimeError("PEM write failed")
        p = ctypes.c_char_p()
        n = _lc.BIO_ctrl(bio, _BIO_CTRL_INFO, 0, ctypes.cast(ctypes.byref(p), _vp))
        return ctypes.string_at(p, n)
    finally:
        _lc.BIO_free(bio)


def _evp_keygen_raw(alg: str) -> _PKey:
    ctx = _lc.EVP_PKEY_CTX_new_from_name(None, alg.encode("ascii"), None)
    if not ctx:
        raise RuntimeError(f"EVP_PKEY_CTX_new_from_name({alg}) failed")
    try:
        out = _vp()
        if _lc.EVP_PKEY_keygen_init(ctx) != 1 or _lc.EVP_PKEY_generate(ctx, ctypes.byref(out)) != 1:
            raise RuntimeError(f"keygen failed for {alg}")
        return _PKey(out.value)
    finally:
        _lc.EVP_PKEY_CTX_free(ctx)


def _evp_keygen(alg: str) -> tuple[bytes, bytes]:
    pk = _evp_keygen_raw(alg)
    pub = _bio_pem(lambda b: _lc.PEM_write_bio_PUBKEY(b, pk.ptr))
    priv = _bio_pem(lambda b: _lc.PEM_write_bio_PrivateKey(b, pk.ptr, None, None, 0, None, None))
    return pub, priv


# Raw RFC 7748 public-key lengths for the ECDH families (compact KEM "ciphertext").
_ECDH_RAW_LEN = {"X25519": 32, "X448": 56}
_PEM_PREFIX = b"-----BEGIN"


class _KeygenCtx:
    """Owned, keygen-initialised EVP_PKEY_CTX* (holds no key material); freed on GC."""

    __slots__ = ("ptr",)

    def __init__(self, alg: str) -> None:
        ctx = _lc.EVP_PKEY_CTX_new_from_name(None, alg.encode("ascii"), None)
        if not ctx:
            raise RuntimeError(f"EVP_PKEY_CTX_new_from_name({alg}) failed")
        if _lc.EVP_PKEY_keygen_init(ctx) != 1:
            _lc.EVP_PKEY_CTX_free(ctx)
            raise RuntimeError(f"keygen init failed for {alg}")
        self.ptr = ctx

    def __del__(self) -> None:
        if self.ptr and _lc is not None:
            _lc.EVP_PKEY_CTX_free(self.ptr)
            self.ptr = None


# Per-thread (never shared) keygen contexts for fresh ephemeral ECDH keys: only the
# EVP algorithm-fetch/init setup is reused; every call still generates a new key.
_tls = threading.local()


def _evp_ephemeral(alg: str) -> _PKey:
    ctxs = getattr(_tls, "keygen", None)
    if ctxs is None:
        ctxs = _tls.keygen = {}
    kc = ctxs.get(alg)
    if kc is None:
        kc = ctxs[alg] = _KeygenCtx(alg)
    out = _vp()
    if _lc.EVP_PKEY_generate(kc.ptr, ctypes.byref(out)) != 1 or not out.value:
        _lc.ERR_clear_error()
        ctxs.pop(alg, None)
        raise RuntimeError(f"ephemeral keygen failed for {alg}")
    return _PKey(out.value)


def _evp_raw_pub(pk: _PKey, alg: str) -> bytes:
    """Export an ECDH public key as its fixed-length raw RFC 7748 encoding (no PEM/DER round trip)."""
    n = _sz(_ECDH_RAW_LEN[alg])
    buf = ctypes.create_string_buffer(n.value)
    if _lc.EVP_PKEY_get_raw_public_key(pk.ptr, buf, ctypes.byref(n)) != 1 or n.value != _ECDH_RAW_LEN[alg]:
        _lc.ERR_clear_error()
        raise RuntimeError("raw public key export failed")
    return buf.raw


def _evp_load_ecdh_peer(alg: str, ct: bytes) -> _PKey:
    """Load an ephemeral ECDH peer key: strict fixed-length raw form, or legacy PEM SPKI envelopes."""
    if ct.startswith(_PEM_PREFIX):
        peer = _parse_pem(ct, False)
        if peer is None or _lc.EVP_PKEY_is_a(peer.ptr, alg.encode("ascii")) != 1:
            raise ValueError("ECDH derivation failed")
        return peer
    if len(ct) != _ECDH_RAW_LEN[alg]:
        raise ValueError("ECDH derivation failed")
    ptr = _lc.EVP_PKEY_new_raw_public_key_ex(None, alg.encode("ascii"), None, ct, len(ct))
    if not ptr:
        _lc.ERR_clear_error()
        raise ValueError("ECDH derivation failed")
    return _PKey(ptr)


def _evp_derive(priv: _PKey, peer: _PKey) -> bytes:
    ctx = _lc.EVP_PKEY_CTX_new_from_pkey(None, priv.ptr, None)
    if not ctx:
        raise ValueError("ECDH derivation failed")
    buf = None
    try:
        n = _sz(0)
        if (_lc.EVP_PKEY_derive_init(ctx) != 1
                or _lc.EVP_PKEY_derive_set_peer(ctx, peer.ptr) != 1
                or _lc.EVP_PKEY_derive(ctx, None, ctypes.byref(n)) != 1):
            _lc.ERR_clear_error()
            raise ValueError("ECDH derivation failed")
        buf = ctypes.create_string_buffer(n.value)
        if _lc.EVP_PKEY_derive(ctx, buf, ctypes.byref(n)) != 1:
            _lc.ERR_clear_error()
            raise ValueError("ECDH derivation failed")
        return buf.raw[: n.value]
    finally:
        if buf is not None:
            zeroize(buf)
        _lc.EVP_PKEY_CTX_free(ctx)


def _evp_encap(pk: _PKey) -> tuple[bytes, bytes]:
    ctx = _lc.EVP_PKEY_CTX_new_from_pkey(None, pk.ptr, None)
    if not ctx:
        raise RuntimeError("encap ctx failed")
    ss = None
    try:
        ctl, ssl = _sz(0), _sz(0)
        if (_lc.EVP_PKEY_encapsulate_init(ctx, None) != 1
                or _lc.EVP_PKEY_encapsulate(ctx, None, ctypes.byref(ctl), None, ctypes.byref(ssl)) != 1):
            raise RuntimeError("encapsulate failed")
        ct = ctypes.create_string_buffer(ctl.value)
        ss = ctypes.create_string_buffer(ssl.value)
        if _lc.EVP_PKEY_encapsulate(ctx, ct, ctypes.byref(ctl), ss, ctypes.byref(ssl)) != 1:
            raise RuntimeError("encapsulate failed")
        return ct.raw[: ctl.value], ss.raw[: ssl.value]
    finally:
        if ss is not None:
            zeroize(ss)
        _lc.EVP_PKEY_CTX_free(ctx)


def _evp_decap(sk: _PKey, ct: bytes) -> bytes:
    ctx = _lc.EVP_PKEY_CTX_new_from_pkey(None, sk.ptr, None)
    if not ctx:
        raise ValueError("KEM decapsulation failed")
    ss = None
    try:
        ssl = _sz(0)
        if (_lc.EVP_PKEY_decapsulate_init(ctx, None) != 1
                or _lc.EVP_PKEY_decapsulate(ctx, None, ctypes.byref(ssl), ct, len(ct)) != 1):
            _lc.ERR_clear_error()
            raise ValueError("KEM decapsulation failed")
        ss = ctypes.create_string_buffer(ssl.value)
        if _lc.EVP_PKEY_decapsulate(ctx, ss, ctypes.byref(ssl), ct, len(ct)) != 1:
            _lc.ERR_clear_error()
            raise ValueError("KEM decapsulation failed")
        return ss.raw[: ssl.value]
    finally:
        if ss is not None:
            zeroize(ss)
        _lc.EVP_PKEY_CTX_free(ctx)


def _evp_sign(sk: _PKey, msg: bytes) -> bytes:
    mctx = _lc.EVP_MD_CTX_new()
    if not mctx:
        raise RuntimeError("EVP_MD_CTX_new failed")
    try:
        n = _sz(0)
        if (_lc.EVP_DigestSignInit_ex(mctx, None, None, None, None, sk.ptr, None) != 1
                or _lc.EVP_DigestSign(mctx, None, ctypes.byref(n), msg, len(msg)) != 1):
            raise RuntimeError("sign init failed")
        buf = ctypes.create_string_buffer(n.value)
        if _lc.EVP_DigestSign(mctx, buf, ctypes.byref(n), msg, len(msg)) != 1:
            raise RuntimeError("sign failed")
        return buf.raw[: n.value]
    finally:
        _lc.EVP_MD_CTX_free(mctx)


def _evp_verify(pk: _PKey, msg: bytes, sig: bytes) -> bool:
    mctx = _lc.EVP_MD_CTX_new()
    if not mctx:
        return False
    try:
        if _lc.EVP_DigestVerifyInit_ex(mctx, None, None, None, None, pk.ptr, None) != 1:
            return False
        return _lc.EVP_DigestVerify(mctx, sig, len(sig), msg, len(msg)) == 1
    finally:
        _lc.EVP_MD_CTX_free(mctx)
        _lc.ERR_clear_error()


ALLOWED_AEADS = {"AES-256-GCM": b"AES-256-GCM", "ChaCha20-Poly1305": b"ChaCha20-Poly1305"}
AEAD_KEY_BYTES = 32
AEAD_NONCE_BYTES = 12
AEAD_TAG_BYTES = 16
_CTRL_AEAD_GET_TAG = 0x10
_CTRL_AEAD_SET_TAG = 0x11
_cipher_handles: dict[str, int] = {}
_cipher_lock = threading.Lock()


def _cipher(alg: str) -> int:
    if alg not in ALLOWED_AEADS or not HAS_LIBCRYPTO_AEAD:
        raise ValueError(f"unsupported AEAD algorithm: {alg}")
    with _cipher_lock:
        h = _cipher_handles.get(alg)
        if h is None:
            h = _lc.EVP_CIPHER_fetch(None, ALLOWED_AEADS[alg], None)
            if not h:
                raise RuntimeError(f"EVP_CIPHER_fetch({alg}) failed")
            _cipher_handles[alg] = h
        return h


def aead_encrypt(alg: str, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, 16-byte tag)."""
    if len(key) != AEAD_KEY_BYTES or len(nonce) != AEAD_NONCE_BYTES:
        raise ValueError("invalid AEAD key/nonce length")
    cip = _cipher(alg)
    ctx = _lc.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    out = ctypes.create_string_buffer(len(plaintext) + 16)
    tag = ctypes.create_string_buffer(AEAD_TAG_BYTES)
    n = ctypes.c_int(0)
    total = 0
    try:
        if _lc.EVP_EncryptInit_ex2(ctx, cip, bytes(key), bytes(nonce), None) != 1:
            raise RuntimeError("AEAD encrypt init failed")
        if aad and _lc.EVP_EncryptUpdate(ctx, None, ctypes.byref(n), bytes(aad), len(aad)) != 1:
            raise RuntimeError("AEAD aad failed")
        if plaintext:
            if _lc.EVP_EncryptUpdate(ctx, out, ctypes.byref(n), bytes(plaintext), len(plaintext)) != 1:
                raise RuntimeError("AEAD encrypt failed")
            total = n.value
        tail = ctypes.create_string_buffer(16)
        if _lc.EVP_EncryptFinal_ex(ctx, tail, ctypes.byref(n)) != 1:
            raise RuntimeError("AEAD final failed")
        if _lc.EVP_CIPHER_CTX_ctrl(ctx, _CTRL_AEAD_GET_TAG, AEAD_TAG_BYTES, ctypes.cast(tag, _vp)) != 1:
            raise RuntimeError("AEAD get tag failed")
        return out.raw[:total], tag.raw
    finally:
        _lc.EVP_CIPHER_CTX_free(ctx)
        zeroize(out)


def aead_decrypt(alg: str, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    """Fails closed (ValueError) on any key/nonce/aad/ciphertext/tag mismatch."""
    if (len(key) != AEAD_KEY_BYTES or len(nonce) != AEAD_NONCE_BYTES
            or len(tag) != AEAD_TAG_BYTES):
        raise ValueError("AEAD authentication failed")
    cip = _cipher(alg)
    ctx = _lc.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    out = ctypes.create_string_buffer(len(ciphertext) + 16)
    tagbuf = ctypes.create_string_buffer(bytes(tag), AEAD_TAG_BYTES)
    n = ctypes.c_int(0)
    total = 0
    try:
        ok = _lc.EVP_DecryptInit_ex2(ctx, cip, bytes(key), bytes(nonce), None) == 1
        if ok and aad:
            ok = _lc.EVP_DecryptUpdate(ctx, None, ctypes.byref(n), bytes(aad), len(aad)) == 1
        if ok and ciphertext:
            ok = _lc.EVP_DecryptUpdate(ctx, out, ctypes.byref(n), bytes(ciphertext), len(ciphertext)) == 1
            total = n.value
        if ok:
            ok = _lc.EVP_CIPHER_CTX_ctrl(ctx, _CTRL_AEAD_SET_TAG, AEAD_TAG_BYTES, ctypes.cast(tagbuf, _vp)) == 1
        if ok:
            tail = ctypes.create_string_buffer(16)
            ok = _lc.EVP_DecryptFinal_ex(ctx, tail, ctypes.byref(n)) == 1
        if not ok:
            _lc.ERR_clear_error()
            raise ValueError("AEAD authentication failed")
        return out.raw[:total]
    finally:
        _lc.EVP_CIPHER_CTX_free(ctx)
        zeroize(out)


def _run_openssl(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [OPENSSL_BIN, *args],
        capture_output=True,
        check=check,
        timeout=30,
        shell=False,
    )


def openssl_available() -> dict[str, Any]:
    proc = _run_openssl(["version"], check=False)
    ver = proc.stdout.decode("utf-8", errors="replace").strip()
    return {
        "binary": OPENSSL_BIN,
        "version": ver,
        "ok": proc.returncode == 0,
        "libcrypto": _loaded_libcrypto if HAS_LIBCRYPTO else None,
        "backend": "libcrypto-ctypes-evp" if HAS_LIBCRYPTO else "openssl-cli",
    }


def _gen_keypair(alg: str) -> tuple[bytes, bytes]:
    if HAS_LIBCRYPTO:
        return _evp_keygen(alg)
    with tempfile.TemporaryDirectory(prefix="pqc_k_") as td:
        priv_p = Path(td) / "priv.pem"
        pub_p = Path(td) / "pub.pem"
        _run_openssl(["genpkey", "-algorithm", alg, "-out", str(priv_p)])
        _run_openssl(["pkey", "-in", str(priv_p), "-pubout", "-out", str(pub_p)])
        return pub_p.read_bytes(), priv_p.read_bytes()


def kem_keygen(alg: str) -> tuple[bytes, bytes]:
    if alg not in ALLOWED_KEMS:
        raise ValueError(f"unsupported KEM algorithm: {alg}")
    return _gen_keypair(alg)


def kem_encap(alg: str, pub_pem: bytes) -> tuple[bytes, bytes]:
    if alg not in ALLOWED_KEMS:
        raise ValueError(f"unsupported KEM algorithm: {alg}")
    if HAS_LIBCRYPTO:
        peer = _load_pkey(pub_pem, False, alg)
        if peer is None:
            raise ValueError("invalid KEM public key")
        if alg in ("X25519", "X448"):
            eph = _evp_ephemeral(alg)
            return _evp_raw_pub(eph, alg), _evp_derive(eph, peer)
        return _evp_encap(peer)
    if alg in ("X25519", "X448"):
        eph_pub, eph_priv = _gen_keypair(alg)
        with tempfile.TemporaryDirectory(prefix="pqc_ecdh_") as td:
            epriv_p = Path(td) / "epriv.pem"
            peer_p = Path(td) / "peer.pem"
            ss_p = Path(td) / "ss.bin"
            epriv_p.write_bytes(eph_priv)
            peer_p.write_bytes(pub_pem)
            _run_openssl(["pkeyutl", "-derive", "-inkey", str(epriv_p), "-peerkey", str(peer_p), "-out", str(ss_p)])
            return eph_pub, ss_p.read_bytes()
    with tempfile.TemporaryDirectory(prefix="pqc_enc_") as td:
        pub_p = Path(td) / "pub.pem"
        ct_p = Path(td) / "ct.bin"
        ss_p = Path(td) / "ss.bin"
        pub_p.write_bytes(pub_pem)
        _run_openssl([
            "pkeyutl", "-encap", "-inkey", str(pub_p), "-pubin",
            "-out", str(ct_p), "-secret", str(ss_p),
        ])
        return ct_p.read_bytes(), ss_p.read_bytes()


def kem_decap(alg: str, priv_pem: bytes, ct: bytes) -> bytes:
    if alg not in ALLOWED_KEMS:
        raise ValueError(f"unsupported KEM algorithm: {alg}")
    if not ct:
        raise ValueError("empty ciphertext")
    if HAS_LIBCRYPTO:
        sk = _load_pkey(priv_pem, True, alg)
        if sk is None:
            raise ValueError("invalid KEM private key")
        if alg in ("X25519", "X448"):
            return _evp_derive(sk, _evp_load_ecdh_peer(alg, bytes(ct)))
        return _evp_decap(sk, bytes(ct))
    if alg in ("X25519", "X448"):
        with tempfile.TemporaryDirectory(prefix="pqc_ecdh_d_") as td:
            priv_p = Path(td) / "priv.pem"
            peer_p = Path(td) / "peer.pem"
            ss_p = Path(td) / "ss.bin"
            priv_p.write_bytes(priv_pem)
            peer_p.write_bytes(ct)
            proc = _run_openssl(
                ["pkeyutl", "-derive", "-inkey", str(priv_p), "-peerkey", str(peer_p), "-out", str(ss_p)],
                check=False,
            )
            if proc.returncode != 0 or not ss_p.is_file():
                raise ValueError("ECDH derivation failed")
            return ss_p.read_bytes()
    with tempfile.TemporaryDirectory(prefix="pqc_dec_") as td:
        priv_p = Path(td) / "priv.pem"
        ct_p = Path(td) / "ct.bin"
        ss_p = Path(td) / "ss.bin"
        priv_p.write_bytes(priv_pem)
        ct_p.write_bytes(ct)
        proc = _run_openssl(
            ["pkeyutl", "-decap", "-inkey", str(priv_p), "-in", str(ct_p), "-secret", str(ss_p)],
            check=False,
        )
        if proc.returncode != 0 or not ss_p.is_file():
            raise ValueError("KEM decapsulation failed")
        return ss_p.read_bytes()


def sig_keygen(alg: str) -> tuple[bytes, bytes]:
    if alg not in ALLOWED_SIGS:
        raise ValueError(f"unsupported signature algorithm: {alg}")
    return _gen_keypair(alg)


def sig_sign(alg: str, priv_pem: bytes, msg: bytes) -> bytes:
    if alg not in ALLOWED_SIGS:
        raise ValueError(f"unsupported signature algorithm: {alg}")
    if HAS_LIBCRYPTO:
        sk = _load_pkey(priv_pem, True, alg)
        if sk is None:
            raise ValueError("invalid signing key")
        return _evp_sign(sk, bytes(msg))
    with tempfile.TemporaryDirectory(prefix="pqc_sgn_") as td:
        priv_p = Path(td) / "priv.pem"
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        priv_p.write_bytes(priv_pem)
        msg_p.write_bytes(msg)
        _run_openssl([
            "pkeyutl", "-sign", "-inkey", str(priv_p), "-rawin",
            "-in", str(msg_p), "-out", str(sig_p),
        ])
        return sig_p.read_bytes()


def sig_verify(alg: str, pub_pem: bytes, msg: bytes, sig: bytes) -> bool:
    if alg not in ALLOWED_SIGS or not sig:
        return False
    if HAS_LIBCRYPTO:
        pk = _load_pkey(pub_pem, False, alg)
        if pk is None:
            return False
        return _evp_verify(pk, bytes(msg), bytes(sig))
    with tempfile.TemporaryDirectory(prefix="pqc_vfy_") as td:
        pub_p = Path(td) / "pub.pem"
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        pub_p.write_bytes(pub_pem)
        msg_p.write_bytes(msg)
        sig_p.write_bytes(sig)
        proc = _run_openssl(
            [
                "pkeyutl", "-verify", "-inkey", str(pub_p), "-pubin",
                "-rawin", "-in", str(msg_p), "-sigfile", str(sig_p),
            ],
            check=False,
        )
        return proc.returncode == 0
