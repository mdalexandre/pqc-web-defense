"""Detached dual-family (ML-DSA + SLH-DSA) artifact, release, and model-weight manifest signing."""
from __future__ import annotations

import errno
import hashlib
import hmac
import json
import json.encoder as _json_encoder
import mmap
import os
import stat
from pathlib import Path
from typing import Any

from pqc_defense.combiner import HybridSignatureSuite

MANIFEST_FORMAT = "pqcd-manifest/v1"
MANIFEST_CONTEXT = b"pqcd-manifest/v1"
CHUNK_SIZE = 64 * 1024  # 64 KiB O(1) streaming fallback buffer
_MMAP_SINGLE_MAX = 64 * 1024 * 1024  # 64 MiB single-view mmap threshold
_MMAP_WINDOW_SIZE = 16 * 1024 * 1024  # 16 MiB bounded sliding window for huge files
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_MADV_SEQUENTIAL = getattr(mmap, "MADV_SEQUENTIAL", None)
_MADV_DONTNEED = getattr(mmap, "MADV_DONTNEED", None)
_EMPTY_SHA512_HEX = hashlib.sha512(b"").hexdigest()
_sha512 = hashlib.sha512
_compare_digest = hmac.compare_digest

_CANON_JSON_ENCODER = json.JSONEncoder(
    sort_keys=True,
    separators=(",", ":"),
    ensure_ascii=False,
    check_circular=False,
)
_c_make_encoder = getattr(_json_encoder, "c_make_encoder", None)
if _c_make_encoder is not None:
    _c_canon_iter = _c_make_encoder(
        None,
        _CANON_JSON_ENCODER.default,
        _json_encoder.encode_basestring,
        None,
        ":",
        ",",
        True,
        False,
        True,
    )
    _str_join = "".join

    def canonical_json_bytes(obj: Any) -> bytes:
        """Deterministic compact canonical JSON (UTF-8, sorted keys, no insignificant whitespace)."""
        try:
            return _str_join(_c_canon_iter(obj, 0)).encode("utf-8")
        except RecursionError as exc:
            raise ValueError("circular reference detected") from exc
else:
    _canon_encode_fallback = _CANON_JSON_ENCODER.encode

    def canonical_json_bytes(obj: Any) -> bytes:
        """Deterministic compact canonical JSON (UTF-8, sorted keys, no insignificant whitespace)."""
        try:
            return _canon_encode_fallback(obj).encode("utf-8")
        except RecursionError as exc:
            raise ValueError("circular reference detected") from exc


def _hash_fd_stream(fd: int, h: Any) -> int:
    """Stream-hash an open file descriptor into `h` using a single reusable O(1) buffer."""
    buf = bytearray(CHUNK_SIZE)
    mv = memoryview(buf)
    total = 0
    with os.fdopen(fd, "rb", buffering=0, closefd=False) as fh:
        readinto = fh.readinto
        update = h.update
        while True:
            n = readinto(mv)
            if not n:
                break
            update(mv if n == CHUNK_SIZE else mv[:n])
            total += n
    return total


def hash_file_sha512(path: str | Path) -> tuple[str, int]:
    """Stream-hash a file with SHA-512 in O(1) memory, returning (hex_digest, size_bytes)."""
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_BINARY)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"symlink rejected: {path}") from exc
        raise
    try:
        st = os.fstat(fd)
        mode = st.st_mode
        if stat.S_ISDIR(mode):
            raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), os.fspath(path))
        if stat.S_ISREG(mode):
            size = st.st_size
            if size == 0:
                return _EMPTY_SHA512_HEX, 0
            if size <= _MMAP_SINGLE_MAX:
                try:
                    with mmap.mmap(fd, size, access=mmap.ACCESS_READ) as mm:
                        return _sha512(mm).hexdigest(), size
                except (OSError, ValueError):
                    pass
            else:
                try:
                    h = _sha512()
                    update = h.update
                    offset = 0
                    while offset < size:
                        win = size - offset
                        if win > _MMAP_WINDOW_SIZE:
                            win = _MMAP_WINDOW_SIZE
                        with mmap.mmap(fd, win, access=mmap.ACCESS_READ, offset=offset) as mm:
                            if _MADV_SEQUENTIAL is not None:
                                try:
                                    mm.madvise(_MADV_SEQUENTIAL)
                                except OSError:
                                    pass
                            update(mm)
                            if _MADV_DONTNEED is not None:
                                try:
                                    mm.madvise(_MADV_DONTNEED)
                                except OSError:
                                    pass
                        offset += win
                    return h.hexdigest(), size
                except (OSError, ValueError):
                    os.lseek(fd, 0, os.SEEK_SET)
        h = _sha512()
        total = _hash_fd_stream(fd, h)
        return h.hexdigest(), total
    finally:
        os.close(fd)


def _safe_relpath_resolved(base_resolved: Path, target: Path) -> str:
    if target.is_symlink():
        raise ValueError(f"symlink rejected: {target}")
    resolved = target.resolve(strict=True)
    rel = resolved.relative_to(base_resolved)
    rel_posix = rel.as_posix()
    if rel_posix.startswith("/") or ".." in rel.parts:
        raise ValueError(f"unsafe path: {rel_posix}")
    return rel_posix


def _safe_relpath(base: Path, target: Path) -> str:
    return _safe_relpath_resolved(base.resolve(strict=True), target)


def build_manifest(
    base_dir: str | Path,
    rel_paths: list[str] | None = None,
    *,
    artifact_type: str = "software-release",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a deterministic SHA-512 manifest over files inside base_dir."""
    base = Path(base_dir).resolve(strict=True)
    entries: list[dict[str, Any]] = []
    if rel_paths is None:
        discovered: list[Path] = []
        for root, dirs, files in os.walk(base, followlinks=False):
            dirs.sort()
            root_path = Path(root)
            for fname in sorted(files):
                fpath = root_path / fname
                if fpath.is_symlink():
                    raise ValueError(f"symlink rejected: {fpath}")
                discovered.append(fpath)
        targets = discovered
    else:
        targets = []
        for rp in sorted(rel_paths):
            if os.path.isabs(rp) or ".." in Path(rp).parts:
                raise ValueError(f"path traversal rejected: {rp}")
            fpath = base / rp
            if fpath.is_symlink():
                raise ValueError(f"symlink rejected: {fpath}")
            targets.append(fpath)

    for fpath in targets:
        rel_posix = _safe_relpath_resolved(base, fpath)
        digest, size = hash_file_sha512(fpath)
        entries.append({"path": rel_posix, "sha512": digest, "size": size})

    entries.sort(key=lambda item: item["path"])
    manifest: dict[str, Any] = {
        "format": MANIFEST_FORMAT,
        "artifact_type": str(artifact_type),
        "hash_alg": "sha512",
        "files": entries,
    }
    if metadata:
        manifest["metadata"] = dict(metadata)
    return manifest


def sign_manifest(
    priv_bundle: dict[str, Any],
    base_dir: str | Path,
    rel_paths: list[str] | None = None,
    *,
    suite: HybridSignatureSuite | None = None,
    artifact_type: str = "software-release",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build and dual-sign a detached manifest bundle (<30 KB regardless of file size)."""
    if suite is None:
        algs = tuple(priv_bundle.get("algs", ("ML-DSA-65", "SLH-DSA-SHA2-128f")))
        suite = HybridSignatureSuite(str(priv_bundle["suite_id"]), algs)
    manifest = build_manifest(base_dir, rel_paths, artifact_type=artifact_type, metadata=metadata)
    payload = canonical_json_bytes(manifest)
    sig_bundle = suite.sign(priv_bundle, payload, context=MANIFEST_CONTEXT, detached=True)
    return {
        "format": MANIFEST_FORMAT,
        "manifest": manifest,
        "signature": sig_bundle,
    }


def verify_manifest(
    pub_bundle: dict[str, Any],
    signed_bundle: dict[str, Any],
    base_dir: str | Path,
    *,
    suite: HybridSignatureSuite | None = None,
    strict_files: bool = False,
) -> bool:
    """Verify both PQC signatures and recompute every file SHA-512 hash fail-closed."""
    try:
        if not isinstance(signed_bundle, dict):
            return False
        if signed_bundle.get("format") != MANIFEST_FORMAT:
            return False
        manifest = signed_bundle.get("manifest")
        sig_bundle = signed_bundle.get("signature")
        if not isinstance(manifest, dict) or not isinstance(sig_bundle, dict):
            return False
        if manifest.get("format") != MANIFEST_FORMAT or manifest.get("hash_alg") != "sha512":
            return False
        if suite is None:
            algs = tuple(pub_bundle.get("algs", ("ML-DSA-65", "SLH-DSA-SHA2-128f")))
            suite = HybridSignatureSuite(str(pub_bundle["suite_id"]), algs)
        payload = canonical_json_bytes(manifest)
        if not suite.verify(pub_bundle, payload, sig_bundle, context=MANIFEST_CONTEXT):
            return False

        files = manifest.get("files")
        if not isinstance(files, list) or not files:
            return False
        base = Path(base_dir).resolve(strict=True)
        seen_paths: set[str] = set()
        for entry in files:
            if not isinstance(entry, dict):
                return False
            rp = entry.get("path")
            expected_hash = entry.get("sha512")
            expected_size = entry.get("size")
            if (
                not isinstance(rp, str)
                or not isinstance(expected_hash, str)
                or type(expected_size) is not int
                or expected_size < 0
            ):
                return False
            if os.path.isabs(rp) or ".." in Path(rp).parts or "\\" in rp:
                return False
            fpath = base / rp
            if not fpath.exists() or fpath.is_symlink() or not fpath.is_file():
                return False
            actual_rel = _safe_relpath_resolved(base, fpath)
            if actual_rel != rp or rp in seen_paths:
                return False
            seen_paths.add(rp)
            actual_hash, actual_size = hash_file_sha512(fpath)
            if actual_size != expected_size or not _compare_digest(actual_hash, expected_hash):
                return False

        if strict_files:
            on_disk: set[str] = set()
            for root, dirs, fnames in os.walk(base, followlinks=False):
                root_path = Path(root)
                for fn in fnames:
                    fp = root_path / fn
                    if fp.is_symlink():
                        return False
                    on_disk.add(_safe_relpath_resolved(base, fp))
            if on_disk != seen_paths:
                return False
        return True
    except Exception:
        return False
