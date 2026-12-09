"""SSRF-safe pure-Python TLS 1.3 X25519MLKEM768 wire probe (RFC 8446 + IANA 0x11ec).

Works on any Python 3.10+ host (even when local system OpenSSL is 3.0.x without
ML-KEM CLI support) by sending a minimal RFC 8446 ClientHello advertising
X25519MLKEM768 (0x11ec) first in supported_groups with an empty key_share, then
parsing the server's HelloRetryRequest / ServerHello selected_group extension.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import struct
from typing import Any

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)

# IANA TLS NamedGroup IDs
GROUP_NAMES: dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x001D: "X25519",
    0x001E: "X448",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
}

PQC_GROUP_IDS = {0x11EC, 0x11EB, 0x11ED, 0x6399}

CIPHER_NAMES: dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}

HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)


def validate_public_hostname(domain: str) -> str:
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean or not HOSTNAME_RE.match(clean):
        raise ValueError(f"invalid RFC-1123 public hostname: {domain!r}")
    if clean in ("localhost", "localhost.localdomain") or clean.endswith(
        (".local", ".internal", ".arpa", ".localhost", ".lan", ".home")
    ):
        raise ValueError(f"non-public hostname rejected: {domain!r}")
    return clean


def resolve_public_ips(domain: str, port: int = 443) -> list[tuple[int, str]]:
    """Resolve hostname and fail closed if ANY returned IP is non-global (SSRF defense)."""
    host = validate_public_hostname(domain)
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"DNS returned no addresses for {host}")
    out: list[tuple[int, str]] = []
    seen: set[str] = set()
    for fam, _stype, _proto, _canon, sockaddr in infos:
        ip_str = str(sockaddr[0])
        ip_obj = ipaddress.ip_address(ip_str)
        if not ip_obj.is_global or ip_obj.is_multicast or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            raise ValueError(f"SSRF_BLOCKED: non-global address {ip_str} for {host}")
        if ip_str not in seen:
            seen.add(ip_str)
            out.append((fam, ip_str))
    # Prefer IPv4 first for broad host compatibility, fall back to IPv6
    out.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    return out


def _ext(ext_type: int, payload: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(payload)) + payload


def build_tls13_pqc_client_hello(hostname: str) -> bytes:
    """Build a minimal RFC 8446 ClientHello requesting TLS 1.3 and X25519MLKEM768 first."""
    host_b = hostname.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host_b)) + host_b
    sni_ext = _ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)

    # supported_versions (0x002b): TLS 1.3 (0x0304)
    sv_ext = _ext(0x002B, struct.pack("!BH", 2, 0x0304))

    # supported_groups (0x000a): X25519MLKEM768, X25519, secp256r1, secp384r1
    groups = [0x11EC, 0x001D, 0x0017, 0x0018]
    sg_payload = struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups)
    sg_ext = _ext(0x000A, sg_payload)

    # signature_algorithms (0x000d)
    sig_algs = [0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501]
    sa_payload = struct.pack("!H", 2 * len(sig_algs)) + b"".join(struct.pack("!H", s) for s in sig_algs)
    sa_ext = _ext(0x000D, sa_payload)

    # key_share (0x0033): empty client_shares triggers RFC 8446 HelloRetryRequest with server's top selected_group
    ks_ext = _ext(0x0033, struct.pack("!H", 0))

    extensions = sni_ext + sv_ext + sg_ext + sa_ext + ks_ext
    ciphers = [0x1302, 0x1301, 0x1303]
    cipher_bytes = struct.pack("!H", 2 * len(ciphers)) + b"".join(struct.pack("!H", c) for c in ciphers)

    body = (
        struct.pack("!H", 0x0303)  # legacy_version TLS 1.2
        + os.urandom(32)           # client random
        + struct.pack("!B", 32) + os.urandom(32)  # legacy_session_id
        + cipher_bytes
        + b"\x01\x00"              # legacy_compression_methods: null
        + struct.pack("!H", len(extensions))
        + extensions
    )
    hs = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    record = struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs
    return record


def parse_server_hello_record(data: bytes) -> dict[str, Any]:
    """Parse a TLS Handshake ServerHello or HelloRetryRequest record for TLS 1.3 group selection."""
    if len(data) < 5:
        return {"ok": False, "error": "truncated TLS record header"}
    rec_type, _rec_ver, rec_len = struct.unpack("!BHH", data[:5])
    if rec_type == 0x15 and len(data) >= 7:
        if data[6] == 70:
            return {"ok": False, "tls13": False, "pqc_hybrid_negotiated": False, "protocol": "TLSv1.2 or older", "error": "server rejected TLS 1.3 (alert 70: protocol_version)"}
        return {"ok": False, "tls13": False, "pqc_hybrid_negotiated": False, "error": f"TLS alert level={data[5]} desc={data[6]}"}
    if rec_type != 0x16 or len(data) < 5 + rec_len:
        return {"ok": False, "error": f"unexpected record type 0x{rec_type:02x}"}
    hs = data[5 : 5 + rec_len]
    if len(hs) < 4 or hs[0] != 0x02:
        return {"ok": False, "error": f"expected ServerHello (0x02), got 0x{hs[0]:02x}" if hs else "empty handshake"}
    hs_len = int.from_bytes(hs[1:4], "big")
    sh = hs[4 : 4 + hs_len]
    if len(sh) < 38:
        return {"ok": False, "error": "truncated ServerHello"}
    pos = 0
    legacy_ver = struct.unpack("!H", sh[pos : pos + 2])[0]
    pos += 2
    srv_random = sh[pos : pos + 32]
    pos += 32
    is_hrr = srv_random == HRR_RANDOM
    sid_len = sh[pos]
    pos += 1 + sid_len
    if pos + 3 > len(sh):
        return {"ok": False, "error": "truncated ServerHello cipher"}
    cipher_id = struct.unpack("!H", sh[pos : pos + 2])[0]
    pos += 3  # cipher (2) + compression (1)

    selected_version = legacy_ver
    selected_group: int | None = None
    if pos + 2 <= len(sh):
        ext_total = struct.unpack("!H", sh[pos : pos + 2])[0]
        pos += 2
        end = min(len(sh), pos + ext_total)
        while pos + 4 <= end:
            etype, elen = struct.unpack("!HH", sh[pos : pos + 4])
            pos += 4
            epay = sh[pos : pos + elen]
            pos += elen
            if etype == 0x002B and len(epay) == 2:
                selected_version = struct.unpack("!H", epay)[0]
            elif etype == 0x0033 and len(epay) >= 2:
                selected_group = struct.unpack("!H", epay[:2])[0]

    group_name = GROUP_NAMES.get(selected_group, f"0x{selected_group:04x}") if selected_group is not None else ""
    return {
        "ok": True,
        "protocol": "TLSv1.3" if selected_version == 0x0304 else f"0x{selected_version:04x}",
        "tls13": selected_version == 0x0304,
        "ciphersuite": CIPHER_NAMES.get(cipher_id, f"0x{cipher_id:04x}"),
        "hello_retry_request": is_hrr,
        "negotiated_group_id": f"0x{selected_group:04x}" if selected_group is not None else "",
        "negotiated_group": group_name,
        "pqc_hybrid_negotiated": bool(selected_group in PQC_GROUP_IDS),
    }


def probe_tls_pqc(domain: str, timeout_s: float = 5.0) -> dict[str, Any]:
    """Perform an SSRF-safe live TLS 1.3 X25519MLKEM768 wire probe against domain:443."""
    host = validate_public_hostname(domain)
    ips = resolve_public_ips(host, 443)
    client_hello = build_tls13_pqc_client_hello(host)
    last_err = ""
    for fam, ip_str in ips[:2]:
        try:
            with socket.socket(fam, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout_s)
                sock.connect((ip_str, 443))
                sock.sendall(client_hello)
                buf = b""
                while len(buf) < 5:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                if len(buf) >= 5:
                    rec_len = struct.unpack("!H", buf[3:5])[0]
                    target_len = min(5 + rec_len, 16384)
                    while len(buf) < target_len:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
            parsed = parse_server_hello_record(buf)
            parsed["resolved_ip"] = ip_str
            parsed["domain"] = host
            return parsed
        except Exception as exc:
            last_err = str(exc)
    return {"ok": False, "domain": host, "error": last_err or "connection failed", "pqc_hybrid_negotiated": False}
