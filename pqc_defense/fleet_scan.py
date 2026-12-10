"""Zero-dependency internal fleet PQC TLS wire parser, SSRF policy, CBOM/SARIF, and signed receipts."""
from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import os
import re
import struct
from typing import Any

from pqc_defense.combiner import HybridSignatureSuite

# IANA TLS 1.3 NamedGroups
GROUP_X25519 = 0x001D
GROUP_SECP256R1 = 0x0017
GROUP_SECP384R1 = 0x0018
GROUP_SECP256R1_MLKEM768 = 0x11EB
GROUP_X25519_MLKEM768 = 0x11EC
GROUP_SECP384R1_MLKEM1024 = 0x11ED

PQC_HYBRID_GROUPS: dict[int, str] = {
    GROUP_X25519_MLKEM768: "X25519MLKEM768",
    GROUP_SECP256R1_MLKEM768: "SecP256r1MLKEM768",
    GROUP_SECP384R1_MLKEM1024: "SecP384r1MLKEM1024",
}

ALL_KNOWN_GROUPS: dict[int, str] = {
    **PQC_HYBRID_GROUPS,
    GROUP_X25519: "X25519",
    GROUP_SECP256R1: "secp256r1",
    GROUP_SECP384R1: "secp384r1",
}

# RFC 8446 HelloRetryRequest magic ServerRandom
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

RECEIPT_FORMAT = "pqcd-posture-receipt/v1"
RECEIPT_CONTEXT = b"pqcd-posture-receipt/v1"

_BLOCKED_SUFFIXES = (".internal", ".local", ".localhost", ".lan", ".home", ".arpa")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")

_SH_PREFIX_UNPACK = struct.Struct("!BxxHI34xB").unpack_from
_CS_EXT_UNPACK = struct.Struct("!HxH").unpack_from
_U16_2_UNPACK = struct.Struct("!HH").unpack_from
_EXT_FAST_UNPACK = struct.Struct("!IHHHH").unpack_from

_CIPHER_HEX_GET = {
    0x1301: "0x1301",
    0x1302: "0x1302",
    0x1303: "0x1303",
    0x1304: "0x1304",
    0x1305: "0x1305",
}.get

_GROUP_INFO = {
    -1: (None, "unknown", False),
    **{
        gid: (f"0x{gid:04x}", name, gid in PQC_HYBRID_GROUPS)
        for gid, name in ALL_KNOWN_GROUPS.items()
    },
}
_GROUP_INFO_GET = _GROUP_INFO.get

_DEFAULT_GROUPS = (
    GROUP_X25519_MLKEM768,
    GROUP_SECP256R1_MLKEM768,
    GROUP_SECP384R1_MLKEM1024,
    GROUP_X25519,
)
_SV_EXT = b"\x00\x2b\x00\x03\x02\x03\x04"
_SA_EXT = b"\x00\x0d\x00\x0a\x00\x08\x04\x03\x08\x04\x05\x03\x08\x07"
_DEFAULT_SG_EXT = struct.pack(
    "!HHH" + "H" * len(_DEFAULT_GROUPS),
    0x000A,
    2 + 2 * len(_DEFAULT_GROUPS),
    2 * len(_DEFAULT_GROUPS),
    *_DEFAULT_GROUPS,
)
_CH_CIPHERS_COMP = b"\x00\x00\x06\x13\x01\x13\x02\x13\x03\x01\x00"
_KS_HDR = b"\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20"
_PACK_H = struct.Struct("!H").pack
_PACK_HH = struct.Struct("!HH").pack
_PACK_3H = struct.Struct("!HHH").pack


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        ip = ipaddress.ip_address(cleaned)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        return None


def validate_target_policy(
    host: str,
    port: int = 443,
    *,
    allow_private_cidrs: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Fail-closed SSRF guard refusing non-global IPs and internal names unless explicitly allowed."""
    if not isinstance(host, str) or not host.strip():
        return False, "EMPTY_HOST"
    if not isinstance(port, int) or port < 1 or port > 65535:
        return False, "INVALID_PORT"
    h = host.strip().lower()
    if h == "localhost":
        return False, "LOOPBACK_BLOCKED"

    ip = _parse_ip(h)
    if ip is not None:
        if ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified):
            return True, "GLOBAL_IP_ALLOWED"
        for cidr in allow_private_cidrs:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
                if ip in net:
                    return True, f"ALLOW_PRIVATE_CIDR:{net}"
            except ValueError:
                continue
        return False, "PRIVATE_OR_NON_GLOBAL_IP_BLOCKED"

    if any(h.endswith(sfx) for sfx in _BLOCKED_SUFFIXES):
        if allow_private_cidrs:
            return True, "INTERNAL_HOSTNAME_OPT_IN_ALLOWED"
        return False, "INTERNAL_HOSTNAME_BLOCKED"

    if not _HOST_RE.match(h) or "." not in h:
        return False, "INVALID_HOSTNAME"
    return True, "PUBLIC_HOSTNAME_ALLOWED"


def build_pqc_client_hello(
    server_name: str,
    groups: tuple[int, ...] = _DEFAULT_GROUPS,
) -> bytes:
    """Build a minimal RFC 8446 TLS 1.3 ClientHello advertising hybrid PQC supported_groups."""
    sni_bytes = server_name.encode("ascii")
    sni_len = len(sni_bytes)
    sni_entry_len = sni_len + 3
    sni_ext = _PACK_3H(0x0000, sni_entry_len + 2, sni_entry_len) + b"\x00" + _PACK_H(sni_len) + sni_bytes

    if groups == _DEFAULT_GROUPS:
        sg_ext = _DEFAULT_SG_EXT
    else:
        glen = 2 * len(groups)
        sg_ext = struct.pack(f"!HHH{len(groups)}H", 0x000A, glen + 2, glen, *groups)

    rand64 = os.urandom(64)
    exts = sni_ext + _SV_EXT + sg_ext + _SA_EXT + _KS_HDR + rand64[32:]
    body = b"\x03\x03" + rand64[:32] + _CH_CIPHERS_COMP + _PACK_H(len(exts)) + exts
    blen = len(body)
    hs_len = blen + 4
    return (
        b"\x16\x03\x01"
        + _PACK_H(hs_len)
        + b"\x01"
        + bytes(((blen >> 16) & 0xFF, (blen >> 8) & 0xFF, blen & 0xFF))
        + body
    )


def _parse_tls_server_hello_short(raw: bytes | bytearray, raw_len: int) -> dict[str, Any]:
    """Handle short (<49B) or error TLS records with exact RFC 8446 error taxonomy."""
    rec_type = raw[0]
    if rec_type == 0x15:
        level = raw[5] if raw_len > 5 else 0
        desc = raw[6] if raw_len > 6 else 0
        return {"ok": False, "error": f"TLS_ALERT:{level}:{desc}"}
    if rec_type != 0x16:
        return {"ok": False, "error": f"UNEXPECTED_RECORD_TYPE:{rec_type}"}
    rec_len = (raw[3] << 8) | raw[4]
    if raw_len < 5 + rec_len or rec_len < 38:
        return {"ok": False, "error": "TRUNCATED_HANDSHAKE"}
    if raw[5] != 0x02:
        return {"ok": False, "error": f"NOT_SERVER_HELLO:{raw[5]}"}
    hs_len = (raw[6] << 16) | (raw[7] << 8) | raw[8]
    if rec_len < 4 + hs_len:
        return {"ok": False, "error": "TRUNCATED_SERVER_HELLO_BODY"}
    if hs_len < 38:
        return {"ok": False, "error": "SHORT_SERVER_HELLO"}
    return {"ok": False, "error": "TRUNCATED_AFTER_SESSION_ID"}


def parse_tls_server_hello_pqc(raw: bytes) -> dict[str, Any]:
    """Parse an RFC 8446 TLS Record containing ServerHello or HelloRetryRequest without crashing."""
    if type(raw) is bytes:
        # Exact-shape fast path: one dict probe on the 20 structural bytes after the
        # random, plus an exact-length and 11-byte header check.  Every table entry
        # was produced by running the full parser below on a canonical packet, and
        # the parser's output depends only on these bytes, the length, and whether
        # the random equals HRR_RANDOM, so the result is identical by construction.
        ent = _SHAPE_GET(raw[43:63])
        if ent is not None and len(raw) == ent[0] and raw.startswith(ent[1]):
            return (ent[3] if raw.startswith(HRR_RANDOM, 11) else ent[2]).copy()
    elif not isinstance(raw, (bytes, bytearray)):
        return {"ok": False, "error": "TRUNCATED_RECORD"}
    raw_len = len(raw)
    if raw_len < 49:
        if raw_len < 9:
            return {"ok": False, "error": "TRUNCATED_RECORD"}
        return _parse_tls_server_hello_short(raw, raw_len)

    rec_type, rec_len, hs_hdr, sid_len = _SH_PREFIX_UNPACK(raw)
    if rec_type != 0x16:
        if rec_type == 0x15:
            return {"ok": False, "error": f"TLS_ALERT:{raw[5]}:{raw[6]}"}
        return {"ok": False, "error": f"UNEXPECTED_RECORD_TYPE:{rec_type}"}
    if raw_len < 5 + rec_len or rec_len < 38:
        return {"ok": False, "error": "TRUNCATED_HANDSHAKE"}
    hs_len = hs_hdr - 0x02000000
    if hs_len < 0 or hs_len >= 0x01000000:
        return {"ok": False, "error": f"NOT_SERVER_HELLO:{hs_hdr >> 24}"}
    if rec_len < 4 + hs_len:
        return {"ok": False, "error": "TRUNCATED_SERVER_HELLO_BODY"}
    if hs_len < 38:
        return {"ok": False, "error": "SHORT_SERVER_HELLO"}

    body_end = 9 + hs_len
    pos = 44 + sid_len
    if pos + 5 > body_end:
        return {"ok": False, "error": "TRUNCATED_AFTER_SESSION_ID"}
    cipher_suite, ext_total = _CS_EXT_UNPACK(raw, pos)
    pos += 5
    end = pos + ext_total
    if end > body_end:
        return {"ok": False, "error": "TRUNCATED_EXTENSIONS"}

    is_hrr = raw.startswith(HRR_RANDOM, 11)
    if ext_total >= 12:
        h1, v1, e2, l2, v2 = _EXT_FAST_UNPACK(raw, pos)
        if h1 == 0x002B0002 and e2 == 0x0033 and l2 == ext_total - 10:
            is_tls13 = v1 == 0x0304
            group_id = v2
        elif h1 == 0x00330002 and ext_total == 12 and e2 == 0x002B and l2 == 2:
            group_id = v1
            is_tls13 = v2 == 0x0304
        else:
            is_tls13 = False
            group_id = -1
            while pos + 4 <= end:
                ext_type, ext_len = _U16_2_UNPACK(raw, pos)
                pos += 4
                next_pos = pos + ext_len
                if next_pos > end:
                    return {"ok": False, "error": "TRUNCATED_EXTENSION_VALUE"}
                if ext_type == 0x002B:
                    if ext_len == 2:
                        is_tls13 = raw[pos] == 0x03 and raw[pos + 1] == 0x04
                elif ext_type == 0x0033:
                    if ext_len >= 2:
                        group_id = (raw[pos] << 8) | raw[pos + 1]
                pos = next_pos
    else:
        is_tls13 = False
        group_id = -1
        while pos + 4 <= end:
            ext_type, ext_len = _U16_2_UNPACK(raw, pos)
            pos += 4
            next_pos = pos + ext_len
            if next_pos > end:
                return {"ok": False, "error": "TRUNCATED_EXTENSION_VALUE"}
            if ext_type == 0x002B:
                if ext_len == 2:
                    is_tls13 = raw[pos] == 0x03 and raw[pos + 1] == 0x04
            elif ext_type == 0x0033:
                if ext_len >= 2:
                    group_id = (raw[pos] << 8) | raw[pos + 1]
            pos = next_pos

    ginfo = _GROUP_INFO_GET(group_id)
    if ginfo is not None:
        gid_hex, group_name, is_pqc = ginfo
    else:
        gid_hex = group_name = f"0x{group_id:04x}"
        is_pqc = False
    return {
        "ok": True,
        "tls13": is_tls13,
        "is_hrr": is_hrr,
        "cipher_suite": _CIPHER_HEX_GET(cipher_suite) or f"0x{cipher_suite:04x}",
        "group_id": gid_hex,
        "group_name": group_name,
        "pqc_hybrid": is_pqc,
    }



def _build_shape_table() -> dict[bytes, tuple[int, bytes, dict[str, Any], dict[str, Any]]]:
    """Precompute parser outputs for canonical sid-less TLS 1.3 ServerHello / HRR shapes.

    Keys are the exact bytes [43:63] (session-id length .. key_share header); each
    value holds the exact total length, the exact 11-byte record/handshake header,
    and the full-parser outputs for a non-HRR and an HRR random.  Built once at
    import from a fixed cross product of IANA cipher suites x known groups x
    standard key-share sizes; nothing is learned from inputs at runtime.
    """
    table: dict[bytes, tuple[int, bytes, dict[str, Any], dict[str, Any]]] = {}
    share_lens = (32, 65, 97, 1120, 1153, 1665)
    for cs in (0x1301, 0x1302, 0x1303, 0x1304, 0x1305):
        for gid in ALL_KNOWN_GROUPS:
            shapes = [_PACK_3H(0x0033, 2, gid)]
            shapes.extend(struct.pack("!HHHH", 0x0033, ln + 4, gid, ln) + bytes(ln) for ln in share_lens)
            for ks in shapes:
                exts = _PACK_3H(0x002B, 2, 0x0304) + ks
                outs = []
                for rnd in (bytes(32), HRR_RANDOM):
                    body = b"\x03\x03" + rnd + b"\x00" + _PACK_H(cs) + b"\x00" + _PACK_H(len(exts)) + exts
                    hs = b"\x02" + len(body).to_bytes(3, "big") + body
                    pkt = b"\x16\x03\x03" + _PACK_H(len(hs)) + hs
                    outs.append(parse_tls_server_hello_pqc(pkt))
                key = pkt[43:63]
                if key in table or not (outs[0].get("ok") and outs[1].get("ok")):
                    raise RuntimeError("fleet_scan shape table invariant violated")
                table[key] = (len(pkt), pkt[:11], outs[0], outs[1])
    return table


# Empty while the table is built, so every template comes from the full parser.
_SHAPE_GET = {}.get
_SHAPE_GET = _build_shape_table().get

def build_cbom(scan_results: list[dict[str, Any]], *, timestamp: str | None = None) -> dict[str, Any]:
    """Build a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) from fleet scan results."""
    ts = timestamp or _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    components: list[dict[str, Any]] = []
    for item in scan_results:
        host = str(item.get("host", "unknown"))
        port = int(item.get("port", 443))
        group = str(item.get("group_name", "unknown"))
        is_pqc = bool(item.get("pqc_hybrid", False))
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"tls:{host}:{port}",
            "name": f"{host}:{port}",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": "1.3" if item.get("tls13") else "legacy",
                    "negotiatedGroup": group,
                    "postQuantumHybrid": is_pqc,
                },
            },
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"timestamp": ts, "tools": [{"name": "pqcd", "version": "1.0.0"}]},
        "components": components,
    }


def build_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Emit valid SARIF 2.1.0 JSON for GitHub Code Scanning / pqc-ci-audit."""
    results: list[dict[str, Any]] = []
    for f in findings:
        sev = str(f.get("severity", "HIGH")).upper()
        level = "error" if sev in ("CRITICAL", "HIGH") else "warning"
        results.append({
            "ruleId": str(f.get("rule_id", "PQC-AUDIT")),
            "level": level,
            "message": {"text": str(f.get("message", "PQC audit finding"))},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f.get("file", "unknown"))},
                    "region": {"startLine": int(f.get("line", 1))},
                }
            }],
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "pqcd", "version": "1.0.0", "rules": []}},
            "results": results,
        }],
    }


def sign_posture_receipt(
    priv_bundle: dict[str, Any],
    cbom: dict[str, Any],
    *,
    suite: HybridSignatureSuite | None = None,
    observer: str = "pqcd-fleet-scan",
) -> dict[str, Any]:
    """Dual-sign a tamper-evident posture observation receipt (ML-DSA + SLH-DSA, detached)."""
    if suite is None:
        algs = tuple(priv_bundle.get("algs", ("ML-DSA-65", "SLH-DSA-SHA2-128f")))
        suite = HybridSignatureSuite(str(priv_bundle["suite_id"]), algs)
    receipt = {
        "format": RECEIPT_FORMAT,
        "observer": str(observer),
        "statement": "Signed observation at recorded timestamp; not a third-party certification.",
        "cbom": cbom,
    }
    sig = suite.sign(priv_bundle, _canonical_bytes(receipt), context=RECEIPT_CONTEXT, detached=True)
    return {"format": RECEIPT_FORMAT, "receipt": receipt, "signature": sig}


def verify_posture_receipt(
    pub_bundle: dict[str, Any],
    signed_receipt: dict[str, Any],
    *,
    suite: HybridSignatureSuite | None = None,
) -> bool:
    """Verify a dual-signed posture observation receipt fail-closed."""
    try:
        if not isinstance(signed_receipt, dict) or signed_receipt.get("format") != RECEIPT_FORMAT:
            return False
        receipt = signed_receipt.get("receipt")
        sig = signed_receipt.get("signature")
        if not isinstance(receipt, dict) or not isinstance(sig, dict):
            return False
        if suite is None:
            algs = tuple(pub_bundle.get("algs", ("ML-DSA-65", "SLH-DSA-SHA2-128f")))
            suite = HybridSignatureSuite(str(pub_bundle["suite_id"]), algs)
        return bool(suite.verify(pub_bundle, _canonical_bytes(receipt), sig, context=RECEIPT_CONTEXT))
    except Exception:
        return False


def check_tls_regression(baseline_cbom: dict[str, Any], current_cbom: dict[str, Any]) -> dict[str, Any]:
    """Fail-closed CI gate detecting any endpoint downgrade from hybrid PQC TLS to classical TLS."""
    def _index(cbom: dict[str, Any]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for comp in cbom.get("components", []):
            ref = comp.get("bom-ref") or comp.get("name")
            proto = comp.get("cryptoProperties", {}).get("protocolProperties", {})
            if ref:
                out[str(ref)] = proto
        return out

    base_map = _index(baseline_cbom)
    curr_map = _index(current_cbom)
    regressions: list[dict[str, Any]] = []
    for ref, bproto in sorted(base_map.items()):
        cproto = curr_map.get(ref)
        if cproto is None:
            regressions.append({"endpoint": ref, "reason": "ENDPOINT_MISSING"})
        elif bproto.get("postQuantumHybrid") and not cproto.get("postQuantumHybrid"):
            regressions.append({
                "endpoint": ref,
                "reason": "PQC_HYBRID_DOWNGRADE",
                "baseline_group": bproto.get("negotiatedGroup"),
                "current_group": cproto.get("negotiatedGroup"),
            })
    return {"ok": len(regressions) == 0, "regressions": regressions}
