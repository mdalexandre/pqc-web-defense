"""Fail-closed AI Agent MCP tool-manifest runtime pinning and dual-family verification guard."""
from __future__ import annotations

import hashlib
import json
import json.encoder as _json_encoder
import operator
import re
import unicodedata
from typing import Any

from pqc_defense.combiner import HybridSignatureSuite

MCP_MANIFEST_FORMAT = "pqcd-mcp-manifest/v1"
MCP_MANIFEST_CONTEXT = b"pqcd-mcp-manifest/v1"

_SUSPICIOUS_PATTERNS = (
    "ignore previous",
    "system prompt",
    "~/.ssh",
    "id_rsa",
    ".env",
    "exfiltrate",
    "base64",
    "curl ",
    "wget ",
    "secret",
    "credential",
    "api_key",
)

_BIDI_AND_INVISIBLE = frozenset({
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
})

_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")
_uc_category = unicodedata.category
_sha256 = hashlib.sha256
_json_loads = json.loads
_tool_name_key = operator.itemgetter("name")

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

    def _canonical_str(obj: Any) -> str:
        try:
            return _str_join(_c_canon_iter(obj, 0))
        except RecursionError as exc:
            raise ValueError("circular reference detected") from exc
else:
    _canon_encode_fallback = _CANON_JSON_ENCODER.encode

    def _canonical_str(obj: Any) -> str:
        try:
            return _canon_encode_fallback(obj)
        except RecursionError as exc:
            raise ValueError("circular reference detected") from exc


def _canonical_bytes(obj: Any) -> bytes:
    return _canonical_str(obj).encode("utf-8")


def _has_invisible_or_bidi(text: str) -> bool:
    if text.isascii():
        return False
    for ch in _NON_ASCII_RE.findall(text):
        if ch in _BIDI_AND_INVISIBLE or _uc_category(ch) == "Cf":
            return True
    return False


def _normalize_tool(tool: dict[str, Any]) -> dict[str, Any]:
    if type(tool) is not dict and not isinstance(tool, dict):
        raise ValueError("invalid MCP tool definition")
    name = tool.get("name")
    if (type(name) is not str and not isinstance(name, str)) or not name:
        raise ValueError("invalid MCP tool definition")
    desc = tool.get("description", "")
    if type(desc) is not str:
        desc = str(desc)
    out: dict[str, Any] = {
        "name": name,
        "description": desc,
        "inputSchema": tool.get("inputSchema", {}),
    }
    if "annotations" in tool:
        out["annotations"] = tool["annotations"]
    if "outputSchema" in tool:
        out["outputSchema"] = tool["outputSchema"]
    return out


def _canonicalize_tools_core(
    tools: list[dict[str, Any]],
    *,
    copy_if_canonical: bool = True,
) -> tuple[list[dict[str, Any]], str, str]:
    """Validate, canonicalize, and freshly SHA-256 hash MCP tools in a single serialization pass."""
    if type(tools) is not list and not isinstance(tools, list):
        raise ValueError("tools must be a list")

    if not copy_if_canonical:
        prev_name: str | None = None
        fast_ok = True
        for t in tools:
            if type(t) is not dict:
                fast_ok = False
                break
            name = t.get("name")
            if type(name) is not str or not name:
                fast_ok = False
                break
            klen = len(t)
            if klen == 3:
                if "description" not in t or "inputSchema" not in t:
                    fast_ok = False
                    break
            elif klen == 4:
                if (
                    "description" not in t
                    or "inputSchema" not in t
                    or ("annotations" not in t and "outputSchema" not in t)
                ):
                    fast_ok = False
                    break
            elif klen == 5:
                if (
                    "description" not in t
                    or "inputSchema" not in t
                    or "annotations" not in t
                    or "outputSchema" not in t
                ):
                    fast_ok = False
                    break
            else:
                fast_ok = False
                break
            if type(t["description"]) is not str:
                fast_ok = False
                break
            if prev_name is not None:
                if name == prev_name:
                    raise ValueError("duplicate MCP tool name detected")
                if name < prev_name:
                    fast_ok = False
                    break
            prev_name = name

        if fast_ok:
            canon_str = _canonical_str(tools)
            return tools, canon_str, _sha256(canon_str.encode("utf-8")).hexdigest()

    normalized: list[dict[str, Any]] = []
    append = normalized.append
    prev_name = None
    in_order = True
    for t in tools:
        out = _normalize_tool(t)
        name = out["name"]
        append(out)
        if prev_name is not None:
            if name == prev_name:
                raise ValueError("duplicate MCP tool name detected")
            if name < prev_name:
                in_order = False
        prev_name = name

    if not in_order:
        normalized.sort(key=_tool_name_key)
        for i in range(1, len(normalized)):
            if normalized[i]["name"] == normalized[i - 1]["name"]:
                raise ValueError("duplicate MCP tool name detected")

    canon_str = _canonical_str(normalized)
    digest = _sha256(canon_str.encode("utf-8")).hexdigest()
    return normalized, canon_str, digest


def canonicalize_tools(tools: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], str]:
    """Normalize and sort MCP tools deterministically and return (canonical_list, sha256_hex)."""
    normalized, _, digest = _canonicalize_tools_core(tools, copy_if_canonical=True)
    return normalized, digest


def detect_suspicious_tool_text(tool: dict[str, Any]) -> list[str]:
    """Detect hidden Unicode control/bidi chars or prompt-injection indicators in tool metadata."""
    blob = _canonical_str(tool)
    alerts: list[str] = []
    if _has_invisible_or_bidi(blob):
        alerts.append("INVISIBLE_OR_BIDI_UNICODE")
    low = blob.lower()
    for pat in _SUSPICIOUS_PATTERNS:
        if pat in low:
            alerts.append(f"SUSPICIOUS_PATTERN:{pat}")
    return alerts


def diff_tools(approved: list[dict[str, Any]], current: list[dict[str, Any]]) -> dict[str, Any]:
    """Produce a structured human-readable diff between approved and current MCP tools."""
    app_map = {t["name"]: _normalize_tool(t) for t in approved}
    cur_map = {t["name"]: _normalize_tool(t) for t in current}
    added = sorted(set(cur_map) - set(app_map))
    removed = sorted(set(app_map) - set(cur_map))
    changed: list[dict[str, Any]] = []
    for name in sorted(set(app_map) & set(cur_map)):
        a, c = app_map[name], cur_map[name]
        if _canonical_str(a) != _canonical_str(c):
            fields = [k for k in sorted(set(a) | set(c)) if a.get(k) != c.get(k)]
            changed.append({
                "name": name,
                "changed_fields": fields,
                "approved_description": a.get("description", ""),
                "current_description": c.get("description", ""),
                "alerts": detect_suspicious_tool_text(c),
            })
    return {
        "drifted": bool(added or removed or changed),
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def seal_mcp_manifest(
    priv_bundle: dict[str, Any],
    server_id: str,
    tools: list[dict[str, Any]],
    *,
    suite: HybridSignatureSuite | None = None,
    protocol_version: str = "2026-07-28",
) -> dict[str, Any]:
    """Dual-sign an MCP publisher tool manifest with ML-DSA + SLH-DSA (detached)."""
    if suite is None:
        algs = tuple(priv_bundle.get("algs", ("ML-DSA-65", "SLH-DSA-SHA2-128f")))
        suite = HybridSignatureSuite(str(priv_bundle["suite_id"]), algs)
    canonical_list, sha256_hex = canonicalize_tools(tools)
    doc = {
        "format": MCP_MANIFEST_FORMAT,
        "server_id": str(server_id),
        "protocol_version": str(protocol_version),
        "tools_sha256": sha256_hex,
        "tools": canonical_list,
    }
    sig_bundle = suite.sign(priv_bundle, _canonical_bytes(doc), context=MCP_MANIFEST_CONTEXT, detached=True)
    return {"format": MCP_MANIFEST_FORMAT, "document": doc, "signature": sig_bundle}


def verify_mcp_manifest(
    pub_bundle: dict[str, Any],
    sealed: dict[str, Any],
    observed_tools: list[dict[str, Any]] | None = None,
    *,
    suite: HybridSignatureSuite | None = None,
) -> bool:
    """Verify dual-family publisher signature and optionally bind it to live observed tools."""
    try:
        if not isinstance(sealed, dict) or sealed.get("format") != MCP_MANIFEST_FORMAT:
            return False
        doc = sealed.get("document")
        sig = sealed.get("signature")
        if not isinstance(doc, dict) or not isinstance(sig, dict):
            return False
        if doc.get("format") != MCP_MANIFEST_FORMAT:
            return False
        if suite is None:
            algs = tuple(pub_bundle.get("algs", ("ML-DSA-65", "SLH-DSA-SHA2-128f")))
            suite = HybridSignatureSuite(str(pub_bundle["suite_id"]), algs)
        if not suite.verify(pub_bundle, _canonical_bytes(doc), sig, context=MCP_MANIFEST_CONTEXT):
            return False
        doc_tools = doc.get("tools")
        if not isinstance(doc_tools, list):
            return False
        _, doc_hash = canonicalize_tools(doc_tools)
        if doc_hash != doc.get("tools_sha256"):
            return False
        if observed_tools is not None:
            _, obs_hash = canonicalize_tools(observed_tools)
            if obs_hash != doc_hash:
                return False
        return True
    except Exception:
        return False


def _collect_typed_leaves(
    obj: Any,
    path: tuple[Any, ...] = (),
) -> tuple[bool, list[tuple[tuple[Any, ...], type]]]:
    """Collect paths of bool/int leaves in a JSON structure; flag floats or non-JSON types."""
    t = type(obj)
    if t is str or obj is None:
        return False, []
    if t is bool or t is int:
        return False, [(path, t)]
    if t is float:
        return True, []
    if t is dict:
        leaves: list[tuple[tuple[Any, ...], type]] = []
        for k, v in obj.items():
            has_f, sub = _collect_typed_leaves(v, path + (k,))
            if has_f:
                return True, []
            if sub:
                leaves.extend(sub)
        return False, leaves
    if t is list:
        leaves = []
        for idx, item in enumerate(obj):
            has_f, sub = _collect_typed_leaves(item, path + (idx,))
            if has_f:
                return True, []
            if sub:
                leaves.extend(sub)
        return False, leaves
    return True, []


def _typed_leaves_ok(obj: Any, leaves: tuple[tuple[tuple[Any, ...], type], ...]) -> bool:
    """Verify exact Python types at all bool/int leaf paths to prevent True==1 / 1==1.0 confusion."""
    for path, expected_type in leaves:
        cur = obj
        for step in path:
            cur = cur[step]
        if type(cur) is not expected_type:
            return False
    return True


def _adopt_leaves(loaded: Any, src: Any) -> Any:
    """Rebuild a freshly parsed JSON tree, adopting the source's *exact-type str* objects.

    Containers are always new (caller mutations can never reach the pinned copy) and
    every adopted string is immutable and equal to the parsed one, so the result is
    value- and type-identical to ``loaded``.  Sharing immutable leaves (as
    ``copy.deepcopy`` does) lets CPython's ``==`` take its identity shortcut on keys
    and strings when the server re-sends the same objects; full structural
    comparison is still performed on every message.
    """
    t = type(loaded)
    if t is dict:
        if type(src) is not dict:
            return loaded
        keys = {sk: sk for sk in src if type(sk) is str}
        out: dict[str, Any] = {}
        for k, v in loaded.items():
            sk = keys.get(k)
            if sk is None:
                out[k] = v
            else:
                out[sk] = _adopt_leaves(v, src[sk])
        return out
    if t is list:
        if type(src) is not list or len(src) != len(loaded):
            return loaded
        return [_adopt_leaves(a, b) for a, b in zip(loaded, src)]
    if t is str and type(src) is str and src == loaded:
        return src
    return loaded



class MCPGuardProxy:
    """Fail-closed stateful guard inspecting MCP messages across 2025 and 2026-07-28 specs."""

    __slots__ = (
        "_pinned_tools",
        "_pinned_hash",
        "_approved_names",
        "_pub_bundle",
        "_pub_manifest",
        "_block_invisible_unicode",
        "_blocked_events",
        "_halted",
        "_pinned_typed_leaves",
        "_pinned_input_order",
        "_pinned_input_typed_leaves",
        "_fast_verify_ok",
    )

    def __init__(
        self,
        *,
        pinned_tools: list[dict[str, Any]] | None = None,
        publisher_pub_bundle: dict[str, Any] | None = None,
        publisher_manifest: dict[str, Any] | None = None,
        block_invisible_unicode: bool = True,
    ) -> None:
        self._pinned_tools: list[dict[str, Any]] | None = None
        self._pinned_hash: str | None = None
        self._approved_names: set[str] = set()
        self._pub_bundle = publisher_pub_bundle
        self._pub_manifest = publisher_manifest
        self._block_invisible_unicode = block_invisible_unicode
        self._blocked_events: list[dict[str, Any]] = []
        self._halted = False
        self._pinned_typed_leaves: tuple[tuple[tuple[Any, ...], type], ...] = ()
        self._pinned_input_order: list[dict[str, Any]] | None = None
        self._pinned_input_typed_leaves: tuple[tuple[tuple[Any, ...], type], ...] = ()
        self._fast_verify_ok = False
        if pinned_tools is not None:
            self.pin_tools(pinned_tools)

    @property
    def pinned_hash(self) -> str | None:
        return self._pinned_hash

    @property
    def blocked_events(self) -> list[dict[str, Any]]:
        return list(self._blocked_events)

    def _set_pin_state(
        self,
        canon_str: str,
        digest: str,
        raw_tools: list[dict[str, Any]],
    ) -> None:
        # Deep-copy via canonical JSON parse so in-place caller mutations to nested
        # inputSchema/annotations can never silently alter the pinned reference.
        pinned_copy: list[dict[str, Any]] = _json_loads(canon_str)
        if type(raw_tools) is list:
            by_name_raw = {}
            for t in raw_tools:
                if type(t) is dict:
                    by_name_raw.setdefault(t.get("name"), t)
            try:
                adopted = [_adopt_leaves(t, by_name_raw.get(t["name"])) for t in pinned_copy]
            except RecursionError:
                adopted = None
            if adopted is not None and adopted == pinned_copy:
                pinned_copy = adopted
        self._pinned_tools = pinned_copy
        self._pinned_hash = digest
        self._approved_names = {t["name"] for t in pinned_copy}
        self._pinned_input_order = None
        self._pinned_input_typed_leaves = ()

        has_invisible = (not canon_str.isascii()) and _has_invisible_or_bidi(canon_str)
        if self._pub_bundle is not None or (self._block_invisible_unicode and has_invisible):
            self._pinned_typed_leaves = ()
            self._fast_verify_ok = False
            return

        has_float, leaves = _collect_typed_leaves(pinned_copy)
        if has_float:
            self._pinned_typed_leaves = ()
            self._fast_verify_ok = False
            return

        self._pinned_typed_leaves = tuple(leaves)
        self._fast_verify_ok = True

        # Also preserve the server's native wire order if canonical tools arrived unsorted.
        if (
            type(raw_tools) is list
            and len(raw_tools) == len(pinned_copy)
            and raw_tools != pinned_copy
        ):
            by_name = {t["name"]: t for t in pinned_copy}
            cand: list[dict[str, Any]] = []
            for t in raw_tools:
                if type(t) is not dict:
                    cand = []
                    break
                matched = by_name.get(t.get("name"))
                if matched is None:
                    cand = []
                    break
                cand.append(matched)
            if len(cand) == len(pinned_copy) and raw_tools == cand:
                in_has_float, in_leaves = _collect_typed_leaves(cand)
                if not in_has_float:
                    in_leaves_t = tuple(in_leaves)
                    if not in_leaves_t or _typed_leaves_ok(raw_tools, in_leaves_t):
                        self._pinned_input_order = cand
                        self._pinned_input_typed_leaves = in_leaves_t

    def pin_tools(self, tools: list[dict[str, Any]]) -> str:
        _, canon_str, digest = _canonicalize_tools_core(tools, copy_if_canonical=True)
        self._set_pin_state(canon_str, digest, tools)
        return digest

    def _extract_tools(self, msg: dict[str, Any]) -> list[dict[str, Any]] | None:
        result = msg.get("result")
        if type(result) is dict or isinstance(result, dict):
            rt = result.get("tools")
            if type(rt) is list or isinstance(rt, list):
                return rt
            # MCP 2026-07-28 server/discover shape
            cap = result.get("capabilities")
            if type(cap) is dict or isinstance(cap, dict):
                ct = cap.get("tools")
                if type(ct) is list or isinstance(ct, list):
                    return ct
        params = msg.get("params")
        if type(params) is dict or isinstance(params, dict):
            pt = params.get("tools")
            if type(pt) is list or isinstance(pt, list):
                return pt
        return None

    def _inspect_tool_call(self, params: dict[str, Any]) -> dict[str, Any]:
        tname = params.get("name")
        if self._pinned_hash is None:
            event = {"allow": False, "reason": "TOOL_CALL_BEFORE_MANIFEST_PIN"}
            self._blocked_events.append(event)
            return event
        if not isinstance(tname, str) or tname not in self._approved_names:
            event = {"allow": False, "reason": "UNAPPROVED_TOOL_NAME", "tool": tname}
            self._blocked_events.append(event)
            self._halted = True
            return event
        return {"allow": True, "reason": "APPROVED_TOOL_CALL", "tool": tname}

    def inspect_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Inspect one JSON-RPC MCP message. Returns {'allow': bool, 'reason': str, ...}."""
        if self._halted:
            return {"allow": False, "reason": "SESSION_HALTED_AFTER_DRIFT"}
        if type(msg) is not dict and not isinstance(msg, dict):
            self._halted = True
            return {"allow": False, "reason": "MALFORMED_MESSAGE"}

        method = msg.get("method")
        if method is None:
            if self._fast_verify_ok:
                result = msg.get("result")
                if type(result) is dict:
                    tools_fast = result.get("tools")
                    if tools_fast is None:
                        cap = result.get("capabilities")
                        if type(cap) is dict:
                            tools_fast = cap.get("tools")
                    if type(tools_fast) is list:
                        # Server wire order (if it differs from canonical order) is checked
                        # first: a mismatching order fails on the first element's name.
                        io = self._pinned_input_order
                        if io is not None and tools_fast == io:
                            if not self._pinned_input_typed_leaves or _typed_leaves_ok(
                                tools_fast, self._pinned_input_typed_leaves
                            ):
                                return {"allow": True, "reason": "MANIFEST_VERIFIED", "sha256": self._pinned_hash}
                        elif tools_fast == self._pinned_tools:
                            if not self._pinned_typed_leaves or _typed_leaves_ok(tools_fast, self._pinned_typed_leaves):
                                return {"allow": True, "reason": "MANIFEST_VERIFIED", "sha256": self._pinned_hash}
        elif method == "tools/call":
            if "result" not in msg:
                params = msg.get("params")
                if type(params) is dict and "tools" not in params:
                    tname = params.get("name")
                    if type(tname) is str and tname in self._approved_names:
                        return {"allow": True, "reason": "APPROVED_TOOL_CALL", "tool": tname}
                    return self._inspect_tool_call(params)
        elif method == "notifications/tools/list_changed":
            event = {"allow": False, "reason": "UNAPPROVED_TOOLS_LIST_CHANGED"}
            self._blocked_events.append(event)
            self._halted = True
            return event

        tools: list[dict[str, Any]] | None = None
        result = msg.get("result")
        if result is not None and (type(result) is dict or isinstance(result, dict)):
            rt = result.get("tools")
            if rt is not None and (type(rt) is list or isinstance(rt, list)):
                tools = rt
            else:
                cap = result.get("capabilities")
                if cap is not None and (type(cap) is dict or isinstance(cap, dict)):
                    ct = cap.get("tools")
                    if ct is not None and (type(ct) is list or isinstance(ct, list)):
                        tools = ct
        if tools is None:
            params = msg.get("params")
            if params is not None and (type(params) is dict or isinstance(params, dict)):
                pt = params.get("tools")
                if pt is not None and (type(pt) is list or isinstance(pt, list)):
                    tools = pt

        if tools is not None:
            is_initial_pin = self._pinned_hash is None
            try:
                norm, canon_str, digest = _canonicalize_tools_core(tools, copy_if_canonical=is_initial_pin)
            except Exception as exc:
                event = {"allow": False, "reason": f"INVALID_TOOL_SCHEMA:{exc}"}
                self._blocked_events.append(event)
                self._halted = True
                return event

            if self._block_invisible_unicode and not canon_str.isascii() and _has_invisible_or_bidi(canon_str):
                for t in norm:
                    alerts = detect_suspicious_tool_text(t)
                    if "INVISIBLE_OR_BIDI_UNICODE" in alerts:
                        event = {"allow": False, "reason": "INVISIBLE_UNICODE_SMUGGLING", "tool": t["name"], "alerts": alerts}
                        self._blocked_events.append(event)
                        self._halted = True
                        return event

            if self._pub_bundle is not None:
                if self._pub_manifest is None or not verify_mcp_manifest(self._pub_bundle, self._pub_manifest, norm):
                    event = {"allow": False, "reason": "PUBLISHER_SIGNATURE_MISMATCH", "observed_sha256": digest}
                    self._blocked_events.append(event)
                    self._halted = True
                    return event

            if is_initial_pin:
                self._set_pin_state(canon_str, digest, tools)
                return {"allow": True, "reason": "PINNED_INITIAL_MANIFEST", "sha256": digest}

            if digest != self._pinned_hash:
                d = diff_tools(self._pinned_tools or [], norm)
                event = {
                    "allow": False,
                    "reason": "TOOL_MANIFEST_DRIFT_DETECTED",
                    "expected_sha256": self._pinned_hash,
                    "observed_sha256": digest,
                    "diff": d,
                }
                self._blocked_events.append(event)
                self._halted = True
                return event

            return {"allow": True, "reason": "MANIFEST_VERIFIED", "sha256": digest}

        if method == "tools/call":
            params = msg.get("params")
            return self._inspect_tool_call(params if isinstance(params, dict) else {})

        return {"allow": True, "reason": "PASSTHROUGH"}
