"""Zero-downtime cryptographic agility and emergency kill-switch controller."""
from __future__ import annotations

import threading
import time
from typing import Any

from pqc_defense.web_tokens import SUITE_SIG_ALGS, WebTokenAuthority

EMERGENCY_SUITE = "pqc_emergency_hash"

# Any alias of a structured-lattice family (KEM or signature) routes to the lattice-free suite.
_LATTICE_ALIASES = ("lattice", "ml-kem", "mlkem", "ml-dsa", "mldsa", "kyber", "dilithium", "module-lwe", "mlwe", "lwe")


def _is_lattice_family(fam: str) -> bool:
    norm = fam.strip().lower().replace("_", "-").replace(" ", "-")
    return any(alias in norm for alias in _LATTICE_ALIASES)


class CryptoAgilityController:
    """Manages versioned multi-family PQC suites, time-bounded grace-window rotation, and emergency cutoffs.

    All state transitions happen under a re-entrant lock; verification works on an
    atomic snapshot of the accepted-suite map so rotations never race with verifiers.
    """

    def __init__(self, audience: str = "web.example.com", initial_suite: str = "pqc_web_v1") -> None:
        self.audience = audience
        self._lock = threading.RLock()
        self._active_id = initial_suite
        self._authorities: dict[str, WebTokenAuthority] = {
            initial_suite: WebTokenAuthority(suite_id=initial_suite, audience=audience)
        }
        # suite_id -> monotonic deadline (None = accepted indefinitely, i.e. active suite)
        self._accepted: dict[str, float | None] = {initial_suite: None}
        self._revoked_ids: set[str] = set()
        self._rotation_log: list[dict[str, Any]] = []
        self._snap_state: tuple[float | None, tuple[WebTokenAuthority, ...]] = (None, ())
        self._rebuild_snapshot_locked()

    def _rebuild_snapshot_locked(self) -> None:
        order = [self._active_id] + sorted(s for s in self._accepted if s != self._active_id)
        snap = tuple(self._authorities[s] for s in order if s in self._accepted and s not in self._revoked_ids)
        deadlines = [dl for dl in self._accepted.values() if dl is not None]
        self._snap_state = (min(deadlines) if deadlines else None, snap)

    def active_suite_id(self) -> str:
        with self._lock:
            return self._active_id

    def list_suites(self) -> list[str]:
        return sorted(SUITE_SIG_ALGS.keys())

    def _get_or_init(self, suite_id: str) -> WebTokenAuthority:
        auth = self._authorities.get(suite_id)
        if auth is None:
            auth = WebTokenAuthority(suite_id=suite_id, audience=self.audience)
            self._authorities[suite_id] = auth
        return auth

    def _expire_locked(self, now_mono: float) -> None:
        expired = [sid for sid, dl in self._accepted.items() if dl is not None and now_mono >= dl]
        for sid in expired:
            del self._accepted[sid]
            self._revoked_ids.add(sid)
        if expired:
            self._rotation_log.append({"event": "grace_window_expired", "revoked": sorted(expired), "ts": time.time()})
            self._rebuild_snapshot_locked()

    def _accepted_snapshot(self) -> tuple[WebTokenAuthority, ...]:
        nxt, snap = self._snap_state
        if nxt is None or time.monotonic() < nxt:
            return snap
        with self._lock:
            self._expire_locked(time.monotonic())
            return self._snap_state[1]

    def issue_session_token(self, subject: str, claims: dict[str, Any] | None = None) -> str:
        with self._lock:
            auth = self._authorities[self._active_id]
        return auth.issue_token(subject, claims=claims)

    def verify_session_token(self, token: str, check_replay: bool = False) -> dict[str, Any]:
        last_err: Exception | None = None
        for auth in self._accepted_snapshot():
            try:
                return auth.verify_token(token, audience=self.audience, check_replay=check_replay)
            except Exception as exc:
                last_err = exc
        raise ValueError(f"session token rejected by all accepted suites: {last_err}")

    def begin_rotation(self, target_suite_id: str, grace_window_s: float = 60.0) -> dict[str, Any]:
        if target_suite_id not in SUITE_SIG_ALGS:
            raise ValueError(f"unknown target suite: {target_suite_id}")
        grace = float(grace_window_s)
        if not grace >= 0.0:  # rejects NaN / negatives
            raise ValueError("grace_window_s must be >= 0")
        new_auth = None
        with self._lock:
            needs_init = target_suite_id not in self._authorities
        if needs_init:
            new_auth = WebTokenAuthority(suite_id=target_suite_id, audience=self.audience)  # slow keygen outside lock
        with self._lock:
            if new_auth is not None and target_suite_id not in self._authorities:
                self._authorities[target_suite_id] = new_auth
            now_mono = time.monotonic()
            self._expire_locked(now_mono)
            prev = self._active_id
            deadline = now_mono + grace
            for sid in list(self._accepted):
                if sid != target_suite_id:
                    dl = self._accepted[sid]
                    self._accepted[sid] = deadline if dl is None else min(dl, deadline)
            self._revoked_ids.discard(target_suite_id)
            self._accepted[target_suite_id] = None
            self._active_id = target_suite_id
            self._expire_locked(now_mono)
            self._rebuild_snapshot_locked()
            evt = {
                "event": "rotation_started",
                "from_suite": prev,
                "to_suite": target_suite_id,
                "grace_window_s": grace,
                "grace_expires_ts": time.time() + grace,
                "accepted": sorted(self._accepted),
                "ts": time.time(),
            }
            self._rotation_log.append(evt)
            return evt

    def complete_cutoff(self) -> dict[str, Any]:
        with self._lock:
            deprecated = sorted(sid for sid in self._accepted if sid != self._active_id)
            for sid in deprecated:
                self._revoked_ids.add(sid)
            self._accepted = {self._active_id: None}
            self._rebuild_snapshot_locked()
            evt = {
                "event": "rotation_cutoff",
                "active": self._active_id,
                "revoked": deprecated,
                "ts": time.time(),
            }
            self._rotation_log.append(evt)
            return evt

    def activate_emergency_kill_switch(self, compromised_family: str) -> dict[str, Any]:
        fam = str(compromised_family).strip().lower()
        target = EMERGENCY_SUITE if _is_lattice_family(fam) else "pqc_web_v2"
        with self._lock:
            self._get_or_init(target)
            for sid in list(self._accepted):
                if sid != target:
                    self._revoked_ids.add(sid)
            self._revoked_ids.discard(target)
            self._active_id = target
            self._accepted = {target: None}
            self._rebuild_snapshot_locked()
            evt = {
                "event": "emergency_kill_switch",
                "compromised_family": fam,
                "lattice_free": target == EMERGENCY_SUITE,
                "active": target,
                "revoked": sorted(self._revoked_ids),
                "ts": time.time(),
            }
            self._rotation_log.append(evt)
            return evt
