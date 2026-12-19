"""Hold ownership map for the Reliable Gate MCP server (v0.4).

The core ``HoldStore`` (``reliable_gate/resume.py``) is frozen: its
records carry no owner field, and the core library stays untouched.
Ownership therefore lives in this server-layer sidecar: one JSON
file mapping ``hold_id -> token subject``, written atomically
(temp file + ``os.replace``, the same pattern as the hold store).

server.py stamps a hold with its creator's subject when
``evaluate_tool_call`` creates it, and checks the stamp before any
approve / decline / resume. A hold with no stamp (created before
v0.4, or somehow missed) is owned by nobody and can only be claimed
by the startup migration (see ``claim_unowned``), never by a caller
at request time.
"""
from __future__ import annotations

import json
import os
import threading


class HoldOwners:
    """Durable hold_id -> subject map backed by one JSON file."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._owners: dict[str, str] = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            self._owners = dict(data.get("owners", {}))

    def _persist(self) -> None:
        tmp = self.path + ".tmp"
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"owners": self._owners}, f,
                      sort_keys=True, indent=2)
        os.replace(tmp, self.path)

    def get(self, hold_id: str) -> str | None:
        """The subject that owns this hold, or None if unstamped."""
        return self._owners.get(hold_id)

    def set(self, hold_id: str, subject: str) -> None:
        """Stamp a hold with its creator's subject. First stamp wins:
        re-stamping an already-owned hold is refused silently, so a
        second caller evaluating the identical call (hold ids are
        content hashes) can never take the hold over."""
        with self._lock:
            if hold_id in self._owners:
                return
            self._owners[hold_id] = subject
            self._persist()

    def count(self, subject: str) -> int:
        """How many holds this subject owns (v0.5 per-user quota)."""
        with self._lock:
            return sum(1 for s in self._owners.values() if s == subject)

    def release_subject(self, subject: str) -> int:
        """Account deletion (v0.5): drop every stamp for ``subject``.
        The holds themselves live in the frozen core store and stay
        (as audit evidence), but with no owner they match nobody, so
        no one can approve or resume them again. Returns how many."""
        with self._lock:
            mine = [h for h, s in self._owners.items() if s == subject]
            for hold_id in mine:
                # A tombstone, not a delete: claim_unowned must never
                # hand a released hold to the next configured owner.
                self._owners[hold_id] = "deleted-account"
            if mine:
                self._persist()
        return len(mine)

    def claim_unowned(self, hold_ids, subject: str) -> int:
        """Startup migration: stamp every listed hold that has no
        owner yet with ``subject``. Returns how many were claimed.
        Holds that already have an owner are never touched."""
        claimed = 0
        with self._lock:
            for hold_id in hold_ids:
                if hold_id not in self._owners:
                    self._owners[hold_id] = subject
                    claimed += 1
            if claimed:
                self._persist()
        return claimed
