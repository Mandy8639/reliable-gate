"""Storage limits for the MCP server layer (v0.5.1).

- ``AuditLog``: append-only JSONL that rotates by size. Old files are
  kept: nothing here ever deletes audit evidence.
- ``DailyBudget``: bytes one account may cause to be written per day.
- ``disk_used_fraction``: how full the volume is, so the server can
  warn early and stop taking new work before the disk is full.

Counters live in memory, like ``accounts.RateLimiter`` (the server is
single-instance, ADR-0003); a restart resets them.
"""
from __future__ import annotations

import json
import os
import shutil
import threading
import time
from datetime import datetime, timezone

DAY_SECONDS = 86_400
ROOMY_BYTES = 1024 ** 3


class AuditLog:
    def __init__(self, path: str, max_bytes: int):
        self.path = path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()

    def append(self, record: dict) -> None:
        line = json.dumps(record, sort_keys=True) + "\n"
        with self._lock:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            size = (os.path.getsize(self.path)
                    if os.path.exists(self.path) else 0)
            if size and size + len(line.encode()) > self.max_bytes:
                self._rotate()
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line)

    def _rotate(self) -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
        target, n = f"{self.path}.{stamp}", 0
        while os.path.exists(target):  # never overwrite old evidence
            n += 1
            target = f"{self.path}.{stamp}-{n}"
        os.rename(self.path, target)


class DailyBudget:
    def __init__(self, limit_bytes: int):
        self.limit = limit_bytes
        self._lock = threading.Lock()
        self._day = -1
        self._spent: dict[str, int] = {}

    def spend(self, key: str, amount: int, now: float | None = None) -> bool:
        """Charge ``amount``; False (nothing charged) when over budget."""
        day = int((time.time() if now is None else now) // DAY_SECONDS)
        with self._lock:
            if day != self._day:
                self._day, self._spent = day, {}
            total = self._spent.get(key, 0) + amount
            if total > self.limit:
                return False
            self._spent[key] = total
            return True


def disk_used_fraction(path: str) -> float:
    """Used share of the volume, or 0.0 while at least ``ROOMY_BYTES``
    are free: 90% of a large disk is not "nearly full"."""
    total, used, free = shutil.disk_usage(os.path.dirname(path) or ".")
    if free >= ROOMY_BYTES:
        return 0.0
    return used / total if total else 1.0
