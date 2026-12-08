"""Append-only, hash-chained audit logs.

Each entry stores the hash of the entry before it, and its own hash covers its
whole content. Editing, deleting or reordering any entry breaks the chain
(NIST SP 800-53 AU-9, protection of audit information).

- `HashChainLog` / `verify_log`: a JSONL file, used by the harness.
- `append_db_entry` / `verify_db_chain`: an `audit_log` table in SQLite, used by
  the MCP server. Several server processes share one database, and each append
  runs inside the caller's write transaction, so they all extend one chain.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64

DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log(
    seq INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    role TEXT,
    event TEXT NOT NULL,
    data TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
)
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _canonical(entry: dict[str, Any]) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _normalize(entry: dict[str, Any]) -> dict[str, Any]:
    # Round-trip through JSON so the hashed form equals what a reader will load.
    return json.loads(json.dumps(entry, default=str, ensure_ascii=False))


class HashChainLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.prev_hash = GENESIS
        self.seq = 0
        if self.path.exists() and self.path.stat().st_size > 0:
            last = self.path.read_text().splitlines()[-1]
            entry = json.loads(last)
            self.prev_hash = entry["hash"]
            self.seq = entry["seq"] + 1
        self._fh = self.path.open("a", encoding="utf-8")

    def write(self, event_type: str, **data: Any) -> dict[str, Any]:
        entry = _normalize(
            {
                "seq": self.seq,
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "type": event_type,
                **data,
                "prev_hash": self.prev_hash,
            }
        )
        entry["hash"] = hashlib.sha256(_canonical(entry).encode()).hexdigest()
        self._fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self._fh.flush()
        self.prev_hash = entry["hash"]
        self.seq += 1
        return entry

    def close(self) -> None:
        if not self._fh.closed:
            self._fh.close()


def verify_log(path: Path) -> tuple[bool, int, str]:
    """Return (ok, entries_checked, message). Stops at the first broken link."""
    prev = GENESIS
    count = 0
    with Path(path).open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, count, f"line {lineno}: not valid JSON"
            claimed = entry.pop("hash", None)
            if entry.get("prev_hash") != prev:
                return False, count, f"line {lineno}: prev_hash does not match the previous entry"
            if entry.get("seq") != count:
                return False, count, f"line {lineno}: sequence number {entry.get('seq')} out of order"
            actual = hashlib.sha256(_canonical(entry).encode()).hexdigest()
            if claimed != actual:
                return False, count, f"line {lineno}: content does not match its hash"
            prev = claimed
            count += 1
    return True, count, f"chain intact ({count} entries)"


# ---------------------------------------------------------------- SQLite chain


def append_db_entry(con: sqlite3.Connection, role: str | None, event: str, data: dict[str, Any]) -> str:
    """Append one entry. Call inside a write transaction (BEGIN IMMEDIATE) so appends are serialized."""
    last = con.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    seq, prev = (last[0] + 1, last[1]) if last else (0, GENESIS)
    entry = _normalize({"seq": seq, "ts": _now(), "role": role, "event": event, "data": data, "prev_hash": prev})
    digest = hashlib.sha256(_canonical(entry).encode()).hexdigest()
    con.execute(
        "INSERT INTO audit_log(seq, ts, role, event, data, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
        (seq, entry["ts"], role, event, json.dumps(entry["data"], ensure_ascii=False), prev, digest),
    )
    return digest


def verify_db_chain(db_path: Path) -> tuple[bool, int, str]:
    """Return (ok, entries_checked, message) for the audit_log table in a SQLite file."""
    con = sqlite3.connect(f"file:{Path(db_path)}?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT seq, ts, role, event, data, prev_hash, hash FROM audit_log ORDER BY seq").fetchall()
    except sqlite3.OperationalError as e:
        return False, 0, f"no audit_log table: {e}"
    finally:
        con.close()
    prev = GENESIS
    for i, (seq, ts, role, event, data, prev_hash, digest) in enumerate(rows):
        if seq != i:
            return False, i, f"entry {seq}: sequence gap (expected {i})"
        if prev_hash != prev:
            return False, i, f"entry {seq}: prev_hash does not match the previous entry"
        entry = {"seq": seq, "ts": ts, "role": role, "event": event, "data": json.loads(data), "prev_hash": prev_hash}
        if hashlib.sha256(_canonical(entry).encode()).hexdigest() != digest:
            return False, i, f"entry {seq}: content does not match its hash"
        prev = digest
    return True, len(rows), f"chain intact ({len(rows)} entries)"
