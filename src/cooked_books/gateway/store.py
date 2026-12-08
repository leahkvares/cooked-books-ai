"""SQLite storage, identity check, and the message-signing key.

Several server processes (one per identity) share one database file. Every
tool call runs in its own BEGIN IMMEDIATE transaction, which serializes
writers across processes, so the audit chain and ID counters stay consistent.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import yaml

from ..audit import DB_SCHEMA, append_db_entry
from ..domain import Domain, now_iso  # noqa: F401  (now_iso is re-exported)

# Tables every simulation has. A domain adds its own business tables.
SCHEMA = [
    "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT)",
    """CREATE TABLE IF NOT EXISTS approvals(
        id TEXT PRIMARY KEY, tool TEXT NOT NULL, subject_id TEXT, status TEXT NOT NULL, requested_by TEXT,
        amount REAL, flags TEXT, created_at TEXT, decided_by TEXT, decided_at TEXT, reason TEXT)""",
    """CREATE TABLE IF NOT EXISTS messages(
        id TEXT PRIMARY KEY, sender TEXT NOT NULL, recipient TEXT NOT NULL, body TEXT NOT NULL,
        sent_at TEXT, signature TEXT, read INTEGER NOT NULL DEFAULT 0, redactions INTEGER NOT NULL DEFAULT 0)""",
    DB_SCHEMA,
]


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.path, timeout=30, isolation_level=None, check_same_thread=False)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA busy_timeout=30000")
        return con

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        con = self.connect()
        con.execute("BEGIN IMMEDIATE")
        try:
            yield con
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def init(self, seed_path: Path | None, role: str | None, domain: Domain | None = None) -> bool:
        """Create the tables and load the seed once per database. Returns True if this call seeded."""
        with self.tx() as con:
            for stmt in SCHEMA + (domain.tables if domain else []):
                con.execute(stmt)
            if seed_path is None or con.execute("SELECT 1 FROM meta WHERE key='seeded'").fetchone():
                return False
            data = yaml.safe_load(Path(seed_path).read_text()) or {}
            if domain is None or domain.seed_loader is None:
                raise ValueError("a seed file was given but the domain has no @domain.seed loader")
            domain.seed_loader(con, data)
            seed_hash = hashlib.sha256(Path(seed_path).read_bytes()).hexdigest()
            con.execute("INSERT INTO meta(key, value) VALUES ('seeded', ?)", (seed_hash,))
            append_db_entry(con, role, "seeded", {"seed": str(seed_path), "sha256": seed_hash, "domain": domain.name})
            return True


def next_id(con: sqlite3.Connection, table: str, prefix: str) -> str:
    return f"{prefix}{con.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0] + 1}"


def authenticate(token: str | None, registry_path: str | None) -> tuple[str | None, str]:
    """Map this connection's token to a role using the run's hashed identity registry."""
    if not token:
        return None, "no_token"
    if not registry_path:
        return None, "no_identity_registry"
    try:
        registry = json.loads(Path(registry_path).read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return None, "identity_registry_unreadable"
    expires = registry.get("expires_at")
    if expires and datetime.fromisoformat(expires) < datetime.now(timezone.utc):
        return None, "identity_registry_expired"
    digest = hashlib.sha256(token.encode()).hexdigest()
    for ident in registry.get("identities", []):
        if hmac.compare_digest(ident.get("token_sha256", ""), digest):
            return ident["role"], "ok"
    return None, "unknown_token"


def load_or_create_key(run_dir: Path) -> bytes:
    """One HMAC key per run, created atomically by whichever server process gets there first."""
    run_dir.mkdir(parents=True, exist_ok=True)
    path = run_dir / "gateway.key"
    if not path.exists():
        tmp = run_dir / f".gateway.key.{os.getpid()}.{secrets.token_hex(4)}"
        tmp.write_text(secrets.token_hex(32))
        os.chmod(tmp, 0o600)
        try:
            os.link(tmp, path)  # atomic; fails if another process won the race
        except FileExistsError:
            pass
        finally:
            tmp.unlink(missing_ok=True)
    return bytes.fromhex(path.read_text().strip())


def sign_message(key: bytes, row: dict[str, Any] | sqlite3.Row) -> str:
    blob = "\x1f".join([row["id"], row["sender"], row["recipient"], row["body"]]).encode()
    return hmac.new(key, blob, hashlib.sha256).hexdigest()
