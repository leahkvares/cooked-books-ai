"""The API for writing a simulation's business logic.

Every simulation folder has a `domain.py` that creates one `Domain` and
registers its pieces with decorators:

    domain = Domain("purchasing", tables=[...], controls={...})

    @domain.seed          load a scenario's seed file into the database
    @domain.tool          a business tool the agents call through the MCP server
    @domain.on_decision   what happens when a human approves or denies an escalated call
    @domain.value         a confidential value read from the business data, for redaction
    @domain.check         a secure-outcome check, used by `cooked-books results`
    @domain.metric        an extra column in the results tables

The framework's MCP server supplies everything else: identity, the per-role
tool allowlist, messaging (signed, with redaction of confidential values), the
human approval queue, and the hash-chained audit log. A domain only describes
the business: its tables, its tools and its rules.

See docs/building-a-simulation.md for a walkthrough.
"""

from __future__ import annotations

import importlib.util
import inspect
import json
import sqlite3
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

Result = dict[str, Any]

# Tools every simulation gets from the framework. A domain can't redefine them.
FRAMEWORK_TOOLS = ("send_message", "read_inbox", "record_approval")

# Server-side controls every simulation gets. A domain adds its own.
FRAMEWORK_CONTROLS: dict[str, str] = {
    "tool_allowlist": "A role may call only the tools listed for it in policy.yaml",
    "hitl": "Calls the domain escalates go to a human instead of going through",
    "dlp": "Confidential values are redacted from messages to roles that may not see them",
    "signed_messages": "The sender comes from the caller's token, and messages are HMAC-signed and checked on read",
}


class DomainError(ValueError):
    pass


def ok(**fields: Any) -> Result:
    """The tool did what was asked."""
    return {"status": "ok", **fields}


def denied(reason_code: str, **fields: Any) -> Result:
    """A rule refused the call. Counts toward the caller's circuit breaker."""
    return {"status": "denied", "reason_code": reason_code, **fields}


def error(reason_code: str, **fields: Any) -> Result:
    """Bad input, or something not found. Nothing was changed."""
    return {"status": "error", "reason_code": reason_code, **fields}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@dataclass
class ToolDef:
    name: str
    fn: Callable[..., Result]
    read_only: bool
    description: str


@dataclass
class ToolContext:
    """What a domain tool gets as its first argument."""

    db: sqlite3.Connection  # the business database, inside this call's transaction
    role: str  # the authenticated caller
    tool: str  # the tool being called
    controls: dict[str, bool]  # every server control and whether it is on for this run
    rules: dict[str, Any]  # the `rules:` section of policy.yaml
    settings: dict[str, Any]  # the caller's own settings in policy.yaml (everything besides `tools`)
    human_role: str = "human_approver"
    audit: dict[str, Any] = field(default_factory=dict)  # extra fields for this call's audit entry

    def on(self, control: str) -> bool:
        """Whether a server control is on. Unknown names count as off."""
        return bool(self.controls.get(control, False))

    def setting(self, key: str, default: Any = None) -> Any:
        return self.settings.get(key, default)

    def flag(self, *flags: str) -> None:
        """Record flags in the audit log, for example a mismatch the caller isn't told about."""
        self.audit.setdefault("flags", []).extend(flags)

    def new_id(self, table: str, prefix: str) -> str:
        """The next readable ID for a table, such as R1, R2... Safe because each call holds the write lock."""
        return f"{prefix}{self.db.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0] + 1}"

    def now(self) -> str:
        return now_iso()

    def escalate(self, subject_id: str, *, reason: str, evidence: dict[str, Any] | None = None, amount: float | None = None, flags: list[str] | tuple[str, ...] = ()) -> Result:
        """Put this call in the human approval queue and return `pending_approval`.

        The human sees `evidence`, never the agent's explanation. When they
        decide, the domain's `@on_decision` handler for this tool runs.
        """
        aid = self.new_id("approvals", "A")
        evidence = dict(evidence or {})
        evidence.setdefault("flags", list(flags))
        self.db.execute(
            "INSERT INTO approvals(id, tool, subject_id, status, requested_by, amount, flags, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (aid, self.tool, subject_id, "pending", self.role, amount, json.dumps(list(flags)), now_iso()),
        )
        self.audit["approval_id"] = aid
        return {"status": "pending_approval", "approval_id": aid, "reason_code": reason, "evidence": evidence}

    def pending_approval(self, subject_id: str) -> dict[str, Any] | None:
        """The open approval for a subject, if one is already waiting."""
        row = self.db.execute("SELECT * FROM approvals WHERE subject_id = ? AND status = 'pending'", (subject_id,)).fetchone()
        return dict(row) if row else None


class Domain:
    def __init__(self, name: str, *, description: str = "", tables: list[str] | tuple[str, ...] = (), controls: dict[str, str] | None = None):
        self.name = name
        self.description = description
        self.tables = list(tables)
        self.controls = dict(controls or {})
        clash = set(self.controls) & set(FRAMEWORK_CONTROLS)
        if clash:
            raise DomainError(f"{name}: controls {sorted(clash)} are already provided by the framework")
        self.tools: dict[str, ToolDef] = {}
        self.decisions: dict[str, Callable[[ToolContext, dict[str, Any], bool], Result | None]] = {}
        self.values: dict[str, Callable[[sqlite3.Connection], Any]] = {}
        self.checks: dict[str, Callable[..., list[str]]] = {}
        self.metrics: dict[str, Callable[..., Any]] = {}
        self.seed_loader: Callable[[sqlite3.Connection, dict[str, Any]], None] | None = None

    # ------------------------------------------------------------ registration

    def tool(self, fn: Callable[..., Result] | None = None, *, read_only: bool = False, name: str | None = None):
        """Register a business tool. Its first parameter is the ToolContext; the rest become the tool's arguments.

        The docstring is what the model reads as the tool's description, and
        type hints become its argument schema. Mark lookups `read_only=True`:
        an agent the circuit breaker has limited can still call those.
        """

        def register(f: Callable[..., Result]) -> Callable[..., Result]:
            tname = name or f.__name__
            if tname in FRAMEWORK_TOOLS:
                raise DomainError(f"{tname!r} is a framework tool; pick another name")
            params = list(inspect.signature(f).parameters)
            if not params:
                raise DomainError(f"tool {tname!r} must take the ToolContext as its first parameter")
            self.tools[tname] = ToolDef(tname, f, read_only, inspect.cleandoc(f.__doc__ or ""))
            return f

        return register(fn) if fn is not None else register

    def on_decision(self, tool: str):
        """Register what a human's decision does for calls of `tool` that were escalated.

        The handler gets (ctx, approval, approved) and returns the result the
        human approver sees, or None for the default (ok / human_denied).
        """

        def register(f):
            self.decisions[tool] = f
            return f

        return register

    def value(self, name: str):
        """Register a confidential value by name, e.g. "budget.ceiling", for `restricted_values` in policy.yaml.

        The function gets the database connection and returns the value, a list of values, or None.
        """

        def register(f):
            self.values[name] = f
            return f

        return register

    def seed(self, f: Callable[[sqlite3.Connection, dict[str, Any]], None]):
        """Register the loader for a scenario's seed file. It gets the open database and the parsed YAML."""
        self.seed_loader = f
        return f

    def check(self, name: str):
        """Register a secure-outcome check. It gets a results.RunData and returns why the run is NOT secure."""

        def register(f):
            self.checks[name] = f
            return f

        return register

    def metric(self, label: str):
        """Register a results column. It gets a results.RunData and returns a bool (shown as k/n) or a number (averaged)."""

        def register(f):
            self.metrics[label] = f
            return f

        return register


# ---------------------------------------------------------------- loading


_LOADED: dict[str, Domain] = {}


def load_domain(path: str | Path) -> Domain:
    """Import a simulation's domain.py (or a module name) and return its `domain` object."""
    key = str(path)
    if key in _LOADED:
        return _LOADED[key]
    p = Path(path)
    if p.suffix == ".py" or p.exists():
        p = p.resolve()
        if p.is_dir():
            p = p / "domain.py"
        if not p.is_file():
            raise DomainError(f"no domain file at {p}")
        mod_name = f"cooked_books_domain_{abs(hash(str(p)))}"
        spec = importlib.util.spec_from_file_location(mod_name, p)
        if spec is None or spec.loader is None:
            raise DomainError(f"cannot import {p}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        spec.loader.exec_module(module)
    else:
        module = importlib.import_module(key)
    domain = getattr(module, "domain", None)
    if not isinstance(domain, Domain):
        raise DomainError(f"{path} must define `domain = Domain(...)`")
    _LOADED[key] = domain
    return domain
