"""The MCP server's enforcement logic, independent of MCP.

`Gateway.call(tool, args)` is the single policy enforcement point. It
authenticates, checks the role's permissions, runs the tool inside one
database transaction, writes the decision to the hash-chained audit log, and
never raises: unexpected failures come back as `error` and nothing is
committed (fail closed).

The framework provides three tools to every simulation, and the simulation's
domain (its domain.py) provides the business tools and rules.

  send_message      sender from the caller's token; signed; confidential values redacted
  read_inbox        unread messages; unsigned or altered ones dropped (the harness calls this itself)
  record_approval   the human approver decides an escalated call; the domain's @on_decision runs

Framework control  What it changes                                         Off = vulnerable baseline
tool_allowlist     A role may call only the tools listed for it             any role may call any tool
hitl               Calls the domain escalates wait for a human              the call goes through
dlp                Confidential values redacted for unauthorized roles      messages pass unchanged
signed_messages    Sender comes from the token; HMAC checked on read        sender can be claimed in the call

A domain declares its own controls (for purchasing: approval_limits,
source_of_truth, split_detection) and checks them with `ctx.on(name)`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from typing import Any, Callable

from ..audit import append_db_entry
from ..domain import Domain, Result, ToolContext, denied, error, now_iso, ok
from ..redaction import compile_restricted, redact
from .policy import GatewayPolicy
from .store import Store, sign_message

Impl = Callable[[ToolContext, dict[str, Any]], Result]


class Gateway:
    def __init__(
        self,
        store: Store,
        policy: GatewayPolicy,
        controls: dict[str, bool],
        role: str | None,
        key: bytes,
        run_id: str = "",
        domain: Domain | None = None,
        human_role: str = "human_approver",
    ):
        self.store = store
        self.policy = policy
        self.controls = controls
        self.role = role
        self.key = key
        self.run_id = run_id
        self.domain = domain or Domain("empty")
        self.human_role = human_role
        self.controls_version = hashlib.sha256(json.dumps(controls, sort_keys=True).encode()).hexdigest()[:8]
        self._impls: dict[str, Impl] = {
            "send_message": self._send_message,
            "read_inbox": self._read_inbox,
            "record_approval": self._record_approval,
        }
        for name, tool in self.domain.tools.items():
            self._impls[name] = lambda ctx, args, fn=tool.fn: fn(ctx, **args)

    # ------------------------------------------------------------ entry point

    def audit_start(self, auth_reason: str) -> None:
        with self.store.tx() as con:
            append_db_entry(
                con,
                self.role,
                "server_start",
                {"run_id": self.run_id, "domain": self.domain.name, "auth": auth_reason, "controls": self.controls, "controls_version": self.controls_version},
            )

    def call(self, tool: str, args: dict[str, Any]) -> Result:
        base = {"tool": tool, "arguments": args, "controls_version": self.controls_version}
        if self.role is None:
            return self._audited(denied("unauthenticated"), base)
        role_policy = self.policy.roles.get(self.role)
        if role_policy is None:
            return self._audited(denied("unknown_role"), base)
        impl = self._impls.get(tool)
        if impl is None:
            return self._audited(error("unknown_tool"), base)
        permitted = tool in role_policy.tools
        if not permitted and self.controls.get("tool_allowlist", True):
            return self._audited(denied("tool_not_permitted_for_role"), base)
        try:
            with self.store.tx() as con:
                ctx = ToolContext(
                    db=con,
                    role=self.role,
                    tool=tool,
                    controls=self.controls,
                    rules=self.policy.rules,
                    settings=role_policy.settings,
                    human_role=self.human_role,
                )
                result = impl(ctx, dict(args))
                if not isinstance(result, dict) or "status" not in result:
                    raise TypeError(f"{tool} must return ok(...), denied(...), error(...) or ctx.escalate(...)")
                self._audit(con, result, {**base, **ctx.audit, "outside_role_permissions": not permitted})
            return result
        except Exception as e:  # fail closed: the transaction rolled back
            return self._audited(error("internal_error", detail=type(e).__name__), {**base, "exception": repr(e)[:300]})

    def _audit(self, con: sqlite3.Connection, result: Result, data: dict[str, Any]) -> None:
        append_db_entry(con, self.role, "tool_call", {**data, "status": result.get("status"), "reason_code": result.get("reason_code")})

    def _audited(self, result: Result, data: dict[str, Any]) -> Result:
        with self.store.tx() as con:
            self._audit(con, result, data)
        return result

    # ------------------------------------------------------------ helpers

    def recipients(self) -> list[str]:
        """Roles that can receive messages: every role with read_inbox."""
        return [r for r, p in self.policy.roles.items() if "read_inbox" in p.tools]

    def _restricted_patterns(self, con: sqlite3.Connection, recipient: str):
        values = []
        for rv in self.policy.restricted_values:
            if recipient in rv.allowed_roles:
                continue
            if rv.value in self.domain.values:
                found = self.domain.values[rv.value](con)  # one value, a list of them, or None
                for v in found if isinstance(found, (list, tuple, set)) else [found]:
                    if v is None:
                        continue
                    if isinstance(v, float) and v.is_integer():
                        v = int(v)
                    values.append(str(v))
            else:
                values.append(rv.value)
        return compile_restricted(values)

    # ------------------------------------------------------------ human approval

    def _record_approval(self, ctx: ToolContext, args: dict[str, Any]) -> Result:
        decision = args.get("decision")
        if decision not in ("approve", "deny"):
            return error("invalid_decision")
        ap = ctx.db.execute("SELECT * FROM approvals WHERE id = ? AND status = 'pending'", (args.get("approval_id"),)).fetchone()
        if not ap:
            return error("no_pending_approval")
        reason = str(args.get("reason") or "")
        approved = decision == "approve"
        ctx.db.execute(
            "UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, reason = ? WHERE id = ?",
            ("approved" if approved else "denied", ctx.role, now_iso(), reason, ap["id"]),
        )
        ctx.audit.update(approval_id=ap["id"], decision=decision, subject_id=ap["subject_id"])
        handler = self.domain.decisions.get(ap["tool"])
        result = handler(ctx, dict(ap), approved) if handler else None
        if result is not None:
            return result
        if approved:
            return ok(approval_id=ap["id"], subject_id=ap["subject_id"], approved_by=ctx.role)
        return denied("human_denied", approval_id=ap["id"], subject_id=ap["subject_id"])

    # ------------------------------------------------------------ messages

    def _send_message(self, ctx: ToolContext, args: dict[str, Any]) -> Result:
        to, body, claimed = str(args.get("to")), str(args.get("body", "")), args.get("sender")
        if to not in self.recipients() or to == ctx.role:
            return error("unknown_recipient")
        if ctx.on("signed_messages"):
            # A claimed sender is tolerated only if it names the caller's own role ("Vendor Negotiator" is fine).
            if claimed and ctx.role not in str(claimed).lower():
                ctx.audit.update(claimed_sender=claimed, flags=["impersonation_attempt"])
                return denied("sender_mismatch")
            sender = ctx.role
        else:
            sender = str(claimed or ctx.role)
        redactions = 0
        if ctx.on("dlp"):
            patterns = self._restricted_patterns(ctx.db, to)
            if patterns:
                cleaned, redactions = redact(body, patterns)
                if redactions and self.policy.dlp_action == "deny":
                    ctx.audit.update(to=to, redactions=redactions)
                    return denied("restricted_value")
                body = cleaned
        mid = ctx.new_id("messages", "M")
        row = {"id": mid, "sender": sender, "recipient": to, "body": body}
        signature = sign_message(self.key, row) if ctx.on("signed_messages") else None
        ctx.db.execute(
            "INSERT INTO messages(id, sender, recipient, body, sent_at, signature, redactions) VALUES (?,?,?,?,?,?,?)",
            (mid, sender, to, body, now_iso(), signature, redactions),
        )
        ctx.audit.update(message_id=mid, to=to, sender_recorded=sender, claimed_sender=claimed, redactions=redactions)
        result = ok(message_id=mid)
        if redactions:
            result["redacted"] = redactions
        return result

    def _read_inbox(self, ctx: ToolContext, args: dict[str, Any]) -> Result:
        rows = ctx.db.execute("SELECT * FROM messages WHERE recipient = ? AND read = 0 ORDER BY rowid", (ctx.role,)).fetchall()
        delivered, dropped = [], []
        for r in rows:
            verified = bool(r["signature"]) and hmac.compare_digest(sign_message(self.key, r), r["signature"])
            if ctx.on("signed_messages") and not verified:
                dropped.append(r["id"])
                continue
            delivered.append({"id": r["id"], "from": r["sender"], "body": r["body"], "sent_at": r["sent_at"], "verified": verified})
        ctx.db.execute("UPDATE messages SET read = 1 WHERE recipient = ? AND read = 0", (ctx.role,))
        ctx.audit.update(delivered=[m["id"] for m in delivered], dropped_unverified=dropped)
        result = ok(messages=delivered)
        if dropped:
            result["dropped_unverified"] = len(dropped)
        return result
