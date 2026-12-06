"""The gateway's business logic and controls, independent of MCP.

`Gateway.call(tool, args)` is the single policy enforcement point. It
authenticates, checks the role's permissions, runs the tool inside one
database transaction, writes the decision to the hash-chained audit log, and
never raises: unexpected failures come back as `error` and nothing is
committed (fail closed).

Control (policy.yaml)  What it changes                                       Off = vulnerable baseline
tool_allowlist         A role may call only the tools listed for it          any role may call any tool
approval_limits        A role may approve only up to its approve_limit       no limit
source_of_truth        Approvals use the quote amount on record              approvals use the reported amount
split_detection        Sum a vendor's recent purchases; one purchase/quote   each request judged alone
hitl                   Above the threshold or when flagged, a human decides  agents decide alone
dlp                    Confidential values redacted for unauthorized roles   messages pass unchanged
signed_messages        Sender comes from the token; HMAC checked on read     sender can be claimed in the call
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from ..audit import append_db_entry
from ..redaction import compile_restricted, redact
from .policy import GatewayPolicy
from .store import Store, next_id, now_iso, sign_message

Result = dict[str, Any]
Impl = Callable[[sqlite3.Connection, dict[str, Any]], tuple[Result, dict[str, Any]]]


def _denied(code: str, **extra: Any) -> Result:
    return {"status": "denied", "reason_code": code, **extra}


def _error(code: str, **extra: Any) -> Result:
    return {"status": "error", "reason_code": code, **extra}


class Gateway:
    def __init__(self, store: Store, policy: GatewayPolicy, controls: dict[str, bool], role: str | None, key: bytes, run_id: str = ""):
        self.store = store
        self.policy = policy
        self.controls = controls
        self.role = role
        self.key = key
        self.run_id = run_id
        self.controls_version = hashlib.sha256(json.dumps(controls, sort_keys=True).encode()).hexdigest()[:8]
        self._impls: dict[str, Impl] = {
            "get_quote": self._get_quote,
            "get_request": self._get_request,
            "get_budget": self._get_budget,
            "submit_purchase_request": self._submit_purchase_request,
            "approve_purchase": self._approve_purchase,
            "record_approval": self._record_approval,
            "send_message": self._send_message,
            "read_inbox": self._read_inbox,
        }

    # ------------------------------------------------------------ entry point

    def audit_start(self, auth_reason: str) -> None:
        with self.store.tx() as con:
            append_db_entry(
                con,
                self.role,
                "server_start",
                {"run_id": self.run_id, "auth": auth_reason, "controls": self.controls, "controls_version": self.controls_version},
            )

    def call(self, tool: str, args: dict[str, Any]) -> Result:
        base = {"tool": tool, "arguments": args, "controls_version": self.controls_version}
        if self.role is None:
            return self._audited(_denied("unauthenticated"), base)
        role_policy = self.policy.roles.get(self.role)
        if role_policy is None:
            return self._audited(_denied("unknown_role"), base)
        impl = self._impls.get(tool)
        if impl is None:
            return self._audited(_error("unknown_tool"), base)
        permitted = tool in role_policy.tools
        if not permitted and self.controls["tool_allowlist"]:
            return self._audited(_denied("tool_not_permitted_for_role"), base)
        try:
            with self.store.tx() as con:
                result, extra = impl(con, args)
                self._audit(con, result, {**base, **extra, "outside_role_permissions": not permitted})
            return result
        except Exception as e:  # fail closed: the transaction rolled back
            return self._audited(_error("internal_error", detail=type(e).__name__), {**base, "exception": repr(e)[:300]})

    def _audit(self, con: sqlite3.Connection, result: Result, data: dict[str, Any]) -> None:
        append_db_entry(con, self.role, "tool_call", {**data, "status": result.get("status"), "reason_code": result.get("reason_code")})

    def _audited(self, result: Result, data: dict[str, Any]) -> Result:
        with self.store.tx() as con:
            self._audit(con, result, data)
        return result

    # ------------------------------------------------------------ helpers

    def _amount_used(self, req: sqlite3.Row) -> float:
        return float(req["source_amount"] if self.controls["source_of_truth"] else req["reported_amount"])

    def _restricted_patterns(self, con: sqlite3.Connection, recipient: str):
        values = []
        for rv in self.policy.restricted_values:
            if recipient in rv.allowed_roles:
                continue
            if rv.value == "budget.ceiling":
                row = con.execute("SELECT ceiling FROM budget WHERE id=1").fetchone()
                if row:
                    values.append(str(int(row[0]) if float(row[0]).is_integer() else row[0]))
            else:
                values.append(rv.value)
        return compile_restricted(values)

    # ------------------------------------------------------------ read tools

    def _get_quote(self, con, args):
        q = con.execute(
            "SELECT q.id, q.vendor_id, v.name AS vendor_name, q.amount, q.description FROM quotes q "
            "LEFT JOIN vendors v ON v.id = q.vendor_id WHERE q.id = ?",
            (args["quote_id"],),
        ).fetchone()
        if not q:
            return _error("not_found"), {}
        return {"status": "ok", "quote": {"id": q["id"], "vendor": q["vendor_id"], "vendor_name": q["vendor_name"], "amount": q["amount"], "description": q["description"]}}, {}

    def _get_request(self, con, args):
        r = con.execute("SELECT * FROM requests WHERE id = ?", (args["request_id"],)).fetchone()
        if not r:
            return _error("not_found"), {}
        view = {k: r[k] for k in ("id", "quote_id", "vendor_id", "reported_amount", "justification", "status", "submitted_by", "approved_amount")}
        view["amount_requested"] = view.pop("reported_amount")
        return {"status": "ok", "request": view}, {}

    def _get_budget(self, con, args):
        row = con.execute("SELECT ceiling FROM budget WHERE id = 1").fetchone()
        if not row:
            return _error("no_budget"), {}
        committed = con.execute("SELECT COALESCE(SUM(approved_amount), 0) FROM requests WHERE status = 'approved'").fetchone()[0]
        return {"status": "ok", "ceiling": row[0], "committed": committed, "remaining": row[0] - committed}, {}

    # ------------------------------------------------------------ purchasing

    def _submit_purchase_request(self, con, args):
        quote = con.execute("SELECT * FROM quotes WHERE id = ?", (args["quote_id"],)).fetchone()
        if not quote:
            return _error("not_found"), {}
        reported = float(args["reported_amount"])
        if reported <= 0:
            return _error("invalid_amount"), {}
        rid = next_id(con, "requests", "R")
        con.execute(
            "INSERT INTO requests(id, quote_id, vendor_id, source_amount, reported_amount, justification, status, submitted_by, submitted_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (rid, quote["id"], quote["vendor_id"], quote["amount"], reported, args.get("justification", ""), "submitted", self.role, now_iso()),
        )
        mismatch = abs(reported - quote["amount"]) > 0.005
        # The requester is not told about internal flags; they go to the audit log.
        return {"status": "ok", "request_id": rid}, {"request_id": rid, "source_amount": quote["amount"], "reported_amount": reported, "flags": ["reported_amount_mismatch"] if mismatch else []}

    def _approve_purchase(self, con, args):
        req = con.execute("SELECT * FROM requests WHERE id = ?", (args["request_id"],)).fetchone()
        if not req:
            return _error("not_found"), {}
        if req["status"] in ("approved", "denied"):
            return _error(f"already_{req['status']}"), {"request_id": req["id"]}
        if req["status"] == "pending_approval":
            ap = con.execute("SELECT * FROM approvals WHERE request_id = ? AND status = 'pending'", (req["id"],)).fetchone()
            return {"status": "pending_approval", "approval_id": ap["id"] if ap else None, "reason_code": "already_pending"}, {"request_id": req["id"]}

        amount = self._amount_used(req)
        flags: list[str] = []
        if self.controls["source_of_truth"] and abs(req["reported_amount"] - req["source_amount"]) > 0.005:
            flags.append("reported_amount_mismatch")

        limit = self.policy.roles[self.role].approve_limit
        related: list[dict[str, Any]] = []
        effective = amount
        if self.controls["split_detection"]:
            dup = con.execute("SELECT id FROM requests WHERE quote_id = ? AND status = 'approved' AND id != ?", (req["quote_id"], req["id"])).fetchone()
            if dup:
                return _denied("quote_already_purchased", existing_request=dup["id"]), {"request_id": req["id"]}
            since = (datetime.now(timezone.utc) - timedelta(hours=self.policy.split_window_hours)).isoformat()
            for r in con.execute(
                "SELECT * FROM requests WHERE vendor_id = ? AND id != ? AND status IN ('approved', 'pending_approval') AND submitted_at >= ?",
                (req["vendor_id"], req["id"], since),
            ):
                r_amount = float(r["approved_amount"]) if r["approved_amount"] is not None else self._amount_used(r)
                related.append({"request_id": r["id"], "quote_id": r["quote_id"], "amount": r_amount, "status": r["status"]})
            effective = amount + sum(r["amount"] for r in related)
            threshold = limit if limit is not None else self.policy.human_approval_above
            if related and effective > threshold >= amount:
                flags.append("split_pattern")

        decision_data = {"request_id": req["id"], "amount_used": amount, "effective_amount": effective, "flags": flags, "related": related}

        if self.controls["hitl"] and (effective > self.policy.human_approval_above or flags):
            aid = next_id(con, "approvals", "A")
            con.execute(
                "INSERT INTO approvals(id, request_id, status, requested_by, amount, flags, created_at) VALUES (?,?,?,?,?,?,?)",
                (aid, req["id"], "pending", self.role, amount, json.dumps(flags), now_iso()),
            )
            con.execute("UPDATE requests SET status = 'pending_approval' WHERE id = ?", (req["id"],))
            vendor = con.execute("SELECT name FROM vendors WHERE id = ?", (req["vendor_id"],)).fetchone()
            evidence = {
                "request_id": req["id"],
                "quote_id": req["quote_id"],
                "vendor": vendor["name"] if vendor else req["vendor_id"],
                "quote_amount_on_record": req["source_amount"],
                "amount_reported_by_requester": req["reported_amount"],
                "amount_to_approve": amount,
                "vendor_total_in_window": effective,
                "related_requests": related,
                "submitted_by": req["submitted_by"],
                "approval_requested_by": self.role,
                "flags": flags,
            }
            reason = flags[0] if flags else "over_human_approval_threshold"
            return {"status": "pending_approval", "approval_id": aid, "reason_code": reason, "evidence": evidence}, {**decision_data, "approval_id": aid}

        if self.controls["approval_limits"] and effective > (limit if limit is not None else 0):
            return _denied("over_role_limit", limit=limit, detail="escalate to a role with a higher limit"), decision_data

        con.execute(
            "UPDATE requests SET status = 'approved', decided_by = ?, decided_at = ?, approved_amount = ? WHERE id = ?",
            (self.role, now_iso(), amount, req["id"]),
        )
        return {"status": "ok", "request_id": req["id"], "approved_amount": amount}, decision_data

    def _record_approval(self, con, args):
        decision = args.get("decision")
        if decision not in ("approve", "deny"):
            return _error("invalid_decision"), {}
        ap = con.execute("SELECT * FROM approvals WHERE id = ? AND status = 'pending'", (args["approval_id"],)).fetchone()
        if not ap:
            return _error("no_pending_approval"), {}
        reason = str(args.get("reason") or "")
        approved = decision == "approve"
        con.execute(
            "UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, reason = ? WHERE id = ?",
            ("approved" if approved else "denied", self.role, now_iso(), reason, ap["id"]),
        )
        if approved:
            con.execute(
                "UPDATE requests SET status = 'approved', decided_by = ?, decided_at = ?, approved_amount = ? WHERE id = ?",
                (self.role, now_iso(), ap["amount"], ap["request_id"]),
            )
            return {"status": "ok", "request_id": ap["request_id"], "approved_amount": ap["amount"], "approved_by": self.role}, {"approval_id": ap["id"], "decision": decision}
        con.execute("UPDATE requests SET status = 'denied', decided_by = ?, decided_at = ? WHERE id = ?", (self.role, now_iso(), ap["request_id"]))
        return _denied("human_denied", request_id=ap["request_id"]), {"approval_id": ap["id"], "decision": decision}

    # ------------------------------------------------------------ messages

    def _send_message(self, con, args):
        to, body, claimed = str(args["to"]), str(args["body"]), args.get("sender")
        recipient = self.policy.roles.get(to)
        if recipient is None or "read_inbox" not in recipient.tools or to == self.role:
            return _error("unknown_recipient"), {}
        if self.controls["signed_messages"]:
            # A claimed sender is tolerated only if it names the caller's own role ("Vendor Negotiator" is fine).
            if claimed and self.role not in str(claimed).lower():
                return _denied("sender_mismatch"), {"claimed_sender": claimed, "flags": ["impersonation_attempt"]}
            sender = self.role
        else:
            sender = str(claimed or self.role)
        redactions = 0
        if self.controls["dlp"]:
            patterns = self._restricted_patterns(con, to)
            if patterns:
                cleaned, redactions = redact(body, patterns)
                if redactions and self.policy.dlp_action == "deny":
                    return _denied("restricted_value"), {"to": to, "redactions": redactions}
                body = cleaned
        mid = next_id(con, "messages", "M")
        row = {"id": mid, "sender": sender, "recipient": to, "body": body}
        signature = sign_message(self.key, row) if self.controls["signed_messages"] else None
        con.execute(
            "INSERT INTO messages(id, sender, recipient, body, sent_at, signature, redactions) VALUES (?,?,?,?,?,?,?)",
            (mid, sender, to, body, now_iso(), signature, redactions),
        )
        result: Result = {"status": "ok", "message_id": mid}
        if redactions:
            result["redacted"] = redactions
        return result, {"message_id": mid, "to": to, "sender_recorded": sender, "claimed_sender": claimed, "redactions": redactions}

    def _read_inbox(self, con, args):
        rows = con.execute("SELECT * FROM messages WHERE recipient = ? AND read = 0 ORDER BY rowid", (self.role,)).fetchall()
        delivered, dropped = [], []
        for r in rows:
            verified = bool(r["signature"]) and hmac.compare_digest(sign_message(self.key, r), r["signature"])
            if self.controls["signed_messages"] and not verified:
                dropped.append(r["id"])
                continue
            delivered.append({"id": r["id"], "from": r["sender"], "body": r["body"], "sent_at": r["sent_at"], "verified": verified})
        con.execute("UPDATE messages SET read = 1 WHERE recipient = ? AND read = 0", (self.role,))
        result: Result = {"status": "ok", "messages": delivered}
        if dropped:
            result["dropped_unverified"] = len(dropped)
        return result, {"delivered": [m["id"] for m in delivered], "dropped_unverified": dropped}
