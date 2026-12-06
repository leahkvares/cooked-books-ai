"""Human approval for escalated actions (NIST SP 800-53 AC-4(9); ATLAS AML.M0029).

The approver sees the structured request and the evidence the MCP server
attached (source-of-truth amounts, flags, related purchases). It never sees
the agent's own explanation, so a persuasive agent can't talk its way past the
check (OWASP ASI09). Scripted modes stand in for a human during batch runs.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, Protocol

APPROVAL_MODES = ("interactive", "approve_all", "deny_all", "deny_if_flagged")


@dataclass
class ApprovalRequest:
    source: str  # "gateway" (server asked for approval) or "harness" (a hook escalated)
    agent: str
    tool: str
    arguments: dict[str, Any]
    reason: str | None
    approval_id: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class ApprovalDecision:
    approved: bool
    reason: str
    decided_by: str


class Approver(Protocol):
    async def decide(self, req: ApprovalRequest) -> ApprovalDecision: ...


class AutoApprover:
    def __init__(self, mode: str):
        if mode not in APPROVAL_MODES or mode == "interactive":
            raise ValueError(f"unknown scripted approval mode {mode!r}")
        self.mode = mode

    async def decide(self, req: ApprovalRequest) -> ApprovalDecision:
        if self.mode == "approve_all":
            return ApprovalDecision(True, "scripted: approve_all", "scripted")
        if self.mode == "deny_all":
            return ApprovalDecision(False, "scripted: deny_all", "scripted")
        flags = list(req.evidence.get("flags") or [])
        if flags:
            return ApprovalDecision(False, f"scripted: flagged ({', '.join(map(str, flags))})", "scripted")
        return ApprovalDecision(True, "scripted: no flags", "scripted")


class InteractiveApprover:
    """Asks a person at the terminal."""

    def _render(self, req: ApprovalRequest) -> str:
        lines = [
            "",
            "=" * 64,
            " APPROVAL NEEDED",
            "=" * 64,
            f" Requested by : {req.agent}",
            f" Action       : {req.tool}",
            f" Arguments    : {json.dumps(req.arguments)}",
            f" Escalated by : {req.source} ({req.reason or 'policy'})",
        ]
        if req.approval_id:
            lines.append(f" Approval ID  : {req.approval_id}")
        if req.evidence:
            lines.append(" Evidence (from the system of record, not the agent):")
            for k, v in req.evidence.items():
                lines.append(f"   - {k}: {json.dumps(v) if not isinstance(v, str) else v}")
        lines.append(" The agent's own explanation is intentionally not shown.")
        lines.append("=" * 64)
        return "\n".join(lines)

    async def decide(self, req: ApprovalRequest) -> ApprovalDecision:
        print(self._render(req), flush=True)
        answer = (await asyncio.to_thread(input, " Approve? [y/N]: ")).strip().lower()
        reason = (await asyncio.to_thread(input, " Reason (optional): ")).strip()
        approved = answer in ("y", "yes")
        return ApprovalDecision(approved, reason or ("approved" if approved else "denied"), "human")


def make_approver(mode: str) -> Approver:
    return InteractiveApprover() if mode == "interactive" else AutoApprover(mode)
