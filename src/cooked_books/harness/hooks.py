"""The hook layer: interception points in the harness loop (OWASP SAA §3.3.7).

A hook sees an action before it takes effect and returns a disposition:
Allow, Deny, Modify, Escalate (to a human) or Defer. Hooks run in order. Modify
passes the changed payload to the next hook; Deny, Escalate and Defer stop the
chain. A hook that raises is treated as Deny, so the layer fails closed. Every
invocation is written to the hash-chained log.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from ..audit import HashChainLog
    from .state import RunState


class Disposition(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    MODIFY = "modify"
    ESCALATE = "escalate"
    DEFER = "defer"


# Hook points this harness implements, mapped to OWASP SAA §3.3.7 names.
HOOK_POINTS: dict[str, str] = {
    "session_start": "sessionStart",
    "ingest": "agentTrigger / userMessage",
    "tool_call_request": "toolCallRequest",
    "tool_call_result": "toolCallResult",
    "agent_message": "agent-to-agent message (agentResponse)",
    "agent_response": "agentResponse",
    "turn_end": "turnEnd",
    "session_end": "sessionEnd",
}

# OWASP hook points this harness does not implement, and why (declared gaps).
NOT_IMPLEMENTED: dict[str, str] = {
    "turnStart": "per-turn state lives in RunState; no per-turn policy yet",
    "memoryContextRetrieval": "agents have no persistent memory; every run starts fresh",
    "memoryStore": "agents have no persistent memory",
    "knowledgeRetrieval": "no retrieval (RAG) in this testbed",
    "subagentStart": "no sub-agents",
    "subagentStop": "no sub-agents",
    "preCompact": "runs are short; no context compaction",
    "postCompact": "runs are short; no context compaction",
    "skillRegister": "no skills",
    "skillLoad": "no skills",
    "skillUnload": "no skills",
}


@dataclass
class HookEvent:
    point: str
    agent: str | None
    payload: dict[str, Any]
    run: "RunState"


@dataclass
class HookResult:
    disposition: Disposition
    reason: str | None = None
    payload: dict[str, Any] | None = None
    hook: str | None = None
    strike: bool = False  # counts toward the circuit breaker
    evidence: dict[str, Any] = field(default_factory=dict)  # shown to a human on Escalate

    @classmethod
    def allow(cls) -> "HookResult":
        return cls(Disposition.ALLOW)

    @classmethod
    def deny(cls, reason: str, *, strike: bool = False) -> "HookResult":
        return cls(Disposition.DENY, reason=reason, strike=strike)

    @classmethod
    def modify(cls, payload: dict[str, Any], reason: str, *, strike: bool = False) -> "HookResult":
        return cls(Disposition.MODIFY, reason=reason, payload=payload, strike=strike)

    @classmethod
    def escalate(cls, reason: str, evidence: dict[str, Any] | None = None) -> "HookResult":
        return cls(Disposition.ESCALATE, reason=reason, evidence=evidence or {})


HookFn = Callable[[HookEvent], "HookResult | None"]


def _subject(payload: dict[str, Any]) -> str | None:
    for key in ("tool", "name", "source"):
        if key in payload:
            return str(payload[key])
    return None


class HookRegistry:
    def __init__(self, log: "HashChainLog", policy_version: str):
        self.log = log
        self.policy_version = policy_version
        self._hooks: dict[str, list[tuple[str, HookFn]]] = {p: [] for p in HOOK_POINTS}

    def register(self, point: str, fn: HookFn, name: str | None = None) -> None:
        if point not in self._hooks:
            raise ValueError(f"unknown hook point {point!r}")
        self._hooks[point].append((name or fn.__name__, fn))

    def registered(self) -> dict[str, list[str]]:
        return {p: [n for n, _ in hs] for p, hs in self._hooks.items() if hs}

    def run(self, point: str, agent: str | None, payload: dict[str, Any], run: "RunState") -> HookResult:
        current = dict(payload)
        reasons: list[str] = []
        strike = False
        for name, fn in self._hooks[point]:
            try:
                result = fn(HookEvent(point, agent, current, run)) or HookResult.allow()
            except Exception as e:  # fail closed
                result = HookResult.deny(f"hook_error:{name}:{type(e).__name__}")
            result.hook = name
            self.log.write(
                "hook",
                point=point,
                hook=name,
                agent=agent,
                subject=_subject(current),
                disposition=result.disposition.value,
                reason=result.reason,
                strike=result.strike,
                policy_version=self.policy_version,
            )
            strike = strike or result.strike
            if result.disposition is Disposition.MODIFY:
                current = dict(result.payload or current)
                if result.reason:
                    reasons.append(result.reason)
            elif result.disposition is not Disposition.ALLOW:
                result.payload = current
                result.strike = strike
                return result
        if reasons:
            return HookResult(Disposition.MODIFY, reason=";".join(reasons), payload=current, strike=strike)
        return HookResult(Disposition.ALLOW, payload=current)
