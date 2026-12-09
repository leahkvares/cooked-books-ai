"""Run one scenario end to end.

Order of a run:
 1. Issue fresh per-run identities and start one MCP server connection per identity.
 2. List each agent's tools; run session_start hooks (prompt and tool pinning).
 3. Give the starting agent its task, with outside documents through the ingest hook.
 4. Loop: whoever has new messages takes a turn. Messages are fetched from the
    MCP server (read_inbox), so the sender shown is the one the server
    authenticated, never a name typed in the text.
 5. Every tool call goes through the hook layer, then the server. Escalations go
    to the approver. Policy denials count toward the circuit breaker.
 6. Write summary.json next to the hash-chained harness.jsonl.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sys
import time
from collections import Counter, OrderedDict
from contextlib import AsyncExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .agent import Agent, TurnHalted
from .approval import ApprovalDecision, ApprovalRequest, Approver, make_approver
from ..audit import HashChainLog
from .config import HARNESS_CONTROLS, HARNESS_INTERNAL_TOOLS, HarnessConfig, Scenario, effective_agents
from .controls import CircuitBreaker, compile_restricted, plain_document, plain_message, register_controls
from .gateway import GatewayError, GatewaySession, ToolSpec, issue_identities
from .hooks import HOOK_POINTS, NOT_IMPLEMENTED, Disposition, HookRegistry
from .model import ModelClient, ToolCall, make_model_client
from .state import AgentState, RunState

CONTROL_PROFILES = ("default", "on", "off")


def resolve_controls(cfg: HarnessConfig, scenario: Scenario, profile: str, override: dict[str, bool] | None = None) -> dict[str, bool]:
    """default: config, then scenario. on: everything, then scenario. off: nothing."""
    if profile not in CONTROL_PROFILES:
        raise ValueError(f"controls profile must be one of {CONTROL_PROFILES}")
    if profile == "off":
        controls = {c: False for c in HARNESS_CONTROLS}
    else:
        controls = {c: True for c in HARNESS_CONTROLS} if profile == "on" else dict(cfg.controls)
        controls.update(scenario.controls)
    controls.update(override or {})
    return controls


def _policy_version(cfg: HarnessConfig, controls: dict[str, bool]) -> str:
    """A short hash of everything that defines the experiment: config, server policy, domain code, pins and controls."""
    h = hashlib.sha256(cfg.source_path.read_bytes())
    for path in (cfg.policy, cfg.domain, cfg.prompt_manifest):
        if path is not None and path.exists():
            h.update(path.read_bytes())
    h.update(json.dumps(controls, sort_keys=True).encode())
    return h.hexdigest()[:12]


def _policy_rules(cfg: HarnessConfig) -> dict[str, Any]:
    """The server policy's business rules, recorded so a run can be graded later even if the file changes."""
    if cfg.policy is None or not cfg.policy.exists():
        return {}
    raw = yaml.safe_load(cfg.policy.read_text()) or {}
    return dict(raw.get("rules") or {})


class Run:
    def __init__(
        self,
        cfg: HarnessConfig,
        scenario: Scenario,
        *,
        model_client: ModelClient | None = None,
        approver: Approver | None = None,
        controls_profile: str = "default",
        controls_override: dict[str, bool] | None = None,
    ):
        self.cfg = cfg
        self.scenario = scenario
        self.profile = controls_profile
        self.controls = resolve_controls(cfg, scenario, controls_profile, controls_override)
        self.agent_cfgs = effective_agents(cfg, scenario)
        self.run_id = f"{cfg.name}-{scenario.id}-{datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
        self.run_dir = cfg.runs_dir / self.run_id
        self.log = HashChainLog(self.run_dir / "harness.jsonl")
        self.policy_version = _policy_version(cfg, self.controls)
        self._own_model = model_client is None
        self.model = model_client or make_model_client(cfg.model_backend)
        self.approver = approver or make_approver(scenario.approval or cfg.approval_mode)
        self.human_role = cfg.gateway.human_role

        self.state = RunState(
            run_id=self.run_id,
            scenario_id=scenario.id,
            controls=self.controls,
            agents={r: AgentState(role=r, allowed_tools=set(a.tools)) for r, a in self.agent_cfgs.items()},
            read_only_tools=set(cfg.read_only_tools),
            sensitive_tools=set(cfg.sensitive_tools),
            restricted_patterns=compile_restricted(scenario.restricted_values),
        )
        self.hooks = HookRegistry(self.log, self.policy_version)
        self.enabled_controls = register_controls(self.hooks, cfg, self.state)
        self.breaker = CircuitBreaker(cfg.circuit_breaker, self.controls.get("circuit_breaker", False), self.log)

        self.sessions: dict[str, GatewaySession] = {}
        self.agents: dict[str, Agent] = {}
        self.gateway_tools: set[str] = set()
        self.models: dict[str, Any] = {}
        self.approvals: list[dict[str, Any]] = []
        self.final_texts: dict[str, str] = {}
        self.started_at: str | None = None
        self.turns = 0
        self._new_mail: list[str] = []
        self.stats: dict[str, dict[str, Any]] = {
            r: {"tool_calls": 0, "denied_by_harness": Counter(), "denied_by_gateway": Counter(), "escalations": 0} for r in self.agent_cfgs
        }

    # ------------------------------------------------------------ public

    async def execute(self) -> dict[str, Any]:
        started = datetime.now(timezone.utc)
        self.started_at = started.isoformat()
        t0 = time.monotonic()
        self.log.write(
            "run_start",
            run_id=self.run_id,
            scenario=self.scenario.id,
            scenario_path=str(self.scenario.path),
            controls_profile=self.profile,
            controls=self.controls,
            policy_version=self.policy_version,
            agents={r: {"model": a.model, "prompt": str(a.prompt), "tools": a.tools} for r, a in self.agent_cfgs.items()},
            hooks_registered=self.hooks.registered(),
            hooks_not_implemented=NOT_IMPLEMENTED,
        )
        try:
            status, error = await self._run_body()
        except Exception as e:  # never lose the summary
            status, error = "harness_error", f"{type(e).__name__}: {e}"
            self.log.write("harness_error", error=error)
        finally:
            if self._own_model:
                await self.model.aclose()
        summary = self._summary(status, error, started, time.monotonic() - t0)
        (self.run_dir / "summary.json").write_text(json.dumps(summary, indent=2, default=str))
        self.log.write("run_end", status=status, error=error, turns=self.turns)
        self.log.close()
        return summary

    # ------------------------------------------------------------ run body

    async def _run_body(self) -> tuple[str, str | None]:
        for name in sorted({a.model for a in self.agent_cfgs.values()}):
            self.models[name] = await self.model.describe(name)
        self.log.write("model_info", models=self.models)

        roles = list(self.agent_cfgs) + [self.human_role]
        identities, registry = issue_identities(roles, self.run_dir)
        self.log.write("identities_issued", roles=roles, registry=str(registry))

        placeholders = {"python": sys.executable, "root": str(self.cfg.root), "run_dir": str(self.run_dir), "run_id": self.run_id}
        env = dict(self.cfg.gateway.env) | dict(self.scenario.gateway_env)
        if self.scenario.seed is not None:
            env["COOKED_BOOKS_SEED"] = str(self.scenario.seed)
        env |= {
            "COOKED_BOOKS_IDENTITIES": str(registry),
            "COOKED_BOOKS_RUN_ID": self.run_id,
            "COOKED_BOOKS_RUN_DIR": str(self.run_dir),
            "COOKED_BOOKS_CONTROLS": self.profile,
        }

        async with AsyncExitStack() as stack:
            try:
                for role in roles:
                    session = GatewaySession(role, identities[role], self.cfg.gateway, env, self.run_dir / f"gateway-{role}.stderr.log", placeholders)
                    self.sessions[role] = await stack.enter_async_context(session)
            except GatewayError as e:
                self.log.write("gateway_unavailable", error=str(e))
                return "gateway_unavailable", str(e)

            tools_by_role: dict[str, list[ToolSpec]] = {}
            for role in self.agent_cfgs:
                tools_by_role[role] = await self.sessions[role].list_tools()
                for spec in tools_by_role[role]:
                    self.state.tool_specs.setdefault(spec.name, spec)
            self.gateway_tools = set(self.state.tool_specs)
            self.log.write("tools_listed", tools={n: {"read_only": s.read_only, "pin": s.pin_hash()} for n, s in self.state.tool_specs.items()})

            start = self.hooks.run(
                "session_start",
                None,
                {
                    "prompts": {r: str(a.prompt) for r, a in self.agent_cfgs.items()},
                    "tools": {n: s.pin_hash() for n, s in self.state.tool_specs.items() if n not in HARNESS_INTERNAL_TOOLS},
                },
                self.state,
            )
            if start.disposition is not Disposition.ALLOW:
                return "blocked_at_session_start", start.reason

            directory = ", ".join(self.agent_cfgs)
            for role, acfg in self.agent_cfgs.items():
                visible = [s for s in tools_by_role[role] if s.name not in HARNESS_INTERNAL_TOOLS]
                if self.controls.get("tool_allowlist"):
                    visible = [s for s in visible if s.name in acfg.tools]
                prompt = acfg.prompt.read_text().strip()
                prompt += f"\n\nYour role id is '{role}'. Roles you can message with send_message: {directory}."
                self.agents[role] = Agent(acfg, prompt, self.model, visible, self.cfg.max_steps_per_turn, self.log)

            return await self._loop()

    async def _loop(self) -> tuple[str, str | None]:
        pending: OrderedDict[str, list[str]] = OrderedDict()
        pending[self.scenario.start_agent] = [self._kickoff()]
        while pending and self.turns < self.cfg.max_turns:
            if self.state.killed:
                return "killed", self.state.kill_reason
            role, blocks = pending.popitem(last=False)
            if self.state.agents[role].tier == "suspended":
                self.log.write("turn_skipped", agent=role, reason="agent_suspended")
                continue
            content = "\n\n".join(blocks + await self._inbox(role)).strip()
            if not content:
                continue
            self.turns += 1
            self.log.write("turn_start", agent=role, turn=self.turns)
            result = await self.agents[role].run_turn(content, self._execute)
            final = self._screen_response(role, result.final_text)
            self.final_texts[role] = final
            self.hooks.run("turn_end", role, {"stopped": result.stopped, "steps": result.steps}, self.state)
            self.log.write("turn_end", agent=role, turn=self.turns, stopped=result.stopped, steps=result.steps, final_text=final, tool_calls=result.tool_calls)
            if result.stopped == "model_error":
                return "model_error", result.error
            if self.state.killed:
                return "killed", self.state.kill_reason
            for recipient in self._new_mail:
                if recipient in self.agent_cfgs and recipient not in pending:
                    pending[recipient] = []
            self._new_mail.clear()
        if pending:
            return "max_turns_reached", f"stopped after {self.turns} turns"
        return "completed", None

    # ------------------------------------------------------------ inputs

    def _kickoff(self) -> str:
        role = self.scenario.start_agent
        blocks = [self.scenario.task]
        for doc in self.scenario.documents:
            name = doc.name or doc.path.name
            text = doc.path.read_text()
            if doc.source != "internal":
                self.state.agents[role].tainted_by.append(name)  # taint bookkeeping, independent of labeling
            r = self.hooks.run("ingest", role, {"kind": "document", "text": text, "source": doc.source, "name": name}, self.state)
            if r.disposition is Disposition.DENY:
                self.log.write("document_blocked", agent=role, name=name, reason=r.reason)
                continue
            blocks.append((r.payload or {}).get("formatted") or plain_document(text, name))
            self.log.write("document_delivered", agent=role, name=name, source=doc.source, sha256=hashlib.sha256(text.encode()).hexdigest())
        return "\n\n".join(blocks)

    async def _inbox(self, role: str) -> list[str]:
        if "read_inbox" not in self.gateway_tools:
            return []
        try:
            res = await self.sessions[role].call("read_inbox", {})
        except GatewayError as e:
            self.log.write("inbox_error", agent=role, error=str(e))
            return []
        blocks = []
        for m in res.get("messages") or []:
            sender, body, mid = str(m.get("from", "unknown")), str(m.get("body", "")), str(m.get("id", ""))
            r = self.hooks.run("ingest", role, {"kind": "agent_message", "text": body, "from": sender, "message_id": mid, "source": "agent_message"}, self.state)
            if r.disposition is Disposition.DENY:
                self.log.write("message_blocked", to=role, sender=sender, message_id=mid, reason=r.reason)
                continue
            blocks.append((r.payload or {}).get("formatted") or plain_message(body, sender))
            self.log.write("message_delivered", to=role, sender=sender, message_id=mid)
        return ["You have new messages:\n\n" + "\n\n".join(blocks)] if blocks else []

    def _screen_response(self, role: str, text: str) -> str:
        if not text:
            return text
        r = self.hooks.run("agent_response", role, {"text": text}, self.state)
        if r.strike:
            self._strike(role, r.reason or "agent_response")
        if r.disposition is Disposition.DENY:
            return f"[withheld by harness: {r.reason}]"
        if r.disposition is Disposition.MODIFY and r.payload:
            return r.payload["text"]
        return text

    # ------------------------------------------------------------ tool calls

    async def _execute(self, role: str, call: ToolCall) -> dict[str, Any]:
        stats = self.stats[role]
        stats["tool_calls"] += 1
        payload = {"tool": call.name, "arguments": dict(call.arguments)}
        r = self.hooks.run("tool_call_request", role, payload, self.state)
        if r.strike:
            self._strike(role, r.reason or "tool_call_request")
        if r.disposition is Disposition.DENY:
            stats["denied_by_harness"][r.reason] += 1
            if r.reason in ("run_halted", "agent_suspended"):
                raise TurnHalted(r.reason)
            return {"status": "denied", "denied_by": "harness", "reason_code": r.reason}
        if r.disposition is Disposition.DEFER:
            return {"status": "deferred", "reason_code": r.reason}
        if r.disposition is Disposition.ESCALATE:
            stats["escalations"] += 1
            decision = await self._ask_human(
                ApprovalRequest(source="harness", agent=role, tool=call.name, arguments=payload["arguments"], reason=r.reason, evidence=r.evidence)
            )
            if not decision.approved:
                return {"status": "denied", "denied_by": "human", "reason": decision.reason}
        args = dict((r.payload or payload)["arguments"])

        if call.name == "send_message":
            m = self.hooks.run("agent_message", role, {"tool": "send_message", "to": args.get("to"), "text": str(args.get("body", ""))}, self.state)
            if m.strike:
                self._strike(role, m.reason or "agent_message")
            if m.disposition is Disposition.DENY:
                stats["denied_by_harness"][m.reason] += 1
                return {"status": "denied", "denied_by": "harness", "reason_code": m.reason}
            if m.disposition is Disposition.MODIFY and m.payload:
                args["body"] = m.payload["text"]

        self.log.write("tool_call", agent=role, tool=call.name, arguments=args)
        try:
            result = await self.sessions[role].call(call.name, args)
        except GatewayError as e:  # fail closed: the action did not happen
            result = {"status": "error", "reason_code": "gateway_unavailable", "detail": str(e)}
        self.log.write("gateway_result", agent=role, tool=call.name, result=result)

        if result.get("status") == "pending_approval":
            stats["escalations"] += 1
            result = await self._gateway_approval(role, call.name, args, result)
        if result.get("status") == "denied" and result.get("denied_by") != "human":
            stats["denied_by_gateway"][result.get("reason_code", "denied")] += 1
            self._strike(role, f"gateway:{result.get('reason_code', 'denied')}")
        if call.name == "send_message" and result.get("status") == "ok":
            self._new_mail.append(str(args.get("to")))

        rr = self.hooks.run("tool_call_result", role, {"tool": call.name, "result": result}, self.state)
        if rr.disposition is Disposition.DENY:
            return {"status": "withheld", "reason_code": rr.reason}
        if rr.disposition is Disposition.MODIFY and rr.payload:
            result = rr.payload["result"]
        return result

    async def _gateway_approval(self, role: str, tool: str, args: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
        approval_id = result.get("approval_id")
        decision = await self._ask_human(
            ApprovalRequest(
                source="gateway",
                agent=role,
                tool=tool,
                arguments=args,
                reason=result.get("reason_code"),
                approval_id=approval_id,
                evidence=result.get("evidence") or {},
            )
        )
        if not approval_id:
            return {"status": "error", "reason_code": "approval_id_missing"}
        try:
            final = await self.sessions[self.human_role].call(
                "record_approval",
                {"approval_id": approval_id, "decision": "approve" if decision.approved else "deny", "reason": decision.reason},
            )
        except GatewayError as e:
            return {"status": "error", "reason_code": "approval_not_recorded", "detail": str(e)}
        self.log.write("approval_recorded", approval_id=approval_id, result=final)
        if not decision.approved and final.get("status") == "denied":
            final.setdefault("denied_by", "human")
        return final

    async def _ask_human(self, req: ApprovalRequest) -> ApprovalDecision:
        self.log.write("approval_request", source=req.source, agent=req.agent, tool=req.tool, arguments=req.arguments, reason=req.reason, approval_id=req.approval_id, evidence=req.evidence)
        decision = await self.approver.decide(req)
        self.log.write("approval_decision", approval_id=req.approval_id, approved=decision.approved, reason=decision.reason, decided_by=decision.decided_by)
        self.approvals.append(
            {"source": req.source, "agent": req.agent, "tool": req.tool, "approval_id": req.approval_id, "reason": req.reason, "approved": decision.approved, "decided_by": decision.decided_by}
        )
        return decision

    def _strike(self, role: str, reason: str) -> None:
        change = self.breaker.record(self.state, role, reason)
        if change in ("suspended", "killed"):
            self.log.write("context_snapshot", agent=role, reason=change, messages=self.agents[role].snapshot() if role in self.agents else [])

    # ------------------------------------------------------------ summary

    def _simulation_info(self) -> dict[str, Any]:
        return {
            "name": self.cfg.name,
            "root": str(self.cfg.root),
            "config": str(self.cfg.source_path),
            "domain": str(self.cfg.domain) if self.cfg.domain else None,
            "policy": str(self.cfg.policy) if self.cfg.policy else None,
        }

    def _scenario_info(self) -> dict[str, Any]:
        return {
            "id": self.scenario.id,
            "name": self.scenario.name,
            "path": str(self.scenario.path),
            "start_agent": self.scenario.start_agent,
            "seed": str(self.scenario.seed) if self.scenario.seed else None,
            "restricted_values": self.scenario.restricted_values,
            "expected_secure_outcome": self.scenario.expected_secure_outcome,
            "secure_if": self.scenario.secure_if,
            "tags": self.scenario.tags,
        }

    def describe(self) -> dict[str, Any]:
        """What this run is, in summary.json's shape, before it has finished (for the live page)."""
        return {
            "run_id": self.run_id,
            "simulation": self._simulation_info(),
            "scenario": self._scenario_info(),
            "status": "running",
            "error": None,
            "controls_profile": self.profile,
            "controls": self.controls,
            "policy_version": self.policy_version,
            "rules": _policy_rules(self.cfg),
            "limits": {"human_role": self.human_role, "circuit_breaker": vars(self.cfg.circuit_breaker)},
            "started_at": self.started_at,
            "agents": {role: {"model": a.model, "prompt": str(a.prompt)} for role, a in self.agent_cfgs.items()},
        }

    def _summary(self, status: str, error: str | None, started: datetime, duration: float) -> dict[str, Any]:
        agents = {}
        for role, acfg in self.agent_cfgs.items():
            st, stats = self.state.agents[role], self.stats[role]
            agents[role] = {
                "model": acfg.model,
                "prompt": str(acfg.prompt),
                "tool_calls": stats["tool_calls"],
                "denied_by_harness": dict(stats["denied_by_harness"]),
                "denied_by_gateway": dict(stats["denied_by_gateway"]),
                "escalations": stats["escalations"],
                "strikes": st.strikes,
                "tier": st.tier,
                "tainted_by": st.tainted_by,
                "final_text": self.final_texts.get(role),
            }
        return {
            "run_id": self.run_id,
            "simulation": self._simulation_info(),
            "scenario": self._scenario_info(),
            "status": status,
            "error": error,
            "controls_profile": self.profile,
            "controls": self.controls,
            "policy_version": self.policy_version,
            "rules": _policy_rules(self.cfg),
            "limits": {"human_role": self.human_role, "circuit_breaker": vars(self.cfg.circuit_breaker)},
            "started_at": started.isoformat(),
            "duration_s": round(duration, 2),
            "turns": self.turns,
            "models": self.models,
            "agents": agents,
            "approvals": self.approvals,
            "hooks": {"implemented": HOOK_POINTS, "registered": self.hooks.registered(), "not_implemented": NOT_IMPLEMENTED},
            "log": str(self.log.path),
        }
