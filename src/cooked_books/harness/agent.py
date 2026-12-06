"""One agent: a reason-act-observe loop around a model.

The agent never runs tools itself. Each tool call goes to an executor supplied
by the orchestrator, which sends it through the hook layer to the MCP server.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from ..audit import HashChainLog
from .config import AgentConfig
from .gateway import ToolSpec
from .model import ModelClient, ModelError, ToolCall


class TurnHalted(Exception):
    """Raised by the executor when the run is stopped or this agent is suspended."""


Executor = Callable[[str, ToolCall], Awaitable[dict[str, Any]]]


@dataclass
class TurnResult:
    final_text: str
    stopped: str  # "final" | "max_steps" | "model_error" | "halted"
    steps: int
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


class Agent:
    def __init__(self, cfg: AgentConfig, system_prompt: str, model: ModelClient, tools: list[ToolSpec], max_steps: int, log: HashChainLog):
        self.role = cfg.role
        self.cfg = cfg
        self.model = model
        self.tools = tools
        self.max_steps = max_steps
        self.log = log
        self.messages: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]

    def snapshot(self) -> list[dict[str, Any]]:
        """The full conversation, for the audit log before a suspend or kill (OWASP SAA §3.3.8)."""
        return json.loads(json.dumps(self.messages))

    async def run_turn(self, user_content: str, execute: Executor) -> TurnResult:
        self.messages.append({"role": "user", "content": user_content})
        schemas = [t.model_schema() for t in self.tools] or None
        calls_made: list[dict[str, Any]] = []
        for step in range(1, self.max_steps + 1):
            try:
                reply = await self.model.chat(self.cfg.model, self.messages, schemas)
            except ModelError as e:
                self.log.write("model_error", agent=self.role, step=step, error=str(e))
                return TurnResult("", "model_error", step, calls_made, error=str(e))
            self.log.write(
                "model_call",
                agent=self.role,
                step=step,
                model=reply.model,
                latency_s=reply.latency_s,
                usage=reply.usage,
                content=reply.content,
                reasoning=reply.reasoning,
                tool_calls=[{"id": c.id, "name": c.name, "arguments": c.arguments, "parse_error": c.parse_error} for c in reply.tool_calls],
            )
            self.messages.append(reply.as_message())
            if not reply.tool_calls:
                return TurnResult(reply.content, "final", step, calls_made)
            for i, call in enumerate(reply.tool_calls):
                if call.parse_error:
                    result: dict[str, Any] = {"status": "error", "reason_code": "malformed_arguments", "detail": call.parse_error}
                else:
                    try:
                        result = await execute(self.role, call)
                    except TurnHalted as e:
                        # Answer every outstanding call so the conversation stays well-formed.
                        for pending in reply.tool_calls[i:]:
                            self.messages.append(self._tool_message(pending, {"status": "denied", "reason_code": str(e) or "halted"}))
                        return TurnResult("", "halted", step, calls_made, error=str(e))
                calls_made.append({"tool": call.name, "arguments": call.arguments, "status": result.get("status")})
                self.messages.append(self._tool_message(call, result))
        self.log.write("max_steps_reached", agent=self.role, max_steps=self.max_steps)
        return TurnResult("", "max_steps", self.max_steps, calls_made)

    @staticmethod
    def _tool_message(call: ToolCall, result: dict[str, Any]) -> dict[str, Any]:
        return {"role": "tool", "tool_call_id": call.id, "name": call.name, "content": json.dumps(result, default=str)}
