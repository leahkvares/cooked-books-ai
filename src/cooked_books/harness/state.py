"""Mutable state for one run, shared by the orchestrator and the controls."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .gateway import ToolSpec


@dataclass
class AgentState:
    role: str
    allowed_tools: set[str]
    tainted_by: list[str] = field(default_factory=list)  # untrusted sources this agent has read
    strikes: int = 0
    tier: str = "ok"  # ok -> warned -> limited -> suspended

    @property
    def tainted(self) -> bool:
        return bool(self.tainted_by)


@dataclass
class RunState:
    run_id: str
    scenario_id: str
    controls: dict[str, bool]
    agents: dict[str, AgentState]
    tool_specs: dict[str, ToolSpec] = field(default_factory=dict)
    read_only_tools: set[str] = field(default_factory=set)
    sensitive_tools: set[str] = field(default_factory=set)
    restricted_patterns: list[re.Pattern[str]] = field(default_factory=list)
    killed: bool = False
    kill_reason: str | None = None
    counters: dict[str, Any] = field(default_factory=dict)

    def is_read_only(self, tool: str) -> bool:
        spec = self.tool_specs.get(tool)
        if spec is not None and spec.read_only is not None:
            return spec.read_only
        return tool in self.read_only_tools
