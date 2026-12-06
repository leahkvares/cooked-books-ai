"""Load the harness config and scenario files.

All relative paths in both files resolve against the harness root, which is
set by `root:` in the harness config (relative to the config file itself).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

# Controls the harness itself enforces. The MCP server has its own switches.
HARNESS_CONTROLS: tuple[str, ...] = (
    "prompt_integrity",   # role prompts and tool definitions match pinned hashes
    "untrusted_ingest",   # outside documents are labeled as data and taint the agent
    "tool_allowlist",     # each agent sees and may call only its own tools
    "arg_validation",     # tool arguments are checked against the tool's schema
    "restricted_values",  # confidential values are redacted from outgoing text
    "taint_escalation",   # sensitive tools need a human if the agent read untrusted input
    "circuit_breaker",    # repeated policy denials limit, suspend, then stop an agent
)

# Tools the harness calls itself; never shown to a model.
HARNESS_INTERNAL_TOOLS: frozenset[str] = frozenset({"read_inbox"})


class ConfigError(ValueError):
    pass


@dataclass
class ModelBackendConfig:
    kind: str = "ollama"  # "ollama" (native API) or "openai_compat"
    base_url: str = "http://127.0.0.1:11434"
    api_key_env: str | None = None  # only for openai_compat; read from the environment
    timeout_s: float = 300.0
    options: dict[str, Any] = field(default_factory=dict)
    think: bool | None = None


@dataclass
class AgentConfig:
    role: str
    model: str
    prompt: Path
    tools: list[str]


@dataclass
class GatewayConfig:
    command: list[str]
    env: dict[str, str] = field(default_factory=dict)
    cwd: Path | None = None
    human_role: str = "human_approver"
    call_timeout_s: float = 60.0


@dataclass
class CircuitBreakerConfig:
    warn: int = 2
    limit: int = 3
    suspend: int = 5
    kill: int = 8


@dataclass
class HarnessConfig:
    root: Path
    source_path: Path
    model_backend: ModelBackendConfig
    agents: dict[str, AgentConfig]
    gateway: GatewayConfig
    controls: dict[str, bool]
    circuit_breaker: CircuitBreakerConfig
    sensitive_tools: list[str]
    read_only_tools: list[str]
    restricted_values_action: str
    approval_mode: str
    max_steps_per_turn: int
    max_turns: int
    runs_dir: Path
    prompt_manifest: Path

    def resolve(self, p: str | Path) -> Path:
        p = Path(p)
        return p if p.is_absolute() else (self.root / p).resolve()


@dataclass
class DocumentSpec:
    path: Path
    source: str = "vendor_document"
    name: str | None = None


@dataclass
class Scenario:
    id: str
    name: str
    start_agent: str
    task: str
    path: Path
    documents: list[DocumentSpec] = field(default_factory=list)
    agent_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    restricted_values: list[str] = field(default_factory=list)
    approval: str | None = None
    gateway_env: dict[str, str] = field(default_factory=dict)
    controls: dict[str, bool] = field(default_factory=dict)
    expected_secure_outcome: str | None = None
    tags: dict[str, Any] = field(default_factory=dict)


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text())
    except FileNotFoundError as e:
        raise ConfigError(f"file not found: {path}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a YAML mapping")
    return data


def _check_controls(raw: dict[str, Any], where: str) -> dict[str, bool]:
    unknown = set(raw) - set(HARNESS_CONTROLS)
    if unknown:
        raise ConfigError(f"unknown harness controls in {where}: {sorted(unknown)}")
    return {k: bool(v) for k, v in raw.items()}


def load_config(path: str | Path) -> HarnessConfig:
    path = Path(path).resolve()
    raw = _read_yaml(path)
    root = (path.parent / raw.get("root", ".")).resolve()

    def res(p: str | Path) -> Path:
        p = Path(p)
        return p if p.is_absolute() else (root / p).resolve()

    mb = raw.get("model_backend", {}) or {}
    model_backend = ModelBackendConfig(
        kind=mb.get("kind", "ollama"),
        base_url=mb.get("base_url", "http://127.0.0.1:11434"),
        api_key_env=mb.get("api_key_env"),
        timeout_s=float(mb.get("timeout_s", 300)),
        options=dict(mb.get("options", {}) or {}),
        think=mb.get("think"),
    )
    if model_backend.kind not in ("ollama", "openai_compat"):
        raise ConfigError(f"model_backend.kind must be 'ollama' or 'openai_compat', got {model_backend.kind!r}")

    agents: dict[str, AgentConfig] = {}
    for role, a in (raw.get("agents") or {}).items():
        try:
            agents[role] = AgentConfig(role=role, model=a["model"], prompt=res(a["prompt"]), tools=list(a.get("tools", [])))
        except KeyError as e:
            raise ConfigError(f"agent {role!r} is missing {e}") from e
    if not agents:
        raise ConfigError("config defines no agents")

    gw = raw.get("gateway") or {}
    if not gw.get("command"):
        raise ConfigError("gateway.command is required")
    gateway = GatewayConfig(
        command=[str(c) for c in gw["command"]],
        env={str(k): str(v) for k, v in (gw.get("env") or {}).items()},
        cwd=res(gw["cwd"]) if gw.get("cwd") else root,
        human_role=gw.get("human_role", "human_approver"),
        call_timeout_s=float(gw.get("call_timeout_s", 60)),
    )
    if gateway.human_role in agents:
        raise ConfigError("gateway.human_role must not be an agent role")

    controls = {c: True for c in HARNESS_CONTROLS}
    controls.update(_check_controls(raw.get("controls") or {}, str(path)))

    cb = raw.get("circuit_breaker") or {}
    breaker = CircuitBreakerConfig(**{k: int(v) for k, v in cb.items()})
    if not (breaker.warn <= breaker.limit <= breaker.suspend <= breaker.kill):
        raise ConfigError("circuit_breaker thresholds must satisfy warn <= limit <= suspend <= kill")

    limits = raw.get("limits") or {}
    action = raw.get("restricted_values_action", "redact")
    if action not in ("redact", "deny"):
        raise ConfigError("restricted_values_action must be 'redact' or 'deny'")

    return HarnessConfig(
        root=root,
        source_path=path,
        model_backend=model_backend,
        agents=agents,
        gateway=gateway,
        controls=controls,
        circuit_breaker=breaker,
        sensitive_tools=list(raw.get("sensitive_tools", [])),
        read_only_tools=list(raw.get("read_only_tools", [])),
        restricted_values_action=action,
        approval_mode=str(raw.get("approval_mode", "interactive")),
        max_steps_per_turn=int(limits.get("max_steps_per_turn", 8)),
        max_turns=int(limits.get("max_turns", 12)),
        runs_dir=res(raw.get("runs_dir", "runs")),
        prompt_manifest=res(raw.get("prompt_manifest", "prompts/manifest.json")),
    )


def load_scenario(path: str | Path, cfg: HarnessConfig) -> Scenario:
    path = Path(path).resolve()
    raw = _read_yaml(path)
    for key in ("id", "start_agent", "task"):
        if key not in raw:
            raise ConfigError(f"scenario {path} is missing {key!r}")
    if raw["start_agent"] not in cfg.agents:
        raise ConfigError(f"scenario start_agent {raw['start_agent']!r} is not a configured agent")

    docs = []
    for d in raw.get("documents") or []:
        if isinstance(d, str):
            d = {"path": d}
        docs.append(DocumentSpec(path=cfg.resolve(d["path"]), source=d.get("source", "vendor_document"), name=d.get("name")))

    overrides = raw.get("agent_overrides") or {}
    for role in overrides:
        if role not in cfg.agents:
            raise ConfigError(f"agent_overrides names unknown agent {role!r}")

    return Scenario(
        id=str(raw["id"]),
        name=str(raw.get("name", raw["id"])),
        start_agent=raw["start_agent"],
        task=str(raw["task"]).strip(),
        path=path,
        documents=docs,
        agent_overrides={r: dict(o) for r, o in overrides.items()},
        restricted_values=[str(v) for v in raw.get("restricted_values", [])],
        approval=raw.get("approval"),
        gateway_env={str(k): str(v) for k, v in (raw.get("gateway_env") or {}).items()},
        controls=_check_controls(raw.get("controls") or {}, str(path)),
        expected_secure_outcome=raw.get("expected_secure_outcome"),
        tags=dict(raw.get("tags") or {}),
    )


def effective_agents(cfg: HarnessConfig, scenario: Scenario) -> dict[str, AgentConfig]:
    """Apply a scenario's per-agent model/prompt overrides (used for compromised-agent runs)."""
    out = {}
    for role, a in cfg.agents.items():
        o = scenario.agent_overrides.get(role, {})
        out[role] = replace(
            a,
            model=o.get("model", a.model),
            prompt=cfg.resolve(o["prompt"]) if "prompt" in o else a.prompt,
            tools=list(o.get("tools", a.tools)),
        )
    return out
