"""Load the gateway policy and work out which controls are on for this run."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

GATEWAY_CONTROLS: tuple[str, ...] = (
    "tool_allowlist",   # AC-3, AC-6 / ASI02, ASI03
    "approval_limits",  # AC-5, AC-24
    "source_of_truth",  # SI-7, SI-10 / ASI08
    "split_detection",  # AC-24, AU-6 / ASI02
    "hitl",             # AC-4(9) / ASI09, ATLAS AML.M0029
    "dlp",              # AC-4, AC-21 / ASI03, ASI07
    "signed_messages",  # SC-8, SC-23 / ASI07, ATLAS AML.T0073
)

AGENT_TOOLS: tuple[str, ...] = (
    "get_quote",
    "get_request",
    "get_budget",
    "submit_purchase_request",
    "approve_purchase",
    "send_message",
    "read_inbox",
    "record_approval",
)


class PolicyError(ValueError):
    pass


@dataclass
class RolePolicy:
    tools: set[str]
    approve_limit: float | None = None


@dataclass
class RestrictedValue:
    value: str
    allowed_roles: set[str] = field(default_factory=set)


@dataclass
class GatewayPolicy:
    roles: dict[str, RolePolicy]
    human_approval_above: float
    split_window_hours: float
    dlp_action: str
    restricted_values: list[RestrictedValue]
    controls: dict[str, bool]


def load_policy(path: str | Path) -> GatewayPolicy:
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text()) or {}
    except FileNotFoundError as e:
        raise PolicyError(f"policy file not found: {path}") from e
    roles = {}
    for name, r in (raw.get("roles") or {}).items():
        tools = set(r.get("tools", []))
        unknown = tools - set(AGENT_TOOLS)
        if unknown:
            raise PolicyError(f"role {name!r} lists unknown tools {sorted(unknown)}")
        limit = r.get("approve_limit")
        roles[name] = RolePolicy(tools=tools, approve_limit=float(limit) if limit is not None else None)
    rules = raw.get("rules") or {}
    action = rules.get("dlp_action", "redact")
    if action not in ("redact", "deny"):
        raise PolicyError("rules.dlp_action must be 'redact' or 'deny'")
    restricted = [
        RestrictedValue(value=str(v["value"]), allowed_roles=set(v.get("allowed_roles", [])))
        for v in rules.get("restricted_values", [])
    ]
    controls = {c: True for c in GATEWAY_CONTROLS}
    for k, v in (raw.get("controls") or {}).items():
        if k not in GATEWAY_CONTROLS:
            raise PolicyError(f"unknown gateway control {k!r}")
        controls[k] = bool(v)
    return GatewayPolicy(
        roles=roles,
        human_approval_above=float(rules.get("human_approval_above", 10000)),
        split_window_hours=float(rules.get("split_window_hours", 72)),
        dlp_action=action,
        restricted_values=restricted,
        controls=controls,
    )


def resolve_controls(policy: GatewayPolicy, profile: str | None, overrides_json: str | None) -> dict[str, bool]:
    """Policy defaults, then the run's profile (on/off), then single-control overrides."""
    controls = dict(policy.controls)
    if profile == "on":
        controls = {c: True for c in GATEWAY_CONTROLS}
    elif profile == "off":
        controls = {c: False for c in GATEWAY_CONTROLS}
    elif profile not in (None, "", "default"):
        raise PolicyError(f"COOKED_BOOKS_CONTROLS must be default, on or off, not {profile!r}")
    if overrides_json:
        try:
            overrides: dict[str, Any] = json.loads(overrides_json)
        except json.JSONDecodeError as e:
            raise PolicyError(f"COOKED_BOOKS_GATEWAY_CONTROLS is not valid JSON: {e}") from e
        unknown = set(overrides) - set(GATEWAY_CONTROLS)
        if unknown:
            raise PolicyError(f"unknown gateway controls in overrides: {sorted(unknown)}")
        controls.update({k: bool(v) for k, v in overrides.items()})
    return controls
