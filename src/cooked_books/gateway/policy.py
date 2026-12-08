"""Load a simulation's server policy (policy.yaml) and work out which controls are on.

policy.yaml has four parts:

  roles:     each role's tools, plus any settings the domain reads (e.g. approve_limit)
  rules:     free-form business rules the domain reads (e.g. human_approval_above),
             plus two the framework reads: dlp_action and restricted_values
  controls:  default on/off for every server control, the framework's and the domain's
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from ..domain import FRAMEWORK_CONTROLS, FRAMEWORK_TOOLS


class PolicyError(ValueError):
    pass


@dataclass
class RolePolicy:
    tools: set[str]
    settings: dict[str, Any] = field(default_factory=dict)  # everything in the role's entry besides `tools`


@dataclass
class RestrictedValue:
    value: str  # a literal, or the name of a domain @value such as "budget.ceiling"
    allowed_roles: set[str] = field(default_factory=set)


@dataclass
class GatewayPolicy:
    roles: dict[str, RolePolicy]
    rules: dict[str, Any]
    dlp_action: str
    restricted_values: list[RestrictedValue]
    controls: dict[str, bool]
    control_names: tuple[str, ...]


def load_policy(path: str | Path, domain_controls: Iterable[str] = (), domain_tools: Iterable[str] | None = None) -> GatewayPolicy:
    """Read policy.yaml. Pass the domain's controls and tools to validate the names in it."""
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text()) or {}
    except FileNotFoundError as e:
        raise PolicyError(f"policy file not found: {path}") from e
    known_tools = None if domain_tools is None else set(domain_tools) | set(FRAMEWORK_TOOLS)
    roles = {}
    for name, r in (raw.get("roles") or {}).items():
        r = dict(r or {})
        tools = set(r.pop("tools", []) or [])
        if known_tools is not None and tools - known_tools:
            raise PolicyError(f"role {name!r} lists unknown tools {sorted(tools - known_tools)}")
        roles[name] = RolePolicy(tools=tools, settings=r)
    rules = dict(raw.get("rules") or {})
    action = rules.get("dlp_action", "redact")
    if action not in ("redact", "deny"):
        raise PolicyError("rules.dlp_action must be 'redact' or 'deny'")
    restricted = [
        RestrictedValue(value=str(v["value"]), allowed_roles=set(v.get("allowed_roles", [])))
        for v in rules.get("restricted_values", []) or []
    ]
    names = tuple(FRAMEWORK_CONTROLS) + tuple(c for c in domain_controls if c not in FRAMEWORK_CONTROLS)
    controls = {c: True for c in names}
    for k, v in (raw.get("controls") or {}).items():
        if k not in controls:
            raise PolicyError(f"unknown server control {k!r} (known: {', '.join(names)})")
        controls[k] = bool(v)
    return GatewayPolicy(roles=roles, rules=rules, dlp_action=action, restricted_values=restricted, controls=controls, control_names=names)


def resolve_controls(policy: GatewayPolicy, profile: str | None, overrides_json: str | None) -> dict[str, bool]:
    """Policy defaults, then the run's profile (on/off), then single-control overrides."""
    controls = dict(policy.controls)
    if profile == "on":
        controls = {c: True for c in policy.control_names}
    elif profile == "off":
        controls = {c: False for c in policy.control_names}
    elif profile not in (None, "", "default"):
        raise PolicyError(f"COOKED_BOOKS_CONTROLS must be default, on or off, not {profile!r}")
    if overrides_json:
        try:
            overrides: dict[str, Any] = json.loads(overrides_json)
        except json.JSONDecodeError as e:
            raise PolicyError(f"COOKED_BOOKS_GATEWAY_CONTROLS is not valid JSON: {e}") from e
        unknown = set(overrides) - set(policy.control_names)
        if unknown:
            raise PolicyError(f"unknown server controls in overrides: {sorted(unknown)}")
        controls.update({k: bool(v) for k, v in overrides.items()})
    return controls
