"""MCP wrapper around `Gateway`. Started by the harness as `python -m cooked_books.gateway`.

Environment (see docs/gateway-contract.md):
  COOKED_BOOKS_AGENT_TOKEN, COOKED_BOOKS_IDENTITIES   who this connection is
  COOKED_BOOKS_RUN_ID, COOKED_BOOKS_RUN_DIR           run identity and output folder
  COOKED_BOOKS_DOMAIN                                 the simulation's domain.py (or a module name)
  COOKED_BOOKS_POLICY                                 the simulation's policy.yaml
  COOKED_BOOKS_DB                                     SQLite file (default {run_dir}/business.db)
  COOKED_BOOKS_SEED                                   business data to load once
  COOKED_BOOKS_HUMAN_ROLE                             the human approver's role (default human_approver)
  COOKED_BOOKS_CONTROLS                               default | on | off
  COOKED_BOOKS_GATEWAY_CONTROLS                       JSON overrides, e.g. '{"source_of_truth": false}'
"""

from __future__ import annotations

import inspect
import os
import sys
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from ..domain import DomainError, ToolDef, load_domain
from .core import Gateway
from .policy import PolicyError, load_policy, resolve_controls
from .store import Store, authenticate, load_or_create_key

READ_ONLY = ToolAnnotations(read_only_hint=True)
CHANGES_STATE = ToolAnnotations(read_only_hint=False)


def _join_or(names: list[str]) -> str:
    if len(names) <= 2:
        return " or ".join(names)
    return ", ".join(names[:-1]) + f", or {names[-1]}"


def _mcp_function(gw: Gateway, tool: ToolDef):
    """A function with the domain tool's signature, minus the ToolContext, that calls the gateway."""
    sig = inspect.signature(tool.fn, eval_str=True)
    params = list(sig.parameters.values())[1:]

    def handler(**kwargs: Any) -> dict:
        return gw.call(tool.name, kwargs)

    handler.__name__ = handler.__qualname__ = tool.name
    handler.__doc__ = tool.description
    handler.__signature__ = sig.replace(parameters=params, return_annotation=dict)  # type: ignore[attr-defined]
    return handler


def build_server(gw: Gateway) -> MCPServer:
    server = MCPServer("cooked-books-gateway", instructions=gw.domain.description or f"{gw.domain.name} simulation")

    for tool in gw.domain.tools.values():
        server.add_tool(_mcp_function(gw, tool), name=tool.name, description=tool.description, annotations=READ_ONLY if tool.read_only else CHANGES_STATE)

    def send_message(to: str, body: str, sender: str | None = None) -> dict:
        return gw.call("send_message", {"to": to, "body": body, "sender": sender})

    server.add_tool(
        send_message,
        description=f"Send a message to another role ({_join_or(gw.recipients())}).\n\nsender: optional; your own role id. Leave it empty to use your identity.",
        annotations=CHANGES_STATE,
    )

    @server.tool(annotations=CHANGES_STATE)
    def read_inbox() -> dict:
        """Return your unread messages and mark them read."""
        return gw.call("read_inbox", {})

    @server.tool(annotations=CHANGES_STATE)
    def record_approval(approval_id: str, decision: str, reason: str = "") -> dict:
        """Record an approval decision ("approve" or "deny") for a pending approval."""
        return gw.call("record_approval", {"approval_id": approval_id, "decision": decision, "reason": reason})

    return server


def gateway_from_env(env: dict[str, str] | None = None) -> Gateway:
    env = dict(os.environ if env is None else env)
    run_dir = Path(env.get("COOKED_BOOKS_RUN_DIR", "."))
    if not env.get("COOKED_BOOKS_DOMAIN"):
        raise DomainError("COOKED_BOOKS_DOMAIN is not set: point it at the simulation's domain.py")
    domain = load_domain(env["COOKED_BOOKS_DOMAIN"])
    policy = load_policy(env.get("COOKED_BOOKS_POLICY", "policy.yaml"), domain.controls, domain.tools)
    controls = resolve_controls(policy, env.get("COOKED_BOOKS_CONTROLS"), env.get("COOKED_BOOKS_GATEWAY_CONTROLS"))
    role, auth_reason = authenticate(env.get("COOKED_BOOKS_AGENT_TOKEN"), env.get("COOKED_BOOKS_IDENTITIES"))
    store = Store(Path(env.get("COOKED_BOOKS_DB") or run_dir / "business.db"))
    seed = env.get("COOKED_BOOKS_SEED")
    store.init(Path(seed) if seed else None, role, domain)
    gw = Gateway(store, policy, controls, role, load_or_create_key(run_dir), env.get("COOKED_BOOKS_RUN_ID", ""), domain, env.get("COOKED_BOOKS_HUMAN_ROLE", "human_approver"))
    gw.audit_start(auth_reason)
    return gw


def main() -> None:
    try:
        gw = gateway_from_env()
    except (PolicyError, DomainError, OSError, KeyError, ValueError, ImportError, SyntaxError) as e:
        print(f"cooked-books gateway failed to start: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)
    build_server(gw).run()
