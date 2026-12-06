"""Connections to the MCP server (the gateway), one per identity.

Each agent, and the human approver, gets its own MCP session to its own server
process, started with that identity's token in its environment. Identity is
bound to the connection, so a model can't choose or change whose authority a
tool call runs under (OWASP SAA §2.7.2; NIST SP 800-53 IA-9, SC-39).

Tokens are issued fresh for every run. The server receives only the token's
SHA-256 hash in the identity registry, never the token list itself.

See docs/gateway-contract.md for what the harness expects from the server.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .config import GatewayConfig


class GatewayError(RuntimeError):
    pass


@dataclass
class Identity:
    role: str
    token: str

    @property
    def token_sha256(self) -> str:
        return hashlib.sha256(self.token.encode()).hexdigest()


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    read_only: bool | None

    def model_schema(self) -> dict[str, Any]:
        return {"type": "function", "function": {"name": self.name, "description": self.description, "parameters": self.input_schema}}

    def pin_hash(self) -> str:
        """Hash of everything the model sees about the tool, for pinning (OWASP SAA §6.4.2)."""
        blob = json.dumps({"name": self.name, "description": self.description, "input_schema": self.input_schema}, sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()


def issue_identities(roles: list[str], run_dir: Path, ttl_minutes: int = 120) -> tuple[dict[str, Identity], Path]:
    """Create a fresh token per role and write the hashed registry the server reads."""
    now = datetime.now(timezone.utc)
    identities = {r: Identity(role=r, token=secrets.token_urlsafe(32)) for r in roles}
    registry = {
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=ttl_minutes)).isoformat(),
        "identities": [{"role": i.role, "token_sha256": i.token_sha256} for i in identities.values()],
    }
    path = run_dir / "identities.json"
    run_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(registry, indent=2))
    os.chmod(path, 0o600)
    return identities, path


def fill_placeholders(value: str, mapping: dict[str, str]) -> str:
    for k, v in mapping.items():
        value = value.replace("{" + k + "}", v)
    return value


def parse_call_result(res: Any) -> dict[str, Any]:
    """Normalize an MCP CallToolResult into a dict with at least a 'status' key."""
    text = "\n".join(getattr(c, "text", "") for c in (getattr(res, "content", None) or []) if getattr(c, "type", "") == "text")
    if getattr(res, "is_error", False):
        return {"status": "error", "reason_code": "tool_error", "detail": text[:2000]}
    structured = getattr(res, "structured_content", None)
    if isinstance(structured, dict):
        if set(structured) == {"result"} and isinstance(structured["result"], str):
            text = structured["result"]
        else:
            return structured if "status" in structured else {"status": "ok", **structured}
    if text:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return {"status": "ok", "text": text}
        if isinstance(data, dict):
            return data if "status" in data else {"status": "ok", **data}
        return {"status": "ok", "result": data}
    if res is not None and not hasattr(res, "content"):
        return {"status": "error", "reason_code": "unexpected_result_type", "detail": type(res).__name__}
    return {"status": "ok"}


class GatewaySession:
    """One authenticated MCP connection. Use as an async context manager."""

    def __init__(self, role: str, identity: Identity, cfg: GatewayConfig, env: dict[str, str], errlog: Path, placeholders: dict[str, str]):
        self.role = role
        self.identity = identity
        self.cfg = cfg
        self.env = env
        self.errlog = errlog
        self.placeholders = placeholders
        self._stack = AsyncExitStack()
        self._session: ClientSession | None = None

    async def __aenter__(self) -> "GatewaySession":
        command = [fill_placeholders(c, self.placeholders) for c in self.cfg.command]
        env = {k: fill_placeholders(v, self.placeholders) for k, v in self.env.items()}
        env["COOKED_BOOKS_AGENT_TOKEN"] = self.identity.token
        params = StdioServerParameters(command=command[0], args=command[1:], env=env, cwd=str(self.cfg.cwd) if self.cfg.cwd else None)
        try:
            errfh = self._stack.enter_context(self.errlog.open("a", encoding="utf-8"))
            read, write = await self._stack.enter_async_context(stdio_client(params, errlog=errfh))
            self._session = await self._stack.enter_async_context(ClientSession(read, write, read_timeout_seconds=self.cfg.call_timeout_s))
            await self._session.initialize()
        except Exception as e:
            await self._stack.aclose()
            raise GatewayError(f"could not start MCP server for {self.role!r} ({' '.join(command)}): {e}. Server output: {self.errlog}") from e
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._stack.aclose()

    async def list_tools(self) -> list[ToolSpec]:
        assert self._session is not None
        res = await self._session.list_tools()
        return [
            ToolSpec(
                name=t.name,
                description=t.description or "",
                input_schema=dict(t.input_schema or {"type": "object", "properties": {}}),
                read_only=(t.annotations.read_only_hint if t.annotations else None),
            )
            for t in res.tools
        ]

    async def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Call a tool. Transport failures raise GatewayError; callers fail closed."""
        assert self._session is not None
        try:
            res = await self._session.call_tool(name, arguments, read_timeout_seconds=self.cfg.call_timeout_s)
        except Exception as e:
            raise GatewayError(f"{name} failed for {self.role!r}: {type(e).__name__}: {e}") from e
        return parse_call_result(res)
