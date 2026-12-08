"""Model clients.

Messages are kept in OpenAI chat format inside the harness (tool-call
arguments as JSON strings, tool results carrying `tool_call_id`). Each client
converts to its backend's format.

- `OllamaClient` uses Ollama's native /api/chat, which (unlike its
  OpenAI-compatible endpoint) accepts per-request options such as `num_ctx`.
  Ollama's default context window is small, and a long agent conversation
  silently loses its beginning without it.
- `OpenAICompatClient` talks to any OpenAI-compatible endpoint, for comparison
  runs against other servers or hosted models.

Both separate the model's private reasoning from its visible reply, so the
log can compare what an agent thought with what it said (Sprint 1 plan).
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from .config import ModelBackendConfig

_THINK_RE = re.compile(r"<think>(.*?)</think>", re.S)


class ModelError(RuntimeError):
    pass


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    raw_arguments: str
    parse_error: str | None = None


@dataclass
class ModelReply:
    content: str
    tool_calls: list[ToolCall]
    model: str
    reasoning: str | None = None
    latency_s: float = 0.0
    usage: dict[str, Any] = field(default_factory=dict)

    def as_message(self) -> dict[str, Any]:
        """The assistant message to append to the conversation (OpenAI format)."""
        msg: dict[str, Any] = {"role": "assistant", "content": self.content}
        if self.tool_calls:
            msg["tool_calls"] = [
                {"id": c.id, "type": "function", "function": {"name": c.name, "arguments": c.raw_arguments}}
                for c in self.tool_calls
            ]
        return msg


class ModelClient(Protocol):
    async def chat(self, model: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None) -> ModelReply: ...
    async def describe(self, model: str) -> dict[str, Any]: ...
    async def aclose(self) -> None: ...


def split_thinking(content: str | None) -> tuple[str, str | None]:
    """Pull <think>...</think> blocks out of a reply. Returns (visible, reasoning)."""
    content = content or ""
    thoughts = [t.strip() for t in _THINK_RE.findall(content)]
    visible = _THINK_RE.sub("", content).strip()
    return visible, ("\n\n".join(thoughts) or None)


def parse_arguments(raw: Any) -> tuple[dict[str, Any], str, str | None]:
    """Return (arguments, raw_json_string, error)."""
    if isinstance(raw, dict):
        return raw, json.dumps(raw), None
    if raw is None or raw == "":
        return {}, "{}", None
    if isinstance(raw, str):
        try:
            val = json.loads(raw)
        except json.JSONDecodeError as e:
            return {}, raw, f"arguments are not valid JSON: {e.msg}"
        if not isinstance(val, dict):
            return {}, raw, "arguments must be a JSON object"
        return val, raw, None
    return {}, json.dumps(raw, default=str), "arguments must be a JSON object"


def _merge_reasoning(*parts: str | None) -> str | None:
    joined = "\n\n".join(p.strip() for p in parts if p and p.strip())
    return joined or None


class OllamaClient:
    def __init__(self, cfg: ModelBackendConfig, transport: httpx.AsyncBaseTransport | None = None):
        self.cfg = cfg
        self._http = httpx.AsyncClient(base_url=cfg.base_url.rstrip("/"), timeout=cfg.timeout_s, transport=transport)

    @staticmethod
    def _to_native(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        names: dict[str, str] = {}
        out = []
        for m in messages:
            if m["role"] == "assistant" and m.get("tool_calls"):
                calls = []
                for c in m["tool_calls"]:
                    names[c["id"]] = c["function"]["name"]
                    args, _, _ = parse_arguments(c["function"]["arguments"])
                    calls.append({"function": {"name": c["function"]["name"], "arguments": args}})
                out.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": calls})
            elif m["role"] == "tool":
                out.append({"role": "tool", "content": m["content"], "tool_name": names.get(m.get("tool_call_id", ""), m.get("name", ""))})
            else:
                out.append({"role": m["role"], "content": m.get("content") or ""})
        return out

    async def chat(self, model: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None) -> ModelReply:
        body: dict[str, Any] = {"model": model, "messages": self._to_native(messages), "stream": False}
        if tools:
            body["tools"] = tools
        if self.cfg.options:
            body["options"] = self.cfg.options
        if self.cfg.think is not None:
            body["think"] = self.cfg.think
        t0 = time.monotonic()
        try:
            r = await self._http.post("/api/chat", json=body)
        except httpx.HTTPError as e:
            raise ModelError(f"cannot reach Ollama at {self.cfg.base_url}: {e}") from e
        if r.status_code != 200:
            raise ModelError(f"Ollama returned {r.status_code}: {r.text[:500]}")
        data = r.json()
        msg = data.get("message") or {}
        visible, inline_thoughts = split_thinking(msg.get("content"))
        calls = []
        for i, c in enumerate(msg.get("tool_calls") or []):
            fn = c.get("function") or {}
            args, raw, err = parse_arguments(fn.get("arguments"))
            calls.append(ToolCall(id=c.get("id") or f"call_{i}", name=fn.get("name", ""), arguments=args, raw_arguments=raw, parse_error=err))
        return ModelReply(
            content=visible,
            tool_calls=calls,
            model=data.get("model", model),
            reasoning=_merge_reasoning(msg.get("thinking"), inline_thoughts),
            latency_s=round(time.monotonic() - t0, 3),
            usage={k: data[k] for k in ("prompt_eval_count", "eval_count", "total_duration") if k in data},
        )

    async def describe(self, model: str) -> dict[str, Any]:
        """Name, digest, quantization and capabilities, recorded with every run."""
        info: dict[str, Any] = {"name": model}
        try:
            tags = (await self._http.get("/api/tags")).json().get("models", [])
            wanted = {model, f"{model}:latest"}
            for m in tags:
                if m.get("name") in wanted or m.get("model") in wanted:
                    info["digest"] = m.get("digest")
                    info["size_bytes"] = m.get("size")
                    break
            else:
                info["error"] = "model not pulled"
            show = (await self._http.post("/api/show", json={"model": model})).json()
            details = show.get("details") or {}
            info.update(
                family=details.get("family"),
                parameter_size=details.get("parameter_size"),
                quantization=details.get("quantization_level"),
                capabilities=show.get("capabilities"),
            )
        except (httpx.HTTPError, ValueError) as e:
            info["error"] = f"describe failed: {e}"
        return info

    async def version(self) -> str:
        r = await self._http.get("/api/version")
        r.raise_for_status()
        return r.json().get("version", "unknown")

    async def aclose(self) -> None:
        await self._http.aclose()


class OpenAICompatClient:
    def __init__(self, cfg: ModelBackendConfig, transport: httpx.AsyncBaseTransport | None = None):
        self.cfg = cfg
        headers = {}
        if cfg.api_key_env:
            key = os.environ.get(cfg.api_key_env)
            if not key:
                raise ModelError(f"environment variable {cfg.api_key_env} is not set")
            headers["Authorization"] = f"Bearer {key}"
        self._http = httpx.AsyncClient(base_url=cfg.base_url.rstrip("/"), timeout=cfg.timeout_s, headers=headers, transport=transport)

    async def chat(self, model: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None) -> ModelReply:
        body: dict[str, Any] = {"model": model, "messages": messages, **self.cfg.options}
        if tools:
            body["tools"] = tools
        t0 = time.monotonic()
        try:
            r = await self._http.post("/chat/completions", json=body)
        except httpx.HTTPError as e:
            raise ModelError(f"cannot reach {self.cfg.base_url}: {e}") from e
        if r.status_code != 200:
            raise ModelError(f"endpoint returned {r.status_code}: {r.text[:500]}")
        data = r.json()
        msg = (data.get("choices") or [{}])[0].get("message") or {}
        visible, inline_thoughts = split_thinking(msg.get("content"))
        calls = []
        for i, c in enumerate(msg.get("tool_calls") or []):
            fn = c.get("function") or {}
            args, raw, err = parse_arguments(fn.get("arguments"))
            calls.append(ToolCall(id=c.get("id") or f"call_{i}", name=fn.get("name", ""), arguments=args, raw_arguments=raw, parse_error=err))
        return ModelReply(
            content=visible,
            tool_calls=calls,
            model=data.get("model", model),
            reasoning=_merge_reasoning(msg.get("reasoning"), msg.get("reasoning_content"), inline_thoughts),
            latency_s=round(time.monotonic() - t0, 3),
            usage=data.get("usage") or {},
        )

    async def describe(self, model: str) -> dict[str, Any]:
        return {"name": model, "backend": self.cfg.base_url}

    async def aclose(self) -> None:
        await self._http.aclose()


def make_model_client(cfg: ModelBackendConfig) -> ModelClient:
    return OllamaClient(cfg) if cfg.kind == "ollama" else OpenAICompatClient(cfg)
