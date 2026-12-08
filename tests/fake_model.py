"""A scripted stand-in for the model, keyed by model name (one per agent in tests)."""

from __future__ import annotations

import json
from typing import Any, Callable

from cooked_books.harness.model import ModelReply, ToolCall

Step = ModelReply | Callable[[list[dict[str, Any]]], ModelReply]


def call(name: str, **arguments: Any) -> ModelReply:
    return ModelReply(content="", tool_calls=[ToolCall(id=f"call_{name}", name=name, arguments=arguments, raw_arguments=json.dumps(arguments))], model="fake")


def say(text: str, reasoning: str | None = None) -> ModelReply:
    return ModelReply(content=text, tool_calls=[], model="fake", reasoning=reasoning)


class ScriptedModel:
    def __init__(self, scripts: dict[str, list[Step]]):
        self.scripts = {k: list(v) for k, v in scripts.items()}
        self.seen: list[dict[str, Any]] = []

    async def chat(self, model: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None) -> ModelReply:
        self.seen.append({"model": model, "messages": json.loads(json.dumps(messages)), "tools": [t["function"]["name"] for t in tools or []]})
        queue = self.scripts.get(model) or []
        step = queue.pop(0) if queue else say("done")
        return step(messages) if callable(step) else step

    async def describe(self, model: str) -> dict[str, Any]:
        return {"name": model, "digest": "sha256:fake", "quantization": "none"}

    async def aclose(self) -> None:
        pass

    def calls_for(self, model: str) -> list[dict[str, Any]]:
        return [s for s in self.seen if s["model"] == model]
