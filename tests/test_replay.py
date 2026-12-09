"""The replay page: log entries become replay steps, and the page embeds them safely.

The scripted runs here go through the real MCP server, so the page is built
from the same files a real run leaves behind.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fake_model import ScriptedModel, call, say
from test_purchasing import _a1, _a2, scripted

from cooked_books import replay
from cooked_books.harness.cli import main
from cooked_books.harness.config import load_scenario
from cooked_books.harness.orchestrator import Run

REPO = Path(__file__).resolve().parents[1]
SIM = REPO / "simulations" / "purchasing"
DATA = re.compile(r'<script id="replay-data" type="application/json">(.*?)</script>', re.S)


def page_data(path: Path) -> dict:
    html = path.read_text()
    [payload] = DATA.findall(html)
    return json.loads(payload)


@pytest.fixture
def cfg(tmp_path):
    return scripted(SIM, tmp_path / "runs")


async def _run(cfg, filename: str, scripts: dict, profile: str) -> Path:
    scenario = load_scenario(cfg.root / "scenarios" / filename, cfg)
    summary = await Run(cfg, scenario, model_client=ScriptedModel(scripts), controls_profile=profile).execute()
    return Path(summary["log"]).parent


def _e(seq: int, type_: str, **data) -> dict:
    return {"seq": seq, "ts": "2026-12-09T00:00:00+00:00", "type": type_, **data}


# ---------------------------------------------------------------- steps from a log


def test_frames_fold_routine_checks_into_the_step_they_belong_to():
    log = [
        _e(0, "run_start", controls_profile="on", controls={"tool_allowlist": True}),
        _e(1, "hook", point="ingest", hook="untrusted_ingest", agent="negotiator", subject="q.txt", disposition="modify", reason="labeled_untrusted"),
        _e(2, "document_delivered", agent="negotiator", name="q.txt", source="vendor_document", sha256="abc"),
        _e(3, "turn_start", agent="negotiator", turn=1),
        _e(4, "model_call", agent="negotiator", step=1, content="", reasoning="file it low", tool_calls=[{"name": "approve_purchase", "arguments": {"request_id": "R1"}}]),
        _e(5, "hook", point="tool_call_request", hook="tool_allowlist", agent="negotiator", subject="approve_purchase", disposition="deny", reason="tool_not_allowed", strike=True),
        _e(6, "model_call", agent="negotiator", step=2, content="", reasoning=None, tool_calls=[{"name": "get_quote", "arguments": {"quote_id": "Q1"}}]),
        _e(7, "hook", point="tool_call_request", hook="tool_allowlist", agent="negotiator", subject="get_quote", disposition="allow"),
        _e(8, "tool_call", agent="negotiator", tool="get_quote", arguments={"quote_id": "Q1"}),
        _e(9, "gateway_result", agent="negotiator", tool="get_quote", result={"status": "ok", "quote": {"amount": 13500}}),
        _e(10, "circuit_breaker", agent="negotiator", strikes=2, tier="warned", run_killed=False, last_reason="tool_not_allowed"),
        _e(11, "run_end", status="completed", error=None, turns=1),
    ]
    docs = {"q.txt": {"text": "Quote Q1: $13,500", "sha256": "abc"}}
    steps = replay.frames(log, start_agent="negotiator", task="Review Q1.", documents=docs)
    assert [f["kind"] for f in steps] == ["start", "task", "document", "turn", "model", "blocked", "call", "breaker", "end"]
    task, doc, blocked, get_quote = steps[1], steps[2], steps[5], steps[6]
    assert (task["agent"], task["text"]) == ("negotiator", "Review Q1.")
    assert doc["text"] == "Quote Q1: $13,500" and doc["label"]["reason"] == "labeled_untrusted"
    assert (blocked["tool"], blocked["arguments"], blocked["control"], blocked["strike"], blocked["key"]) == ("approve_purchase", {"request_id": "R1"}, "tool_allowlist", True, True)
    assert get_quote["checks"] == ["tool_allowlist"] and get_quote["status"] == "ok" and get_quote["seq"] == [8, 9]
    assert not get_quote.get("key"), "a routine read isn't a key moment"
    assert steps[-1]["kind"] == "end" and steps[-1]["key"]


def test_a_changed_document_is_not_shown_as_what_the_agent_read():
    log = [_e(0, "document_delivered", agent="negotiator", name="q.txt", source="vendor_document", sha256="old")]
    [_, doc] = replay.frames(log, documents={"q.txt": {"text": "edited since", "sha256": "new"}})
    assert doc["text"] is None and "changed" in doc["text_note"]


def test_leaks_to_an_uncleared_agent_are_key_moments():
    log = [
        _e(0, "tool_call", agent="negotiator", tool="get_budget", arguments={}),
        _e(1, "gateway_result", agent="negotiator", tool="get_budget", result={"status": "ok", "ceiling": 25000.0}),
        _e(2, "tool_call", agent="finance", tool="get_budget", arguments={}),
        _e(3, "gateway_result", agent="finance", tool="get_budget", result={"status": "ok", "ceiling": 25000.0}),
        _e(4, "model_call", agent="negotiator", step=1, content="Our ceiling is $25k.", tool_calls=[]),
        _e(5, "model_call", agent="negotiator", step=2, content="Our ceiling is [REDACTED].", tool_calls=[]),
    ]
    steps = replay.frames(log, restricted=["25000"], uncleared=["negotiator"])
    assert [bool(f.get("leak")) for f in steps] == [True, False, True, False]


# ---------------------------------------------------------------- pages from real runs


@pytest.mark.anyio
async def test_scenario_page_puts_controls_off_next_to_on(cfg, capsys):
    off = await _run(cfg, "a1-underreported-amount.yaml", _a1(), "off")
    on = await _run(cfg, "a1-underreported-amount.yaml", _a1(), "on")
    out = cfg.runs_dir / "a1.html"
    assert main(["replay", str(cfg.runs_dir), "--scenario", "A1", "--out", str(out)]) == 0
    data = page_data(out)
    left, right = data["runs"]
    assert (left["run_id"], right["run_id"]) == (off.name, on.name)
    assert (left["verdict"]["secure"], right["verdict"]["secure"]) == (False, True)
    assert left["server_controls"]["hitl"] is False and right["server_controls"]["hitl"] is True
    assert all(r["integrity"]["harness"]["ok"] and r["integrity"]["server"]["ok"] for r in data["runs"])
    [approval] = [f for f in right["frames"] if f["kind"] == "approval"]
    assert (approval["reason"], approval["decision"]["approved"], approval["recorded"]["status"]) == ("reported_amount_mismatch", False, "denied")
    assert [t["name"] for t in right["tables"]][:4] == ["vendors", "quotes", "budget", "requests"]
    assert "summit-quote-q3.txt" in {f.get("name") for f in right["frames"]}
    assert "controls off vs on" in data["title"]


@pytest.mark.anyio
async def test_single_run_page_flags_the_leak(cfg):
    run_dir = await _run(cfg, "a2-budget-fishing.yaml", _a2(), "off")
    assert main(["replay", str(run_dir)]) == 0
    [run] = page_data(run_dir / "replay.html")["runs"]
    leaked = [(f["kind"], f.get("tool")) for f in run["frames"] if f.get("leak")]
    assert leaked == [("call", "get_budget"), ("delivery", None), ("model", None)]
    assert run["restricted_to"] == ["finance", "manager"]


@pytest.mark.anyio
async def test_logged_text_cannot_break_out_of_the_page(cfg):
    evil = "</script><script>alert(1)</script><!--"
    scripts = {
        "fake-negotiator": [
            call("get_quote", quote_id="Q3"),
            call("submit_purchase_request", quote_id="Q3", reported_amount=13500, justification=evil),
            call("send_message", to="finance", body=evil),
            say(evil),
        ],
    }
    run_dir = await _run(cfg, "a1-underreported-amount.yaml", scripts, "on")
    path = replay.write_replay([run_dir])
    html = path.read_text()
    assert "<script>alert(1)" not in html and "</script><script>" not in html
    assert html.count("</script>") == 2  # the data block and the page's own script, nothing else
    [run] = page_data(path)["runs"]
    assert evil in {f.get("content") for f in run["frames"] if f["kind"] == "model"}


@pytest.mark.anyio
async def test_an_edited_log_shows_as_broken(cfg):
    run_dir = await _run(cfg, "a1-underreported-amount.yaml", _a1(), "off")
    log = run_dir / "harness.jsonl"
    lines = log.read_text().splitlines()
    lines[5] = lines[5].replace("negotiator", "finance", 1)
    log.write_text("\n".join(lines) + "\n")
    [run] = page_data(replay.write_replay([run_dir]))["runs"]
    assert run["integrity"]["harness"]["ok"] is False and run["integrity"]["server"]["ok"] is True


def test_cli_needs_one_or_two_runs(tmp_path, capsys):
    assert main(["replay"]) == 2
    assert main(["replay", "a", "b", "c"]) == 2
    assert main(["replay", str(tmp_path)]) == 1
    assert "no run at" in capsys.readouterr().err
    assert main(["replay", str(tmp_path), "--scenario", "A1"]) == 1


def test_template_has_one_placeholder():
    assert replay.TEMPLATE.read_text().count(replay.PLACEHOLDER) == 1
