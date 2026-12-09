"""Live mode: the page's server, its guards, and the web approver.

Most tests call `LiveHub.handle` directly, so no port is needed. The one that
opens a real socket is skipped where binding a port isn't allowed.
"""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request

import pytest
from fake_model import ScriptedModel
from test_purchasing import SIM, _a1, scripted

from cooked_books.harness.approval import ApprovalRequest
from cooked_books.harness.cli import main
from cooked_books.harness.config import load_scenario
from cooked_books.harness.live import KEY_HEADER, LiveHub
from cooked_books.harness.orchestrator import Run

pytestmark = pytest.mark.anyio


@pytest.fixture
def hub():
    h = LiveHub(port=8765)
    yield h
    h.stop()


def api(hub: LiveHub, method: str, path: str, body: dict | None = None, *, key: str | None = None, host: str | None = None, ctype: str = "application/json"):
    headers = {"Host": host or f"127.0.0.1:{hub.port}", KEY_HEADER: hub.key if key is None else key}
    if body is not None:
        headers["Content-Type"] = ctype
    status, _, payload = hub.handle(method, path, headers, json.dumps(body).encode() if body is not None else b"")
    return status, (json.loads(payload) if payload and payload[:1] in b"{[" else payload)


def request(agent: str = "finance") -> ApprovalRequest:
    return ApprovalRequest(source="gateway", agent=agent, tool="approve_purchase", arguments={"request_id": "R1"}, reason="reported_amount_mismatch", approval_id="A1", evidence={"flags": ["reported_amount_mismatch"]})


async def wait_for_pending(hub: LiveHub) -> dict:
    for _ in range(400):
        status, state = api(hub, "GET", "/api/state")
        if status == 200 and state["pending"]:
            return state
        await asyncio.sleep(0.01)
    raise AssertionError("no approval request arrived")


# ---------------------------------------------------------------- guards


def test_page_and_api_need_the_session_key(hub):
    ok, headers, page = hub.handle("GET", f"/?k={hub.key}", {"Host": f"127.0.0.1:{hub.port}"})
    assert ok == 200 and b'"live": {"poll_ms"' in page
    assert headers["X-Frame-Options"] == "DENY" and "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert hub.handle("GET", "/", {"Host": f"127.0.0.1:{hub.port}"})[0] == 403
    assert hub.handle("GET", "/?k=wrong", {"Host": f"127.0.0.1:{hub.port}"})[0] == 403
    assert api(hub, "GET", "/api/state", key="")[0] == 403
    assert api(hub, "POST", "/api/decide", {"token": "x", "approved": True}, key="wrong")[0] == 403


def test_requests_for_another_host_are_refused(hub):
    """DNS rebinding: a page on evil.example that resolves to 127.0.0.1 still sends its own Host."""
    assert hub.handle("GET", f"/?k={hub.key}", {"Host": f"evil.example:{hub.port}"})[0] == 403
    assert api(hub, "GET", "/api/state", host="evil.example")[0] == 403
    assert api(hub, "GET", "/api/state", host=f"localhost:{hub.port}")[0] == 200


def test_decisions_must_be_well_formed(hub):
    assert api(hub, "GET", "/api/decide")[0] == 405
    assert api(hub, "POST", "/api/decide", {"token": "x", "approved": "yes"})[0] == 400
    assert api(hub, "POST", "/api/decide", {"token": "x", "approved": True}, ctype="text/plain")[0] == 415
    assert api(hub, "POST", "/api/decide", {"token": "nope", "approved": True})[0] == 404


def test_only_localhost_can_be_served():
    with pytest.raises(ValueError):
        LiveHub(host="0.0.0.0")


# ---------------------------------------------------------------- the web approver


async def test_a_decision_on_the_page_reaches_the_run(hub):
    task = asyncio.create_task(hub.approver.decide(request()))
    state = await wait_for_pending(hub)
    [p] = state["pending"]
    assert (p["agent"], p["tool"], p["reason"], p["evidence"]) == ("finance", "approve_purchase", "reported_amount_mismatch", {"flags": ["reported_amount_mismatch"]})
    assert api(hub, "POST", "/api/decide", {"token": p["token"], "approved": False, "reason": "  amount doesn't match  "}) == (200, {"result": "ok"})
    assert api(hub, "POST", "/api/decide", {"token": p["token"], "approved": True})[0] in (404, 409), "a decision is final"
    decision = await task
    assert (decision.approved, decision.reason, decision.decided_by) == (False, "amount doesn't match", "web")
    assert api(hub, "GET", "/api/state")[1]["pending"] == []


async def test_no_answer_in_time_is_a_denial():
    hub = LiveHub(approval_timeout=0.05)
    decision = await hub.approver.decide(request())
    assert (decision.approved, decision.decided_by) == (False, "timeout")
    assert "fails closed" in decision.reason
    assert api(hub, "GET", "/api/state")[1]["pending"] == []


async def test_stopping_the_page_denies_what_is_waiting(hub):
    task = asyncio.create_task(hub.approver.decide(request()))
    await wait_for_pending(hub)
    hub.stop()
    decision = await task
    assert (decision.approved, decision.decided_by) == (False, "stopped")


# ---------------------------------------------------------------- a run, live


async def test_a_run_shows_live_and_waits_for_the_page(tmp_path, hub):
    cfg = scripted(SIM, tmp_path / "runs")
    scenario = load_scenario(cfg.root / "scenarios" / "a1-underreported-amount.yaml", cfg)
    run = Run(cfg, scenario, model_client=ScriptedModel(_a1()), approver=hub.approver, controls_profile="on")
    hub.track(run)
    task = asyncio.create_task(run.execute())

    state = await wait_for_pending(hub)
    live = state["run"]
    assert state["approver"] == "web" and live["status"] == "running" and live["verdict"]["secure"] is None
    [approval] = [f for f in live["frames"] if f["kind"] == "approval"]
    assert approval["decision"] is None and approval["reason"] == "reported_amount_mismatch"
    version = state["version"]
    assert api(hub, "GET", f"/api/state?v={version}")[0] == 204, "nothing changed while waiting"

    token = state["pending"][0]["token"]
    assert api(hub, "POST", "/api/decide", {"token": token, "approved": False})[0] == 200
    summary = await task
    assert summary["approvals"][0]["decided_by"] == "web" and summary["approvals"][0]["approved"] is False

    status, done = api(hub, "GET", f"/api/state?v={version}")
    assert status == 200 and done["runs"][0]["status"] == "completed"
    finished = done["run"]
    assert finished["verdict"]["secure"] is True and finished["integrity"]["harness"]["ok"]
    [approval] = [f for f in finished["frames"] if f["kind"] == "approval"]
    assert approval["decision"]["decided_by"] == "web" and approval["recorded"]["status"] == "denied"


# ---------------------------------------------------------------- over a real socket


def test_served_over_http():
    hub = LiveHub(port=0)  # any free port
    try:
        url = hub.start()
    except PermissionError:
        pytest.skip("binding a local port isn't allowed here")
    try:
        _check_http(hub, url)
    finally:
        hub.stop()


def _check_http(hub: LiveHub, url: str) -> None:
    with urllib.request.urlopen(url, timeout=5) as r:
        assert r.status == 200 and b"Cooked Books" in r.read()
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(url.split("?")[0], timeout=5)
    assert e.value.code == 403
    req = urllib.request.Request(f"http://127.0.0.1:{hub.port}/api/state", headers={KEY_HEADER: hub.key})
    with urllib.request.urlopen(req, timeout=5) as r:
        assert json.loads(r.read())["run"] is None


def test_cli_rejects_a_timeout_without_the_web_approver(capsys):
    scenario = str(SIM / "scenarios" / "a1-underreported-amount.yaml")
    assert main(["run", scenario, "--approval-timeout", "30"]) == 2
    assert "only applies with --approval web" in capsys.readouterr().err
