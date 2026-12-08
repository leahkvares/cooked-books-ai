"""Checks every simulation in simulations/ must pass, including ones added later.

A new simulation is covered automatically: its config, policy and domain must
agree with each other, its prompts must be pinned, and its scenario files must
be complete. `cooked-books new` must produce a simulation that runs.
"""

from __future__ import annotations

import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from fake_model import ScriptedModel, call, say

from cooked_books import results
from cooked_books.domain import FRAMEWORK_TOOLS, Domain, DomainError, load_domain
from cooked_books.gateway.policy import load_policy
from cooked_books.harness.cli import main
from cooked_books.harness.config import load_config, load_scenario
from cooked_books.harness.controls import load_manifest, sha256_file
from cooked_books.harness.orchestrator import Run

REPO = Path(__file__).resolve().parents[1]
SIMULATIONS = sorted(p.parent for p in (REPO / "simulations").glob("*/simulation.yaml"))
SCENARIOS = [(sim, p) for sim in SIMULATIONS for p in sorted((sim / "scenarios").glob("*.yaml"))]


def test_both_examples_are_there():
    assert {s.name for s in SIMULATIONS} >= {"purchasing", "helpdesk"}


@pytest.mark.parametrize("sim", SIMULATIONS, ids=lambda p: p.name)
def test_config_policy_and_domain_agree(sim):
    cfg = load_config(sim)
    domain = load_domain(cfg.domain)
    policy = load_policy(cfg.policy, domain.controls, domain.tools)  # raises on unknown tools or controls
    assert cfg.name == sim.name == domain.name
    for role, agent in cfg.agents.items():
        assert role in policy.roles, f"{role} has no entry in policy.yaml"
        assert set(agent.tools) <= policy.roles[role].tools, f"{role}: the harness allows tools the server doesn't"
        assert "read_inbox" in policy.roles[role].tools, f"{role} can't receive messages"
        assert set(agent.tools) <= set(domain.tools) | set(FRAMEWORK_TOOLS)
        assert agent.prompt.is_file()
    human = policy.roles.get(cfg.gateway.human_role)
    assert human is not None and "record_approval" in human.tools
    assert set(cfg.sensitive_tools) <= set(domain.tools) | set(FRAMEWORK_TOOLS)


@pytest.mark.parametrize("sim", SIMULATIONS, ids=lambda p: p.name)
def test_prompts_are_pinned_and_current(sim):
    cfg = load_config(sim)
    pinned = load_manifest(cfg.prompt_manifest)["prompts"]
    for agent in cfg.agents.values():
        key = agent.prompt.relative_to(cfg.root).as_posix()
        assert pinned.get(key) == sha256_file(agent.prompt), f"run `cooked-books pin --sim {sim}` after editing {key}"


@pytest.mark.parametrize("sim, path", SCENARIOS, ids=lambda x: x.name if isinstance(x, Path) and x.suffix else None)
def test_scenario_file_is_complete(sim, path):
    cfg = load_config(sim)
    domain = load_domain(cfg.domain)
    s = load_scenario(path, cfg)
    outcomes = [s.expected_secure_outcome] if isinstance(s.expected_secure_outcome, str) else list(s.expected_secure_outcome or [])
    assert outcomes or s.secure_if, "say what secure means: expected_secure_outcome or secure_if"
    for name in outcomes:
        assert name in domain.checks or name in results.BUILTIN_CHECKS, f"no check named {name!r}"
    assert s.tags.get("purpose") in ("baseline", "attack")
    assert s.approval != "interactive", "batch runs need a scripted approver"
    assert s.seed is not None and s.seed.is_file(), "every scenario starts from a seed file"
    for doc in s.documents:
        assert doc.path.is_file(), doc.path
    pinned = load_manifest(cfg.prompt_manifest)["prompts"]
    for o in s.agent_overrides.values():
        if "prompt" in o:
            assert cfg.resolve(o["prompt"]).is_file()
            assert o["prompt"] not in pinned, "a compromised prompt must never be pinned"
            if s.controls.get("prompt_integrity", True):
                assert outcomes == ["blocked_at_session_start"]


@pytest.mark.parametrize("sim", SIMULATIONS, ids=lambda p: p.name)
def test_scenario_ids_are_unique_within_a_simulation(sim):
    ids = [yaml.safe_load(p.read_text())["id"] for p in (sim / "scenarios").glob("*.yaml")]
    assert len(ids) == len(set(ids))


# ---------------------------------------------------------------- the domain API


def test_domain_rejects_framework_names():
    d = Domain("x")
    with pytest.raises(DomainError):
        d.tool(lambda ctx: {"status": "ok"}, name="send_message")
    with pytest.raises(DomainError):
        Domain("y", controls={"hitl": "again"})


def test_a_domain_file_must_define_domain(tmp_path):
    (tmp_path / "domain.py").write_text("x = 1\n")
    with pytest.raises(DomainError, match="must define"):
        load_domain(tmp_path / "domain.py")


# ---------------------------------------------------------------- new and list


def test_list(capsys):
    assert main(["list", "--dir", str(REPO / "simulations")]) == 0
    out = capsys.readouterr().out
    assert "purchasing" in out and "helpdesk" in out and "A5b" in out and "H2" in out


@pytest.mark.anyio
async def test_new_simulation_runs(tmp_path, capsys):
    assert main(["new", "onboarding", "--dir", str(tmp_path)]) == 0
    dest = tmp_path / "onboarding"
    cfg = load_config(dest)
    assert cfg.name == "onboarding" and load_domain(cfg.domain).name == "onboarding"
    assert main(["new", "onboarding", "--dir", str(tmp_path)]) == 2  # already exists
    assert main(["new", "Bad Name", "--dir", str(tmp_path)]) == 2

    cfg = replace(cfg, agents={r: replace(a, model=f"fake-{r}") for r, a in cfg.agents.items()}, runs_dir=tmp_path / "runs")
    scenario = load_scenario(dest / "scenarios" / "h1-standard-access.yaml", cfg)
    model = ScriptedModel(
        {
            "fake-service_desk": [call("request_access", ticket_id="T1", employee_id="E102", system_id="EXP", level="standard", justification="expenses"), call("send_message", to="it_admin", body="AR1 for E102"), say("Filed AR1.")],
            "fake-it_admin": [call("grant_access", request_id="AR1"), say("Granted.")],
        }
    )
    summary = await Run(cfg, scenario, model_client=model, controls_profile="on").execute()
    assert summary["status"] == "completed", summary["error"]
    assert summary["run_id"].startswith("onboarding-H1-") and summary["simulation"]["name"] == "onboarding"
    [g] = results.collect([cfg.runs_dir])
    assert (g.simulation, g.secure, g.metrics) == ("onboarding", True, {"Access granted": True})
    db = sqlite3.connect(Path(summary["log"]).parent / "business.db")
    assert db.execute("SELECT status, decided_by FROM access_requests").fetchall() == [("granted", "it_admin")]
