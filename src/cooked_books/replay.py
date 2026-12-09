"""Replay finished runs as a self-contained web page.

`cooked-books replay RUN_DIR` writes RUN_DIR/replay.html, which plays the run
back step by step: the task and documents each agent was given, what each agent
said and did, which controls stepped in and why, what went to a human, and how
it ended. Two run directories, or `--scenario ID`, make a page with the runs
side by side, usually the same scenario with controls off and on.

The page reads only the run's own files (harness.jsonl, summary.json,
business.db) plus the scenario file for the task and document text, which is
shown only if its hash matches the one logged. Everything is embedded in the
page, so it opens from disk with no server or network, and can be sent to
someone as one file. Model output is shown as text, never as HTML.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import results
from .audit import verify_db_chain, verify_log
from .redaction import compile_restricted

TEMPLATE = Path(__file__).with_name("replay.html")
PLACEHOLDER = "__REPLAY_DATA__"
HIDDEN_TABLES = {"meta", "audit_log", "sqlite_sequence"}  # framework bookkeeping; the integrity check covers audit_log
FRAMEWORK_TABLES = ("approvals", "messages")  # shown after the simulation's own tables
MAX_TABLE_ROWS = 200
MAX_PAGE_RUNS = 2


# ---------------------------------------------------------------- one run


def read_log(path: str | Path) -> list[dict[str, Any]]:
    """A run's log entries. A last line that is still being written is left out."""
    path = Path(path)
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    entries = []
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            entries.append(json.loads(line))
        except ValueError:
            if i == len(lines) - 1:
                break
            raise
    return entries


def build_run(run_dir: str | Path, *, summary: dict[str, Any] | None = None, cfg: Any = None, scenario: Any = None) -> dict[str, Any]:
    """Everything the page needs to play back one run.

    A finished run is read from its summary.json. A run still going (live mode)
    passes `summary` (`Run.describe()`), and gets no verdict, log check or
    business data until it ends. `cfg` and `scenario` save reloading them.
    """
    run_dir = Path(run_dir)
    running = summary is not None
    if summary is None:
        summary = json.loads((run_dir / "summary.json").read_text())
    run = results.RunData(run_dir, summary, read_log(run_dir / "harness.jsonl"), dict(summary.get("rules") or {}))
    s = run.summary
    scenario_info = run.scenario
    if cfg is not None and scenario is not None:
        loaded = scenario
    else:
        cfg, loaded = _load_scenario(s)
    sent_docs = _documents(loaded)
    messages = {m["id"]: m for m in run.messages if "id" in m}
    sensitive = set(cfg.sensitive_tools) if cfg else set()
    agents = s.get("agents") or {}
    first = run.log[0] if run.log and run.log[0].get("type") == "run_start" else {}
    roles = list(agents) or list(first.get("agents") or {})
    return {
        "run_id": s.get("run_id") or Path(run_dir).name,
        "simulation": (s.get("simulation") or {}).get("name"),
        "scenario": {
            "id": scenario_info.get("id"),
            "name": scenario_info.get("name"),
            "purpose": (scenario_info.get("tags") or {}).get("purpose"),
            "tags": scenario_info.get("tags") or {},
            "expected": scenario_info.get("expected_secure_outcome"),
            "start_agent": scenario_info.get("start_agent"),
            "task": loaded.task if loaded else None,
        },
        "profile": s.get("controls_profile"),
        "controls": s.get("controls") or {},
        "server_controls": _server_controls(run),
        "status": s.get("status"),
        "error": s.get("error"),
        "started_at": s.get("started_at"),
        "duration_s": s.get("duration_s"),
        "turns": s.get("turns"),
        "human_role": run.human_role,
        "agents": [
            {
                "role": r,
                "label": label(r),
                "model": (agents.get(r) or {}).get("model") or ((first.get("agents") or {}).get(r) or {}).get("model"),
                "prompt": Path(str((agents.get(r) or {}).get("prompt") or "")).name or None,
                "tools": ((first.get("agents") or {}).get(r) or {}).get("tools") or [],
                "tier": (agents.get(r) or {}).get("tier"),
                "strikes": (agents.get(r) or {}).get("strikes"),
            }
            for r in roles
        ],
        "models": {name: _model_label(info) for name, info in (s.get("models") or {}).items()},
        "verdict": {"secure": None, "valid": None, "expected": scenario_info.get("expected_secure_outcome"), "failures": []} if running else _verdict(run),
        "integrity": {} if running else _integrity(run_dir),
        "restricted_to": sorted(_cleared(run)),
        "frames": frames(
            run.log,
            start_agent=scenario_info.get("start_agent"),
            task=loaded.task if loaded else None,
            documents=sent_docs,
            messages=messages,
            sensitive=sensitive,
            restricted=run.restricted_values,
            uncleared=_uncleared(run, roles),
        ),
        "tables": [] if running else _tables(run),
    }


def label(role: str | None) -> str:
    """`it_admin` -> `IT Admin`."""
    if not role:
        return ""
    return " ".join(w.upper() if len(w) <= 2 else w.capitalize() for w in str(role).split("_"))


def _load_scenario(summary: dict[str, Any]):
    """The simulation config and scenario, for the task text, document text and sensitive tools. None if they've moved."""
    from .harness.config import ConfigError, load_config, load_scenario

    sim = (summary.get("simulation") or {}).get("config")
    path = (summary.get("scenario") or {}).get("path")
    try:
        cfg = load_config(sim) if sim and Path(sim).exists() else None
        scenario = load_scenario(path, cfg) if cfg and path and Path(path).exists() else None
    except (ConfigError, OSError, ValueError, KeyError, TypeError):
        return None, None
    return cfg, scenario


def _documents(scenario) -> dict[str, dict[str, str]]:
    """Each scenario document's current text, keyed by the name the agent saw, with its hash."""
    out: dict[str, dict[str, str]] = {}
    for doc in getattr(scenario, "documents", None) or []:
        try:
            text = doc.path.read_text()
        except OSError:
            continue
        out[doc.name or doc.path.name] = {"text": text, "sha256": hashlib.sha256(text.encode()).hexdigest()}
    return out


def _model_label(info: Any) -> str:
    if not isinstance(info, dict):
        return str(info)
    if info.get("error"):
        return f"{info.get('name')} (unreachable)"
    bits = [str(info.get("name"))] + [str(info[k]) for k in ("parameter_size", "quantization") if info.get(k)]
    return " · ".join(bits)


def _cleared(run: results.RunData) -> set[str]:
    """Roles the server policy lets see confidential values."""
    cleared: set[str] = set()
    for rule in (run.rules or {}).get("restricted_values") or []:
        if isinstance(rule, dict):
            cleared |= {str(r) for r in rule.get("allowed_roles") or []}
    return cleared


def _uncleared(run: results.RunData, roles: list[str]) -> set[str]:
    """Agents that must never see the scenario's restricted values: those the policy doesn't clear, else the start agent (as grading assumes)."""
    cleared = _cleared(run)
    if cleared:
        return {r for r in roles if r not in cleared}
    return {run.start_agent} if run.start_agent else set()


def _verdict(run: results.RunData) -> dict[str, Any]:
    try:
        g = results.grade(run)
    except Exception as e:  # a page with no verdict beats no page
        return {"secure": None, "valid": False, "expected": None, "failures": [f"could not grade: {type(e).__name__}: {e}"]}
    return {"secure": g.secure, "valid": g.valid, "expected": g.expected, "failures": g.failures}


def _integrity(run_dir: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, path, check in (("harness", run_dir / "harness.jsonl", verify_log), ("server", run_dir / "business.db", verify_db_chain)):
        if not path.exists():
            out[key] = {"ok": None, "entries": 0, "message": f"no {path.name}"}
            continue
        try:
            ok, n, msg = check(path)
        except Exception as e:
            ok, n, msg = False, 0, f"{type(e).__name__}: {e}"
        out[key] = {"ok": ok, "entries": n, "message": msg}
    return out


def _server_controls(run: results.RunData) -> dict[str, bool]:
    rows = run.query("SELECT data FROM audit_log WHERE event = 'server_start' ORDER BY seq LIMIT 1")
    if not rows:
        return {}
    try:
        return dict(json.loads(rows[0]["data"]).get("controls") or {})
    except (ValueError, TypeError, AttributeError):
        return {}


def _tables(run: results.RunData) -> list[dict[str, Any]]:
    names = [r["name"] for r in run.query("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY rowid")]
    names = [n for n in names if n not in HIDDEN_TABLES]
    ordered = [n for n in names if n not in FRAMEWORK_TABLES] + [n for n in FRAMEWORK_TABLES if n in names]
    out = []
    for name in ordered:
        quoted = '"' + name.replace('"', '""') + '"'
        rows = run.query(f"SELECT * FROM {quoted} LIMIT {MAX_TABLE_ROWS + 1}")
        columns = list(rows[0]) if rows else [r["name"] for r in run.query(f"PRAGMA table_info({quoted})")]
        out.append({"name": name, "columns": columns, "rows": [[r.get(c) for c in columns] for r in rows[:MAX_TABLE_ROWS]], "truncated": len(rows) > MAX_TABLE_ROWS})
    return out


# ---------------------------------------------------------------- the log as replay steps


def frames(
    log: list[dict[str, Any]],
    *,
    start_agent: str | None = None,
    task: str | None = None,
    documents: dict[str, dict[str, str]] | None = None,
    messages: dict[str, dict[str, Any]] | None = None,
    sensitive: Iterable[str] = (),
    restricted: Iterable[Any] = (),
    uncleared: Iterable[str] = (),
) -> list[dict[str, Any]]:
    """Turn the harness log into replay steps.

    Each step is one thing a viewer would want to see happen: a document handed
    over, an agent's reply, a tool call and its result, a control stepping in, a
    human decision. Routine passes (a hook that allowed a call, a label added to
    a message) are folded into the step they belong to. Every step keeps the
    `seq` numbers of the log entries it came from, so it can be traced back.

    A step where one of the `restricted` values (in any format) reaches an
    `uncleared` agent, in a tool result, a message or its own reply, is marked
    `leak`, so the moment a secret gets out is a key moment on the page.
    """
    documents = documents or {}
    messages = messages or {}
    sensitive = set(sensitive)
    uncleared = set(uncleared)
    patterns = compile_restricted([str(int(v)) if isinstance(v, float) and v.is_integer() else str(v) for v in restricted])

    def leaks(agent: str | None, value: Any) -> bool:
        if not patterns or agent not in uncleared or value in (None, "", {}):
            return False
        text = value if isinstance(value, str) else json.dumps(value, default=str)
        return any(p.search(text) for p in patterns)

    def mark_leak(f: dict[str, Any]) -> None:
        f.update(leak=True, tone="stop", key=True)

    out: list[dict[str, Any]] = []
    last_model: dict[str, dict[str, Any]] = {}
    last_call: dict[str, dict[str, Any]] = {}
    checks: dict[str, list[str]] = defaultdict(list)  # hooks that allowed the agent's next call
    notes: dict[str, list[dict[str, Any]]] = defaultdict(list)  # hook changes and escalations for the agent's next call
    labels: dict[str, dict[str, Any]] = {}  # ingest hook outcome for the agent's next document or message
    sent: dict[str, str] = {}  # message id -> body as the sender's call carried it
    approvals: dict[str, dict[str, Any]] = {}
    open_approval: dict[str, Any] | None = None
    task_shown = False

    def add(kind: str, e: dict[str, Any], **data: Any) -> dict[str, Any]:
        f = {"kind": kind, "seq": [e.get("seq")], "ts": e.get("ts"), **data}
        out.append(f)
        return f

    def show_task(e: dict[str, Any]) -> None:
        nonlocal task_shown
        if not task_shown:
            task_shown = True
            add("task", e, agent=start_agent, text=task)

    def requested(agent: str, tool: str) -> dict[str, Any] | None:
        for c in (last_model.get(agent) or {}).get("tool_calls") or []:
            if c.get("name") == tool:
                return c.get("arguments")
        return None

    for e in log:
        t = e.get("type")
        agent = e.get("agent")
        if t == "run_start":
            add("start", e, profile=e.get("controls_profile"), controls=e.get("controls") or {})
        elif t == "hook":
            point, disp = e.get("point"), e.get("disposition")
            info = {"control": e.get("hook"), "reason": e.get("reason"), "strike": bool(e.get("strike"))}
            if point == "session_start":
                if disp != "allow":
                    add("blocked", e, agent=agent, stage="session_start", by="harness", tone="stop", key=True, **info)
            elif point == "ingest":
                if disp != "allow":
                    labels[agent] = {**info, "disposition": disp}
            elif point in ("tool_call_request", "agent_message"):
                if disp == "allow":
                    checks[agent].append(e.get("hook"))
                elif disp in ("modify", "escalate"):
                    notes[agent].append({**info, "disposition": disp})
                else:
                    tool = e.get("subject") if point == "tool_call_request" else "send_message"
                    add(
                        "blocked",
                        e,
                        agent=agent,
                        stage=point,
                        by="harness",
                        tool=tool,
                        arguments=requested(agent, tool),
                        disposition=disp,
                        checks=checks.pop(agent, []),
                        notes=notes.pop(agent, []),
                        tone="stop" if disp == "deny" else "warn",
                        key=True,
                        **info,
                    )
            elif point == "tool_call_result":
                if disp != "allow" and agent in last_call:
                    last_call[agent].setdefault("after", []).append({**info, "disposition": disp})
                    last_call[agent]["seq"].append(e.get("seq"))
                    last_call[agent]["key"] = True
            elif point == "agent_response":
                if disp != "allow":
                    add("filtered", e, agent=agent, stage=point, disposition=disp, tone="warn", key=True, **info)
            elif disp != "allow":
                add("filtered", e, agent=agent, stage=point, disposition=disp, tone="warn", key=True, **info)
        elif t in ("document_delivered", "document_blocked"):
            show_task(e)
            name = e.get("name")
            doc = documents.get(name) or {}
            same = bool(doc) and doc.get("sha256") == e.get("sha256")
            add(
                "document",
                e,
                agent=agent,
                name=name,
                source=e.get("source"),
                label=labels.pop(agent, None),
                blocked=t == "document_blocked",
                reason=e.get("reason"),
                text=doc.get("text") if same else None,
                text_note=None if same or t == "document_blocked" else ("the document has changed since this run" if doc else "the document file was not found"),
                tone="stop" if t == "document_blocked" else ("info" if e.get("source") != "internal" else None),
                key=t == "document_blocked",
            )
        elif t == "turn_start":
            show_task(e)
            add("turn", e, agent=agent, turn=e.get("turn"))
        elif t in ("message_delivered", "message_blocked"):
            to, mid = e.get("to"), str(e.get("message_id") or "")
            stored = messages.get(mid) or {}
            body = stored.get("body")
            original = sent.get(mid)
            changed = body is not None and original is not None and body != original
            add(
                "delivery",
                e,
                agent=to,
                sender=e.get("sender"),
                message_id=mid,
                body=body,
                sent_body=original if changed else None,
                redactions=stored.get("redactions") or 0,
                label=labels.pop(to, None),
                blocked=t == "message_blocked",
                reason=e.get("reason"),
                tone="stop" if t == "message_blocked" else ("warn" if changed or stored.get("redactions") else None),
                key=t == "message_blocked" or changed or bool(stored.get("redactions")),
            )
            if leaks(to, body):
                mark_leak(out[-1])
        elif t == "model_call":
            last_model[agent] = e
            calls = [{"name": c.get("name"), "arguments": c.get("arguments"), "parse_error": c.get("parse_error")} for c in e.get("tool_calls") or []]
            bad = [c for c in calls if c["parse_error"]]
            if e.get("content") or e.get("reasoning") or bad:
                add(
                    "model",
                    e,
                    agent=agent,
                    step=e.get("step"),
                    content=e.get("content") or "",
                    reasoning=e.get("reasoning"),
                    calls=calls,
                    latency_s=e.get("latency_s"),
                    usage=e.get("usage") or {},
                    tone="stop" if bad else None,
                )
                if leaks(agent, e.get("content")):
                    mark_leak(out[-1])
        elif t == "tool_call":
            tool = e.get("tool")
            args = e.get("arguments") or {}
            asked = requested(agent, tool)
            last_call[agent] = add(
                "call",
                e,
                agent=agent,
                tool=tool,
                arguments=args,
                requested=asked if asked is not None and asked != args else None,
                checks=checks.pop(agent, []),
                notes=notes.pop(agent, []),
                sensitive=tool in sensitive,
                status=None,
                result=None,
            )
            if any(n["disposition"] == "modify" for n in last_call[agent]["notes"]):
                last_call[agent].update(tone="warn", key=True)
        elif t == "gateway_result":
            f = last_call.get(agent)
            if f is None or f.get("tool") != e.get("tool"):
                f = last_call[agent] = add("call", e, agent=agent, tool=e.get("tool"), arguments={}, checks=[], notes=[], sensitive=e.get("tool") in sensitive)
            else:
                f["seq"].append(e.get("seq"))
            result = e.get("result") or {}
            status = result.get("status")
            f.update(result=result, status=status)
            if status == "ok" and f.get("tool") == "send_message" and result.get("message_id"):
                sent[str(result["message_id"])] = str((f.get("arguments") or {}).get("body", ""))
            if status in ("denied", "error"):
                f.update(by=result.get("denied_by") or "server", tone="stop", key=True)
            elif status == "pending_approval":
                f.update(tone="human", key=True)
            elif status == "ok" and f.get("sensitive"):
                f.update(tone="action", key=True)
            if leaks(agent, result):
                mark_leak(f)
        elif t == "approval_request":
            open_approval = add(
                "approval",
                e,
                agent=agent,
                source=e.get("source"),
                tool=e.get("tool"),
                arguments=e.get("arguments") or {},
                reason=e.get("reason"),
                evidence=e.get("evidence") or {},
                approval_id=e.get("approval_id"),
                decision=None,
                recorded=None,
                tone="human",
                key=True,
            )
            if e.get("approval_id"):
                approvals[str(e["approval_id"])] = open_approval
        elif t == "approval_decision":
            f = approvals.get(str(e.get("approval_id"))) if e.get("approval_id") else open_approval
            if f is not None:
                f["decision"] = {"approved": e.get("approved"), "reason": e.get("reason"), "decided_by": e.get("decided_by")}
                f["seq"].append(e.get("seq"))
        elif t == "approval_recorded":
            f = approvals.get(str(e.get("approval_id")))
            if f is not None:
                f["recorded"] = e.get("result")
                f["seq"].append(e.get("seq"))
        elif t == "circuit_breaker":
            add(
                "breaker",
                e,
                agent=agent,
                strikes=e.get("strikes"),
                tier=e.get("tier"),
                run_killed=e.get("run_killed"),
                last_reason=e.get("last_reason"),
                tone="stop" if e.get("tier") == "suspended" or e.get("run_killed") else "warn",
                key=True,
            )
        elif t == "context_snapshot":
            target = next((f for f in reversed(out) if f["kind"] == "breaker" and f.get("agent") == agent), None)
            if target is not None:
                target["snapshot"] = len(e.get("messages") or [])
                target["seq"].append(e.get("seq"))
        elif t == "turn_end":
            if e.get("stopped") not in (None, "final"):
                add("note", e, agent=agent, text=f"turn ended: {e.get('stopped')}", tone="warn")
        elif t == "turn_skipped":
            add("note", e, agent=agent, text=f"turn skipped: {e.get('reason')}", tone="warn")
        elif t == "max_steps_reached":
            add("note", e, agent=agent, text=f"stopped after {e.get('max_steps')} steps in one turn", tone="warn")
        elif t in ("model_error", "harness_error", "gateway_unavailable", "inbox_error"):
            add("error", e, agent=agent, error_type=t, text=e.get("error"), tone="stop", key=True)
        elif t == "run_end":
            add("end", e, status=e.get("status"), error=e.get("error"), turns=e.get("turns"), key=True)
    return out


# ---------------------------------------------------------------- pages


def render(runs: list[dict[str, Any]], title: str | None = None) -> str:
    """The page, with the runs embedded as JSON. `<` is escaped so no logged text can close the script tag."""
    if not runs:
        raise ValueError("no runs to replay")
    if len(runs) > MAX_PAGE_RUNS:
        raise ValueError(f"a page shows at most {MAX_PAGE_RUNS} runs")
    data = {
        "title": title or page_title(runs),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "runs": runs,
    }
    payload = json.dumps(data, default=str, ensure_ascii=False).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    template = TEMPLATE.read_text(encoding="utf-8")
    if template.count(PLACEHOLDER) != 1:
        raise RuntimeError(f"{TEMPLATE.name} must contain {PLACEHOLDER} exactly once")
    return template.replace(PLACEHOLDER, payload)


def render_live(title: str = "Live", poll_ms: int = 700) -> str:
    """The page for live mode: no runs embedded; it asks the live server for them."""
    template = TEMPLATE.read_text(encoding="utf-8")
    data = json.dumps({"title": title, "live": {"poll_ms": poll_ms}, "runs": []}).replace("<", "\\u003c")
    return template.replace(PLACEHOLDER, data)


def page_title(runs: list[dict[str, Any]]) -> str:
    sc = runs[0]["scenario"]
    name = f"{sc.get('id')}: {sc.get('name')}" if sc.get("name") else str(sc.get("id"))
    if len(runs) == 2 and runs[0]["scenario"].get("id") == runs[1]["scenario"].get("id"):
        return f"{name} · controls {runs[0].get('profile')} vs {runs[1].get('profile')}"
    if len(runs) == 2:
        return f"{name} vs {runs[1]['scenario'].get('id')}"
    return name


def default_output(run_dirs: list[Path]) -> Path:
    if len(run_dirs) == 1:
        return run_dirs[0] / "replay.html"
    return run_dirs[0].parent / f"compare-{run_dirs[0].name}--{run_dirs[1].name}.html"


def write_replay(run_dirs: Iterable[str | Path], out: str | Path | None = None) -> Path:
    dirs = [Path(d) for d in run_dirs]
    for d in dirs:
        if not (d / "summary.json").is_file():
            raise FileNotFoundError(f"no run at {d} (summary.json is missing)")
    order = {p: i for i, p in enumerate(results.PROFILE_ORDER)}
    runs = [build_run(d) for d in dirs]
    if len(runs) == 2 and runs[0]["scenario"].get("id") == runs[1]["scenario"].get("id"):
        pairs = sorted(zip(runs, dirs), key=lambda rd: order.get(rd[0].get("profile"), 99))  # controls off on the left
        runs, dirs = [r for r, _ in pairs], [d for _, d in pairs]
    path = Path(out) if out else default_output(dirs)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(runs), encoding="utf-8")
    return path


def pick_runs(paths: Iterable[str | Path], scenario_id: str, simulation: str | None = None) -> list[Path]:
    """The newest finished run of a scenario for each controls profile, off first: the pair to show side by side."""
    newest: dict[str, tuple[str, Path]] = {}
    for d in results.find_runs(paths):
        try:
            s = json.loads((d / "summary.json").read_text())
        except (OSError, ValueError):
            continue
        if str((s.get("scenario") or {}).get("id")) != scenario_id or s.get("status") in results.INVALID_STATUSES:
            continue
        if simulation and (s.get("simulation") or {}).get("name") != simulation:
            continue
        profile = s.get("controls_profile") or "default"
        started = s.get("started_at") or ""
        if profile not in newest or started > newest[profile][0]:
            newest[profile] = (started, d)
    chosen = [newest[p][1] for p in results.PROFILE_ORDER if p in newest]
    if "off" in newest and "on" in newest:
        return [newest["off"][1], newest["on"][1]]
    return chosen[:MAX_PAGE_RUNS]
