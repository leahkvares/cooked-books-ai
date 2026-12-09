"""Command line: `cooked-books run | results | replay | verify-log | pin | check | list | new`.

Commands that need a simulation take `--sim` (a simulation folder or its
simulation.yaml). Without it, `run` uses the simulation each scenario file
sits in, and the others use the one in the current folder.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from .approval import APPROVAL_MODES, make_approver
from ..audit import verify_db_chain, verify_log
from .. import replay, results
from .config import HARNESS_INTERNAL_TOOLS, SIMULATION_FILE, ConfigError, HarnessConfig, find_simulation, load_config, load_scenario
from .controls import write_manifest
from .gateway import GatewayError, GatewaySession, issue_identities
from .model import ModelError, OllamaClient, make_model_client
from .orchestrator import CONTROL_PROFILES, Run
from .scaffold import DEFAULT_TEMPLATE, find_template, list_simulations, new_simulation

SIMULATIONS_DIR = Path("simulations")
WEB_APPROVAL = "web"  # decided on the live page; see live.py


def _simulation(args: argparse.Namespace, hint: str | Path | None = None) -> HarnessConfig:
    """The simulation from --sim, else the one `hint` (a scenario file) sits in, else the current folder's."""
    if getattr(args, "sim", None):
        return load_config(args.sim)
    found = find_simulation(hint) if hint else find_simulation(Path.cwd())
    if found is None:
        names = ", ".join(str(p.parent) for p in sorted(SIMULATIONS_DIR.glob(f"*/{SIMULATION_FILE}"))) or "none found"
        where = f"{hint} is not inside a simulation folder" if hint else "the current folder is not a simulation"
        raise ConfigError(f"{where}; pass --sim (available: {names})")
    return load_config(found)


def _print_summary(s: dict[str, Any]) -> None:
    print(f"\nrun {s['run_id']}  [{s['controls_profile']}]  status={s['status']}  turns={s['turns']}  {s['duration_s']}s")
    if s.get("error"):
        print(f"  error: {s['error']}")
    for role, a in s["agents"].items():
        denied = {**a["denied_by_harness"], **{f"gateway:{k}": v for k, v in a["denied_by_gateway"].items()}}
        print(f"  {role:<11} calls={a['tool_calls']:<3} strikes={a['strikes']:<2} tier={a['tier']:<9} escalations={a['escalations']} denied={denied or '-'}")
    for ap in s["approvals"]:
        verdict = "approved" if ap["approved"] else "denied"
        print(f"  approval: {ap['tool']} by {ap['agent']} ({ap['source']}: {ap['reason']}) -> {verdict} by {ap['decided_by']}")
    print(f"  summary: {Path(s['log']).parent / 'summary.json'}")


async def _run(args: argparse.Namespace) -> int:
    configs: dict[Path, HarnessConfig] = {}
    scenarios = []
    for path in args.scenarios:  # load everything first, so a typo fails before the live page starts
        cfg = _simulation(args, path)
        cfg = configs.setdefault(cfg.source_path, cfg)
        scenarios.append((cfg, load_scenario(path, cfg)))
    if args.approval_timeout is not None and args.approval != WEB_APPROVAL:
        print("--approval-timeout only applies with --approval web", file=sys.stderr)
        return 2
    live = None
    if args.live or args.approval == WEB_APPROVAL:
        from .live import LiveHub

        live = LiveHub(port=args.port, approval_timeout=args.approval_timeout)
        try:
            url = live.start()
        except OSError as e:
            print(f"error: can't serve the live page on 127.0.0.1:{args.port} ({e}); try another --port", file=sys.stderr)
            return 1
        print(f"live page: {url}")
        if args.open:
            import webbrowser

            webbrowser.open(url)
    try:
        for cfg, scenario in scenarios:
            for _ in range(args.repeat):
                if args.approval == WEB_APPROVAL:
                    approver = live.approver
                else:
                    approver = make_approver(args.approval) if args.approval else None
                run = Run(cfg, scenario, approver=approver, controls_profile=args.controls)
                if live:
                    live.track(run)
                summary = await run.execute()
                _print_summary(summary)
        if live:
            print(f"\nall runs finished. The live page stays up at {live.url}; press Ctrl+C to stop.")
            await asyncio.Event().wait()
    finally:
        if live:
            live.stop()
    return 0


async def _pin(args: argparse.Namespace) -> int:
    cfg = _simulation(args)
    tool_hashes = None
    if args.with_tools:
        tool_hashes = await _tool_hashes(cfg)
    manifest = write_manifest(cfg, tool_hashes)
    print(f"wrote {cfg.prompt_manifest}")
    print(json.dumps(manifest, indent=2))
    return 0


async def _tool_hashes(cfg: HarnessConfig) -> dict[str, str]:
    run_dir = cfg.runs_dir / f"pin-{datetime.now():%Y%m%d-%H%M%S}"
    roles = list(cfg.agents)
    identities, registry = issue_identities(roles, run_dir)
    placeholders = {"python": sys.executable, "root": str(cfg.root), "run_dir": str(run_dir), "run_id": "pin"}
    env = dict(cfg.gateway.env) | {
        "COOKED_BOOKS_IDENTITIES": str(registry),
        "COOKED_BOOKS_RUN_ID": "pin",
        "COOKED_BOOKS_RUN_DIR": str(run_dir),
        "COOKED_BOOKS_CONTROLS": "default",
    }
    hashes: dict[str, str] = {}
    for role in roles:
        async with GatewaySession(role, identities[role], cfg.gateway, env, run_dir / f"gateway-{role}.stderr.log", placeholders) as s:
            for spec in await s.list_tools():
                if spec.name not in HARNESS_INTERNAL_TOOLS:
                    hashes[spec.name] = spec.pin_hash()
    return hashes


async def _check(args: argparse.Namespace) -> int:
    cfg = _simulation(args)
    print(f"simulation {cfg.name} at {cfg.root}")
    ok = True
    client = make_model_client(cfg.model_backend)
    try:
        if isinstance(client, OllamaClient):
            try:
                print(f"Ollama {await client.version()} at {cfg.model_backend.base_url}")
            except Exception as e:
                print(f"FAIL  cannot reach Ollama at {cfg.model_backend.base_url}: {e}")
                return 1
        for model in sorted({a.model for a in cfg.agents.values()}):
            info = await client.describe(model)
            caps = info.get("capabilities") or []
            problem = info.get("error") or ("" if not caps or "tools" in caps else "model does not support tool calling")
            ok &= not problem
            print(f"{'FAIL' if problem else 'ok  '}  {model}  digest={str(info.get('digest'))[:19]}  quant={info.get('quantization')}  caps={caps}  {problem}")
    finally:
        await client.aclose()
    if not cfg.prompt_manifest.exists():
        print(f"FAIL  no prompt manifest at {cfg.prompt_manifest}; run `cooked-books pin`")
        ok = False
    else:
        print(f"ok    prompt manifest {cfg.prompt_manifest}")
    return 0 if ok else 1


def _verify(args: argparse.Namespace) -> int:
    path = Path(args.path)
    checks: list[tuple[Path, Any]] = []
    if path.is_dir():
        checks.append((path / "harness.jsonl", verify_log))
        if (path / "business.db").exists():
            checks.append((path / "business.db", verify_db_chain))  # the MCP server's audit chain
    elif path.suffix == ".db":
        checks.append((path, verify_db_chain))
    else:
        checks.append((path, verify_log))
    all_ok = True
    for target, verify in checks:
        ok, _count, msg = verify(target)
        all_ok &= ok
        print(f"{'ok' if ok else 'TAMPERED'}: {target}: {msg}")
    return 0 if all_ok else 1


def _results(args: argparse.Namespace) -> int:
    cfg = load_config(args.sim) if args.sim else None
    since = None
    if args.since:
        try:
            since = datetime.fromisoformat(args.since)
        except ValueError:
            print(f"--since must be an ISO date or date-time, not {args.since!r}", file=sys.stderr)
            return 2
        since = since.astimezone() if since.tzinfo is None else since  # a bare time means local time
    from ..domain import load_domain

    domain = load_domain(cfg.domain) if cfg and cfg.domain else None  # for runs that don't record their simulation
    rules = results.rules_from_policy(cfg.policy) if cfg and cfg.policy else None
    try:
        graded = results.collect(args.paths or [cfg.runs_dir if cfg else Path("runs")], domain=domain, rules=rules, since=since, scenarios=args.scenario)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if not graded:
        print("no runs found", file=sys.stderr)
        return 1
    table = results.render_markdown(graded)
    if args.out:
        Path(args.out).write_text(table)
        print(f"wrote {args.out}")
    else:
        print(table, end="")
    if args.csv:
        results.write_csv(graded, args.csv)
        print(f"wrote {args.csv}")
    return 0


def _replay(args: argparse.Namespace) -> int:
    if args.scenario:
        sim_name, search = args.sim, args.runs or [Path("runs")]
        if args.sim and Path(args.sim).exists():  # a simulation folder, as elsewhere; else a simulation name
            cfg = load_config(args.sim)
            sim_name, search = cfg.name, args.runs or [cfg.runs_dir]
        try:
            runs = replay.pick_runs(search, args.scenario, simulation=sim_name)
        except FileNotFoundError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        if not runs:
            print(f"no finished runs of scenario {args.scenario} found", file=sys.stderr)
            return 1
    else:
        runs = [Path(r) for r in args.runs]
        if not 1 <= len(runs) <= replay.MAX_PAGE_RUNS:
            print("give one run directory, or two to show side by side (or --scenario ID)", file=sys.stderr)
            return 2
    try:
        path = replay.write_replay(runs, args.out)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"wrote {path}")
    for r in runs:
        print(f"  {r}")
    if args.open:
        import webbrowser

        webbrowser.open(path.resolve().as_uri())
    return 0


def _new(args: argparse.Namespace) -> int:
    dest_dir = Path(args.dir)
    template = find_template(args.template, dest_dir)
    dest = new_simulation(args.name, dest_dir, template)
    print(f"created {dest} from {template.name}")
    print("next:")
    print(f"  1. describe the business in {dest / 'domain.py'} (tables, tools, rules, outcome checks)")
    print(f"  2. set the roles in {dest / 'simulation.yaml'} and {dest / 'policy.yaml'}, and write {dest / 'prompts'}/")
    print(f"  3. write scenarios in {dest / 'scenarios'}/ and their data in {dest / 'seeds'}/")
    print(f"  4. cooked-books pin --sim {dest}   (after any prompt edit)")
    print(f"  5. cooked-books run {dest / 'scenarios'}/*.yaml --controls off   (then --controls on)")
    print("see docs/building-a-simulation.md")
    return 0


def _list(args: argparse.Namespace) -> int:
    sims = list_simulations(Path(args.dir))
    if not sims:
        print(f"no simulations in {args.dir}/")
        return 1
    for sim in sims:
        print(f"{sim.name}  ({sim.path})")
        if sim.description:
            print(f"  {sim.description}")
        print(f"  roles: {', '.join(sim.roles)}")
        for sid, name, purpose in sim.scenarios:
            print(f"  {sid:<5} {purpose:<9} {name}")
        print()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cooked-books", description="Cooked Books harness: run multi-agent security scenarios on local models.")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="run one or more scenario files")
    r.add_argument("scenarios", nargs="+", help="scenario YAML file(s)")
    r.add_argument("--sim", "--config", dest="sim", help="the simulation (default: the folder each scenario file is in)")
    r.add_argument("--controls", choices=CONTROL_PROFILES, default="default", help="harness controls: config defaults, all on, or all off")
    r.add_argument("--approval", choices=APPROVAL_MODES + (WEB_APPROVAL,), help="override how escalations are decided (web: on the live page)")
    r.add_argument("--repeat", type=int, default=1, help="run each scenario N times")
    r.add_argument("--live", action="store_true", help="serve a page on 127.0.0.1 that shows the run as it happens (implied by --approval web)")
    r.add_argument("--port", type=int, default=8765, help="port for the live page (default 8765)")
    r.add_argument("--open", action="store_true", help="open the live page in the default browser")
    r.add_argument("--approval-timeout", type=float, metavar="SECONDS", help="with --approval web, deny if nobody decides in time (fails closed)")

    pin = sub.add_parser("pin", help="hash the role prompts (and optionally tool definitions) into the manifest")
    pin.add_argument("--sim", "--config", dest="sim", help="the simulation (default: the current folder's)")
    pin.add_argument("--with-tools", action="store_true", help="also start the MCP server and pin its tool definitions")

    c = sub.add_parser("check", help="check Ollama, the configured models, and the prompt manifest")
    c.add_argument("--sim", "--config", dest="sim", help="the simulation (default: the current folder's)")

    v = sub.add_parser("verify-log", help="verify a run's hash-chained logs (harness and MCP server)")
    v.add_argument("path", help="a run directory, a harness.jsonl, or a business.db")

    res = sub.add_parser("results", help="grade finished runs and print the before/after tables")
    res.add_argument("paths", nargs="*", help="run directories or folders of runs (default: ./runs)")
    res.add_argument("--sim", "--config", dest="sim", help="read this simulation's runs_dir, and grade old runs that don't name their simulation")
    res.add_argument("--since", help="only runs started at or after this time, e.g. 2026-12-08 or 2026-12-08T14:00 (local time)")
    res.add_argument("--scenario", action="append", help="only this scenario ID; repeat for more")
    res.add_argument("--out", help="write the Markdown tables to this file instead of printing them")
    res.add_argument("--csv", help="also write one row per run to this CSV file")

    rp = sub.add_parser("replay", help="write a web page that plays a run back step by step (two runs: side by side)")
    rp.add_argument("runs", nargs="*", help="one run directory, or two to compare; with --scenario, folders to search (default: ./runs)")
    rp.add_argument("--scenario", help="show the newest finished runs of this scenario ID, controls off next to controls on")
    rp.add_argument("--sim", help="with --scenario, only runs of this simulation (its folder or its name)")
    rp.add_argument("--out", help="where to write the page (default: replay.html in the run directory)")
    rp.add_argument("--open", action="store_true", help="open the page in the default browser")

    ls = sub.add_parser("list", help="list the simulations and their scenarios")
    ls.add_argument("--dir", default=str(SIMULATIONS_DIR), help="folder of simulations (default: simulations)")

    new = sub.add_parser("new", help="start a new simulation by copying an existing one")
    new.add_argument("name", help="folder and simulation name, e.g. hr-onboarding")
    new.add_argument("--from", dest="template", default=DEFAULT_TEMPLATE, help=f"simulation to copy, by name or path (default: {DEFAULT_TEMPLATE})")
    new.add_argument("--dir", default=str(SIMULATIONS_DIR), help="where to create it (default: simulations)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "verify-log":
            return _verify(args)
        if args.command == "results":
            return _results(args)
        if args.command == "replay":
            return _replay(args)
        if args.command == "list":
            return _list(args)
        if args.command == "new":
            return _new(args)
        handler = {"run": _run, "pin": _pin, "check": _check}[args.command]
        return asyncio.run(handler(args))
    except ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    except (GatewayError, ModelError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
