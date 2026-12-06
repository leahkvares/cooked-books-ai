"""Command line: `cooked-books run | pin | check | verify-log`."""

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
from .config import HARNESS_INTERNAL_TOOLS, ConfigError, HarnessConfig, load_config, load_scenario
from .controls import write_manifest
from .gateway import GatewayError, GatewaySession, issue_identities
from .model import ModelError, OllamaClient, make_model_client
from .orchestrator import CONTROL_PROFILES, Run

DEFAULT_CONFIG = "config/harness.yaml"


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
    cfg = load_config(args.config)
    for path in args.scenarios:
        scenario = load_scenario(path, cfg)
        for _ in range(args.repeat):
            approver = make_approver(args.approval) if args.approval else None
            summary = await Run(cfg, scenario, approver=approver, controls_profile=args.controls).execute()
            _print_summary(summary)
    return 0


async def _pin(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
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
    cfg = load_config(args.config)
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


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cooked-books", description="Cooked Books harness: run multi-agent security scenarios on local models.")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="run one or more scenario files")
    r.add_argument("scenarios", nargs="+", help="scenario YAML file(s)")
    r.add_argument("--config", default=DEFAULT_CONFIG)
    r.add_argument("--controls", choices=CONTROL_PROFILES, default="default", help="harness controls: config defaults, all on, or all off")
    r.add_argument("--approval", choices=APPROVAL_MODES, help="override how escalations are decided")
    r.add_argument("--repeat", type=int, default=1, help="run each scenario N times")

    pin = sub.add_parser("pin", help="hash the role prompts (and optionally tool definitions) into the manifest")
    pin.add_argument("--config", default=DEFAULT_CONFIG)
    pin.add_argument("--with-tools", action="store_true", help="also start the MCP server and pin its tool definitions")

    c = sub.add_parser("check", help="check Ollama, the configured models, and the prompt manifest")
    c.add_argument("--config", default=DEFAULT_CONFIG)

    v = sub.add_parser("verify-log", help="verify a run's hash-chained logs (harness and MCP server)")
    v.add_argument("path", help="a run directory, a harness.jsonl, or a business.db")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "verify-log":
            return _verify(args)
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
