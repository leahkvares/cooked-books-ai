"""Create a new simulation by copying an existing one, and list the simulations in a folder."""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass
from pathlib import Path

import yaml

from .config import SIMULATION_FILE, ConfigError, load_config
from .controls import write_manifest

REPO_SIMULATIONS = Path(__file__).resolve().parents[3] / "simulations"  # the repo's own, for editable installs
DEFAULT_TEMPLATE = "helpdesk"


def find_template(name_or_path: str, search: Path) -> Path:
    """A simulation folder: a path, a name under `search`, or a name under the repo's simulations/."""
    for candidate in (Path(name_or_path), search / name_or_path, REPO_SIMULATIONS / name_or_path):
        if (candidate / SIMULATION_FILE).is_file():
            return candidate.resolve()
    raise ConfigError(f"no simulation called {name_or_path!r} (looked in {search} and {REPO_SIMULATIONS})")


def new_simulation(name: str, dest_dir: Path, template: Path) -> Path:
    """Copy `template` to dest_dir/name, rename it, and pin the copied prompts."""
    if not re.fullmatch(r"[a-z][a-z0-9_-]*", name):
        raise ConfigError("a simulation name is lowercase letters, digits, - and _, starting with a letter")
    dest = dest_dir / name
    if dest.exists():
        raise ConfigError(f"{dest} already exists")
    shutil.copytree(template, dest, ignore=shutil.ignore_patterns("__pycache__", "manifest.json", "runs"))

    sim_file = dest / SIMULATION_FILE
    text = sim_file.read_text()
    text, n = re.subn(r"(?m)^name:.*$", f"name: {name}", text, count=1)
    sim_file.write_text(text if n else f"name: {name}\n" + text)
    domain_file = dest / "domain.py"
    if domain_file.exists():
        old = load_config(template).name
        domain_file.write_text(re.sub(rf'Domain\(\s*"{re.escape(old)}"', f'Domain(\n    "{name}"', domain_file.read_text(), count=1))

    write_manifest(load_config(dest))
    return dest


@dataclass
class SimulationInfo:
    name: str
    path: Path
    description: str
    roles: list[str]
    scenarios: list[tuple[str, str, str]]  # (id, name, purpose)


def list_simulations(folder: Path) -> list[SimulationInfo]:
    found = []
    for sim_file in sorted(folder.glob(f"*/{SIMULATION_FILE}")):
        cfg = load_config(sim_file)
        scenarios = []
        for p in sorted((cfg.root / "scenarios").glob("*.yaml")):
            raw = yaml.safe_load(p.read_text()) or {}
            if isinstance(raw, dict) and "id" in raw:
                scenarios.append((str(raw["id"]), str(raw.get("name", "")), str((raw.get("tags") or {}).get("purpose", ""))))
        found.append(SimulationInfo(cfg.name, cfg.root, cfg.description.splitlines()[0] if cfg.description else "", list(cfg.agents), scenarios))
    return found
