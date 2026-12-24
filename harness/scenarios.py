"""Scenario YAML loader."""
from __future__ import annotations

from pathlib import Path
from typing import Dict, List

from .models import Scenario

try:
    import yaml
    _YAML = True
except Exception:  # pragma: no cover
    _YAML = False


def _load_file(path: Path) -> List[dict]:
    text = path.read_text(encoding="utf-8")
    if _YAML:
        data = yaml.safe_load(text)
    else:  # extremely small JSON fallback so the tool runs without PyYAML
        import json
        data = json.loads(text)
    if data is None:
        return []
    if isinstance(data, dict):
        # either a single scenario, or {scenarios: [...]}
        if "scenarios" in data:
            return list(data["scenarios"])
        return [data]
    return list(data)


def _fill(value, hosts: Dict[str, str]):
    """Put the lab's addresses where a scenario names a machine, like "{windows_server}"."""
    if isinstance(value, dict):
        return {k: _fill(v, hosts) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, hosts) for v in value]
    if isinstance(value, str):
        for name, address in hosts.items():
            value = value.replace("{%s}" % name, address)
    return value


def load_scenarios(scenarios_dir: str | Path, hosts: Dict[str, str]) -> Dict[str, Scenario]:
    d = Path(scenarios_dir)
    out: Dict[str, Scenario] = {}
    if not d.exists():
        return out
    for path in sorted(d.glob("*.y*ml")) + sorted(d.glob("*.json")):
        try:
            for raw in _load_file(path):
                sc = Scenario.from_dict(_fill(raw, hosts))
                out[sc.id] = sc
        except Exception as e:  # pragma: no cover
            print(f"[scenarios] skipped {path.name}: {e}")
    return out
