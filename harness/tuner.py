"""
Attack tuner — adjust traffic parameters until the NDR raises the expected
detection (Option A, bounded).

Two safety rules hold the whole time:
  1. The tuner only changes parameters named in TUNABLE below — a small allowlist
     of knobs each generator already honours. It never writes or edits a command,
     a target, or anything else, so it cannot author an exploit or reach a new
     host. external_tool is absent on purpose: its knob is a command.
  2. Every value the model proposes is validated against TUNABLE before it is
     used; anything unknown or malformed is dropped, not fired.

choose() asks the LLM for the next knobs as JSON; clean() validates them; the
orchestrator applies them with dataclasses.replace and re-fires. The loop's stop
conditions (detection seen, no change proposed, iteration cap, AI budget) live in
the orchestrator.
"""
from __future__ import annotations

import json
import re
from dataclasses import replace
from typing import Dict, Optional

from . import coverage
from .llm_backend import LLMBackend

_NMAP_PROFILES = ["port_scan", "port_sweep", "darknet", "rdp_recon", "rpc_recon", "smb_recon", "full"]
_FLIGHTSIM_MODULES = ["c2", "dga", "tunnel-dns", "tunnel-icmp", "miner", "scan-ports"]

# generator -> knob -> validation spec. choices: an allowlist; ports: a port spec;
# int: (lo, hi); str: max length. A spec is the only thing the model may set.
TUNABLE: Dict[str, Dict[str, dict]] = {
    "nmap":           {"profile": {"choices": _NMAP_PROFILES}, "ports": {"ports": True}},
    "flightsim":      {"module": {"choices": _FLIGHTSIM_MODULES}},
    "ssh_bruteforce": {"tasks": {"int": (1, 64)}, "username": {"str": 64}},
}

# Detections that a single tuned shot can't trigger — they need a learned baseline.
_BEHAVIORAL = {n.lower() for (n, _c, _a, _g, _h, status) in coverage.ENTRIES if status == "behavioral"}


def is_tunable(scenario) -> bool:
    return scenario.generator in TUNABLE


def is_behavioral(scenario) -> bool:
    return any(e.lower().strip() in _BEHAVIORAL for e in scenario.expected_detections or [])


def _valid_ports(value) -> Optional[str]:
    s = str(value).strip()
    if not re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*", s):
        return None
    for part in s.split(","):
        if not all(0 < int(n) <= 65535 for n in part.split("-")):
            return None
    return s


def clean(generator: str, proposed: dict) -> dict:
    """Keep only the knobs this generator allows, each validated. Drop the rest."""
    knobs = TUNABLE.get(generator, {})
    out: Dict[str, object] = {}
    for name, spec in knobs.items():
        if name not in (proposed or {}):
            continue
        value = proposed[name]
        if "choices" in spec:
            if str(value) in spec["choices"]:
                out[name] = str(value)
        elif spec.get("ports"):
            v = _valid_ports(value)
            if v is not None:
                out[name] = v
        elif "int" in spec:
            try:
                lo, hi = spec["int"]
                out[name] = max(lo, min(hi, int(value)))
            except (TypeError, ValueError):
                pass
        elif "str" in spec:
            v = str(value).strip()
            if 0 < len(v) <= spec["str"] and v.isprintable():
                out[name] = v
    return out


def current_knobs(scenario) -> dict:
    return {k: scenario.params[k] for k in TUNABLE.get(scenario.generator, {}) if k in scenario.params}


def with_knobs(scenario, knobs: dict):
    return replace(scenario, params={**scenario.params, **knobs})


def _allowed_text(generator: str) -> str:
    lines = []
    for name, spec in TUNABLE.get(generator, {}).items():
        if "choices" in spec:
            lines.append(f"- {name}: one of {', '.join(spec['choices'])}")
        elif spec.get("ports"):
            lines.append(f"- {name}: a port spec like \"1-1024\" or \"445\" or \"80,443\"")
        elif "int" in spec:
            lines.append(f"- {name}: a whole number {spec['int'][0]}-{spec['int'][1]}")
        elif "str" in spec:
            lines.append(f"- {name}: a short word")
    return "\n".join(lines)


_SYSTEM = ("You tune the parameters of a lab attack-traffic generator so a network "
           "detection sensor raises a specific detection. Reply with ONLY a JSON object "
           "mapping parameter names to values, chosen strictly from the allowed options. "
           "Never output a command, a target address, or any other field.")


def choose(scenario, feedback: str, backend: LLMBackend, recipe: Optional[dict] = None) -> dict:
    """Ask the backend for the next set of knobs. Returns validated knobs (may be empty)."""
    prompt = (
        f"Attack: {scenario.name} ({scenario.technique}).\n"
        f"Goal: make the sensor raise {', '.join(scenario.expected_detections) or 'a detection'}.\n"
        + (f"Hint: {recipe['why']}.\n" if recipe else "")
        + f"Current parameters: {json.dumps(current_knobs(scenario))}.\n"
        f"What happened: {feedback}\n\n"
        f"Parameters you may set:\n{_allowed_text(scenario.generator)}\n\n"
        "Reply with only the JSON object of parameters to change."
    )
    res = backend.reason(prompt, complexity=scenario.complexity, system=_SYSTEM)
    if not res.ok or not res.text:
        return {}
    m = re.search(r"\{.*\}", res.text, re.S)
    if not m:
        return {}
    try:
        proposed = json.loads(m.group(0))
    except (ValueError, TypeError):
        return {}
    return clean(scenario.generator, proposed) if isinstance(proposed, dict) else {}
