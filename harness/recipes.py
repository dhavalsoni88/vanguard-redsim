"""
Detection recipes — the known-good traffic shape for a detection (Option C).

A recipe says, for an NDR detection name, which generator and which parameter
values reliably trip it in a lab, plus a one-line reason. The tuner uses it to
seed the FIRST shot with good parameters, so a near-miss scenario lands without
spending an LLM call. Only parameters a generator already honours appear here —
never a command — so a recipe can change how an attack is shaped but not what
tool runs.

Keys are matched against a scenario's expected_detections the same forgiving way
the scorer matches (case-insensitive, substring either way).
"""
from __future__ import annotations

from typing import Dict, Optional

# detection name (lowercase) -> {generator, params, why}
RECIPES: Dict[str, dict] = {
    "suspicious port scan":  {"generator": "nmap", "params": {"profile": "port_scan", "ports": "1-1024"},
                              "why": "one host, many ports, fast timing"},
    "suspicious port sweep": {"generator": "nmap", "params": {"profile": "port_sweep", "ports": "445"},
                              "why": "one or few ports across many hosts"},
    "outbound port sweep":   {"generator": "nmap", "params": {"profile": "port_sweep", "ports": "445"},
                              "why": "one or few ports across many hosts"},
    "internal darknet scan": {"generator": "nmap", "params": {"profile": "darknet"},
                              "why": "probes unused (dark) addresses in the range"},
    "rdp recon":             {"generator": "nmap", "params": {"profile": "rdp_recon"},
                              "why": "RDP NTLM-info script on 3389"},
    "brute-force":           {"generator": "ssh_bruteforce", "params": {"tasks": 4},
                              "why": "repeated SSH auth failures in a burst"},
    "hidden tunnel":         {"generator": "flightsim", "params": {"module": "c2"},
                              "why": "C2 beacon pattern"},
    "hidden dns tunnel":     {"generator": "flightsim", "params": {"module": "tunnel-dns"},
                              "why": "DNS tunneling"},
    "icmp tunnel":           {"generator": "flightsim", "params": {"module": "tunnel-icmp"},
                              "why": "ICMP tunneling"},
    "suspect domain activity": {"generator": "flightsim", "params": {"module": "dga"},
                                "why": "algorithmically generated domain lookups"},
}


def _matches(key: str, expected: str) -> bool:
    k, e = key.lower().strip(), expected.lower().strip()
    return bool(k and e and (k in e or e in k))


def recipe_for(scenario) -> Optional[dict]:
    """The recipe for one of a scenario's expected detections, if it fits this generator."""
    for exp in getattr(scenario, "expected_detections", []) or []:
        for key, recipe in RECIPES.items():
            if _matches(key, exp) and recipe["generator"] == scenario.generator:
                return recipe
    return None
