"""
Analysis builder — produces the "how was it exploited, how do I stop it" block
for a scenario result.

Always returns the deterministic KB analysis (exploitation path + preconditions +
framework-mapped mitigations). When an LLM backend is enabled AND explain is on,
it also asks Claude (on the model tier the scenario complexity warrants) to write
a short blue-team narrative grounded in that KB data and the actual run outcome.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from . import mitigation_kb
from .llm_backend import LLMBackend
from .models import Scenario, ScenarioResult


_SYSTEM = (
    "You are a blue-team / purple-team analyst. Be precise and defensive. "
    "Explain the target-side exposure (root cause) and concrete hardening. "
    "Do not give step-by-step offensive instructions. Keep it under 180 words."
)


def _prompt(scenario: Scenario, result: ScenarioResult, kb: Dict[str, Any]) -> str:
    detected = ", ".join(result.observed_types) or "none"
    lat = f"{result.detection_latency_s}s" if result.detection_latency_s is not None else "n/a"
    mits = "; ".join(f"{m['control']} ({', '.join(m['frameworks'])})" for m in kb["mitigations"])
    return (
        f"Attack simulated in a closed lab: {scenario.name} (ATT&CK {scenario.technique}, "
        f"{kb['tactic']}). Target: {scenario.target}.\n"
        f"Root-cause exposure (from KB): {kb['how_exploited']}\n"
        f"NDR outcome: {result.outcome.value}; detections raised: {detected}; "
        f"detection latency: {lat}.\n"
        f"Candidate mitigations (from KB): {mits}\n\n"
        f"Write a short analyst note with two labeled parts: "
        f"'How it was exploited' (the target-side root cause, 2-3 sentences) and "
        f"'How to prevent it' (the 2-3 highest-value hardening steps for the target). "
        f"Ground it in the KB data above; do not invent product specifics."
    )


def build_analysis(scenario: Scenario, result: ScenarioResult,
                   backend: Optional[LLMBackend] = None,
                   explain: bool = False) -> Dict[str, Any]:
    kb = mitigation_kb.analyze(scenario.technique)
    analysis: Dict[str, Any] = {
        "technique": scenario.technique,
        "tactic": kb["tactic"],
        "title": kb["title"],
        "how_exploited": kb["how_exploited"],
        "preconditions": kb["preconditions"],
        "detection_note": kb["detection_note"],
        "mitigations": kb["mitigations"],
        "narrative": None,
        "narrative_model": None,
        "narrative_backend": None,
        "narrative_detail": None,
    }

    if explain and backend is not None:
        analysis["narrative_backend"] = getattr(backend, "name", None)
        res = backend.reason(_prompt(scenario, result, kb),
                             complexity=getattr(scenario, "complexity", "moderate") or "moderate",
                             system=_SYSTEM)
        if res.ok:
            analysis["narrative"] = res.text
            analysis["narrative_model"] = res.model
        else:
            analysis["narrative_detail"] = res.detail  # why narrative is absent
            analysis["narrative_model"] = res.model or None

    return analysis
