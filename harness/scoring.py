"""
Scoring engine: match a fired scenario against collected detections.

A scenario's expected_detections list the NDR detection types that SHOULD fire.
We compare (case-insensitive, substring-tolerant) against the detection types the
collector observed in the window, compute coverage and detection latency, and
assign an outcome.
"""
from __future__ import annotations

from typing import List

from .models import (
    Detection,
    FireResult,
    FireStatus,
    Scenario,
    ScenarioOutcome,
    ScenarioResult,
)


def _matches(expected: str, observed_type: str) -> bool:
    e = expected.lower().strip()
    o = observed_type.lower().strip()
    if not e or not o:
        return False
    return e in o or o in e


def score_scenario(scenario: Scenario, fire: FireResult,
                   detections: List[Detection], collector_configured: bool) -> ScenarioResult:
    observed_types = sorted({d.detection_type for d in detections if d.detection_type})

    # Not fired -> cannot be scored.
    if fire.status in (FireStatus.SKIPPED,):
        return ScenarioResult(
            scenario_id=scenario.id, scenario_name=scenario.name,
            technique=scenario.technique, outcome=ScenarioOutcome.NOT_FIRED,
            fire=fire, expected=scenario.expected_detections,
            observed_types=observed_types,
            notes=f"skipped: {fire.reason}",
        )

    fired_for_real = fire.status == FireStatus.FIRED

    if not collector_configured:
        return ScenarioResult(
            scenario_id=scenario.id, scenario_name=scenario.name,
            technique=scenario.technique, outcome=ScenarioOutcome.UNSCORED,
            fire=fire, expected=scenario.expected_detections,
            observed_types=observed_types,
            notes="NDR collector not configured — fire logged, detection not scored.",
        )

    matched: List[Detection] = []
    hit_expected = set()
    for exp in scenario.expected_detections:
        for det in detections:
            if _matches(exp, det.detection_type):
                matched.append(det)
                hit_expected.add(exp)

    # dedupe matched by id
    seen = set()
    matched_unique = []
    for d in matched:
        if d.detection_id not in seen:
            seen.add(d.detection_id)
            matched_unique.append(d)

    latency = None
    if matched_unique:
        first = min(d.first_timestamp for d in matched_unique)
        latency = round(max(0.0, first - fire.started_at), 1)

    n_exp = len(scenario.expected_detections)
    n_hit = len(hit_expected)
    if n_exp == 0:
        outcome = ScenarioOutcome.UNSCORED
    elif n_hit == 0:
        # A miss blames the sensor, so it needs an attack that really went out.
        outcome = ScenarioOutcome.MISS if fired_for_real else ScenarioOutcome.NOT_FIRED
    elif n_hit < n_exp:
        outcome = ScenarioOutcome.PARTIAL
    else:
        outcome = ScenarioOutcome.HIT

    note = ""
    if n_exp == 0:
        note = "No expected detections named, so there is nothing to score."
    elif outcome == ScenarioOutcome.NOT_FIRED:
        note = f"generator status was {fire.status.value}: {fire.reason or fire.detail}"
    elif not fired_for_real:
        note = f"NOTE: generator status was {fire.status.value} ({fire.reason or fire.detail})" + (
            "; detections are from mock/replay." if fire.status == FireStatus.SIMULATED else ".")

    return ScenarioResult(
        scenario_id=scenario.id, scenario_name=scenario.name,
        technique=scenario.technique, outcome=outcome, fire=fire,
        matched_detections=matched_unique, expected=scenario.expected_detections,
        observed_types=observed_types, detection_latency_s=latency, notes=note,
    )
