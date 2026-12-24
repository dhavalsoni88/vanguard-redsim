"""Core data models for the attack-simulation bench."""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional


class FireStatus(str, Enum):
    FIRED = "FIRED"          # the generator actually emitted traffic/technique
    SIMULATED = "SIMULATED"  # dry-run / tool missing -> plan logged, nothing emitted
    SKIPPED = "SKIPPED"      # precondition failed (allowlist, egress, config)
    ERROR = "ERROR"          # generator ran but failed


class ScenarioOutcome(str, Enum):
    HIT = "HIT"            # expected NDR detection(s) observed
    MISS = "MISS"          # fired, but no matching detection in window
    PARTIAL = "PARTIAL"    # some expected detections observed, not all
    NOT_FIRED = "NOT_FIRED"  # did not fire -> cannot be scored
    STOPPED = "STOPPED"          # the operator ended the run during this attack
    UNSCORED = "UNSCORED"  # fired, but collector not configured


@dataclass
class Scenario:
    id: str
    name: str
    technique: str              # ATT&CK id, e.g. T1110.001
    generator: str              # adapter key: ssh_bruteforce | flightsim | pcap_replay | atomic
    target: str                 # IP / host the technique runs against
    params: Dict[str, Any] = field(default_factory=dict)
    expected_detections: List[str] = field(default_factory=list)  # NDR detection type names
    dwell_seconds: Optional[int] = None
    description: str = ""
    tags: List[str] = field(default_factory=list)
    complexity: str = "moderate"   # simple | moderate | complex -> LLM model tier
    allow_egress: bool = False  # per-scenario: permit internet egress despite sealed mode

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Scenario":
        return Scenario(
            id=str(d["id"]),
            name=str(d.get("name", d["id"])),
            technique=str(d.get("technique", "")),
            generator=str(d["generator"]),
            target=str(d.get("target", "")),
            params=dict(d.get("params", {})),
            expected_detections=list(d.get("expected_detections", [])),
            dwell_seconds=d.get("dwell_seconds"),
            description=str(d.get("description", "")),
            tags=list(d.get("tags", [])),
            complexity=str(d.get("complexity", "moderate")),
            allow_egress=bool(d.get("allow_egress", False)),
        )


@dataclass
class FireResult:
    status: FireStatus
    generator: str
    target: str
    started_at: float
    ended_at: float
    command: str = ""
    detail: str = ""
    stdout_tail: str = ""
    reason: str = ""  # why SKIPPED/SIMULATED/ERROR

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class Detection:
    """A normalized NDR detection observed during collection."""
    detection_id: str
    detection_type: str
    category: str
    src_ip: str
    dst_ips: List[str]
    first_timestamp: float
    threat: Optional[int] = None
    certainty: Optional[int] = None
    url: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScenarioResult:
    scenario_id: str
    scenario_name: str
    technique: str
    outcome: ScenarioOutcome
    fire: FireResult
    matched_detections: List[Detection] = field(default_factory=list)
    expected: List[str] = field(default_factory=list)
    observed_types: List[str] = field(default_factory=list)
    detection_latency_s: Optional[float] = None  # first matching detection minus fire start
    notes: str = ""
    analysis: Optional[Dict[str, Any]] = None  # how exploited + mitigations

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "scenario_name": self.scenario_name,
            "technique": self.technique,
            "outcome": self.outcome.value,
            "fire": self.fire.to_dict(),
            "matched_detections": [d.to_dict() for d in self.matched_detections],
            "expected": self.expected,
            "observed_types": self.observed_types,
            "detection_latency_s": self.detection_latency_s,
            "notes": self.notes,
            "analysis": self.analysis,
        }


@dataclass
class RunScoreCard:
    run_id: str
    started_at: float
    results: List[ScenarioResult] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def hits(self) -> int:
        return sum(1 for r in self.results if r.outcome == ScenarioOutcome.HIT)

    @property
    def misses(self) -> int:
        return sum(1 for r in self.results if r.outcome == ScenarioOutcome.MISS)

    @property
    def coverage_pct(self) -> float:
        scorable = [r for r in self.results
                    if r.outcome in {ScenarioOutcome.HIT, ScenarioOutcome.MISS, ScenarioOutcome.PARTIAL}]
        if not scorable:
            return 0.0
        credit = sum(1.0 if r.outcome == ScenarioOutcome.HIT
                     else 0.5 if r.outcome == ScenarioOutcome.PARTIAL else 0.0
                     for r in scorable)
        return round(100.0 * credit / len(scorable), 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "started_at": self.started_at,
            "total": self.total,
            "hits": self.hits,
            "misses": self.misses,
            "coverage_pct": self.coverage_pct,
            "results": [r.to_dict() for r in self.results],
        }
