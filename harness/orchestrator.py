"""
Orchestrator — the Febel-5 loop for one scenario and for a suite.

Per scenario phases:
  FRAME    - resolve scenario + generator
  ENRICH   - allowlist/egress precheck, record the attacking-host identity
  BRANCH   - decide fire vs simulate vs skip (handled inside the generator)
  EXECUTE  - fire the generator, then dwell, then collect from NDR, then score
  LOG      - persist events, result, and scorecard

This mirrors the Vanguard-Triage orchestrator idiom so the two tools operate the
same way.
"""
from __future__ import annotations

import threading
import time
import uuid
from typing import Callable, Dict, List, Optional

from .analysis import build_analysis
from .collectors import NDRCollector
from .generators import build_registry
from .inventory import LabInventory
from .llm_backend import build_backend
from .guardrails import Guardrails, GuardedBackend
from .recipes import recipe_for
from . import tuner
from .models import FireStatus, RunScoreCard, Scenario, ScenarioOutcome, ScenarioResult
from .scoring import score_scenario
from .store import RunStore


EventSink = Callable[[str, str, str, str], None]  # run_id, scenario_id, stage, message


class Orchestrator:
    def __init__(self, settings, store: Optional[RunStore] = None,
                 event_sink: Optional[EventSink] = None,
                 stop: Optional[threading.Event] = None) -> None:
        self.s = settings
        self.stop = stop or threading.Event()
        self.inventory = LabInventory(
            settings.scopes_list, settings.egress_mode,
            getattr(settings, "allow_public_targets", False),
        )
        self.generators = build_registry(settings, self.inventory)
        for gen in self.generators.values():
            gen.stop = self.stop
        self.collector = NDRCollector(settings)
        self.backend = build_backend(settings)
        self.guard = Guardrails(settings)
        self.store = store
        self.event_sink = event_sink

    def _emit(self, run_id: str, scenario_id: str, stage: str, message: str) -> None:
        if self.event_sink:
            try:
                self.event_sink(run_id, scenario_id, stage, message)
            except Exception:
                pass
        if self.store:
            self.store.add_event(run_id, scenario_id, stage, message)

    def run_scenario(self, scenario: Scenario, run_id: Optional[str] = None,
                     dwell_override: Optional[int] = None,
                     explain: Optional[bool] = None,
                     tune: bool = False) -> ScenarioResult:
        run_id = run_id or uuid.uuid4().hex[:12]
        if explain is None:
            explain = getattr(self.s, "explain_default", False)

        # FRAME
        self._emit(run_id, scenario.id, "FRAME", f"scenario '{scenario.name}' [{scenario.technique}]")
        allowed, why = self.guard.check_scenario(run_id, scenario)
        if not allowed:
            from .models import FireResult
            self._emit(run_id, scenario.id, "GUARDRAIL", why)
            fire = FireResult(
                status=FireStatus.SKIPPED, generator=scenario.generator,
                target=scenario.target, started_at=time.time(), ended_at=time.time(),
                reason=why,
            )
            result = score_scenario(scenario, fire, [], self.collector.configured())
            self._log_result(run_id, result)
            return result
        gen = self.generators.get(scenario.generator)
        if gen is None:
            from .models import FireResult
            fire = FireResult(
                status=FireStatus.SKIPPED, generator=scenario.generator,
                target=scenario.target, started_at=time.time(), ended_at=time.time(),
                reason=f"unknown generator '{scenario.generator}'",
            )
            result = score_scenario(scenario, fire, [], self.collector.configured())
            self._log_result(run_id, result)
            return result

        # EXECUTE — one shot, or a tuning loop that re-shapes the traffic
        # until the sensor raises the expected detection.
        if tune:
            result, stopped = self._tune(scenario, run_id, gen, dwell_override)
        else:
            result, stopped = self._attempt(scenario, run_id, gen, dwell_override)

        # ANALYZE — how it was exploited + mitigations (deterministic KB,
        # optionally enriched by Claude on a complexity-chosen model tier)
        use_llm = explain and self.backend.name != "none" and not self.stop.is_set()
        if use_llm:
            self._emit(run_id, scenario.id, "ANALYZE",
                       f"reasoning via {self.backend.name} "
                       f"(model tier: {self.s.model_for_complexity(scenario.complexity)})")
        result.analysis = build_analysis(scenario, result,
                                        GuardedBackend(self.backend, self.guard, run_id),
                                        explain=use_llm)
        if explain and self.backend.name == "none":
            result.analysis["narrative_detail"] = (
                "LLM backend is 'none'; set REDSIM_LLM_BACKEND=claude_code to enable the Claude narrative")
        if use_llm and result.analysis.get("narrative_detail"):
            self._emit(run_id, scenario.id, "ANALYZE",
                       f"narrative unavailable: {result.analysis['narrative_detail']}; "
                       f"deterministic analysis retained")

        if not stopped:
            self.guard.record(run_id, scenario, list(result.observed_types or []))

        # LOG
        self._emit(run_id, scenario.id, "LOG",
                   f"outcome={result.outcome.value} latency={result.detection_latency_s}")
        self._log_result(run_id, result)
        return result

    def _attempt(self, scenario: Scenario, run_id: str, gen,
                 dwell_override: Optional[int]):
        """Fire one variant of a scenario and score it. Returns (result, stopped)."""
        # ENRICH
        ok, info = gen.precheck(scenario)
        attacker_ip = info if ok else scenario.target
        self._emit(run_id, scenario.id, "ENRICH",
                   f"precheck {'ok' if ok else 'FAIL'}: {info}")

        # fire
        self._emit(run_id, scenario.id, "EXECUTE", f"firing {gen.label} at {scenario.target}")
        fire = gen.fire(scenario)
        self._emit(run_id, scenario.id, "EXECUTE",
                   f"fire status={fire.status.value} {fire.reason or fire.detail}")

        # dwell + collect
        detections = []
        stopped = False
        self.collector.last_error = ""
        if fire.status == FireStatus.SIMULATED and not self.s.ndr_mock:
            # Nothing was sent: waiting is pointless, and any detection is someone else's.
            self._emit(run_id, scenario.id, "EXECUTE", "nothing was sent, so not listening")
        elif fire.status != FireStatus.SKIPPED:
            if dwell_override is not None:
                dwell = dwell_override
            elif scenario.dwell_seconds is not None:
                dwell = scenario.dwell_seconds
            else:
                dwell = self.s.default_dwell_seconds
            self._emit(run_id, scenario.id, "EXECUTE", f"dwell {dwell}s then collect")
            self._dwell(dwell)
            window_end = time.time()
            stopped = self.stop.is_set()
            if stopped:
                self._emit(run_id, scenario.id, "EXECUTE", "stopped by the operator, not scored")
            elif self.collector.configured():
                detections = self.collector.collect(
                    src_ip="", dst_ip=attacker_ip,
                    window_start=fire.started_at, window_end=window_end,
                    expected=scenario.expected_detections,
                )
                self._emit(run_id, scenario.id, "EXECUTE",
                           f"sensor query failed: {self.collector.last_error}"
                           if self.collector.last_error
                           else f"collected {len(detections)} detection(s)")
            else:
                self._emit(run_id, scenario.id, "EXECUTE",
                           "collector not configured — skipping detection scoring")

        # SCORE — a sensor we could not ask did not miss anything
        sensor_error = self.collector.last_error
        result = score_scenario(scenario, fire, detections,
                                self.collector.configured() and not sensor_error and not stopped)
        if stopped:
            result.outcome = ScenarioOutcome.STOPPED
            result.notes = "Stopped before the sensor had its full time to answer"
        elif sensor_error:
            result.notes = f"The sensor could not be queried: {sensor_error}"
        return result, stopped

    _RANK = {ScenarioOutcome.HIT: 3, ScenarioOutcome.PARTIAL: 2, ScenarioOutcome.MISS: 1}

    def _feedback(self, result) -> str:
        if result.fire.status != FireStatus.FIRED and result.outcome != ScenarioOutcome.MISS:
            return f"the attack did not fire ({result.fire.reason or result.fire.detail})."
        if result.outcome == ScenarioOutcome.UNSCORED:
            return "the sensor could not be asked, so there is no signal."
        if result.outcome in (ScenarioOutcome.HIT, ScenarioOutcome.PARTIAL):
            return f"the sensor raised {', '.join(result.observed_types) or 'it'}."
        return ("fired, but the sensor raised nothing that matched. It saw: "
                + (", ".join(result.observed_types) or "nothing") + ".")

    def _tune(self, scenario: Scenario, run_id: str, gen, dwell_override: Optional[int]):
        """Option C seed, then a bounded Option A loop. Returns (best_result, stopped)."""
        if tuner.is_behavioral(scenario):
            self._emit(run_id, scenario.id, "TUNE",
                       "this detection needs a learned baseline, so firing once without tuning")
            return self._attempt(scenario, run_id, gen, dwell_override)
        if not tuner.is_tunable(scenario):
            self._emit(run_id, scenario.id, "TUNE",
                       f"the {scenario.generator} generator has no tunable parameters, so firing once")
            return self._attempt(scenario, run_id, gen, dwell_override)

        # C — seed the first shot with the known-good parameters for this detection.
        recipe = recipe_for(scenario)
        sc = scenario
        if recipe:
            seed = tuner.clean(sc.generator, recipe["params"])
            if seed and seed != tuner.current_knobs(sc):
                sc = tuner.with_knobs(sc, seed)
                self._emit(run_id, scenario.id, "TUNE", f"recipe seed {seed} — {recipe['why']}")

        result, stopped = self._attempt(sc, run_id, gen, dwell_override)
        if stopped:
            return result, True
        best = result

        # A — let the model adjust the knobs and re-fire, bounded by the cap,
        # the AI budget (GuardedBackend) and a no-change stop.
        max_iters = max(1, int(getattr(self.s, "tune_max_iterations", 3)))
        can_adapt = self.backend.name != "none" and self.collector.configured()
        backend = GuardedBackend(self.backend, self.guard, run_id)
        i = 1
        while (can_adapt and i < max_iters
               and best.outcome not in (ScenarioOutcome.HIT, ScenarioOutcome.PARTIAL)
               and not self.stop.is_set()):
            knobs = tuner.choose(sc, self._feedback(result), backend, recipe)
            if not knobs or all(sc.params.get(k) == v for k, v in knobs.items()):
                self._emit(run_id, scenario.id, "TUNE", "no new parameters proposed, so stopping")
                break
            sc = tuner.with_knobs(sc, knobs)
            self._emit(run_id, scenario.id, "TUNE", f"attempt {i + 1}: {knobs}")
            result, stopped = self._attempt(sc, run_id, gen, dwell_override)
            if stopped:
                return result, True
            if self._RANK.get(result.outcome, 0) > self._RANK.get(best.outcome, 0):
                best = result
            i += 1
        return best, False

    def run_suite(self, scenarios: List[Scenario],
                  run_id: Optional[str] = None,
                  dwell_override: Optional[int] = None,
                  explain: Optional[bool] = None,
                  tune: bool = False) -> RunScoreCard:
        run_id = run_id or uuid.uuid4().hex[:12]
        card = RunScoreCard(run_id=run_id, started_at=time.time())
        for sc in scenarios:
            card.results.append(self.run_scenario(sc, run_id=run_id,
                                                  dwell_override=dwell_override,
                                                  explain=explain, tune=tune))
        if self.store:
            self.store.save_scorecard(card.to_dict())
        return card

    # dwell is injectable so tests run instantly
    def _dwell(self, seconds: int) -> None:
        self.stop.wait(max(0, seconds))

    def _log_result(self, run_id: str, result: ScenarioResult) -> None:
        if self.store:
            self.store.save_result(run_id, result.to_dict())
