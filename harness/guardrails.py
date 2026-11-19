"""
Guardrails — loop circuit breaker + per-run AI budget.

Two independent protections, both cheap and deterministic (no AI involved):

1. Loop circuit breaker
   Every scenario attempt gets a state hash (generator + technique + target +
   params). If the same hash is attempted again and produces NOTHING NEW (no new
   observed detection type), that attempt counts as "stale". After
   `loop_threshold` stale attempts within one run the breaker OPENS for that hash:
   further attempts are skipped (not fired) and parked in a review list. This
   stops a retry/auto-chain loop from hammering a target or burning AI calls.

2. Per-run AI budget
   Caps the number of AI (Claude/Codex) calls, the estimated tokens, and the
   prompt size for one run. When a cap is hit the AI call is refused with a clear
   reason and the deterministic KB analysis stands, so the run still completes at
   zero AI cost. Subscription CLIs don't report usage, so tokens are estimated
   (~4 characters per token).

Optional run TTL: stop firing new scenarios after N seconds (0 = off).

Set REDSIM_GUARDRAILS=0 to disable everything (limits of 0 mean "unlimited").
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .llm_backend import LLMBackend, LLMResult

_MAX_TRACKED_RUNS = 50


def estimate_tokens(text: str) -> int:
    return max(1, len(text or "") // 4)


def fingerprint(scenario) -> str:
    """Deterministic state hash of what an attempt would do."""
    try:
        params = json.dumps(getattr(scenario, "params", {}) or {}, sort_keys=True, default=str)
    except Exception:
        params = repr(getattr(scenario, "params", ""))
    raw = "|".join([
        str(getattr(scenario, "generator", "")),
        str(getattr(scenario, "technique", "")),
        str(getattr(scenario, "target", "")),
        params,
    ])
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass
class _RunState:
    started: float = field(default_factory=time.time)
    stale: Dict[str, int] = field(default_factory=dict)       # fingerprint -> stale attempts
    seen: Dict[str, set] = field(default_factory=dict)        # fingerprint -> observed types
    parked: List[Dict[str, Any]] = field(default_factory=list)
    llm_calls: int = 0
    tokens: int = 0


class Guardrails:
    def __init__(self, settings) -> None:
        g = lambda name, default: getattr(settings, name, default)  # noqa: E731
        self.enabled = bool(g("guardrails_enabled", True))
        self.loop_threshold = int(g("loop_threshold", 3))
        self.max_llm_calls = int(g("max_llm_calls", 20))
        self.max_tokens = int(g("max_tokens_per_run", 80000))
        self.max_prompt_chars = int(g("max_prompt_chars", 12000))
        self.run_ttl = int(g("run_ttl_seconds", 0))
        self._runs: "OrderedDict[str, _RunState]" = OrderedDict()
        self._lock = threading.Lock()

    # ---- state ----
    def _state(self, run_id: str) -> _RunState:
        with self._lock:
            st = self._runs.get(run_id)
            if st is None:
                st = _RunState()
                self._runs[run_id] = st
                while len(self._runs) > _MAX_TRACKED_RUNS:
                    self._runs.popitem(last=False)
            return st

    # ---- loop circuit breaker ----
    def check_scenario(self, run_id: str, scenario) -> Tuple[bool, str]:
        """Return (allowed, reason). Call before firing."""
        if not self.enabled:
            return True, ""
        st = self._state(run_id)
        if self.run_ttl > 0 and (time.time() - st.started) > self.run_ttl:
            reason = f"run TTL of {self.run_ttl}s exceeded — not firing further scenarios"
            self._park(st, scenario, reason)
            return False, reason
        fp = fingerprint(scenario)
        if self.loop_threshold > 0 and st.stale.get(fp, 0) >= self.loop_threshold:
            reason = (f"circuit breaker OPEN: same action repeated {st.stale[fp]}x with no new "
                      f"detection (state {fp})")
            self._park(st, scenario, reason)
            return False, reason
        return True, ""

    def record(self, run_id: str, scenario, observed_types: List[str]) -> None:
        """Call after an attempt; counts it stale if it produced nothing new."""
        if not self.enabled:
            return
        st = self._state(run_id)
        fp = fingerprint(scenario)
        seen = st.seen.setdefault(fp, set())
        new = set(observed_types or []) - seen
        if new:
            seen |= new
            st.stale[fp] = 0          # genuine progress resets the counter
        else:
            st.stale[fp] = st.stale.get(fp, 0) + 1

    def _park(self, st: _RunState, scenario, reason: str) -> None:
        st.parked.append({"scenario_id": getattr(scenario, "id", "?"), "reason": reason,
                          "at": time.time()})

    def parked(self, run_id: str) -> List[Dict[str, Any]]:
        return list(self._state(run_id).parked)

    # ---- AI budget ----
    def check_llm(self, run_id: str, prompt: str) -> Tuple[bool, str, str]:
        """Return (allowed, reason, prompt_to_use). Prompt is truncated to the cap."""
        if not self.enabled:
            return True, "", prompt
        st = self._state(run_id)
        if self.max_llm_calls > 0 and st.llm_calls >= self.max_llm_calls:
            return False, f"AI budget reached: {st.llm_calls}/{self.max_llm_calls} calls this run", prompt
        if self.max_tokens > 0 and st.tokens >= self.max_tokens:
            return False, f"AI budget reached: ~{st.tokens}/{self.max_tokens} tokens this run", prompt
        if self.max_prompt_chars > 0 and len(prompt) > self.max_prompt_chars:
            prompt = prompt[: self.max_prompt_chars] + "\n[...truncated by token guardrail]"
        return True, "", prompt

    def charge_llm(self, run_id: str, prompt: str, response: str) -> None:
        if not self.enabled:
            return
        st = self._state(run_id)
        st.llm_calls += 1
        st.tokens += estimate_tokens(prompt) + estimate_tokens(response)

    def usage(self, run_id: str) -> Dict[str, Any]:
        st = self._state(run_id)
        return {"llm_calls": st.llm_calls, "est_tokens": st.tokens,
                "parked": len(st.parked)}


class GuardedBackend(LLMBackend):
    """Wraps a real backend so every reason() call is budget-checked."""

    def __init__(self, inner: LLMBackend, guard: Guardrails, run_id: str) -> None:
        self.inner = inner
        self.guard = guard
        self.run_id = run_id
        self.name = getattr(inner, "name", "guarded")

    def available(self) -> Tuple[bool, str]:
        return self.inner.available()

    def reason(self, prompt: str, complexity: str = "moderate",
               system: Optional[str] = None) -> LLMResult:
        ok, why, prompt2 = self.guard.check_llm(self.run_id, prompt)
        if not ok:
            return LLMResult(ok=False, detail=f"{why}; deterministic analysis retained")
        res = self.inner.reason(prompt2, complexity=complexity, system=system)
        self.guard.charge_llm(self.run_id, prompt2, res.text or "")
        return res
