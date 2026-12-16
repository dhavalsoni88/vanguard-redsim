"""Generator base class + shared helpers."""
from __future__ import annotations

import shutil
import subprocess
import time
from abc import ABC, abstractmethod
from typing import List, Tuple

from ..models import FireResult, FireStatus, Scenario


class Generator(ABC):
    #: adapter key used in scenario YAML
    key: str = "base"
    #: human description
    label: str = "base generator"
    #: True when "not available" is an expected unconfigured-optional state,
    #: not a broken/missing-tool error (changes how the UI badges it).
    optional: bool = False

    def __init__(self, settings, inventory) -> None:
        self.settings = settings
        self.inventory = inventory

    # ---- capability / preflight ----
    def tool_available(self) -> Tuple[bool, str]:
        """Override: return (available, path-or-reason)."""
        return True, ""

    def precheck(self, scenario: Scenario) -> Tuple[bool, str]:
        """Allowlist + egress enforcement. Target-less generators override."""
        chk = self.inventory.check(scenario.target, allow_egress=scenario.allow_egress)
        if not chk.ok:
            return False, chk.reason
        return True, chk.resolved_ip or scenario.target

    # ---- fire ----
    @abstractmethod
    def fire(self, scenario: Scenario) -> FireResult:
        ...

    # ---- helpers ----
    def _which(self, path: str) -> str:
        found = shutil.which(path)
        return found or ""

    def _run(self, cmd: List[str], timeout: int = 300) -> Tuple[int, str]:
        """Run a subprocess, return (rc, combined-output-tail)."""
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            return proc.returncode, out[-4000:]
        except subprocess.TimeoutExpired as e:
            return 124, f"timeout after {timeout}s: {e}"
        except FileNotFoundError:
            return 127, "binary not found"
        except Exception as e:  # pragma: no cover
            return 1, f"error: {e}"

    def _simulated(self, scenario: Scenario, cmd: str, reason: str,
                   started: float) -> FireResult:
        return FireResult(
            status=FireStatus.SIMULATED,
            generator=self.key,
            target=scenario.target,
            started_at=started,
            ended_at=time.time(),
            command=cmd,
            detail="Plan logged; no traffic emitted.",
            reason=reason,
        )

    def _skipped(self, scenario: Scenario, reason: str, started: float) -> FireResult:
        return FireResult(
            status=FireStatus.SKIPPED,
            generator=self.key,
            target=scenario.target,
            started_at=started,
            ended_at=time.time(),
            reason=reason,
        )
