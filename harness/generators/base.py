"""Generator base class + shared helpers."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import threading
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
    #: set by the operator's Stop; the orchestrator swaps in the run's own event
    stop: threading.Event = threading.Event()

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
        """Run a subprocess, return (rc, combined-output-tail). Ends early on stop."""
        if self.stop.is_set():
            return 130, "stopped before it started"
        try:
            # Its own session, so a stop reaches whatever the tool itself started.
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, start_new_session=True)
            deadline = time.monotonic() + timeout
            try:
                while True:
                    try:
                        out, err = proc.communicate(timeout=0.25)
                        return proc.returncode, ((out or "") + (err or ""))[-4000:]
                    except subprocess.TimeoutExpired:
                        if self.stop.is_set():
                            return 130, "stopped"
                        if time.monotonic() > deadline:
                            return 124, f"timeout after {timeout}s"
            finally:  # stop, timeout, or Ctrl-C in the CLI
                if proc.returncode is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                    proc.stdout.close()
                    proc.stderr.close()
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
