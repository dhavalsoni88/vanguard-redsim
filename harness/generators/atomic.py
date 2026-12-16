"""
Atomic Red Team generator.

Invokes a published Atomic Red Team test (Invoke-AtomicTest) on a lab host so the
host/AD technique's telemetry is produced for the sensor to detect. We invoke the
community-maintained, auditable atomics — we do not author exploit code. Execution
is typically remote-over-WinRM/SSH to the lab target, driven by the atomic runner
you configure in REDSIM_ATOMIC_RUNNER.

params:
  atomic: ATT&CK test id, e.g. "T1558.003" (Kerberoasting)
  test_numbers: optional list, e.g. [1]
  runner_args: optional list[str] of extra args passed to the runner

REDSIM_ATOMIC_RUNNER is a command template, e.g.:
  "pwsh -c Invoke-AtomicTest {atomic} -Session lab"   (dispatched to the target)
If unset, the generator reports SIMULATED with the exact atomic it would run.
"""
from __future__ import annotations

import shlex
import time
from typing import List, Tuple

from ..models import FireResult, FireStatus, Scenario
from .base import Generator


class AtomicGenerator(Generator):
    key = "atomic"
    label = "Atomic Red Team"
    optional = True

    def tool_available(self):
        if self.settings.atomic_runner:
            return True, self.settings.atomic_runner
        return False, "REDSIM_ATOMIC_RUNNER not configured"

    def precheck(self, scenario: Scenario) -> Tuple[bool, str]:
        if not scenario.params.get("atomic"):
            return False, "params.atomic (ATT&CK test id) is required"
        # the target is the lab host the atomic runs on
        if scenario.target:
            chk = self.inventory.check(scenario.target, allow_egress=scenario.allow_egress)
            if not chk.ok:
                return False, chk.reason
            return True, chk.resolved_ip or scenario.target
        return True, "runner-managed session"

    def _build_cmd(self, scenario: Scenario) -> List[str]:
        atomic = str(scenario.params["atomic"])
        template = self.settings.atomic_runner or "Invoke-AtomicTest {atomic}"
        rendered = template.replace("{atomic}", atomic).replace("{target}", scenario.target or "")
        cmd = shlex.split(rendered)
        tn = scenario.params.get("test_numbers")
        if tn:
            cmd += ["-TestNumbers"] + [str(x) for x in tn]
        cmd += [str(x) for x in scenario.params.get("runner_args", [])]
        return cmd

    def fire(self, scenario: Scenario) -> FireResult:
        started = time.time()
        ok, info = self.precheck(scenario)
        if not ok:
            return self._skipped(scenario, info, started)

        cmd = self._build_cmd(scenario)
        cmd_str = " ".join(cmd)

        if self.settings.dry_run:
            return self._simulated(scenario, cmd_str, "global dry_run", started)

        available, why = self.tool_available()
        if not available:
            return self._simulated(scenario, cmd_str, why, started)

        rc, out = self._run(cmd, timeout=int(scenario.params.get("max_seconds", 300)))
        if rc == 127:
            return self._simulated(scenario, cmd_str, "atomic runner not found", started)
        return FireResult(
            status=FireStatus.FIRED if rc == 0 else FireStatus.ERROR,
            generator=self.key,
            target=scenario.target,
            started_at=started,
            ended_at=time.time(),
            command=cmd_str,
            detail=f"atomic rc={rc}",
            stdout_tail=out[-1500:],
            reason="" if rc == 0 else f"atomic rc={rc}",
        )
