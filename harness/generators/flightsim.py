"""
flightsim generator (AlphaSOC).

flightsim is a purpose-built, safe traffic generator for exercising network
security controls: it emits malicious-*looking* traffic (C2 beacons, DGA, DNS
tunneling, data exfil patterns, crypto-mining pool connections, port scans)
without compromising any host. We drive the installed `flightsim` binary.

params:
  module: flightsim module, e.g. c2 | dga | tunnel-dns | miner | scan-ports | sink
  fast: pass --fast (default True)
  extra: list[str] of extra CLI args (e.g. target sink in sealed labs)

In "sealed" egress mode flightsim MUST be pointed at an internal sink via
params.extra (e.g. ["--sink", "192.168.20.9"]); otherwise the run is skipped,
because flightsim's default behaviour reaches internet infrastructure.
"""
from __future__ import annotations

import time
from typing import List, Tuple

from ..models import FireResult, FireStatus, Scenario
from .base import Generator


class FlightsimGenerator(Generator):
    key = "flightsim"
    label = "flightsim safe traffic generator"

    def tool_available(self):
        path = self._which(self.settings.flightsim_path)
        if path:
            return True, path
        return False, f"flightsim not found (looked for '{self.settings.flightsim_path}')"

    def precheck(self, scenario: Scenario) -> Tuple[bool, str]:
        # flightsim modules often take a category/count, not a single IP target,
        # so we don't require an allowlisted target IP. Instead we enforce egress.
        extra = scenario.params.get("extra", []) or []
        extra_str = " ".join(extra)
        has_internal_sink = any(
            tok in extra_str for tok in ("--sink", "-sink")
        )
        if self.settings.egress_mode == "sealed" and not has_internal_sink:
            return False, ("sealed egress requires an internal sink: set "
                           "params.extra: ['--sink', '<lab-ip>']")
        # If a target IP is given and it's a sink, validate it's in scope.
        if scenario.target:
            chk = self.inventory.check(scenario.target)
            if not chk.ok:
                return False, chk.reason
        return True, scenario.target or "n/a"

    def _build_cmd(self, scenario: Scenario) -> List[str]:
        p = scenario.params
        module = str(p.get("module", "c2"))
        cmd = [self.settings.flightsim_path, "run", module]
        if p.get("fast", True):
            cmd += ["--fast"]
        extra = p.get("extra", []) or []
        cmd += [str(x) for x in extra]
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

        rc, out = self._run(cmd, timeout=int(scenario.params.get("max_seconds", 240)))
        if rc == 127:
            return self._simulated(scenario, cmd_str, "flightsim binary not found", started)
        return FireResult(
            status=FireStatus.FIRED if rc == 0 else FireStatus.ERROR,
            generator=self.key,
            target=scenario.target or (scenario.params.get("module", "")),
            started_at=started,
            ended_at=time.time(),
            command=cmd_str,
            detail=f"flightsim rc={rc}",
            stdout_tail=out[-1500:],
            reason="" if rc == 0 else f"flightsim rc={rc}",
        )
