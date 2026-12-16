"""
flightsim generator (AlphaSOC).

flightsim is a purpose-built, safe traffic generator for exercising network
security controls: it emits malicious-*looking* traffic (C2 beacons, DGA, DNS
tunneling, data exfil patterns, crypto-mining pool connections, port scans)
without compromising any host. We drive the installed `flightsim` binary.

params:
  module: flightsim module, e.g. c2 | dga | tunnel-dns | miner | scan-ports | sink
  fast: pass --fast (default True)
  extra: list[str] of extra CLI args passed through to flightsim

flightsim calls home to AlphaSOC (api.open.wisdom.alphasoc.net) and reaches real
internet destinations; it has no offline/internal-sink mode, so it CANNOT run in
sealed egress mode. Sealed-lab Cryptocurrency Mining is covered by ndr_canary.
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
        # flightsim always reaches AlphaSOC + internet destinations; no offline
        # mode exists, so a sealed lab cannot run it (fails calling api.open.
        # wisdom.alphasoc.net). Skip clearly instead of erroring opaquely.
        # Either the per-scenario flag OR the blanket REDSIM_FLIGHTSIM_EGRESS
        # setting lets flightsim out while sealed.
        if self.settings.egress_mode == "sealed" and not (
                scenario.allow_egress
                or getattr(self.settings, "allow_flightsim_egress", False)):
            return False, ("flightsim needs internet egress to AlphaSOC "
                           "(api.open.wisdom.alphasoc.net) and cannot run in sealed "
                           "egress mode — enable this scenario's allow_egress (or set "
                           "REDSIM_FLIGHTSIM_EGRESS=1), and the lab firewall must also "
                           "allow the egress; or use the ndr_canary scenario instead")
        if scenario.target:
            chk = self.inventory.check(scenario.target, allow_egress=scenario.allow_egress)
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
            reason="" if rc == 0 else f"flightsim rc={rc}: {(out.strip().splitlines() or [''])[-1][:200]}",
        )
