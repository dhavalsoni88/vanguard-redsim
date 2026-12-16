"""
PCAP replay generator (tcpreplay).

Replays a curated capture onto a lab interface so the sensor sees exactly the
traffic in the file. This is the "I have the attacked PCAP but not the customer
infrastructure" path. tcpreplay replays packets; it does not execute payloads on
any host.

params:
  pcap: path to the .pcap/.pcapng file (required)
  iface: interface to replay on (required, e.g. eth1 mirrored to the sensor)
  mbps: replay rate in Mbps (default 10)
  loop: repeat count (default 1)
  rewrite_dst: optional IP to rewrite destinations to (must be in lab scope)
"""
from __future__ import annotations

import os
import time
from typing import List, Tuple

from ..models import FireResult, FireStatus, Scenario
from .base import Generator


class PcapReplayGenerator(Generator):
    key = "pcap_replay"
    label = "PCAP replay (tcpreplay)"

    def tool_available(self):
        path = self._which(self.settings.tcpreplay_path)
        if path:
            return True, path
        return False, f"tcpreplay not found (looked for '{self.settings.tcpreplay_path}')"

    def precheck(self, scenario: Scenario) -> Tuple[bool, str]:
        pcap = scenario.params.get("pcap")
        iface = scenario.params.get("iface")
        if not pcap:
            return False, "params.pcap is required"
        if not iface:
            return False, "params.iface is required"
        if not os.path.isfile(pcap):
            return False, f"pcap not found: {pcap}"
        rewrite = scenario.params.get("rewrite_dst")
        if rewrite:
            chk = self.inventory.check(rewrite, allow_egress=scenario.allow_egress)
            if not chk.ok:
                return False, f"rewrite_dst {rewrite}: {chk.reason}"
        return True, iface

    def _build_cmd(self, scenario: Scenario) -> List[str]:
        p = scenario.params
        cmd = [
            self.settings.tcpreplay_path,
            "-i", str(p["iface"]),
            "--mbps", str(p.get("mbps", 10)),
            "--loop", str(p.get("loop", 1)),
            str(p["pcap"]),
        ]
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
            return self._simulated(scenario, cmd_str, "tcpreplay binary not found", started)
        return FireResult(
            status=FireStatus.FIRED if rc == 0 else FireStatus.ERROR,
            generator=self.key,
            target=scenario.params.get("rewrite_dst") or scenario.target or scenario.params.get("iface", ""),
            started_at=started,
            ended_at=time.time(),
            command=cmd_str,
            detail=f"tcpreplay rc={rc}",
            stdout_tail=out[-1500:],
            reason="" if rc == 0 else f"tcpreplay rc={rc}",
        )
