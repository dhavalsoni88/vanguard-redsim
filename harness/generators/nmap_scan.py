"""
Nmap generator — drives the installed `nmap` binary to produce the recon /
scan / sweep traffic patterns an NDR scores as port-scan, port-sweep,
darknet-scan and service-recon detections.

A subprocess wrapper around an established tool; fires only at allowlisted lab
targets (a single host, or a CIDR/range for sweeps, validated via check_scope).

params:
  profile: port_scan | port_sweep | darknet | rdp_recon | rpc_recon | smb_recon
           | full | raw  (sets nmap flags; 'raw' uses params.flags verbatim)
  ports:   port spec, e.g. "1-1024" or "445" (applied for port_scan / port_sweep)
  flags:   list[str] extra nmap flags (or the whole flag set when profile=raw)
  max_seconds: timeout (default 240)
"""
from __future__ import annotations

import time
from typing import List, Tuple

from ..models import FireResult, FireStatus, Scenario
from .base import Generator

# profile -> base nmap flags. Port specs for port_scan / port_sweep come from
# params.ports; the recon profiles fix their own ports via --script targets.
_PROFILES = {
    "port_scan":  ["-sS", "-T4", "-Pn"],                        # many ports, few hosts
    "port_sweep": ["-sS", "-T4", "-Pn", "-n"],                  # one/few ports across a range
    "darknet":    ["-sS", "-T3", "-Pn", "--top-ports", "20"],   # probe range incl. dark IPs
    "rdp_recon":  ["-sS", "-T4", "-Pn", "-p", "3389", "--script", "rdp-ntlm-info"],
    "rpc_recon":  ["-sS", "-T4", "-Pn", "-p", "135,593", "--script", "msrpc-enum"],
    "smb_recon":  ["-sS", "-T4", "-Pn", "-p", "139,445", "--script", "smb-enum-shares,smb-enum-users"],
    "full":       ["-sS", "-sV", "-T4", "-Pn"],
}
# profiles whose ports are fixed by the profile itself (don't append params.ports)
_FIXED_PORTS = {"rdp_recon", "rpc_recon", "smb_recon", "darknet"}


class NmapGenerator(Generator):
    key = "nmap"
    label = "Nmap scan/recon"

    def tool_available(self):
        path = self._which(self.settings.nmap_path)
        if path:
            return True, path
        return False, f"nmap not found (looked for '{self.settings.nmap_path}')"

    def precheck(self, scenario: Scenario) -> Tuple[bool, str]:
        if not scenario.target:
            return False, "target required (host, CIDR, or range)"
        chk = self.inventory.check_scope(scenario.target, allow_egress=scenario.allow_egress)
        if not chk.ok:
            return False, chk.reason
        return True, chk.resolved_ip or scenario.target

    def _build_cmd(self, scenario: Scenario) -> List[str]:
        p = scenario.params
        profile = str(p.get("profile", "port_scan"))
        cmd = [self.settings.nmap_path]
        if profile == "raw":
            cmd += [str(x) for x in p.get("flags", [])]
        else:
            cmd += list(_PROFILES.get(profile, _PROFILES["port_scan"]))
            cmd += [str(x) for x in p.get("flags", [])]
            if p.get("ports") and profile not in _FIXED_PORTS:
                cmd += ["-p", str(p["ports"])]
        cmd += [scenario.target]
        return cmd

    def fire(self, scenario: Scenario) -> FireResult:
        started = time.time()
        ok, info = self.precheck(scenario)
        if not ok:
            return self._skipped(scenario, f"allowlist: {info}", started)

        cmd = self._build_cmd(scenario)
        cmd_str = " ".join(cmd)

        if self.settings.dry_run:
            return self._simulated(scenario, cmd_str, "global dry_run", started)
        available, why = self.tool_available()
        if not available:
            return self._simulated(scenario, cmd_str, why, started)

        rc, out = self._run(cmd, timeout=int(scenario.params.get("max_seconds", 240)))
        if rc == 127:
            return self._simulated(scenario, cmd_str, "nmap binary not found", started)
        # nmap rc 0 = ok; it can exit 1 on some host states but still emit scan traffic.
        return FireResult(
            status=FireStatus.FIRED if rc in (0, 1) else FireStatus.ERROR,
            generator=self.key, target=scenario.target,
            started_at=started, ended_at=time.time(),
            command=cmd_str, detail=f"nmap rc={rc}", stdout_tail=out[-1500:],
            reason="" if rc in (0, 1) else f"nmap rc={rc}",
        )
