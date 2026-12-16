"""
NDR detection canary — instant, safe, vendor-documented detection triggers.

Some NDR detections can be lit up deterministically with a trivial, benign signal
that needs no attack tooling at all — the sensor keys on a protocol artifact (an
HTTP user-agent, a header, a well-known name) rather than on a real payload. This
adapter ships a small catalog of such triggers taken from published NDR-vendor
"triggering detections for testing" analyst guidance, so an operator can
demonstrate a named detection in seconds instead of installing Impacket/flightsim.

Everything here is a canary, not an attack: it emits a normal request whose only
notable property is a recognizable string. No mining, scanning, payload, or
exfiltration is performed. BUT this detection models a host reaching OUTBOUND to
the internet, so the request must actually reach a real external destination for
the sensor to see the mining user-agent on egress. That means it needs controlled
egress (egress_mode != sealed AND REDSIM_ALLOW_PUBLIC_TARGETS=1); in a sealed lab
precheck refuses it with that reason rather than firing into a dead internal host.

params:
  signature : catalog key (required), e.g. "crypto_mining"
  target    : in-scope lab host that receives the request (allowlist-checked)
  repeat    : how many times to send (default 3, to clear detection thresholds)
  scheme    : "http" (default) — the documented triggers are plain HTTP
"""
from __future__ import annotations

import time
from typing import Dict, List, Tuple

from ..models import FireResult, FireStatus, Scenario
from .base import Generator


# Catalog of documented safe triggers. Each entry yields one or more curl user
# agents; the detection fires on the user-agent string crossing the sensor.
# Source: published NDR-vendor analyst guidance for triggering test detections.
_CANARIES: Dict[str, Dict] = {
    "crypto_mining": {
        "detection": "Cryptocurrency Mining",
        "technique": "T1496",
        "user_agents": ["cpuminger", "cgminer"],
        "note": "mining-tool user agents on outbound HTTP",
    },
}


class NDRCanaryGenerator(Generator):
    key = "ndr_canary"
    label = "NDR detection canary (safe triggers)"

    def tool_available(self) -> Tuple[bool, str]:
        curl = self._which("curl")
        if curl:
            sigs = ", ".join(sorted(_CANARIES))
            return True, f"curl @ {curl} — triggers: {sigs}"
        return False, "curl not found on PATH"

    def precheck(self, scenario: Scenario) -> Tuple[bool, str]:
        sig = scenario.params.get("signature")
        if not sig:
            return False, "params.signature is required (e.g. crypto_mining)"
        if sig not in _CANARIES:
            return False, f"unknown signature '{sig}'; known: {', '.join(sorted(_CANARIES))}"
        if not scenario.target:
            return False, "scenario.target (an in-scope lab host) is required"
        chk = self.inventory.check_scope(
            scenario.target, allow_hosts=getattr(self.settings, 'canary_egress_list', []),
            allow_egress=scenario.allow_egress)
        if not chk.ok:
            return False, chk.reason
        return True, chk.resolved_ip or scenario.target

    def _commands(self, scenario: Scenario, ip: str) -> List[List[str]]:
        sig = _CANARIES[scenario.params["signature"]]
        scheme = str(scenario.params.get("scheme", "http"))
        url = f"{scheme}://{ip}/"
        cmds = []
        for ua in sig["user_agents"]:
            cmds.append(["curl", "-sS", "-m", "5", "-o", "/dev/null",
                         "-A", ua, url])
        return cmds

    def fire(self, scenario: Scenario) -> FireResult:
        started = time.time()
        ok, info = self.precheck(scenario)
        if not ok:
            return self._skipped(scenario, info, started)
        ip = info
        cmds = self._commands(scenario, ip)
        preview = "; ".join(" ".join(c) for c in cmds)

        if self.settings.dry_run:
            return self._simulated(scenario, preview, "global dry_run", started)
        if not self._which("curl"):
            return self._simulated(scenario, preview, "'curl' not found on PATH", started)

        repeat = max(1, int(scenario.params.get("repeat", 3)))
        rc_last, out_last, sent = 0, "", 0
        for _ in range(repeat):
            for cmd in cmds:
                rc_last, out_last = self._run(cmd, timeout=15)
                sent += 1
        det = _CANARIES[scenario.params["signature"]]
        return FireResult(
            status=FireStatus.FIRED,
            generator=self.key,
            target=scenario.target,
            started_at=started,
            ended_at=time.time(),
            command=preview,
            detail=(f"Sent {sent} canary request(s) carrying {det['note']}; "
                    f"expect '{det['detection']}'. (Needs the request to reach the "
                    f"external host so the sensor sees the user-agent on egress.)"),
            reason=f"canary:{scenario.params['signature']}",
        )
