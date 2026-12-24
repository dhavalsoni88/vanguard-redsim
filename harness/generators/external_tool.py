"""
Generic external-tool generator.

Runs an allowlisted command the lab operator supplies, with the lab target
substituted in — the extension point for the established offensive-security tools
a purple-team lab already has installed (Impacket's GetUserSPNs / ntlmrelayx /
wmiexec / secretsdump, CrackMapExec / NetExec, kerbrute, sqlmap, hping3, …). The
tool itself is whatever the operator names; this adapter adds target substitution,
allowlist enforcement, and the dry-run / graceful-missing behavior of the bench.

It authors no exploit logic of its own — it orchestrates tools the operator chose
and installed, constrained to allowlisted lab targets.

params:
  command     : command template (required). {target}, {ip}, {source_ip} and the lab
                login {domain}, {user}, {password} are substituted.
                e.g. "GetUserSPNs.py {domain}/{user}:{password} -dc-ip {target} -request"
  label       : friendly name for the tool (optional)
  needs_target: allowlist-check scenario.target (default true)
  max_seconds : timeout (default 240)
"""
from __future__ import annotations

import re
import shlex
import time
from typing import List, Tuple

from ..models import FireResult, FireStatus, Scenario
from .base import Generator


class ExternalToolGenerator(Generator):
    key = "external_tool"
    label = "external tool (operator-supplied)"

    def tool_available(self):
        # Availability is per-scenario (depends on the command); report generic readiness.
        return True, "resolves the tool from each scenario's command"

    def _tool_binary(self, scenario: Scenario) -> str:
        cmd = scenario.params.get("command", "")
        toks = shlex.split(cmd) if cmd else []
        return toks[0] if toks else ""

    def precheck(self, scenario: Scenario) -> Tuple[bool, str]:
        if not scenario.params.get("command"):
            return False, "params.command is required"
        if scenario.params.get("needs_target", True):
            if not scenario.target:
                return False, "scenario.target required (set needs_target: false to skip)"
            chk = self.inventory.check_scope(scenario.target, allow_egress=scenario.allow_egress)
            if not chk.ok:
                return False, chk.reason
            return True, chk.resolved_ip or scenario.target
        return True, "no target check"

    def _build_cmd(self, scenario: Scenario) -> List[str]:
        s = self.settings
        values = {"target": scenario.target or "", "ip": scenario.target or "",
                  "source_ip": str(scenario.params.get("source_ip", "")),
                  "domain": s.lab_domain, "user": s.lab_user, "password": s.lab_password}
        # Split first, so a password with a space or a quote stays one argument.
        return [re.sub(r"\{(\w+)\}", lambda m: values.get(m[1], m[0]), tok)
                for tok in shlex.split(scenario.params["command"])]

    def _hide(self, text: str) -> str:
        """Results are stored, shown and exported: keep the lab password out of them."""
        password = self.settings.lab_password
        return text.replace(password, "****") if password else text

    def fire(self, scenario: Scenario) -> FireResult:
        started = time.time()
        ok, info = self.precheck(scenario)
        if not ok:
            return self._skipped(scenario, info, started)

        cmd = self._build_cmd(scenario)
        cmd_str = self._hide(" ".join(cmd))
        binary = cmd[0] if cmd else ""

        if self.settings.dry_run:
            return self._simulated(scenario, cmd_str, "global dry_run", started)

        if binary and not self._which(binary):
            return self._simulated(scenario, cmd_str, f"'{binary}' not found on PATH", started)

        rc, out = self._run(cmd, timeout=int(scenario.params.get("max_seconds", 240)))
        if rc == 127:
            return self._simulated(scenario, cmd_str, f"'{binary}' not found at runtime", started)
        return FireResult(
            status=FireStatus.FIRED if rc == 0 else FireStatus.FIRED,  # ran => traffic emitted
            generator=self.key, target=scenario.target,
            started_at=started, ended_at=time.time(), command=cmd_str,
            detail=f"{binary} rc={rc}", stdout_tail=self._hide(out)[-1500:],
        )
