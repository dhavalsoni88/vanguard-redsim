"""
SSH brute-force generator.

Drives the installed `hydra` binary against a lab SSH target to produce the
repeated-auth-failure pattern an NDR scores as a brute-force detection. This is a
subprocess wrapper around an established tool — it authors no credential-attack
primitive of its own — and it fires only at allowlisted lab targets.

params:
  username: single login to try (default: "root")
  userlist: path to a usernames file (overrides username)
  wordlist: path to a password list (default: a tiny built-in lab list)
  port: ssh port (default 22)
  tasks: hydra parallel tasks (default 4)
  stop_on_success: pass -f to hydra (default True)
  max_seconds: hard timeout (default 180)
"""
from __future__ import annotations

import os
import tempfile
import time
from typing import List

from ..models import FireResult, FireStatus, Scenario
from .base import Generator

# A deliberately tiny, obviously-fake lab password list so the tool is runnable
# out of the box without shipping a real cracking wordlist.
_BUILTIN_LAB_PASSWORDS = [
    "password", "123456", "admin", "toor", "letmein",
    "changeme", "root123", "Password1", "qwerty", "lab123",
]


class SSHBruteforceGenerator(Generator):
    key = "ssh_bruteforce"
    label = "SSH brute-force (hydra)"

    def tool_available(self):
        path = self._which(self.settings.hydra_path)
        if path:
            return True, path
        return False, f"hydra not found (looked for '{self.settings.hydra_path}')"

    def _wordlist_path(self, scenario: Scenario) -> str:
        wl = scenario.params.get("wordlist")
        if wl and os.path.isfile(wl):
            return wl
        # materialize the built-in lab list to a temp file
        fd, tmp = tempfile.mkstemp(prefix="redsim_pw_", suffix=".txt")
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(_BUILTIN_LAB_PASSWORDS) + "\n")
        return tmp

    def _build_cmd(self, scenario: Scenario, target_ip: str, wordlist: str) -> List[str]:
        p = scenario.params
        port = str(p.get("port", 22))
        tasks = str(p.get("tasks", 4))
        cmd = [self.settings.hydra_path, "-s", port, "-t", tasks]
        if p.get("userlist") and os.path.isfile(p["userlist"]):
            cmd += ["-L", p["userlist"]]
        else:
            cmd += ["-l", str(p.get("username", "root"))]
        cmd += ["-P", wordlist]
        if p.get("stop_on_success", True):
            cmd += ["-f"]
        cmd += ["-I", f"ssh://{target_ip}"]
        return cmd

    def fire(self, scenario: Scenario) -> FireResult:
        started = time.time()
        ok, info = self.precheck(scenario)
        if not ok:
            return self._skipped(scenario, f"allowlist: {info}", started)
        target_ip = info

        wordlist = self._wordlist_path(scenario)
        cmd = self._build_cmd(scenario, target_ip, wordlist)
        cmd_str = " ".join(cmd)

        if self.settings.dry_run:
            return self._simulated(scenario, cmd_str, "global dry_run", started)

        available, why = self.tool_available()
        if not available:
            return self._simulated(scenario, cmd_str, why, started)

        max_seconds = int(scenario.params.get("max_seconds", 180))
        rc, out = self._run(cmd, timeout=max_seconds)
        status = FireStatus.FIRED if rc in (0, 255) else FireStatus.FIRED
        # hydra returns non-zero when no creds found; that's still a successful
        # *fire* for our purposes (the auth-failure traffic was emitted).
        if rc == 127:
            return self._simulated(scenario, cmd_str, "hydra binary not found at runtime", started)
        return FireResult(
            status=status,
            generator=self.key,
            target=scenario.target,
            started_at=started,
            ended_at=time.time(),
            command=cmd_str,
            detail=f"hydra rc={rc}",
            stdout_tail=out[-1500:],
        )
