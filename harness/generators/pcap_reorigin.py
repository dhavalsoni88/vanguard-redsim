"""
PCAP re-origination generator.

Takes a customer / red-team capture and rewrites its addresses to lab-valid IPs
before replaying, so a real attack recording drives the lab sensor even though the
original source/destination IPs don't exist in the lab. Pure packet rewriting via
tcprewrite + replay via tcpreplay — no payload is executed on any host.

Three remap modes (params.mode):
  endpoints : collapse all traffic to a single conversation new_src <-> new_dst.
              The simplest "destination only" option — set new_dst (lab target);
              new_src defaults to params.new_src or the scenario-level lab source.
  map       : preserve structure, remap ranges. params.src_map / params.dst_map are
              "oldCIDR:newCIDR" (tcprewrite --srcipmap / --dstipmap).
  pnat      : remap any matching address (src or dst). params.pnat is a list of
              "oldCIDR:newCIDR" (tcprewrite --pnat).

Every NEW (lab) address is allowlist-checked before anything runs. Checksums are
fixed after rewrite (--fixcsum). The rewritten capture is always produced (the
valuable artifact); it is replayed only when an interface is given and not dry-run.

params:
  pcap        : path to the source capture (required)
  mode        : endpoints | map | pnat  (default endpoints)
  new_src     : lab source IP (endpoints mode; optional, defaults to lab_src)
  lab_src     : fallback lab source IP for endpoints mode
  src_map     : "oldCIDR:newCIDR" (map mode)
  dst_map     : "oldCIDR:newCIDR" (map mode)
  pnat        : ["oldCIDR:newCIDR", ...] (pnat mode)
  iface       : replay interface (e.g. eth1 mirrored to the sensor). No iface => rewrite only.
  mbps        : replay rate (default 10)
  loop        : replay loop count (default 1)
  enet_dmac   : optional next-hop MAC for replay
  out_pcap    : optional output path (default: alongside source, .reorigin.pcap)
  max_seconds : timeout (default 300)

scenario.target is the lab destination (new_dst) in endpoints mode.
"""
from __future__ import annotations

import ipaddress
import os
import tempfile
import time
from typing import List, Tuple

from ..models import FireResult, FireStatus, Scenario
from .base import Generator


class PcapReoriginGenerator(Generator):
    key = "pcap_reorigin"
    label = "PCAP re-origination (tcprewrite + tcpreplay)"

    def tool_available(self):
        rw = self._which(getattr(self.settings, "tcprewrite_path", "tcprewrite"))
        rp = self._which(self.settings.tcpreplay_path)
        if rw and rp:
            return True, f"{rw}; {rp}"
        if rw:
            return True, f"{rw} (rewrite only; tcpreplay missing)"
        return False, "tcprewrite not found"

    # ---- validation helpers ----
    def _new_ips(self, scenario: Scenario) -> List[str]:
        """Collect the NEW (lab-side) addresses this scenario will introduce."""
        p = scenario.params
        mode = p.get("mode", "endpoints")
        out: List[str] = []
        if mode == "endpoints":
            new_dst = scenario.target or p.get("new_dst")
            new_src = p.get("new_src") or p.get("lab_src")
            out += [x for x in (new_src, new_dst) if x]
        elif mode == "map":
            for key in ("src_map", "dst_map"):
                spec = p.get(key)
                if spec and ":" in spec:
                    out.append(spec.split(":", 1)[1])
        elif mode == "pnat":
            for spec in p.get("pnat", []) or []:
                if ":" in spec:
                    out.append(spec.split(":", 1)[1])
        return out

    def precheck(self, scenario: Scenario) -> Tuple[bool, str]:
        p = scenario.params
        pcap = p.get("pcap")
        if not pcap:
            return False, "params.pcap is required"
        if not os.path.isfile(pcap):
            return False, f"pcap not found: {pcap}"
        mode = p.get("mode", "endpoints")
        if mode not in ("endpoints", "map", "pnat"):
            return False, f"unknown mode '{mode}'"
        new_ips = self._new_ips(scenario)
        if not new_ips:
            return False, f"mode '{mode}' has no lab-side addresses configured"
        # every lab-side address/range must be in scope
        for item in new_ips:
            target = item.split("/", 1)[0]  # validate the network/host address
            chk = self.inventory.check(target, allow_egress=scenario.allow_egress)
            if not chk.ok:
                return False, f"lab target {item}: {chk.reason}"
        return True, f"{len(new_ips)} lab address(es) validated"

    def _out_path(self, scenario: Scenario) -> str:
        p = scenario.params
        if p.get("out_pcap"):
            return p["out_pcap"]
        src = p["pcap"]
        base = os.path.basename(src).rsplit(".", 1)[0]
        return os.path.join(tempfile.gettempdir(), f"{base}.reorigin.pcap")

    def _prep_cmd(self, scenario: Scenario, cache: str) -> List[str]:
        # tcpprep classifies client/server into a cache file that --endpoints needs
        prep = getattr(self.settings, "tcpprep_path", "tcpprep")
        return [prep, "--auto=first", f"--pcap={scenario.params['pcap']}", f"--cachefile={cache}"]

    def _rewrite_cmd(self, scenario: Scenario, out_pcap: str, cache: str = "") -> List[str]:
        p = scenario.params
        mode = p.get("mode", "endpoints")
        rw = getattr(self.settings, "tcprewrite_path", "tcprewrite")
        cmd = [rw, "--infile", p["pcap"], "--outfile", out_pcap, "--fixcsum"]
        if mode == "endpoints":
            new_dst = scenario.target or p.get("new_dst")
            new_src = p.get("new_src") or p.get("lab_src")
            cmd += ["--endpoints", f"{new_src}:{new_dst}"]
            if cache:
                cmd += ["--cachefile", cache]
        elif mode == "map":
            if p.get("src_map"):
                cmd += ["--srcipmap", p["src_map"]]
            if p.get("dst_map"):
                cmd += ["--dstipmap", p["dst_map"]]
        elif mode == "pnat":
            cmd += ["--pnat", ",".join(p.get("pnat", []))]
        if p.get("enet_dmac"):
            cmd += ["--enet-dmac", p["enet_dmac"]]
        return cmd

    def _replay_cmd(self, scenario: Scenario, pcap: str) -> List[str]:
        p = scenario.params
        return [
            self.settings.tcpreplay_path,
            "-i", str(p["iface"]),
            "--mbps", str(p.get("mbps", 10)),
            "--loop", str(p.get("loop", 1)),
            pcap,
        ]

    def fire(self, scenario: Scenario) -> FireResult:
        started = time.time()
        ok, info = self.precheck(scenario)
        if not ok:
            return self._skipped(scenario, info, started)

        out_pcap = self._out_path(scenario)
        mode = scenario.params.get("mode", "endpoints")
        cache = ""
        if mode == "endpoints":
            cache = out_pcap + ".cache"
        rewrite_cmd = self._rewrite_cmd(scenario, out_pcap, cache)
        iface = scenario.params.get("iface")
        replay_note = f" then replay on {iface}" if iface else " (rewrite only; no iface)"
        full_cmd = " ".join(rewrite_cmd) + replay_note

        if self.settings.dry_run:
            return self._simulated(scenario, full_cmd, "global dry_run", started)

        available, why = self.tool_available()
        if not available:
            return self._simulated(scenario, full_cmd, why, started)

        # Step 0: endpoints mode needs a tcpprep cache classifying client/server
        if cache:
            prc, pout = self._run(self._prep_cmd(scenario, cache),
                                  timeout=int(scenario.params.get("max_seconds", 300)))
            if prc not in (0,):
                return FireResult(
                    status=FireStatus.ERROR, generator=self.key, target=scenario.target,
                    started_at=started, ended_at=time.time(), command=" ".join(self._prep_cmd(scenario, cache)),
                    detail=f"tcpprep rc={prc}", stdout_tail=pout[-800:], reason="tcpprep failed",
                )

        # Step 1: rewrite (always)
        rc, out = self._run(rewrite_cmd, timeout=int(scenario.params.get("max_seconds", 300)))
        if rc == 127:
            return self._simulated(scenario, full_cmd, "tcprewrite not found at runtime", started)
        if rc != 0 or not os.path.isfile(out_pcap):
            return FireResult(
                status=FireStatus.ERROR, generator=self.key, target=scenario.target,
                started_at=started, ended_at=time.time(), command=" ".join(rewrite_cmd),
                detail=f"tcprewrite rc={rc}", stdout_tail=out[-1000:], reason="rewrite failed",
            )

        detail = f"re-originated -> {out_pcap}"
        # Step 2: replay (only if iface given)
        if iface:
            rc2, out2 = self._run(self._replay_cmd(scenario, out_pcap),
                                  timeout=int(scenario.params.get("max_seconds", 300)))
            if rc2 == 127:
                return FireResult(
                    status=FireStatus.SIMULATED, generator=self.key, target=scenario.target,
                    started_at=started, ended_at=time.time(), command=full_cmd,
                    detail=detail + "; tcpreplay not found", reason="tcpreplay missing",
                )
            status = FireStatus.FIRED if rc2 == 0 else FireStatus.ERROR
            return FireResult(
                status=status, generator=self.key, target=scenario.target,
                started_at=started, ended_at=time.time(), command=full_cmd,
                detail=detail + f"; tcpreplay rc={rc2}", stdout_tail=out2[-1200:],
                reason="" if rc2 == 0 else f"tcpreplay rc={rc2}",
            )

        # rewrite-only success: the re-originated pcap is ready to replay later
        return FireResult(
            status=FireStatus.SIMULATED, generator=self.key, target=scenario.target,
            started_at=started, ended_at=time.time(), command=" ".join(rewrite_cmd),
            detail=detail, reason="no iface: rewrite only (set params.iface to replay)",
        )
