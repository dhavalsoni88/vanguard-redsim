#!/usr/bin/env python3
"""
Offline self-test: exercises the full fire -> collect -> score loop end-to-end
using dry-run generators + the NDR mock, with no external tools or appliance.
"""
from __future__ import annotations

import sys

from config import get_settings
from harness.scenarios import load_scenarios
from harness.orchestrator import Orchestrator
from harness.inventory import LabInventory
from harness.models import Scenario, ScenarioOutcome, FireStatus

import os
SCEN_DIR = os.path.join(os.path.dirname(__file__), "scenarios")

PASS, FAIL = 0, 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name}")


def main():
    settings = get_settings()
    settings.dry_run = True          # nothing actually fires
    settings.ndr_mock = True      # score against canned detections
    settings.lab_scopes = "192.168.10.0/24,192.168.20.0/24"
    settings.egress_mode = "sealed"

    # make dwell instant
    orch = Orchestrator(settings)
    orch._dwell = lambda s: None

    # --- allowlist ---
    inv = LabInventory(settings.scopes_list, "sealed", False)
    check("in-scope lab IP allowed", inv.check("192.168.20.55").ok)
    check("public IP refused in sealed mode", not inv.check("8.8.8.8").ok)
    check("out-of-scope private refused", not inv.check("172.31.0.5").ok)

    # --- scenarios load ---
    scens = load_scenarios(SCEN_DIR, get_settings().hosts)
    check("scenarios loaded (>=13)", len(scens) >= 13)
    check("ssh scenario present", "ssh-bruteforce-ubuntu" in scens)
    check("nmap scenario present", "port-scan-host" in scens)
    check("pcap-reorigin scenario present", "pcap-reorigin-redteam" in scens)

    # --- coverage map sanity ---
    from harness import coverage
    cov = coverage.summarize()
    check("coverage map reachable > 80%", cov["reachable_pct"] > 80.0)
    check("coverage counts sum to total", sum(cov["by_status"].values()) == cov["total"])

    # --- ssh brute-force vertical slice (dry-run + mock) ---
    ssh = scens["ssh-bruteforce-ubuntu"]
    res = orch.run_scenario(ssh)
    check("ssh fire simulated (dry_run)", res.fire.status == FireStatus.SIMULATED)
    check("ssh scored HIT via mock", res.outcome == ScenarioOutcome.HIT)
    check("ssh latency recorded", res.detection_latency_s is not None)
    check("Brute-Force detection matched",
          any("Brute-Force" in d.detection_type for d in res.matched_detections))

    # --- a MISS case: expected detection the mock won't produce ---
    miss = Scenario.from_dict({
        "id": "miss-test", "name": "unknown technique", "generator": "flightsim",
        "target": "192.168.20.9",
        "params": {"module": "c2", "extra": ["--sink", "192.168.20.9"]},
        "expected_detections": ["Nonexistent Detection"],
    })
    # mock only returns detections for the expected list, so "Nonexistent" WILL be
    # produced by mock; to force a real miss we test the scoring function directly.
    from harness.scoring import score_scenario
    from harness.models import FireResult
    import time as _t
    fire = FireResult(status=FireStatus.FIRED, generator="flightsim",
                      target="192.168.20.9", started_at=_t.time(), ended_at=_t.time())
    res_miss = score_scenario(miss, fire, [], collector_configured=True)
    check("empty detections -> MISS", res_miss.outcome == ScenarioOutcome.MISS)

    # --- egress guard: sealed flightsim without sink is skipped ---
    bad = Scenario.from_dict({
        "id": "bad-egress", "name": "no sink", "generator": "flightsim",
        "target": "192.168.20.9", "params": {"module": "c2"},
        "expected_detections": ["Hidden Tunnel"],
    })
    res_bad = orch.run_scenario(bad)
    check("sealed flightsim w/o sink is NOT_FIRED",
          res_bad.outcome == ScenarioOutcome.NOT_FIRED)

    # --- allowlist blocks out-of-scope fire target ---
    oos = Scenario.from_dict({
        "id": "oos", "name": "out of scope", "generator": "ssh_bruteforce",
        "target": "203.0.113.10", "params": {},
        "expected_detections": ["Brute-Force"],
    })
    res_oos = orch.run_scenario(oos)
    check("out-of-scope target refused", res_oos.outcome == ScenarioOutcome.NOT_FIRED)

    # --- unscored when collector off ---
    settings.ndr_mock = False
    orch2 = Orchestrator(settings)
    orch2._dwell = lambda s: None
    res_uns = orch2.run_scenario(ssh)
    check("no collector -> UNSCORED", res_uns.outcome == ScenarioOutcome.UNSCORED)

    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
