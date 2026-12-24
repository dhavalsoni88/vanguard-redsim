#!/usr/bin/env python3
"""
Vanguard-RedSim CLI.

Usage:
  python cli.py list
  python cli.py run <scenario-id> [--dwell N] [--dry-run]
  python cli.py suite [--tags demo] [--dwell N] [--dry-run]
  python cli.py runs
  python cli.py show <run-id>
  python cli.py doctor
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
from typing import List

from config import get_settings
from harness.scenarios import load_scenarios
from harness.orchestrator import Orchestrator
from harness.store import RunStore
from harness.models import Scenario, ScenarioOutcome

SCEN_DIR = os.path.join(os.path.dirname(__file__), "scenarios")

_OUTCOME_GLYPH = {
    "HIT": "\033[92mHIT \033[0m",
    "MISS": "\033[91mMISS\033[0m",
    "PARTIAL": "\033[93mPART\033[0m",
    "NOT_FIRED": "\033[90mSKIP\033[0m",
    "UNSCORED": "\033[94m----\033[0m",
}


def _glyph(o: str) -> str:
    if not sys.stdout.isatty():
        return o
    return _OUTCOME_GLYPH.get(o, o)


def _orchestrator(settings):
    # A closed terminal or a kill must unwind like Ctrl-C does, or the attack tool keeps going.
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: sys.exit(1))
    store = RunStore(settings.resolved_data_dir())

    def sink(run_id, scenario_id, stage, message):
        print(f"  [{stage:<7}] {scenario_id}: {message}")

    return Orchestrator(settings, store=store, event_sink=sink), store


def cmd_list(args):
    scens = load_scenarios(SCEN_DIR, get_settings().hosts)
    if not scens:
        print("no scenarios found")
        return
    print(f"{'ID':<24} {'TECHNIQUE':<12} {'GENERATOR':<16} TARGET")
    print("-" * 72)
    for s in scens.values():
        print(f"{s.id:<24} {s.technique:<12} {s.generator:<16} {s.target}")


def cmd_run(args):
    settings = get_settings()
    if args.dry_run:
        settings.dry_run = True
    scens = load_scenarios(SCEN_DIR, get_settings().hosts)
    sc = scens.get(args.scenario)
    if not sc:
        print(f"unknown scenario: {args.scenario}")
        sys.exit(2)
    orch, _ = _orchestrator(settings)
    print(f"\n== running {sc.name} ({sc.technique}) ==")
    res = orch.run_scenario(sc, dwell_override=args.dwell, explain=args.explain, tune=args.tune)
    _print_result(res)


def cmd_suite(args):
    settings = get_settings()
    if args.dry_run:
        settings.dry_run = True
    scens = list(load_scenarios(SCEN_DIR, get_settings().hosts).values())
    if args.tags:
        want = set(args.tags.split(","))
        scens = [s for s in scens if want & set(s.tags)]
    if not scens:
        print("no scenarios match")
        return
    orch, _ = _orchestrator(settings)
    print(f"\n== running suite of {len(scens)} scenario(s) ==")
    card = orch.run_suite(scens, dwell_override=args.dwell, explain=args.explain, tune=args.tune)
    print("\n" + "=" * 72)
    print(f"RUN {card.run_id}   coverage={card.coverage_pct}%   "
          f"hits={card.hits}  misses={card.misses}  total={card.total}")
    print("=" * 72)
    for r in card.results:
        lat = f"{r.detection_latency_s:>5}s" if r.detection_latency_s is not None else "   -- "
        print(f"  {_glyph(r.outcome.value)}  {r.scenario_name:<42} {lat}")


def cmd_runs(args):
    settings = get_settings()
    store = RunStore(settings.resolved_data_dir())
    rows = store.recent_runs()
    if not rows:
        print("no runs yet")
        return
    print(f"{'RUN':<14} {'COVERAGE':<9} {'HITS':<5} {'MISS':<5} TOTAL")
    for r in rows:
        print(f"{r['run_id']:<14} {str(r['coverage_pct'])+'%':<9} "
              f"{r['hits']:<5} {r['misses']:<5} {r['total']}")


def cmd_show(args):
    settings = get_settings()
    store = RunStore(settings.resolved_data_dir())
    card = store.get_run(args.run_id)
    if not card:
        print("run not found")
        return
    print(json.dumps(card, indent=2))


def cmd_coverage(args):
    from harness import coverage
    from harness.inventory import LabInventory
    from harness.generators import build_registry
    settings = get_settings()
    inv = LabInventory(settings.scopes_list, settings.egress_mode,
                       getattr(settings, "allow_public_targets", False))
    gens = build_registry(settings, inv)
    ready = {k: g.tool_available()[0] for k, g in gens.items()}
    glyph = {"covered": "\033[92m●\033[0m" if sys.stdout.isatty() else "[covered]",
             "tool": "\033[93m○\033[0m" if sys.stdout.isatty() else "[tool]   ",
             "pcap": "\033[94m◆\033[0m" if sys.stdout.isatty() else "[pcap]   ",
             "behavioral": "\033[90m–\033[0m" if sys.stdout.isatty() else "[behav]  "}
    cats = coverage.by_category()
    for cat in ["C2", "Recon", "Lateral", "Exfil"]:
        print(f"\n== {cat} ==")
        for (name, _c, attack, gen, how, status) in cats.get(cat, []):
            rdy = "" if status in ("behavioral",) else ("✓" if ready.get(gen) else "·")
            print(f"  {glyph[status]} {name:<42} {attack:<12} {gen:<14} {rdy} {how}")
    s = coverage.summarize()
    print("\n" + "=" * 60)
    print(f"  {s['total']} network detections mapped")
    print(f"  covered now : {s['by_status']['covered']}")
    print(f"  +install tool: {s['by_status']['tool']}")
    print(f"  via pcap re-origin: {s['by_status']['pcap']}")
    print(f"  behavioral (needs baselined env): {s['by_status']['behavioral']}")
    print(f"  => reachable: {s['reachable']}/{s['total']} = {s['reachable_pct']}%")
    print("  legend: ● covered  ○ install a tool  ◆ pcap re-origin  – behavioral")


def cmd_serve(args):
    import uvicorn
    print(f"Vanguard-RedSim console on http://{args.host}:{args.port}")
    uvicorn.run("web.server:app", host=args.host, port=args.port, log_level="info")


def cmd_password(args):
    """Set or reset the web console password. Signs every browser out."""
    import getpass
    from web import auth
    first = getpass.getpass("New console password: ")
    if first != getpass.getpass("Again: "):
        sys.exit("The two did not match. Nothing was changed.")
    try:
        print(f"Saved to {auth.set_password(first)}")
    except ValueError as e:
        sys.exit(f"{e}. Nothing was changed.")


def cmd_doctor(args):
    settings = get_settings()
    from harness.inventory import LabInventory
    from harness.generators import build_registry
    inv = LabInventory(settings.scopes_list, settings.egress_mode,
                       getattr(settings, "allow_public_targets", False))
    gens = build_registry(settings, inv)
    print("Vanguard-RedSim doctor")
    print(f"  data dir       : {settings.resolved_data_dir()}")
    print(f"  lab scopes     : {settings.scopes_list}")
    print(f"  egress mode    : {settings.egress_mode}")
    print(f"  dry_run        : {settings.dry_run}")
    print(f"  NDR         : {'configured' if settings.ndr_configured else 'NOT configured'}"
          f"{' (MOCK)' if getattr(settings,'ndr_mock',False) else ''}")
    from harness.llm_backend import build_backend
    backend = build_backend(settings)
    ok, info = backend.available()
    print(f"  LLM backend    : {backend.name} — {'ready' if ok else 'unavailable'}: {info}")
    if backend.name == "claude_code":
        print(f"    model tiers  : simple={settings.model_simple}  "
              f"moderate={settings.model_moderate}  complex={settings.model_complex}")
    print("  generators:")
    for key, g in gens.items():
        ok, info = g.tool_available()
        print(f"    {key:<16} {'ready' if ok else 'unavailable'} — {info}")


def _print_result(res):
    print(f"\n  outcome : {res.outcome.value}")
    print(f"  fire    : {res.fire.status.value}  {res.fire.reason or res.fire.detail}")
    if res.fire.command:
        print(f"  command : {res.fire.command}")
    print(f"  expected: {res.expected}")
    print(f"  observed: {res.observed_types}")
    if res.detection_latency_s is not None:
        print(f"  latency : {res.detection_latency_s}s")
    for d in res.matched_detections:
        print(f"    + detection: {d.detection_type} (threat={d.threat}, certainty={d.certainty})")
    if res.notes:
        print(f"  notes   : {res.notes}")
    _print_analysis(res.analysis)


def _print_analysis(a):
    if not a:
        return
    print(f"\n  ── Analysis: {a.get('title','')} [{a.get('tactic','')}] ──")
    print(f"  How it was exploited:")
    print(f"    {a.get('how_exploited','')}")
    if a.get("narrative"):
        print(f"  Analyst narrative (model: {a.get('narrative_model')}):")
        for line in a["narrative"].splitlines():
            print(f"    {line}")
    elif a.get("narrative_detail"):
        print(f"  (LLM narrative off/unavailable: {a['narrative_detail']})")
    print(f"  Mitigations:")
    for m in a.get("mitigations", []):
        print(f"    • {m['control']} — {m['detail']}")
        print(f"        frameworks: {', '.join(m['frameworks'])}")


def main(argv: List[str] = None):
    p = argparse.ArgumentParser(prog="vanguard-redsim")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list").set_defaults(func=cmd_list)

    r = sub.add_parser("run")
    r.add_argument("scenario")
    r.add_argument("--dwell", type=int, default=None)
    r.add_argument("--dry-run", action="store_true")
    r.add_argument("--explain", action="store_true", help="generate Claude analysis narrative (uses your plan's usage)")
    r.add_argument("--tune", action="store_true", help="re-shape the traffic until the sensor detects it (uses recipes, then your LLM backend)")
    r.set_defaults(func=cmd_run)

    s = sub.add_parser("suite")
    s.add_argument("--tags", default=None)
    s.add_argument("--dwell", type=int, default=None)
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--explain", action="store_true", help="generate Claude analysis narrative (uses your plan's usage)")
    s.add_argument("--tune", action="store_true", help="re-shape each attack's traffic until the sensor detects it")
    s.set_defaults(func=cmd_suite)

    sub.add_parser("runs").set_defaults(func=cmd_runs)

    sh = sub.add_parser("show")
    sh.add_argument("run_id")
    sh.set_defaults(func=cmd_show)

    sv = sub.add_parser("serve")
    sv.add_argument("--host", default="0.0.0.0")
    sv.add_argument("--port", type=int, default=8077)
    sv.set_defaults(func=cmd_serve)

    sub.add_parser("password", help="set or reset the web console password").set_defaults(func=cmd_password)

    sub.add_parser("coverage").set_defaults(func=cmd_coverage)

    sub.add_parser("doctor").set_defaults(func=cmd_doctor)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
