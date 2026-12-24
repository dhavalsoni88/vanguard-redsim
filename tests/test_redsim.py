"""Unit tests for Vanguard-RedSim."""
import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import unittest
from unittest import mock

from config import get_settings
from harness.inventory import LabInventory
from harness.models import Scenario, FireResult, FireStatus, ScenarioOutcome, ScenarioResult
from harness.scoring import score_scenario
from harness.scenarios import load_scenarios
from harness.orchestrator import Orchestrator

SCEN_DIR = os.path.join(os.path.dirname(__file__), "..", "scenarios")


class TestInventory(unittest.TestCase):
    def setUp(self):
        self.inv = LabInventory(["192.168.20.0/24", "10.0.0.0/8"], "sealed", False)

    def test_in_scope(self):
        self.assertTrue(self.inv.check("192.168.20.55").ok)
        self.assertTrue(self.inv.check("10.4.4.4").ok)

    def test_public_sealed_refused(self):
        self.assertFalse(self.inv.check("1.1.1.1").ok)

    def test_out_of_scope_private_refused(self):
        self.assertFalse(self.inv.check("172.20.0.1").ok)

    def test_controlled_egress_allows_public_when_flagged(self):
        inv = LabInventory(["192.168.20.0/24"], "controlled", True)
        self.assertTrue(inv.check("1.1.1.1").ok)

    def test_controlled_egress_still_blocks_without_flag(self):
        inv = LabInventory(["192.168.20.0/24"], "controlled", False)
        self.assertFalse(inv.check("1.1.1.1").ok)


class TestScoring(unittest.TestCase):
    def _fire(self, status=FireStatus.FIRED):
        return FireResult(status=status, generator="x", target="192.168.20.55",
                          started_at=time.time(), ended_at=time.time())

    def test_skipped_not_fired(self):
        sc = Scenario.from_dict({"id": "a", "generator": "ssh_bruteforce",
                                 "target": "1.1.1.1", "expected_detections": ["Brute-Force"]})
        res = score_scenario(sc, self._fire(FireStatus.SKIPPED), [], True)
        self.assertEqual(res.outcome, ScenarioOutcome.NOT_FIRED)

    def test_unscored_when_collector_off(self):
        sc = Scenario.from_dict({"id": "a", "generator": "ssh_bruteforce",
                                 "target": "192.168.20.55", "expected_detections": ["Brute-Force"]})
        res = score_scenario(sc, self._fire(), [], collector_configured=False)
        self.assertEqual(res.outcome, ScenarioOutcome.UNSCORED)

    def test_miss(self):
        sc = Scenario.from_dict({"id": "a", "generator": "ssh_bruteforce",
                                 "target": "192.168.20.55", "expected_detections": ["Brute-Force"]})
        res = score_scenario(sc, self._fire(), [], True)
        self.assertEqual(res.outcome, ScenarioOutcome.MISS)

    def test_unsent_attack_is_never_a_miss(self):
        sc = Scenario.from_dict({"id": "a", "generator": "nmap",
                                 "target": "192.168.20.55", "expected_detections": ["Brute-Force"]})
        for status in (FireStatus.SIMULATED, FireStatus.ERROR):
            res = score_scenario(sc, self._fire(status), [], True)
            self.assertEqual(res.outcome, ScenarioOutcome.NOT_FIRED)

    def test_nothing_expected_is_unscored(self):
        sc = Scenario.from_dict({"id": "a", "generator": "nmap", "target": "192.168.20.55"})
        self.assertEqual(score_scenario(sc, self._fire(), [], True).outcome, ScenarioOutcome.UNSCORED)

    def test_hit_and_latency(self):
        from harness.models import Detection
        start = time.time()
        fire = FireResult(status=FireStatus.FIRED, generator="x", target="192.168.20.55",
                          started_at=start, ended_at=start)
        det = Detection(detection_id="1", detection_type="Brute-Force Attack",
                        category="lateral", src_ip="192.168.20.55", dst_ips=[],
                        first_timestamp=start + 10)
        sc = Scenario.from_dict({"id": "a", "generator": "ssh_bruteforce",
                                 "target": "192.168.20.55", "expected_detections": ["Brute-Force"]})
        res = score_scenario(sc, fire, [det], True)
        self.assertEqual(res.outcome, ScenarioOutcome.HIT)
        self.assertAlmostEqual(res.detection_latency_s, 10, delta=1)

    def test_partial(self):
        from harness.models import Detection
        start = time.time()
        fire = FireResult(status=FireStatus.FIRED, generator="x", target="192.168.20.9",
                          started_at=start, ended_at=start)
        det = Detection(detection_id="1", detection_type="Hidden Tunnel",
                        category="cc", src_ip="192.168.20.9", dst_ips=[],
                        first_timestamp=start + 5)
        sc = Scenario.from_dict({"id": "c2", "generator": "flightsim", "target": "192.168.20.9",
                                 "expected_detections": ["Hidden Tunnel", "External Remote Access"]})
        res = score_scenario(sc, fire, [det], True)
        self.assertEqual(res.outcome, ScenarioOutcome.PARTIAL)


class TestScenarios(unittest.TestCase):
    def test_all_load(self):
        scens = load_scenarios(SCEN_DIR, get_settings().hosts)
        self.assertGreaterEqual(len(scens), 13)
        for s in scens.values():
            self.assertTrue(s.generator)
            self.assertTrue(s.id)

    def test_generators_resolve(self):
        from harness.generators import build_registry
        from harness.inventory import LabInventory
        s = get_settings()
        gens = build_registry(s, LabInventory(["192.168.20.0/24"]))
        scens = load_scenarios(SCEN_DIR, get_settings().hosts)
        for sc in scens.values():
            self.assertIn(sc.generator, gens, f"{sc.id} -> unknown generator {sc.generator}")


class TestOrchestratorMock(unittest.TestCase):
    def test_ssh_slice_hit(self):
        s = get_settings()
        s.dry_run = True
        s.ndr_mock = True
        s.lab_scopes = "192.168.20.0/24"
        s.egress_mode = "sealed"
        orch = Orchestrator(s)
        orch._dwell = lambda sec: None
        scens = load_scenarios(SCEN_DIR, get_settings().hosts)
        res = orch.run_scenario(scens["ssh-bruteforce-ubuntu"])
        self.assertEqual(res.outcome, ScenarioOutcome.HIT)


class TestMitigationKB(unittest.TestCase):
    def test_all_techniques_covered(self):
        from harness import mitigation_kb
        for t in ["T1110.001", "T1496", "T1071.001", "T1048", "T1558.003"]:
            a = mitigation_kb.analyze(t)
            self.assertTrue(a["how_exploited"])
            self.assertTrue(a["mitigations"])
            for m in a["mitigations"]:
                self.assertTrue(m["frameworks"])

    def test_unknown_technique_generic(self):
        from harness import mitigation_kb
        a = mitigation_kb.analyze("T9999")
        self.assertEqual(a["title"], "Unmapped technique")


class TestModelSwitching(unittest.TestCase):
    def test_complexity_to_model(self):
        s = get_settings()
        s.model_simple, s.model_moderate, s.model_complex = "haiku", "sonnet", "opus"
        self.assertEqual(s.model_for_complexity("simple"), "haiku")
        self.assertEqual(s.model_for_complexity("complex"), "opus")
        self.assertEqual(s.model_for_complexity(None), "sonnet")
        self.assertEqual(s.model_for_complexity("weird"), "sonnet")

    def test_claude_backend_picks_model(self):
        from harness.llm_backend import ClaudeCodeBackend
        s = get_settings()
        s.model_simple, s.model_complex = "haiku", "opus"
        b = ClaudeCodeBackend(s)
        self.assertEqual(b._model("simple"), "haiku")
        self.assertEqual(b._model("complex"), "opus")

    def test_claude_envelope_parse(self):
        from harness.llm_backend import ClaudeCodeBackend
        import json
        ok = ClaudeCodeBackend._parse(json.dumps({"result": "hello there", "is_error": False}), "opus")
        self.assertTrue(ok.ok)
        self.assertEqual(ok.text, "hello there")
        err = ClaudeCodeBackend._parse(json.dumps({"result": "boom", "is_error": True}), "opus")
        self.assertFalse(err.ok)
        plain = ClaudeCodeBackend._parse("just text, not json", "opus")
        self.assertTrue(plain.ok)
        self.assertEqual(plain.text, "just text, not json")
        empty = ClaudeCodeBackend._parse("", "opus")
        self.assertFalse(empty.ok)


class TestCodexBackend(unittest.TestCase):
    def test_build_backend_selects_codex(self):
        from harness.llm_backend import build_backend, CodexBackend
        s = get_settings()
        s.llm_backend = "codex"
        self.assertIsInstance(build_backend(s), CodexBackend)
        s.llm_backend = "none"

    def test_codex_complexity_to_model(self):
        s = get_settings()
        s.codex_model_simple, s.codex_model_moderate, s.codex_model_complex = "mini", "", "big"
        from harness.llm_backend import CodexBackend
        b = CodexBackend(s)
        self.assertEqual(b._model("simple"), "mini")
        self.assertEqual(b._model("complex"), "big")
        self.assertEqual(b._model("moderate"), "")  # blank -> codex default

    def test_codex_unavailable_is_graceful(self):
        from harness.llm_backend import CodexBackend
        s = get_settings()
        s.codex_cli = "definitely-not-a-real-binary-xyz"
        res = CodexBackend(s).reason("hi")
        self.assertFalse(res.ok)
        self.assertIn("not found", res.detail)
        s.codex_cli = "codex"


class TestBackendAuth(unittest.TestCase):
    def test_api_key_mode_requires_key(self):
        from harness.llm_backend import ClaudeCodeBackend
        s = get_settings()
        s.claude_auth = "api_key"
        s.anthropic_api_key = None
        # don't depend on whether the claude CLI is installed: the missing-CLI
        # check runs first, so pin which() to a found path to reach the key check
        from harness import llm_backend
        with mock.patch.object(llm_backend.shutil, "which", return_value="/usr/bin/claude"):
            ok, info = ClaudeCodeBackend(s).available()
        self.assertFalse(ok)
        self.assertIn("API-key", info)
        s.anthropic_api_key = "sk-ant-x"
        # availability now depends only on CLI presence (key is set)
        s.claude_auth = "subscription"
        s.anthropic_api_key = None

    def test_api_key_injected_into_env(self):
        from harness.llm_backend import ClaudeCodeBackend
        s = get_settings()
        s.claude_auth = "api_key"
        s.anthropic_api_key = "sk-ant-ENVTEST"
        env = ClaudeCodeBackend(s)._env()
        self.assertEqual(env.get("ANTHROPIC_API_KEY"), "sk-ant-ENVTEST")
        s.claude_auth = "subscription"
        s.anthropic_api_key = None
        # subscription mode does not inject a key
        self.assertNotIn("ANTHROPIC_API_KEY", {k: v for k, v in ClaudeCodeBackend(s)._env().items()
                                               if k == "ANTHROPIC_API_KEY" and v})


class TestSettingsPersistence(unittest.TestCase):
    def test_env_roundtrip_and_reload(self):
        import tempfile, config
        tmp = tempfile.mkdtemp()
        os.environ["REDSIM_ENV_FILE"] = os.path.join(tmp, ".env")
        try:
            config.apply_env_updates({"REDSIM_LLM_BACKEND": "codex",
                                      "REDSIM_LLM_TIMEOUT": "77"})
            s = config.reload_settings()
            self.assertEqual(s.llm_backend, "codex")
            self.assertEqual(s.llm_timeout, 77)
            body = open(os.environ["REDSIM_ENV_FILE"]).read()
            self.assertIn("REDSIM_LLM_BACKEND=codex", body)
        finally:
            os.environ.pop("REDSIM_ENV_FILE", None)
            os.environ.pop("REDSIM_LLM_BACKEND", None)
            os.environ.pop("REDSIM_LLM_TIMEOUT", None)
            config.reload_settings()


class TestTuner(unittest.TestCase):
    """Recipe seeding (C) and the bounded knob-tuning loop (A)."""

    def test_clean_keeps_only_safe_validated_knobs(self):
        from harness import tuner
        got = tuner.clean("nmap", {"profile": "evil", "ports": "1-1024",
                                   "flags": ["--script=x"], "command": "rm -rf /"})
        self.assertEqual(got, {"ports": "1-1024"})           # bad profile, non-knobs dropped
        self.assertEqual(tuner.clean("nmap", {"profile": "port_sweep", "ports": "70000"}),
                         {"profile": "port_sweep"})          # out-of-range port dropped
        self.assertEqual(tuner.clean("ssh_bruteforce", {"tasks": 999}), {"tasks": 64})  # clamped
        self.assertEqual(tuner.clean("external_tool", {"command": "whoami"}), {})  # nothing tunable

    def test_choose_parses_and_validates_llm_json(self):
        from harness import tuner
        from harness.llm_backend import LLMBackend, LLMResult

        class B(LLMBackend):
            name = "mock"
            def available(self): return True, "mock"
            def reason(self, prompt, complexity="moderate", system=None):
                return LLMResult(ok=True, text='Try this: {"ports": "1-1024", "command": "x"}', model="m")

        sc = Scenario.from_dict({"id": "s", "generator": "nmap", "target": "192.168.20.55",
                                 "params": {"profile": "port_scan", "ports": "80"},
                                 "expected_detections": ["Suspicious Port Scan"]})
        self.assertEqual(tuner.choose(sc, "nothing seen", B()), {"ports": "1-1024"})

    def test_recipe_for_matches_generator_and_detection(self):
        from harness.recipes import recipe_for
        sc = Scenario.from_dict({"id": "s", "generator": "nmap", "target": "192.168.20.55",
                                 "params": {"profile": "full"}, "expected_detections": ["Suspicious Port Scan"]})
        self.assertEqual(recipe_for(sc)["params"]["profile"], "port_scan")
        other = Scenario.from_dict({"id": "s", "generator": "flightsim",
                                    "expected_detections": ["Suspicious Port Scan"]})
        self.assertIsNone(recipe_for(other))  # recipe is nmap, scenario is flightsim

    def _orch(self, backend_knobs=None, detect_when=lambda sc: True):
        """An orchestrator whose fire/collect are stubbed so a lab isn't needed."""
        from copy import copy
        from harness.models import Detection
        from harness.llm_backend import LLMBackend, LLMResult
        import json as _json
        s = copy(get_settings())
        s.ndr_mock, s.dry_run, s.tune_max_iterations = True, True, 3
        s.lab_scopes = "192.168.20.0/24"
        orch = Orchestrator(s)
        orch._dwell = lambda sec: None
        self.fired = []

        def fire(sc):
            self.fired.append(dict(sc.params))
            return FireResult(FireStatus.FIRED, sc.generator, sc.target, time.time(), time.time(),
                              command=f"nmap {sc.params.get('ports')}")
        for g in orch.generators.values():
            g.fire = fire

        def collect(src_ip, dst_ip, window_start, window_end, expected):
            sc = self._current
            return ([Detection("d1", expected[0], "recon", "", [dst_ip], time.time())]
                    if detect_when(sc) else [])
        orch.collector.collect = collect
        orch.collector.configured = lambda: True

        class B(LLMBackend):
            name = "mock" if backend_knobs is not None else "none"
            def available(self): return True, "mock"
            def reason(self, prompt, complexity="moderate", system=None):
                return LLMResult(ok=True, text=_json.dumps(backend_knobs or {}), model="m")
        orch.backend = B()
        # remember the scenario each attempt fires, so collect() can react to its params
        real_attempt = orch._attempt
        def spy(sc, *a, **k):
            self._current = sc
            return real_attempt(sc, *a, **k)
        orch._attempt = spy
        return orch

    def test_recipe_seed_lands_the_first_shot_without_the_llm(self):
        # No LLM backend; the recipe alone fixes ports 80 -> 1-1024 and it HITs.
        orch = self._orch(backend_knobs=None,
                          detect_when=lambda sc: sc.params.get("ports") == "1-1024")
        sc = Scenario.from_dict({"id": "s", "name": "scan", "generator": "nmap", "target": "192.168.20.55",
                                 "params": {"profile": "port_scan", "ports": "80"},
                                 "expected_detections": ["Suspicious Port Scan"]})
        res = orch.run_scenario(sc, tune=True)
        self.assertEqual(res.outcome, ScenarioOutcome.HIT)
        self.assertEqual(self.fired, [{"profile": "port_scan", "ports": "1-1024"}])  # one shot, seeded

    def test_loop_tunes_until_detected(self):
        # No recipe for this detection; the model must widen the ports to trip it.
        orch = self._orch(backend_knobs={"ports": "1-1024"},
                          detect_when=lambda sc: sc.params.get("ports") == "1-1024")
        sc = Scenario.from_dict({"id": "s", "name": "scan", "generator": "nmap", "target": "192.168.20.55",
                                 "params": {"profile": "port_scan", "ports": "80"},
                                 "expected_detections": ["Novel Scan Pattern"]})
        res = orch.run_scenario(sc, tune=True)
        self.assertEqual(res.outcome, ScenarioOutcome.HIT)
        self.assertEqual([f["ports"] for f in self.fired], ["80", "1-1024"])  # missed, then tuned

    def test_loop_stops_when_nothing_new_is_proposed(self):
        # Model keeps proposing the same ports; the loop must not fire forever.
        orch = self._orch(backend_knobs={"ports": "80"}, detect_when=lambda sc: False)
        sc = Scenario.from_dict({"id": "s", "name": "scan", "generator": "nmap", "target": "192.168.20.55",
                                 "params": {"profile": "port_scan", "ports": "80"},
                                 "expected_detections": ["Novel Scan Pattern"]})
        res = orch.run_scenario(sc, tune=True)
        self.assertEqual(res.outcome, ScenarioOutcome.MISS)
        self.assertEqual(self.fired, [{"profile": "port_scan", "ports": "80"}])  # fired once, no change

    def test_behavioral_detection_is_not_tuned(self):
        from harness import coverage, tuner
        behavioral = next(n for (n, _c, _a, _g, _h, st) in coverage.ENTRIES if st == "behavioral")
        sc = Scenario.from_dict({"id": "s", "generator": "nmap", "target": "192.168.20.55",
                                 "params": {"profile": "port_scan"}, "expected_detections": [behavioral]})
        self.assertTrue(tuner.is_behavioral(sc))
        orch = self._orch(backend_knobs={"ports": "1-1024"}, detect_when=lambda sc: False)
        orch.run_scenario(sc, tune=True)
        self.assertEqual(len(self.fired), 1)  # one shot, no tuning loop


class TestLab(unittest.TestCase):
    """The lab's own addresses and login, set in the console and kept in .env."""

    def setUp(self):
        import tempfile, config
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(config.reload_settings)  # runs after the environment is put back
        env = mock.patch.dict(os.environ, {"REDSIM_ENV_FILE": os.path.join(tmp.name, ".env")})
        env.start()
        self.addCleanup(env.stop)

    def test_odd_passwords_survive_a_restart(self):
        import config
        from dotenv import dotenv_values
        for value in ("Lab123!", "a #b", "it's", 'say "hi"', "back\\slash", "back\\'both", "$HOME", " pad ", "#x", "a=b", ""):
            path = config.apply_env_updates({"REDSIM_LAB_PASSWORD": value})
            self.assertEqual(dotenv_values(path)["REDSIM_LAB_PASSWORD"], value)
            del os.environ["REDSIM_LAB_PASSWORD"]  # as after a restart: only the file is left
            self.assertEqual(config.reload_settings().lab_password, value)
        before = path.read_text()
        for value in ("x\nREDSIM_LAB_SCOPES=0.0.0.0/0", "${HOME}"):
            with self.assertRaises(ValueError):
                config.apply_env_updates({"REDSIM_LAB_PASSWORD": value})
        self.assertEqual(path.read_text(), before)

    def test_every_scenario_follows_the_lab_hosts(self):
        import config
        os.environ["REDSIM_LAB_HOSTS"] = "windows_server=10.1.1.30, traffic_sink=10.1.1.9"
        scens = load_scenarios(SCEN_DIR, config.reload_settings().hosts)
        self.assertEqual(scens["rdp-recon"].target, "10.1.1.30")
        self.assertEqual(scens["c2-hidden-tunnel"].params["extra"], ["--sink", "10.1.1.9"])
        self.assertEqual(scens["port-scan-host"].target, "192.168.20.55")  # not changed, keeps its default
        for sc in scens.values():
            self.assertNotIn("{", sc.target, sc.id)

    def test_login_is_one_argument_and_stays_out_of_results(self):
        from copy import copy
        from harness.generators.external_tool import ExternalToolGenerator
        s = copy(get_settings())
        s.dry_run, s.lab_domain, s.lab_user, s.lab_password = False, "corp.lab", "tester", "p w'{ip}"
        g = ExternalToolGenerator(s, LabInventory(["192.168.20.0/24"], "sealed", False))
        sc = Scenario.from_dict({"id": "x", "generator": "external_tool", "target": "192.168.20.20",
                                 "params": {"command": "echo {domain}/{user}:{password}@{target} {other}"}})
        self.assertEqual(g._build_cmd(sc), ["echo", "corp.lab/tester:p w'{ip}@192.168.20.20", "{other}"])
        res = g.fire(sc)
        self.assertEqual(res.status, FireStatus.FIRED)
        self.assertIn("corp.lab/tester:****@", res.stdout_tail)
        self.assertNotIn("p w'", str(res))


class TestAnalysis(unittest.TestCase):
    def test_deterministic_analysis_without_llm(self):
        from harness.analysis import build_analysis
        from harness.llm_backend import NullBackend
        from harness.models import FireResult, FireStatus
        import time
        sc = Scenario.from_dict({"id": "x", "name": "k", "technique": "T1558.003",
                                 "generator": "atomic", "target": "192.168.20.20",
                                 "expected_detections": ["Kerberoasting"], "complexity": "complex"})
        res = ScenarioResult(scenario_id="x", scenario_name="k", technique="T1558.003",
                             outcome=ScenarioOutcome.HIT,
                             fire=FireResult(FireStatus.FIRED, "atomic", "192.168.20.20", time.time(), time.time()))
        a = build_analysis(sc, res, NullBackend(), explain=False)
        self.assertIn("gMSA", str(a["mitigations"]))
        self.assertIsNone(a["narrative"])

    def test_llm_narrative_with_mock_backend(self):
        from harness.analysis import build_analysis
        from harness.llm_backend import LLMBackend, LLMResult
        from harness.models import FireResult, FireStatus
        import time

        class MockBackend(LLMBackend):
            name = "mock"
            def available(self): return True, "mock"
            def reason(self, prompt, complexity="moderate", system=None):
                return LLMResult(ok=True, text="How it was exploited: X. How to prevent it: Y.",
                                 model="opus-for-"+complexity)

        sc = Scenario.from_dict({"id": "x", "name": "k", "technique": "T1558.003",
                                 "generator": "atomic", "target": "192.168.20.20",
                                 "complexity": "complex"})
        res = ScenarioResult(scenario_id="x", scenario_name="k", technique="T1558.003",
                             outcome=ScenarioOutcome.HIT,
                             fire=FireResult(FireStatus.FIRED, "atomic", "192.168.20.20", time.time(), time.time()))
        a = build_analysis(sc, res, MockBackend(), explain=True)
        self.assertIn("How it was exploited", a["narrative"])
        self.assertEqual(a["narrative_model"], "opus-for-complex")

    def test_orchestrator_attaches_analysis(self):
        s = get_settings()
        s.dry_run = True
        s.ndr_mock = True
        s.lab_scopes = "192.168.20.0/24"
        s.llm_backend = "none"
        orch = Orchestrator(s)
        orch._dwell = lambda sec: None
        scens = load_scenarios(SCEN_DIR, get_settings().hosts)
        res = orch.run_scenario(scens["ssh-bruteforce-ubuntu"])
        self.assertIsNotNone(res.analysis)
        self.assertTrue(res.analysis["mitigations"])


class TestNewGenerators(unittest.TestCase):
    def setUp(self):
        self.s = get_settings()
        self.inv = LabInventory(["192.168.20.0/24", "192.168.10.0/24"], "sealed", False)

    def test_nmap_cidr_allowlist(self):
        from harness.generators.nmap_scan import NmapGenerator
        g = NmapGenerator(self.s, self.inv)
        ok = Scenario.from_dict({"id": "s", "generator": "nmap", "target": "192.168.20.0/24",
                                 "params": {"profile": "port_sweep"}})
        self.assertTrue(g.precheck(ok)[0])
        bad = Scenario.from_dict({"id": "s", "generator": "nmap", "target": "10.0.0.0/8",
                                  "params": {"profile": "port_sweep"}})
        self.assertFalse(g.precheck(bad)[0])

    def test_external_tool_requires_command(self):
        from harness.generators.external_tool import ExternalToolGenerator
        g = ExternalToolGenerator(self.s, self.inv)
        bad = Scenario.from_dict({"id": "s", "generator": "external_tool", "target": "192.168.20.20",
                                  "params": {}})
        self.assertFalse(g.precheck(bad)[0])
        ok = Scenario.from_dict({"id": "s", "generator": "external_tool", "target": "192.168.20.20",
                                 "params": {"command": "GetUserSPNs.py lab/u:p -dc-ip {target}"}})
        self.assertTrue(g.precheck(ok)[0])
        self.assertIn("192.168.20.20", " ".join(g._build_cmd(ok)))

    def test_pcap_reorigin_allowlist(self):
        from harness.generators.pcap_reorigin import PcapReoriginGenerator
        import tempfile, os
        g = PcapReoriginGenerator(self.s, self.inv)
        tmp = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
        tmp.write(b"\xd4\xc3\xb2\xa1"); tmp.close()  # pcap magic; enough for isfile check
        # out-of-scope new_dst refused
        bad = Scenario.from_dict({"id": "s", "generator": "pcap_reorigin", "target": "8.8.8.8",
                                  "params": {"pcap": tmp.name, "mode": "endpoints", "new_src": "192.168.20.5"}})
        self.assertFalse(g.precheck(bad)[0])
        # in-scope endpoints ok
        good = Scenario.from_dict({"id": "s", "generator": "pcap_reorigin", "target": "192.168.20.55",
                                   "params": {"pcap": tmp.name, "mode": "endpoints", "new_src": "192.168.20.5"}})
        self.assertTrue(g.precheck(good)[0])
        os.unlink(tmp.name)


class TestCoverage(unittest.TestCase):
    def test_summary(self):
        from harness import coverage
        s = coverage.summarize()
        self.assertEqual(s["total"], len(coverage.ENTRIES))
        self.assertEqual(sum(s["by_status"].values()), s["total"])
        self.assertGreater(s["reachable_pct"], 80.0)

    def test_every_generator_name_valid(self):
        from harness import coverage
        from harness.generators import build_registry
        gens = set(build_registry(get_settings(), LabInventory(["192.168.20.0/24"])).keys())
        for (_n, _c, _a, gen, _h, status) in coverage.ENTRIES:
            if status != "behavioral":
                self.assertIn(gen, gens, f"coverage map references unknown generator {gen}")


class TestGuardrails(unittest.TestCase):
    def _sc(self, **kw):
        d = dict(id="x", name="x", technique="T1110", generator="ssh_bruteforce",
                 target="192.168.20.9", params={"a": 1})
        d.update(kw)
        return Scenario(**d)

    def _guard(self, **kw):
        from harness.guardrails import Guardrails
        s = get_settings()
        for k, v in kw.items():
            setattr(s, k, v)
        return Guardrails(s)

    def test_breaker_opens_after_stale_repeats(self):
        g = self._guard(loop_threshold=2, guardrails_enabled=True)
        sc = self._sc()
        for _ in range(2):
            self.assertTrue(g.check_scenario("r1", sc)[0])
            g.record("r1", sc, [])
        ok, why = g.check_scenario("r1", sc)
        self.assertFalse(ok); self.assertIn("circuit breaker", why)
        self.assertEqual(len(g.parked("r1")), 1)
        self.assertTrue(g.check_scenario("r2", sc)[0])  # other run unaffected

    def test_progress_resets_breaker(self):
        g = self._guard(loop_threshold=2, guardrails_enabled=True)
        sc = self._sc()
        g.record("r", sc, []); g.record("r", sc, ["Brute-Force"])
        self.assertTrue(g.check_scenario("r", sc)[0])

    def test_different_params_not_a_loop(self):
        g = self._guard(loop_threshold=1, guardrails_enabled=True)
        g.record("r", self._sc(params={"a": 1}), [])
        self.assertTrue(g.check_scenario("r", self._sc(params={"a": 2}))[0])

    def test_llm_call_budget_and_truncation(self):
        g = self._guard(max_llm_calls=1, max_prompt_chars=50, max_tokens_per_run=0,
                        guardrails_enabled=True)
        ok, _, p = g.check_llm("r", "z" * 500)
        self.assertTrue(ok); self.assertLess(len(p), 120)
        g.charge_llm("r", p, "resp")
        ok, why, _ = g.check_llm("r", "hi")
        self.assertFalse(ok); self.assertIn("budget", why)

    def test_disabled_is_noop(self):
        g = self._guard(guardrails_enabled=False, loop_threshold=1, max_llm_calls=1)
        sc = self._sc()
        g.record("r", sc, []); g.record("r", sc, [])
        self.assertTrue(g.check_scenario("r", sc)[0])
        self.assertTrue(g.check_llm("r", "x")[0])

    def test_orchestrator_skips_looping_scenario(self):
        s = get_settings()
        s.guardrails_enabled = True; s.loop_threshold = 1; s.dry_run = True
        orch = Orchestrator(s)
        orch._dwell = lambda sec: None
        sc = self._sc(generator="ssh_bruteforce")
        orch.run_scenario(sc, run_id="loop1", dwell_override=0)
        res = orch.run_scenario(sc, run_id="loop1", dwell_override=0)
        self.assertEqual(res.fire.status, FireStatus.SKIPPED)
        self.assertIn("circuit breaker", res.fire.reason)


class TestNDRCanary(unittest.TestCase):
    def _canary(self):
        from harness.generators.ndr_canary import NDRCanaryGenerator
        s = get_settings()
        inv = LabInventory(s.scopes_list, s.egress_mode, getattr(s, "allow_public_targets", False))
        return NDRCanaryGenerator(s, inv)

    def test_unknown_signature_rejected(self):
        g = self._canary()
        sc = Scenario(id="c", name="c", technique="T1496", generator="ndr_canary",
                      target="192.168.20.9", params={"signature": "nope"})
        ok, why = g.precheck(sc)
        self.assertFalse(ok); self.assertIn("unknown signature", why)

    def test_out_of_scope_target_blocked(self):
        g = self._canary()
        sc = Scenario(id="c", name="c", technique="T1496", generator="ndr_canary",
                      target="8.8.8.8", params={"signature": "crypto_mining"})
        ok, _ = g.precheck(sc)
        self.assertFalse(ok)

    def test_commands_carry_mining_user_agents(self):
        g = self._canary()
        sc = Scenario(id="c", name="c", technique="T1496", generator="ndr_canary",
                      target="192.168.20.9", params={"signature": "crypto_mining"})
        cmds = g._commands(sc, "192.168.20.9")
        uas = [c[c.index("-A") + 1] for c in cmds]
        self.assertIn("cpuminger", uas)
        self.assertIn("cgminer", uas)
        for c in cmds:
            self.assertTrue(c[-1].startswith("http://192.168.20.9"))

    def test_dry_run_is_simulated(self):
        from harness.generators.ndr_canary import NDRCanaryGenerator
        s = get_settings(); s.dry_run = True
        inv = LabInventory(s.scopes_list, s.egress_mode, getattr(s, "allow_public_targets", False))
        sc = Scenario(id="c", name="c", technique="T1496", generator="ndr_canary",
                      target="192.168.20.9", params={"signature": "crypto_mining"})
        res = NDRCanaryGenerator(s, inv).fire(sc)
        self.assertEqual(res.status, FireStatus.SIMULATED)
        s.dry_run = False

    def test_registered_and_loads(self):
        from harness.generators import build_registry
        s = get_settings()
        inv = LabInventory(s.scopes_list, s.egress_mode, getattr(s, "allow_public_targets", False))
        self.assertIn("ndr_canary", build_registry(s, inv))


class TestOptionalFlag(unittest.TestCase):
    def test_atomic_is_optional(self):
        from harness.generators.atomic import AtomicGenerator
        self.assertTrue(getattr(AtomicGenerator, "optional", False))

    def test_core_generator_not_optional(self):
        from harness.generators.ssh_bruteforce import SSHBruteforceGenerator
        self.assertFalse(getattr(SSHBruteforceGenerator, "optional", False))
class TestCanaryEgress(unittest.TestCase):
    def _inv(self):
        from harness.inventory import LabInventory
        return LabInventory(["192.168.20.0/24"], egress_mode="sealed", allow_public=False)

    def test_sealed_refuses_public_by_default(self):
        c = self._inv().check_scope("google.com")
        self.assertFalse(c.ok)

    def test_allow_hosts_permits_named_host_in_sealed_mode(self):
        inv = self._inv()
        inv._resolve = lambda t: "216.218.236.2"  # don't depend on real DNS
        c = inv.check_scope("google.com", allow_hosts=["google.com"])
        self.assertTrue(c.ok)
        self.assertIn("canary egress", c.reason)

    def test_allow_hosts_does_not_open_other_hosts(self):
        c = self._inv().check_scope("example.com", allow_hosts=["google.com"])
        self.assertFalse(c.ok)
class TestFlightsimSealed(unittest.TestCase):
    def test_skips_in_sealed_mode_with_egress_reason(self):
        from harness.generators.flightsim import FlightsimGenerator
        from harness.inventory import LabInventory
        s = get_settings(); s.egress_mode = "sealed"
        inv = LabInventory(s.scopes_list, "sealed", False)
        sc = Scenario(id="f", name="f", technique="T1496", generator="flightsim",
                      target="192.168.20.9", params={"module": "miner"})
        ok, why = FlightsimGenerator(s, inv).precheck(sc)
        self.assertFalse(ok)
        self.assertIn("egress", why)

class TestFlightsimEgressOptIn(unittest.TestCase):
    def _gen(self, allow):
        from harness.generators.flightsim import FlightsimGenerator
        from harness.inventory import LabInventory
        s = get_settings(); s.egress_mode = "sealed"; s.allow_flightsim_egress = allow
        inv = LabInventory(s.scopes_list, "sealed", False)
        return FlightsimGenerator(s, inv), s

    def test_optin_lets_flightsim_run_in_sealed_mode(self):
        g, s = self._gen(True)
        sc = Scenario(id="f", name="f", technique="T1496", generator="flightsim",
                      target="192.168.20.9", params={"module": "miner"})
        ok, _ = g.precheck(sc)
        self.assertTrue(ok)
        s.allow_flightsim_egress = False

    def test_without_optin_still_skips(self):
        g, _ = self._gen(False)
        sc = Scenario(id="f", name="f", technique="T1496", generator="flightsim",
                      target="192.168.20.9", params={"module": "miner"})
        ok, why = g.precheck(sc)
        self.assertFalse(ok); self.assertIn("FLIGHTSIM_EGRESS", why)


class TestPerScenarioEgress(unittest.TestCase):
    def _inv(self):
        from harness.inventory import LabInventory
        return LabInventory(["192.168.20.0/24"], egress_mode="sealed", allow_public=False)

    def test_sealed_refuses_public_without_flag(self):
        self.assertFalse(self._inv().check("8.8.8.8").ok)

    def test_allow_egress_permits_public_in_sealed_mode(self):
        c = self._inv().check("8.8.8.8", allow_egress=True)
        self.assertTrue(c.ok)
        self.assertIn("controlled egress", c.reason)

    def test_scenario_field_parsed(self):
        sc = Scenario.from_dict({"id": "x", "generator": "flightsim",
                                 "target": "1.1.1.1", "allow_egress": True})
        self.assertTrue(sc.allow_egress)

    def test_flightsim_runs_in_sealed_when_scenario_allows(self):
        from harness.generators.flightsim import FlightsimGenerator
        s = get_settings(); s.egress_mode = "sealed"
        inv = self._inv()
        sc = Scenario(id="f", name="f", technique="T1496", generator="flightsim",
                      target="192.168.20.9", params={"module": "miner"}, allow_egress=True)
        ok, _ = FlightsimGenerator(s, inv).precheck(sc)
        self.assertTrue(ok)

    def test_run_override_sets_allow_egress(self):
        from web.server import _apply_overrides
        sc = Scenario(id="f", name="f", technique="T1496", generator="flightsim",
                      target="1.1.1.1", allow_egress=False)
        self.assertTrue(_apply_overrides(sc, None, None, True).allow_egress)
        self.assertFalse(_apply_overrides(sc, None, None, None).allow_egress)


class TestLiveSensorErrors(unittest.TestCase):
    """An unreachable sensor, or an attack that was never sent, must not read as a miss."""
    def _run(self, status):
        from copy import copy
        s = copy(get_settings())
        s.ndr_mock, s.ndr_base_url, s.ndr_token = False, "https://ndr.invalid", "t"
        orch = Orchestrator(s)
        orch._dwell = mock.Mock()
        gen = mock.Mock(label="x")
        gen.precheck.return_value = (True, "192.168.20.55")
        gen.fire.return_value = FireResult(status=status, generator="x", target="192.168.20.55",
                                           started_at=time.time(), ended_at=time.time())
        orch.generators = {"x": gen}
        sc = Scenario.from_dict({"id": "a", "generator": "x", "target": "192.168.20.55",
                                 "expected_detections": ["Brute-Force"]})
        with mock.patch.object(orch.collector, "_collect_live", side_effect=OSError("refused")):
            return orch.run_scenario(sc), orch

    def test_unreachable_sensor_is_unscored(self):
        res, _ = self._run(FireStatus.FIRED)
        self.assertEqual(res.outcome, ScenarioOutcome.UNSCORED)
        self.assertIn("refused", res.notes)

    def test_unsent_attack_does_not_wait_or_query(self):
        res, orch = self._run(FireStatus.SIMULATED)
        self.assertEqual(res.outcome, ScenarioOutcome.NOT_FIRED)
        orch._dwell.assert_not_called()


class TestStopKillsTool(unittest.TestCase):
    def _gen(self):
        import threading
        from harness.generators.external_tool import ExternalToolGenerator
        s = get_settings()
        gen = ExternalToolGenerator(s, LabInventory(s.scopes_list, "sealed", False))
        gen.stop = threading.Event()
        return gen

    def test_stop_and_timeout_kill_the_tool_and_its_children(self):
        import tempfile, threading
        for how in ("stop", "timeout"):
            with self.subTest(how), tempfile.TemporaryDirectory() as d:
                gen, beat = self._gen(), os.path.join(d, "beat")
                if how == "stop":
                    threading.Timer(0.6, gen.stop.set).start()
                # the tool starts a child that keeps writing; the child has to die too
                child = f"while :; do echo x >> {beat}; sleep 0.05; done"
                rc, _ = gen._run(["sh", "-c", f"({child}) & wait"], timeout=30 if how == "stop" else 1)
                self.assertEqual(rc, 130 if how == "stop" else 124)
                time.sleep(0.2)
                size = os.path.getsize(beat)
                self.assertGreater(size, 0)
                time.sleep(0.3)
                self.assertEqual(os.path.getsize(beat), size)

    def test_nothing_starts_after_stop_and_normal_output_is_kept(self):
        gen = self._gen()
        self.assertEqual(gen._run(["sh", "-c", "echo out; echo err >&2; exit 3"]), (3, "out\nerr\n"))
        self.assertEqual(gen._run(["no-such-tool"])[0], 127)
        gen.stop.set()
        self.assertEqual(gen._run(["echo", "hi"])[0], 130)


class TestConsole(unittest.TestCase):
    def setUp(self):
        import tempfile
        from copy import copy
        from pathlib import Path
        from fastapi.testclient import TestClient
        from web import server
        from web import auth
        s = copy(get_settings())
        s.dry_run, s.ndr_mock = True, True
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        s.data_dir = tmp.name
        for m in (server, auth):
            p = mock.patch.object(m, "get_settings", return_value=s)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(auth._tries.clear)
        self.server, self.auth, self.dir = server, auth, Path(tmp.name)
        self.client = TestClient(server.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.assertEqual(self.client.post("/api/password", json={"password": "lab password"}).status_code, 200)

    def _wait_idle(self):
        end = time.time() + 20
        while self.client.get("/api/active").json()["active"] and time.time() < end:
            time.sleep(0.05)
        self.server._runner.submit(lambda: None).result(5)  # the worker is really done

    def _save(self, **fields):
        return self.client.post("/api/settings", json=fields).json()

    def test_lab_page_saves_and_refuses(self):
        import config
        env = self.dir / "env"
        self.addCleanup(config.reload_settings)
        p = mock.patch.dict(os.environ, {"REDSIM_ENV_FILE": str(env)})
        p.start()
        self.addCleanup(p.stop)
        self.assertTrue(self._save(lab_hosts={"windows_server": " 10.1.1.30 ", "whole_subnet": "10.1.1.7/24"},
                                   lab_scopes="10.1.1.5/24\n10.1.1.0/24, 192.168.9.0/24", lab_password="s3cret pw",
                                   canary_egress_hosts="google.com", dry_run=True)["ok"])
        s = config.get_settings()
        self.assertEqual((s.hosts["windows_server"], s.hosts["whole_subnet"]), ("10.1.1.30", "10.1.1.0/24"))
        self.assertEqual(s.scopes_list, ["10.1.1.0/24", "192.168.9.0/24"])
        self.assertTrue(s.dry_run)

        saved = env.read_text()
        for bad in ({"lab_hosts": {"windows_server": "--script=x"}}, {"lab_hosts": {"windows_server": "10.1.1.0/24"}},
                    {"lab_hosts": {"nobody": "10.1.1.1"}}, {"lab_scopes": "0.0.0.0/0"}, {"lab_scopes": "8.8.8.0/24"},
                    {"lab_scopes": "10.0.0.0/8 oops"}, {"lab_scopes": " "}, {"egress_mode": "wide"},
                    {"canary_egress_hosts": "http://x"}, {"lab_user": "a\nREDSIM_LAB_SCOPES=0.0.0.0/0"}):
            self.assertIn("error", self._save(**bad), bad)
        self.assertEqual(env.read_text(), saved)
        self._save(lab_password="********", lab_user="tester")  # stars mean unchanged
        self.assertEqual(config.get_settings().lab_password, "s3cret pw")

    def test_lab_page_shows_what_would_be_refused(self):
        self.server.get_settings().lab_scopes = "192.168.20.0/27"
        body = self.client.get("/api/lab")
        self.assertNotIn(get_settings().lab_password, body.text)
        hosts = {h["name"]: h for h in body.json()["hosts"]}
        self.assertTrue(hosts["windows_server"]["allowed"])
        self.assertFalse(hosts["ubuntu_host"]["allowed"])
        self.assertEqual(len(hosts["windows_server"]["used_by"]), 16)
        self.assertEqual(len(hosts["replay_source"]["used_by"]), 1)
        for address, ok in (("192.168.20.30", True), ("192.168.20.0/24", False), ("8.8.8.8", False), ("fd00::/8", False)):
            self.assertEqual(self.client.post("/api/lab/check", json={"address": address}).json()["ok"], ok, address)

    def test_ping_asks_only_allowed_hosts_and_never_during_a_run(self):
        s = self.server.get_settings()
        s.lab_scopes = "192.168.20.0/27"
        self.assertIn("Dry run", self.client.post("/api/lab/ping").json()["error"])
        fake = self.dir / "nmap"
        fake.write_text('#!/bin/sh\necho "$@" >&2\necho "Host: 192.168.20.30 ()\tStatus: Up"\n')
        fake.chmod(0o755)
        s.dry_run, s.nmap_path = False, str(fake)
        self.assertEqual(self.client.post("/api/lab/ping").json()["answers"],
                         {"192.168.20.30": True, "192.168.20.20": False, "192.168.20.9": False})
        with mock.patch.dict(self.server._active, {"r": {}}):
            self.assertIn("Wait for the run", self.client.post("/api/lab/ping").json()["error"])

    def test_run_accepts_tune_unchecked(self):
        # the Scenarios form sends tune: null when the box is off; it must not 422
        r = self.client.post("/api/run", json={"scenario_ids": ["port-scan-host"], "dwell": 0, "tune": None})
        self.assertEqual(r.status_code, 200, r.text)
        self._wait_idle()

    def test_everything_is_closed_without_sign_in(self):
        from fastapi.testclient import TestClient
        from starlette.websockets import WebSocketDisconnect
        stranger = TestClient(self.server.app)
        opened = []
        for r in self.server.app.routes:
            path = r.path.replace("{run_id}", "x")
            for method in getattr(r, "methods", None) or []:
                if stranger.request(method, path).status_code != 401:
                    opened.append(path)
        self.assertEqual(set(opened), {"/", "/api/session", "/api/password"})
        with self.assertRaises(WebSocketDisconnect):
            with stranger.websocket_connect("/ws/runs/x"):
                pass
        # and a stranger cannot take over a console that already has a password
        self.assertEqual(stranger.post("/api/password", json={"password": "mine now!"}).status_code, 403)

    def test_sign_in_sign_out_and_reset(self):
        from fastapi.testclient import TestClient
        other = TestClient(self.server.app)
        self.assertEqual(other.post("/api/session", json={"password": "nope"}).status_code, 403)
        r = other.post("/api/session", json={"password": "lab password"})
        self.assertIn("httponly", r.headers["set-cookie"].lower())
        self.assertIn("samesite=strict", r.headers["set-cookie"].lower())
        self.assertEqual(other.get("/api/active").status_code, 200)
        kept = other.cookies[self.auth.COOKIE]
        other.delete("/api/session")
        other.cookies.set(self.auth.COOKIE, kept)  # a copied cookie dies with the session
        self.assertEqual(other.get("/api/active").status_code, 401)
        saved = self.dir / "console_password.json"
        self.assertNotIn("lab password", saved.read_text())
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.auth.set_password("a new password")  # what `cli.py password` does
        self.assertEqual(self.client.get("/api/active").status_code, 401)

    def test_guessing_is_slowed_down(self):
        for _ in range(self.auth.MAX_TRIES):
            self.assertEqual(self.auth.check("guess", "10.0.0.9"), "Wrong password")
        self.assertIn("Wait", self.auth.check("lab password", "10.0.0.9"))
        self.assertEqual(self.auth.check("lab password", "10.0.0.10"), "")

    def test_unwritable_data_dir_does_not_reopen_first_visit(self):
        with mock.patch.object(type(self.auth.get_settings()), "resolved_data_dir",
                               lambda _s: self.dir / "elsewhere"):
            self.assertTrue(self.auth.is_set())

    def test_shutdown_waits_until_the_attack_is_over(self):
        import asyncio
        rid = self.client.post("/api/run", json={"scenario_ids": ["ssh-bruteforce-ubuntu"], "dwell": 60}).json()["run_id"]
        job = self.server._jobs[rid][1]
        while not job.running():
            time.sleep(0.02)
        asyncio.run(self.server._shutdown())
        self.assertTrue(job.done())

    def test_stop_ends_the_wait_and_empties_the_queue(self):
        body = {"scenario_ids": ["ssh-bruteforce-ubuntu", "port-scan-host"], "dwell": 60}
        first, second = (self.client.post("/api/run", json=body).json()["run_id"] for _ in range(2))
        end = time.time() + 5
        while time.time() < end and not any(f.get("message", "").startswith("dwell")
                                            for f in self.server.bc.history[first]):
            time.sleep(0.02)
        began = time.time()
        self.assertEqual(set(self.client.post("/api/stop", json={}).json()["stopped"]), {first, second})
        self._wait_idle()
        self.assertLess(time.time() - began, 5)
        results = self.client.get(f"/api/runs/{first}").json()["results"]
        self.assertEqual([r["outcome"] for r in results], ["STOPPED"])
        self.assertEqual([f["type"] for f in self.server.bc.history[second]], ["start", "done"])
        self.assertIn("error", self.client.get(f"/api/runs/{second}").json())

    def test_page_loads_nothing_from_the_internet(self):
        import re
        html = self.client.get("/").text
        self.assertEqual(re.findall(r'(?:src|href)=["\']?(?:https?:)?//|url\(["\']?(?:https?:)?//', html), [])
        assets = re.findall(r"url\((/static/[^)]+)\)", html)
        self.assertTrue(assets)
        for a in assets:
            self.assertEqual(self.client.get(a).status_code, 200, a)

    def test_runs_queue_one_at_a_time_and_stay_readable(self):
        spans, real = [], self.server._launch

        def timed(*a):
            start = time.time()
            real(*a)
            spans.append((start, time.time()))
        with mock.patch.object(self.server, "_launch", timed):
            ids = [self.client.post("/api/run", json={"scenario_ids": ["ssh-bruteforce-ubuntu"], "dwell": 1})
                   .json()["run_id"] for _ in range(2)]
            self.assertEqual([a["run_id"] for a in self.client.get("/api/active").json()["active"]], ids)
            self._wait_idle()
        self.assertLessEqual(spans[0][1], spans[1][0])
        run = self.client.get(f"/api/runs/{ids[0]}").json()
        self.assertEqual(run["events"][0]["stage"], "FRAME")
        row = next(r for r in self.client.get("/api/runs").json()["runs"] if r["run_id"] == ids[0])
        self.assertEqual((row["seen"], row["scored"]), (1, 1))
        cell = next(e for e in self.client.get("/api/coverage").json()["entries"] if e["name"] == "Brute-Force")
        self.assertEqual(len(cell["history"]), 2)
        self.assertTrue(cell["history"][0]["seen"])
        self.server.get_settings().ndr_mock = False  # a real sensor: the demo no longer counts
        self.assertFalse(any(e["history"] for e in self.client.get("/api/coverage").json()["entries"]))

    def test_a_crash_ends_the_run_and_frees_the_queue(self):
        with mock.patch.object(self.server, "Orchestrator", side_effect=RuntimeError("boom")):
            rid = self.client.post("/api/run", json={"scenario_ids": ["ssh-bruteforce-ubuntu"]}).json()["run_id"]
            with self.client.websocket_connect(f"/ws/runs/{rid}") as ws:
                frames = [ws.receive_json(), ws.receive_json()]
        self.assertEqual([f["type"] for f in frames], ["start", "done"])
        self.assertIn("boom", frames[1]["error"])
        self.assertEqual(self.client.get("/api/active").json()["active"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
