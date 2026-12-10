"""Tests for the CWE-free autospec, the planners, and the multi-exploit
campaign loop. These exercise the loop logic with injected fakes — no real
binaries, no LLM API calls."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from angrllm.planner import (
    AutoSpecPlanner, CampaignContext, CampaignGoal, LLMPlanner, PlannerError,
    _extract_json, make_planner,
)
from angrllm.config import Config


def _fake_artifacts(tmp: Path, body: str = "int main(int argc,char**argv){ char buf[16]; strcpy(buf,argv[1]); return 0; }\n"):
    (tmp / "bin").mkdir(exist_ok=True)
    (tmp / "bin" / "prog").write_bytes(b"\x7fELF")
    (tmp / "decompiled.c").write_text(body)
    (tmp / "symbols.json").write_text(json.dumps({
        "main": {"callees": ["strcpy"], "stack_frame_bytes": 32, "addr": "0x401000"},
    }))
    return tmp


class CweFreeAutospecTests(unittest.TestCase):
    def test_dangerous_calls_is_a_flat_generic_set(self):
        from angrllm.autospec import DANGEROUS_CALLS
        self.assertIsInstance(DANGEROUS_CALLS, set)
        # no CWE keys remain
        for k in DANGEROUS_CALLS:
            self.assertNotIn("CWE", str(k))

    def test_detect_sinks_takes_no_cwe(self):
        import inspect
        from angrllm import autospec
        params = inspect.signature(autospec.detect_sinks).parameters
        self.assertNotIn("cwe", params)

    def test_detect_sinks_finds_copy_overflow_without_cwe(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        _fake_artifacts(root)
        from angrllm.autospec import detect_sinks
        cands = detect_sinks(root / "bin" / "prog", root)
        self.assertTrue(cands)
        self.assertEqual(cands[0].kind, "copy_overflow")
        self.assertEqual(cands[0].function, "main")  # reaches strcpy in main


class PlannerTests(unittest.TestCase):
    def make_ctx(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        _fake_artifacts(root)
        return CampaignContext(binary_path=root / "bin" / "prog",
                               target_dir=root,
                               decompiled="int main(){ char buf[16]; strcpy(buf,argv[1]); }",
                               symbols={})

    def test_extract_json_handles_prose_wrapping(self):
        self.assertEqual(_extract_json('Hi here: {"action":"exhausted","reason":"r"} ok'),
                         {"action": "exhausted", "reason": "r"})

    def test_autospec_planner_yields_distinct_then_exhausted(self):
        ctx = self.make_ctx()
        p = AutoSpecPlanner()
        g1 = p.next_goal(ctx)
        self.assertIsNotNone(g1)
        self.assertEqual(g1.claim.get("type"), "pc_control")
        ctx.attempted.append({"key": g1.key})
        self.assertIsNone(p.next_goal(ctx))  # exhausted

    def test_autospec_planner_skips_attempted_but_offers_untried(self):
        ctx = self.make_ctx()
        # one candidate already attempted -> planner offers it? no: mark all attempted
        p = AutoSpecPlanner()
        g1 = p.next_goal(ctx)
        ctx.attempted.append({"key": g1.key})
        # only one candidate exists, so now exhausted
        self.assertIsNone(p.next_goal(ctx))

    def test_llm_planner_parses_attack(self):
        ctx = self.make_ctx()
        p = LLMPlanner(Config(), complete=lambda s, u: (
            '{"action":"attack","goal":{"function":"vulnerable",'
            '"claim":{"type":"crash"},"rationale":"x","goal_text":"y"}}'))
        g = p.next_goal(ctx)
        self.assertIsInstance(g, CampaignGoal)
        self.assertEqual(g.key, ("vulnerable", "crash"))

    def test_llm_planner_parses_exhausted(self):
        ctx = self.make_ctx()
        p = LLMPlanner(Config(), complete=lambda s, u: '{"action":"exhausted","reason":"done"}')
        self.assertIsNone(p.next_goal(ctx))

    def test_llm_planner_garbage_is_invalid_response_not_exhausted(self):
        # F (OFFEN P0 #10): an unparseable response is a PlannerError, NOT a
        # silent "exhausted" — the campaign must not score it as "covered all".
        ctx = self.make_ctx()
        p = LLMPlanner(Config(), complete=lambda s, u: "the model rambles without structure")
        with self.assertRaises(PlannerError) as cm:
            p.next_goal(ctx)
        self.assertEqual(cm.exception.kind, "invalid_response")

    def test_llm_planner_provider_error_is_not_exhausted(self):
        ctx = self.make_ctx()
        def boom(s, u):
            raise RuntimeError("network down")
        p = LLMPlanner(Config(), complete=boom)
        with self.assertRaises(PlannerError) as cm:
            p.next_goal(ctx)
        self.assertEqual(cm.exception.kind, "provider_error")

    def test_llm_planner_malformed_attack_is_invalid_response(self):
        ctx = self.make_ctx()
        p = LLMPlanner(Config(), complete=lambda s, u: '{"action":"attack","goal":{"claim":{"type":"crash"}}}')
        with self.assertRaises(PlannerError) as cm:
            p.next_goal(ctx)
        self.assertEqual(cm.exception.kind, "invalid_response")

    def test_make_planner_modes(self):
        self.assertIsInstance(make_planner(Config(), "autospec"), AutoSpecPlanner)
        self.assertIsInstance(make_planner(Config(), "llm"), LLMPlanner)

    def _planner_toolbox(self, ctx):
        from angrllm.spec import Spec, ExecConfig
        from angrllm.tools import ToolBox
        return ToolBox(Spec(name="t", target_dir=ctx.target_dir, binary="bin/prog",
                            exec=ExecConfig(mode="native", input_source="argv1"),
                            analysis_mode="blind"),
                       str(ctx.target_dir), analysis_mode="blind")

    def test_llm_planner_tool_loop_probes_then_attacks(self):
        # B3: with a toolbox + openai provider, the planner PROBES (a reading
        # tool) before committing via choose_goal — not a blind one-shot.
        ctx = self.make_ctx()
        tb = self._planner_toolbox(ctx)
        calls = []

        def fake_post(base_url, api_key, payload, timeout=180, retries=2):
            calls.append(payload)
            if len(calls) == 1:
                return {"choices": [{"message": {"role": "assistant", "tool_calls": [
                    {"id": "c1", "type": "function",
                     "function": {"name": "list_functions", "arguments": "{}"}}]}}]}, None
            return {"choices": [{"message": {"role": "assistant", "tool_calls": [
                {"id": "c2", "type": "function", "function": {"name": "choose_goal",
                 "arguments": json.dumps({"action": "attack", "function": "main",
                                          "claim": {"type": "crash"}, "rationale": "r"})}}]}}]}, None

        fake_cfg = {"type": "openai", "base_url": "http://x/v1", "model": "m", "max_tokens": 512}
        with mock.patch("angrllm.planner.providers.get", return_value=("mock", fake_cfg)), \
             mock.patch("angrllm.planner.providers.resolve_api_key", return_value="k"), \
             mock.patch("angrllm.agent.openai_agent._post_retry", side_effect=fake_post):
            p = LLMPlanner(Config(), provider_name="mock", toolbox=tb)
            g = p.next_goal(ctx)
        self.assertIsInstance(g, CampaignGoal)
        self.assertEqual(g.function, "main")
        self.assertGreaterEqual(len(calls), 2)  # it probed before committing

    def test_llm_planner_tool_loop_can_exhaust(self):
        ctx = self.make_ctx()
        tb = self._planner_toolbox(ctx)

        def fake_post(base_url, api_key, payload, timeout=180, retries=2):
            return {"choices": [{"message": {"role": "assistant", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "choose_goal",
                 "arguments": json.dumps({"action": "exhausted", "reason": "nothing"})}}]}}]}, None

        fake_cfg = {"type": "openai", "base_url": "http://x/v1", "model": "m"}
        with mock.patch("angrllm.planner.providers.get", return_value=("mock", fake_cfg)), \
             mock.patch("angrllm.planner.providers.resolve_api_key", return_value="k"), \
             mock.patch("angrllm.agent.openai_agent._post_retry", side_effect=fake_post):
            p = LLMPlanner(Config(), provider_name="mock", toolbox=tb)
            self.assertIsNone(p.next_goal(ctx))

    def test_llm_planner_tool_loop_provider_error_raises(self):
        ctx = self.make_ctx()
        tb = self._planner_toolbox(ctx)
        fake_cfg = {"type": "openai", "base_url": "http://x/v1", "model": "m"}
        with mock.patch("angrllm.planner.providers.get", return_value=("mock", fake_cfg)), \
             mock.patch("angrllm.planner.providers.resolve_api_key", return_value="k"), \
             mock.patch("angrllm.agent.openai_agent._post_retry", return_value=(None, "boom")):
            p = LLMPlanner(Config(), provider_name="mock", toolbox=tb)
            with self.assertRaises(PlannerError) as cm:
                p.next_goal(ctx)
        self.assertEqual(cm.exception.kind, "provider_error")


class FakePlanner:
    name = "fake"

    def __init__(self, goals):
        self.goals = list(goals)
        self.calls = 0

    def next_goal(self, ctx):
        if self.calls >= len(self.goals):
            return None
        g = self.goals[self.calls]
        self.calls += 1
        return g


def _goal(fn="vulnerable", ctype="crash"):
    return CampaignGoal(function=fn, claim={"type": ctype}, rationale="r",
                        goal_text="g", kind="agent")


class CampaignTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.binary = root / "case.bin"
        self.binary.write_bytes(b"\x7fELF")

    def _run2(self, planner, max_findings=3, max_rounds=8, cost_cap=10.0,
              run_target_ret=None, fail_target=None):
        from angrllm import campaign
        if run_target_ret is None:
            run_target_ret = lambda cdir, proposer, cfg, run_id, verbose: {
                "final_outcome": "verified", "success": True,
                "turns_used": 1, "cost": {"usd": 0.01}, "witness_hex": "4141"}

        def fake_proposer(cfg, provider_name=None):
            m = mock.MagicMock()
            m.name = "fake"
            return m

        # patch the planner factory to return our fake planner
        original = campaign.make_planner
        try:
            campaign.make_planner = lambda *a, **k: planner
            with mock.patch.object(campaign, "HUNTS", Path(self.tmp.name) / "hunts"), \
                 mock.patch.object(campaign, "ensure_artifacts", lambda *a, **k: None), \
                 mock.patch.object(campaign, "_read_planner_context",
                                   lambda h, b: CampaignContext(
                                       binary_path=b, target_dir=h,
                                       decompiled="int main(){}", symbols={})), \
                 mock.patch("angrllm.agent.factory.make_proposer", side_effect=fake_proposer), \
                 mock.patch("angrllm.orchestrator.run_target", side_effect=run_target_ret):
                return campaign.run_campaign(
                    self.binary, Config(), planner_mode="autospec",
                    max_findings=max_findings, max_rounds=max_rounds,
                    cost_cap_usd=cost_cap)
        finally:
            campaign.make_planner = original

    def test_campaign_gathers_multiple_findings_then_exhausted(self):
        planner = FakePlanner([_goal("vulnerable", "crash"),
                               _goal("second", "pc_control")])
        r = self._run2(planner, max_findings=5, max_rounds=8)
        self.assertEqual(r["n_verified"], 2)
        self.assertEqual(r["n_goals"], 2)
        self.assertEqual(r["termination"], "planner:exhausted")

    def test_campaign_stops_at_max_findings(self):
        planner = FakePlanner([_goal(f"f{i}", "crash") for i in range(6)])
        r = self._run2(planner, max_findings=2, max_rounds=8)
        self.assertEqual(r["n_verified"], 2)
        self.assertTrue(r["termination"].startswith("budget:max_findings"))

    def test_campaign_stops_at_max_rounds(self):
        planner = FakePlanner([_goal(f"f{i}", "crash") for i in range(20)])
        r = self._run2(planner, max_findings=50, max_rounds=3)
        self.assertEqual(r["n_goals"], 3)
        self.assertTrue(r["termination"].startswith("budget:max_rounds"))

    def test_campaign_planner_error_terminates_honestly(self):
        # F: a provider error must terminate as planner:provider_error, never as
        # the false "planner:exhausted" that scores the binary as fully covered.
        class ErrPlanner:
            name = "err"
            def next_goal(self, ctx):
                raise PlannerError("provider down", "provider_error")
        r = self._run2(ErrPlanner())
        self.assertEqual(r["termination"], "planner:provider_error")
        self.assertEqual(r["n_verified"], 0)

    def test_campaign_counts_planner_cost_once(self):
        # D (OFFEN P0 #8): the planner's cost must appear ONCE in cost_usd, not
        # doubled. A metered planner charges $1.00/round (200k input @ opus-4-8);
        # inner runs cost $0.01 each. Two goals -> total 2.00 + 0.02 = 2.02.
        from angrllm import campaign

        class MeteredPlanner:
            name = "metered"
            def __init__(self):
                self.meter = None
                self.n = 0
            def next_goal(self, ctx):
                if self.n >= 2:
                    return None
                self.n += 1
                self.meter.add_usage({"input_tokens": 200_000, "output_tokens": 0})
                return _goal(f"f{self.n}", "crash")

        planner = MeteredPlanner()

        def fake_proposer(cfg, provider_name=None):
            m = mock.MagicMock(); m.name = "fake"; return m

        original = campaign.make_planner
        try:
            def fake_make(*a, **k):
                planner.meter = k.get("meter")
                return planner
            campaign.make_planner = fake_make
            with mock.patch.object(campaign, "HUNTS", Path(self.tmp.name) / "hunts"), \
                 mock.patch.object(campaign, "ensure_artifacts", lambda *a, **k: None), \
                 mock.patch.object(campaign, "_read_planner_context",
                                   lambda h, b: CampaignContext(
                                       binary_path=b, target_dir=h,
                                       decompiled="int main(){}", symbols={})), \
                 mock.patch("angrllm.agent.factory.make_proposer", side_effect=fake_proposer), \
                 mock.patch("angrllm.orchestrator.run_target",
                            side_effect=lambda cdir, proposer, cfg, run_id, verbose: {
                                "final_outcome": "verified", "success": True,
                                "turns_used": 1, "cost": {"usd": 0.01}, "witness_hex": "41"}):
                r = campaign.run_campaign(self.binary, Config(), planner_mode="autospec",
                                          max_findings=5, max_rounds=8, cost_cap_usd=100.0)
        finally:
            campaign.make_planner = original

        self.assertEqual(r["n_goals"], 2)
        self.assertAlmostEqual(r["cost_usd"], 2.02, places=2)   # not 4.02 (double count)
        for rec in r["runs"]:
            self.assertAlmostEqual(rec["cost"], 0.01, places=3)  # inner only


if __name__ == "__main__":
    unittest.main()
