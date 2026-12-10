"""Harness-stabilization regression tests.

A long benchmark sweep must survive a bad witness or a verifier/infra failure on
one case without the whole run_target crashing. These pin that contract.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from angrllm import orchestrator
from angrllm.agent.base import AuthorResult, ProviderError
from angrllm.config import Config
from angrllm.orchestrator import _decode_witness, run_target


class DecodeWitnessTests(unittest.TestCase):
    """bytes.fromhex on model-emitted junk must never raise out of the loop."""

    def test_valid_hex(self):
        self.assertEqual(_decode_witness("4141"), b"AA")

    def test_missing_or_empty(self):
        self.assertEqual(_decode_witness(None), b"")
        self.assertEqual(_decode_witness(""), b"")
        self.assertEqual(_decode_witness("   "), b"")

    def test_malformed_does_not_raise(self):
        self.assertEqual(_decode_witness("zzz"), b"")       # non-hex chars
        self.assertEqual(_decode_witness("abc"), b"")       # odd length
        self.assertEqual(_decode_witness("0x4141"), b"")    # not bare hex


class _FakeProposer:
    name = "fake"

    def __init__(self, harness: str = "print('noop')"):
        self._h = harness

    def author(self, ctx):
        return AuthorResult(harness_src=self._h,
                            notes="entry_state symbolic stdin", metadata={})


def _make_target(tmp: Path) -> Path:
    (tmp / "bin").mkdir(parents=True)
    (tmp / "bin" / "prog").write_bytes(b"\x7fELF")
    (tmp / "decompiled.c").write_text("int main(void){return 0;}\n")
    (tmp / "symbols.json").write_text("{}\n")
    (tmp / "spec.json").write_text(json.dumps({
        "binary": "bin/prog",
        "analysis_mode": "directed",
        "cwe": "CWE-121",
        "property": {"type": "crash"},
        "exec": {"mode": "docker", "input_source": "stdin", "benign_input": "AAAA"},
    }))
    return tmp


def _verification(verdict: str):
    record = {
        "verdict": verdict,
        "reproduced": verdict not in {"false_positive"},
        "benign_clean": verdict not in {"no_clean_baseline"},
        "detail": verdict,
    }
    return mock.Mock(verdict=verdict, pc_control="unknown", detail=verdict,
                     to_dict=lambda: record)


class RunTargetResilienceTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.target = _make_target(Path(self._td.name))
        self.addCleanup(self._td.cleanup)
        recon = mock.Mock()
        recon.to_dict.return_value = {"arch": "AMD64"}
        p = mock.patch.object(orchestrator, "explore", return_value=recon)
        p.start()
        self.addCleanup(p.stop)
        self.config = Config()
        self.config.r_max = 1
        self.config.repo_root = str(self.target)

    def test_verifier_exception_finalizes_as_error_not_crash(self):
        cand = {"outcome": "result_candidate", "witness_hex": "4141",
                "claim": {"type": "crash"}}
        with mock.patch.object(orchestrator.runner, "run_harness", return_value=cand), \
             mock.patch.object(orchestrator.verifier, "validate",
                               side_effect=RuntimeError("docker daemon down")) as v:
            summary = run_target(self.target, _FakeProposer(), self.config, verbose=False)
        self.assertTrue(v.called)
        self.assertTrue(summary["final_outcome"].startswith("error:verify"),
                        summary["final_outcome"])
        self.assertFalse(summary["success"])
        # The run still produced its audit trail rather than vanishing.
        self.assertTrue((self.target / "runs" / summary["run_id"] / "verify_error.txt").exists())

    def test_malformed_witness_hex_is_not_replayed(self):
        cand = {"outcome": "result_candidate", "witness_hex": "nothex",
                "claim": {"type": "crash"}}
        with mock.patch.object(orchestrator.runner, "run_harness", return_value=cand), \
             mock.patch.object(orchestrator.verifier, "validate") as v:
            summary = run_target(self.target, _FakeProposer(), self.config, verbose=False)
        self.assertFalse(v.called)          # bad hex -> no_witness, never replayed
        self.assertFalse(summary["success"])

    def test_malformed_claim_is_coerced_not_crashed(self):
        # Model emits `claim` as a bare string, not a dict: must fall back to
        # spec.prop (None passed to validate), never AttributeError on .get().
        cand = {"outcome": "result_candidate", "witness_hex": "4141", "claim": "crash"}
        captured = {}

        def fake_validate(spec, repo, witness, claim, *a, **k):
            captured["claim"] = claim
            return mock.Mock(to_dict=lambda: {}, verdict="false_positive",
                             pc_control="unknown", detail="x")

        with mock.patch.object(orchestrator.runner, "run_harness", return_value=cand), \
             mock.patch.object(orchestrator.verifier, "validate", side_effect=fake_validate):
            summary = run_target(self.target, _FakeProposer(), self.config, verbose=False)
        self.assertIsNone(captured["claim"])     # coerced; validate falls back to spec.prop
        self.assertFalse(summary["success"])


    def test_no_clean_baseline_stops_after_first_verification(self):
        self.config.r_max = 5
        proposer = _FakeProposer()
        proposer.author = mock.Mock(wraps=proposer.author)
        candidate = {"outcome": "result_candidate", "witness_hex": "4141",
                     "claim": {"type": "crash"}}
        with mock.patch.object(orchestrator.runner, "run_harness", return_value=candidate), \
             mock.patch.object(orchestrator.verifier, "validate",
                               return_value=_verification("no_clean_baseline")) as validate, \
             mock.patch("angrllm.autospec.detect_sinks", return_value=[]) as scan:
            summary = run_target(self.target, proposer, self.config, verbose=False)

        self.assertEqual(summary["final_outcome"], "no_clean_baseline")
        self.assertEqual(summary["turns_used"], 1)
        self.assertEqual(proposer.author.call_count, 1)
        self.assertEqual(validate.call_count, 1)
        scan.assert_not_called()
        summary_md = (self.target / "runs" / summary["run_id"] / "SUMMARY.md").read_text()
        self.assertIn("NOT accepted", summary_md)
        self.assertNotIn("independently confirmed", summary_md)
        telemetry_path = self.target / "runs" / summary["run_id"] / "telemetry.jsonl"
        events = [json.loads(line) for line in telemetry_path.read_text().splitlines()]
        kinds = {event["kind"] for event in events}
        self.assertTrue({"recon", "author", "harness", "verify", "run"} <= kinds)
        self.assertTrue(all(event["duration_s"] >= 0 for event in events))

    def test_false_positive_can_continue_to_a_later_success(self):
        self.config.r_max = 2
        proposer = _FakeProposer()
        proposer.author = mock.Mock(wraps=proposer.author)
        candidate = {"outcome": "result_candidate", "witness_hex": "4141",
                     "claim": {"type": "crash"}}
        verdicts = [_verification("false_positive"), _verification("verified")]
        with mock.patch.object(orchestrator.runner, "run_harness", return_value=candidate), \
             mock.patch.object(orchestrator.verifier, "validate", side_effect=verdicts) as validate:
            summary = run_target(self.target, proposer, self.config, verbose=False)

        self.assertTrue(summary["success"])
        self.assertEqual(summary["turns_used"], 2)
        self.assertEqual(proposer.author.call_count, 2)
        self.assertEqual(validate.call_count, 2)

    def test_stuck_reason_is_not_rewritten_as_exhausted(self):
        self.config.r_max = 3
        with mock.patch.object(orchestrator.runner, "run_harness",
                               return_value={"outcome": "no_result", "description": "none"}), \
             mock.patch.object(orchestrator, "_structured_context_for_turn") as structured, \
             mock.patch("angrllm.autospec.detect_sinks", return_value=[]) as scan:
            summary = run_target(self.target, _FakeProposer(), self.config, verbose=False)
        self.assertEqual(summary["final_outcome"], "stuck:no_result")
        structured.assert_not_called()
        scan.assert_not_called()

    def test_structured_shadow_is_passed_only_to_the_following_turn(self):
        self.config.agent_mode = "interactive"
        self.config.context_profile = "structured-shadow"
        self.config.r_max = 2
        payload = {"context_profile": "structured-shadow",
                   "messages": [{"role": "user", "content": '{"public_anchor":{}}'}]}
        proposer = _FakeProposer()
        seen = []
        original_author = proposer.author

        def author(ctx):
            seen.append(ctx)
            return original_author(ctx)

        proposer.author = author
        with mock.patch.object(orchestrator, "_detect_interactive_input_source",
                               return_value="argv1"), \
             mock.patch.object(orchestrator.runner, "run_harness",
                               return_value={"outcome": "no_result", "description": "none"}), \
             mock.patch.object(orchestrator, "_structured_context_for_turn",
                               return_value=payload) as build:
            run_target(self.target, proposer, self.config, verbose=False)

        self.assertEqual(len(seen), 2)
        self.assertIsNone(seen[0].structured_context)
        self.assertIs(seen[1].structured_context, payload)
        self.assertEqual(seen[1].context_profile, "structured-shadow")
        self.assertEqual(build.call_count, 2)

    def test_structured_shadow_rejects_harness_mode(self):
        self.config.context_profile = "structured-shadow"
        with self.assertRaisesRegex(ValueError, "agent_mode=interactive"):
            run_target(self.target, _FakeProposer(), self.config, verbose=False)

    def test_socket_target_stops_before_provider_or_harness_execution(self):
        self.config.agent_mode = "interactive"
        self.config.r_max = 3
        proposer = _FakeProposer()
        proposer.author = mock.Mock(wraps=proposer.author)
        with mock.patch.object(orchestrator, "_detect_interactive_input_source",
                               return_value="socket"), \
             mock.patch.object(orchestrator.runner, "run_harness") as execute:
            summary = run_target(self.target, proposer, self.config, verbose=False)
        self.assertEqual(summary["final_outcome"], "unsupported:socket_input")
        self.assertEqual(summary["turns_used"], 0)
        proposer.author.assert_not_called()
        execute.assert_not_called()


class ProviderErrorTechnicalTests(unittest.TestCase):
    """Provider/transport failures are technical, never fachlich: they retry the
    SAME turn, consume neither r_max nor the stuck signature, and stop only via
    the documented circuit breaker."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.target = _make_target(Path(self._td.name))
        self.addCleanup(self._td.cleanup)
        recon = mock.Mock()
        recon.to_dict.return_value = {"arch": "AMD64"}
        p = mock.patch.object(orchestrator, "explore", return_value=recon)
        p.start()
        self.addCleanup(p.stop)
        sleep = mock.patch.object(orchestrator.time, "sleep")
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)
        self.config = Config()
        self.config.r_max = 1
        self.config.repo_root = str(self.target)

    @staticmethod
    def _flaky_proposer(failures: int):
        state = {"calls": 0}

        class _Flaky:
            name = "flaky"

            def author(self, ctx):
                state["calls"] += 1
                if state["calls"] <= failures:
                    raise ProviderError(f"HTTP 500: synthetic outage #{state['calls']}")
                return AuthorResult(harness_src="print('noop')",
                                    notes="entry_state symbolic stdin", metadata={})

        return _Flaky(), state

    def test_provider_error_retries_same_turn_without_consuming_budget(self):
        proposer, state = self._flaky_proposer(2)
        with mock.patch.object(orchestrator.runner, "run_harness",
                               return_value={"outcome": "no_result", "description": "none"}), \
             mock.patch("angrllm.autospec.detect_sinks",
                        side_effect=RuntimeError("no scan")):
            summary = run_target(self.target, proposer, self.config, verbose=False)
        self.assertEqual(state["calls"], 3)         # 2 technical retries + 1 fachliche turn
        self.assertEqual(summary["turns_used"], 1)  # the outage did not eat r_max
        self.assertEqual(summary["technical_errors"], 2)
        self.assertEqual(summary["final_outcome"], "inconclusive:no_result")
        self.assertEqual(self.sleep.call_count, 2)  # documented backoff between retries
        telemetry_path = self.target / "runs" / summary["run_id"] / "telemetry.jsonl"
        events = [json.loads(line) for line in telemetry_path.read_text().splitlines()]
        technical = [e for e in events
                     if e["kind"] == "author" and e.get("technical") is True]
        self.assertEqual(len(technical), 2)
        self.assertTrue(all(e["error_type"] == "ProviderError" for e in technical))

    def test_provider_error_circuit_breaker_is_technical_not_fachlich(self):
        self.config.r_max = 15
        proposer, state = self._flaky_proposer(999)  # provider stays down
        with mock.patch.object(orchestrator.runner, "run_harness") as execute:
            summary = run_target(self.target, proposer, self.config, verbose=False)
        self.assertEqual(summary["final_outcome"], "error:provider")
        self.assertFalse(summary["success"])
        self.assertEqual(summary["turns_used"], 0)
        self.assertEqual(summary["technical_errors"],
                         self.config.provider_error_max_consecutive)
        # the breaker stops at 3 consecutive failures, not after 15 turns
        self.assertEqual(state["calls"], self.config.provider_error_max_consecutive)
        self.assertNotIn("stuck", summary["final_outcome"])
        execute.assert_not_called()
        self.assertIn("HTTP 500", summary["error"])
        self.assertTrue((self.target / "runs" / summary["run_id"] / "error.txt").exists())

    def test_provider_errors_between_identical_turns_do_not_feed_stuck(self):
        self.config.r_max = 3
        proposer, state = self._flaky_alternating()
        with mock.patch.object(orchestrator.runner, "run_harness",
                               return_value={"outcome": "no_result", "description": "none"}):
            summary = run_target(self.target, proposer, self.config, verbose=False)
        # 3 identical fachliche turns still trigger the stuck stop; the two
        # interleaved technical failures neither extend nor reset the streak.
        self.assertEqual(summary["final_outcome"], "stuck:no_result")
        self.assertEqual(summary["turns_used"], 3)
        self.assertEqual(summary["technical_errors"], 2)
        self.assertEqual(state["calls"], 5)

    @staticmethod
    def _flaky_alternating():
        state = {"calls": 0}

        class _Alternating:
            name = "flaky"

            def author(self, ctx):
                state["calls"] += 1
                if state["calls"] in (1, 3):
                    raise ProviderError("connection reset by peer")
                return AuthorResult(harness_src="print('noop')",
                                    notes="entry_state symbolic stdin", metadata={})

        return _Alternating(), state

    @staticmethod
    def _odd_failing_proposer():
        """Fails technically on every odd call; even calls author normally."""
        state = {"calls": 0}

        class _Odd:
            name = "flaky"

            def author(self, ctx):
                state["calls"] += 1
                if state["calls"] % 2 == 1:
                    raise ProviderError("still down")
                return AuthorResult(harness_src="print('noop')",
                                    notes="entry_state symbolic stdin", metadata={})

        return _Odd(), state

    def test_provider_error_total_budget_caps_scattered_failures(self):
        self.config.r_max = 10
        self.config.provider_error_max_consecutive = 10   # streak never trips
        self.config.provider_error_max_total = 3
        proposer, state = self._odd_failing_proposer()
        with mock.patch.object(orchestrator.runner, "run_harness",
                               return_value={"outcome": "no_result", "description": "none"}):
            summary = run_target(self.target, proposer, self.config, verbose=False)
        # technical failures on calls 1, 3, 5; the third hits the total budget
        self.assertEqual(summary["final_outcome"], "error:provider")
        self.assertEqual(summary["technical_errors"], 3)
        self.assertEqual(summary["turns_used"], 2)  # two fachliche turns happened
        self.assertEqual(state["calls"], 5)


class BenchSweepResilienceTests(unittest.TestCase):
    """A single crashing case must not abort a whole benchmark sweep."""

    def test_one_crashing_target_does_not_abort_sweep(self):
        from bench import run_bench
        good = {"target": {"binary": "/x/good/bin/prog", "cwe": "CWE-121",
                           "exec_mode": "docker"},
                "run_id": "r1", "final_outcome": "crash_verified", "success": True,
                "turns_used": 1, "cost": {"usd": 0.01}}

        def fake_run_target(tdir, proposer, config, verbose=False):
            if "boom" in str(tdir):
                raise RuntimeError("angr could not load the binary")
            return good

        with mock.patch.object(run_bench, "_proposer", return_value=object()), \
             mock.patch.object(run_bench, "run_target", side_effect=fake_run_target):
            report = run_bench.run(["targets/boom", "targets/good"],
                                   "scripted", 1, Config())

        self.assertEqual(report["n_targets"], 2)
        rows = {r["target"]: r for r in report["rows"]}
        self.assertFalse(rows["boom"]["solved"])
        self.assertTrue(any("error:run_target" in a["final_outcome"]
                            for a in rows["boom"]["attempts"]))
        self.assertTrue(rows["good"]["solved"])        # the sweep continued
        self.assertEqual(report["solved"], 1)


if __name__ == "__main__":
    unittest.main()
