"""Synthetic legacy-trace fixtures for the offline structured-shadow replay.

These fixtures create only JSON/source artifacts.  No legacy agent, provider,
angr engine, binary execution or docker daemon is invoked by the replay reader.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from angrllm.session import prepare_export, provider_payload
from angrllm.session.replay import replay_run
from bench.shadow_replay import run_report

PRIVATE_TARGET = "CWE-999-private-target-dangerous-sink"
PRIVATE_SINK = "private_dangerous_sink"


def _jsonl(path: Path, entries) -> None:
    path.write_text("".join(json.dumps(entry) + "\n" for entry in entries))


def _result(payload: dict) -> str:
    return json.dumps(payload, separators=(",", ":"))


def _candidate_harness(path: Path, raw: bytes, claim: dict, channel: str) -> None:
    payload = {"outcome": "result_candidate", "witness_hex": raw.hex(),
               "claim": claim, "input_source": channel}
    path.write_text("print(%r)\n" % json.dumps(payload, separators=(",", ":")))


class ReplayFixture:
    def __init__(self, root: Path):
        self.run = root / "runs" / PRIVATE_TARGET
        self.run.mkdir(parents=True)
        self.binary = self.run / "private" / "prog"
        self.binary.parent.mkdir()
        self.binary.write_bytes(b"synthetic replay binary")
        self.transcript = []
        self.claim = {"type": "crash"}

    def write_outcome(self):
        outcome = {
            "run_id": "run-offline-replay",
            "target": {"name": PRIVATE_TARGET, "binary": str(self.binary),
                       "analysis_mode": "sealed", "input_source": "stdin",
                       "goal": "secret goal for " + PRIVATE_SINK,
                       "property": self.claim},
            "proposer": "synthetic",
            "config": {"model": "synthetic", "r_max": 15,
                       "analysis_mode": "sealed", "agent_mode": "interactive"},
            "turns_used": len(self.transcript),
            "final_outcome": self.transcript[-1]["final_outcome"] if self.transcript else "no_result",
            "success": False,
            "verification": None,
            "loop": {},
        }
        (self.run / "outcome.json").write_text(json.dumps(outcome))
        _jsonl(self.run / "transcript.jsonl", self.transcript)

    def turn(self, number: int, events, *, verification=None, outcome="no_result",
             notes="synthetic: produced no usable harness"):
        _jsonl(self.run / f"agent.turn{number}.jsonl", events)
        self.transcript.append({
            "turn": number, "proposer_notes": notes, "hypothesis": "",
            "strategy": "", "expected_evidence": "", "delta": "",
            "reasoning": "", "actions": [], "harness_outcome": outcome,
            "harness_detail": {}, "final_outcome": outcome,
        })
        if verification is not None:
            self.transcript[-1]["verification"] = verification

    def candidate_turn(self, raw: bytes, verification: dict, *, number=1, channel="stdin",
                       include_reset=False):
        events = [
            {"type": "turn_start", "turn": number},
            {"type": "tool_use", "iter": 0, "name": "se_setup",
             "input": {"input_source": channel, "input_len": len(raw), "start_function": PRIVATE_SINK}},
            {"type": "tool_result", "iter": 0, "name": "se_setup", "result": _result({
                "ok": True, "input_source": channel, "input_len": len(raw),
                "steps_total": 0, "compute_seconds": 0.0,
            })},
            {"type": "tool_use", "iter": 1, "name": "se_eval", "input": {}},
            {"type": "tool_result", "iter": 1, "name": "se_eval", "result": _result({
                "ok": True, "witness_hex": raw.hex(), "witness_len": len(raw),
                "input_source": channel,
            })},
        ]
        if include_reset:
            events += [
                {"type": "tool_use", "iter": 2, "name": "se_reset", "input": {}},
                {"type": "tool_result", "iter": 2, "name": "se_reset", "result": _result({
                    "ok": True, "input_source": channel, "compute_seconds": 0.0,
                })},
            ]
        events += [
            {"type": "submit_witness", "iter": 3, "hex_len": 0, "notes": "private prose"},
            {"type": "accepted_witness", "iter": 3, "hex_len": len(raw.hex()),
             "input_source": channel, "notes": PRIVATE_SINK},
        ]
        _candidate_harness(self.run / f"harness.turn{number}.py", raw, self.claim, channel)
        self.turn(number, events, verification=verification, outcome=verification["verdict"])


class OfflineReplayTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)

    def fixture(self) -> ReplayFixture:
        return ReplayFixture(Path(self._td.name))

    def test_ncb_is_not_fp_and_later_timeout_stays_technical(self):
        fixture = self.fixture()
        raw = b"\x00A"
        fixture.candidate_turn(raw, {
            "reproduced": True, "benign_clean": False, "verdict": "false_positive",
            "replay_binary": "/private/oracle/CWE-999", "detail": PRIVATE_SINK,
        })
        fixture.turn(2, [{"type": "turn_start", "turn": 2},
                         {"type": "fallback", "reason": "API call failed: TimeoutError"}],
                     notes="synthetic: API error — TimeoutError: read timed out")
        fixture.write_outcome()
        replay = replay_run(fixture.run, goal_id="goal-replay-ncb")
        verified = next(op for op in replay.journal.state.operations
                        if op.tool == "verify" and op.verification is not None)
        self.assertEqual(verified.verification.verdict.code, "baseline_invalid")
        self.assertFalse(verified.verification.verdict.success)
        self.assertEqual(verified.verification.witness_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(verified.verification.delivered_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(verified.verification.delivery_provenance, "stdin_schema_identity")
        self.assertEqual(replay.journal.state.last_outcome.code, "timeout")
        self.assertEqual(replay.journal.state.last_outcome.category, "technical")
        self.assertFalse(replay.journal.state.last_outcome.exhausted)
        self.assertEqual(replay.journal.state.budgets.turns.used, 2)
        self.assertEqual(replay.journal.state.budgets.compute.capture_status, "partial")
        self.assertEqual(replay.journal.state.budgets.wall.capture_status, "partial")
        self.assertEqual(replay.journal.state.budgets.state_cap.capture_status, "unknown")
        public_text = json.dumps(prepare_export(replay.journal.state))
        payload_text = json.dumps(provider_payload(replay.journal.state))
        for text in (public_text, payload_text):
            self.assertNotIn(PRIVATE_TARGET, text)
            self.assertNotIn(PRIVATE_SINK, text)
            self.assertNotIn(str(fixture.binary), text)
            self.assertNotIn("/private/oracle", text)
            self.assertNotIn("replay_binary", text)

    def test_same_name_multicalls_use_trace_fifo_without_cross_pairing(self):
        fixture = self.fixture()
        events = [
            {"type": "tool_use", "iter": 0, "name": "list_functions", "input": {"limit": 1}},
            {"type": "tool_use", "iter": 0, "name": "list_functions", "input": {"limit": 2}},
            {"type": "tool_result", "iter": 0, "name": "list_functions", "result": "first"},
            {"type": "tool_result", "iter": 0, "name": "list_functions", "result": "second"},
        ]
        fixture.turn(1, events)
        fixture.write_outcome()
        replay = replay_run(fixture.run, goal_id="goal-fifo")
        self.assertNotIn("ambiguous_pairing", {issue["kind"] for issue in replay.issues})
        records = [op for op in replay.journal.state.operations if op.tool == "list_functions"]
        self.assertEqual(len(records), 2)
        expected = [hashlib.sha256(b"first").hexdigest(), hashlib.sha256(b"second").hexdigest()]
        self.assertEqual([op.result_digest for op in records], expected)
        self.assertTrue(all(op.status == "completed" and op.effect == "none" and
                            op.capture_status == "complete" for op in records))
        self.assertEqual(replay.journal.state.facts, ())

    def test_truncated_eval_cannot_materialize_partial_witness(self):
        fixture = self.fixture()
        events = [
            {"type": "tool_use", "iter": 0, "name": "se_eval", "input": {}},
            {"type": "tool_result", "iter": 0, "name": "se_eval",
             "result": '{"ok":true,"witness_hex":"4141"\n…[+120 chars]'},
        ]
        fixture.turn(1, events)
        fixture.write_outcome()
        replay = replay_run(fixture.run, goal_id="goal-truncated")
        record = next(op for op in replay.journal.state.operations if op.tool == "se_eval")
        self.assertEqual(record.capture_status, "truncated")
        self.assertEqual(record.outcome.code, "parser")
        self.assertEqual(record.effect, "unknown")
        self.assertIsNone(record.result_digest)
        self.assertIsNone(record.witness)
        self.assertIsNone(replay.journal.state.witness_ref)
        self.assertIsNone(replay.journal.state.pending_operation)
        self.assertFalse(any(f.predicate == "verified" for f in replay.journal.state.facts))

    def test_reset_before_submit_invalidates_source_instead_of_verifying(self):
        fixture = self.fixture()
        fixture.candidate_turn(b"AA", {
            "reproduced": True, "benign_clean": True, "verdict": "crash_verified",
        }, include_reset=True)
        fixture.write_outcome()
        replay = replay_run(fixture.run, goal_id="goal-reset")
        self.assertIn("unresolved_submission", {issue["kind"] for issue in replay.issues})
        self.assertIsNone(replay.journal.state.witness_ref)
        self.assertIsNone(replay.journal.state.delivered_digest)
        self.assertTrue(all(op.verification is None for op in replay.journal.state.operations))
        self.assertFalse(any(op.tool == "submit_witness" and op.effect == "applied"
                             for op in replay.journal.state.operations))
        self.assertEqual(replay.journal.state.budgets.turns.used, 1)

    def test_argv_delivery_without_actual_bytes_remains_unresolved(self):
        fixture = self.fixture()
        raw = b"A\x00B"
        fixture.candidate_turn(raw, {
            "reproduced": True, "benign_clean": True, "verdict": "crash_verified",
        }, channel="argv1")
        fixture.write_outcome()
        replay = replay_run(fixture.run, goal_id="goal-argv-delivery")
        self.assertIn("unresolved_delivery", {issue["kind"] for issue in replay.issues})
        self.assertTrue(any(op.tool == "submit_witness" and op.effect == "applied"
                            for op in replay.journal.state.operations))
        self.assertIsNone(replay.journal.state.delivered_digest)
        self.assertTrue(all(op.verification is None for op in replay.journal.state.operations))
        self.assertEqual(replay.journal.state.last_outcome.code, "inconclusive")
        self.assertEqual(replay.journal.state.last_outcome.category, "unknown")

    def test_in_memory_partial_outcome_supports_live_projection(self):
        fixture = self.fixture()
        fixture.candidate_turn(b"AA", {
            "reproduced": False, "benign_clean": True, "verdict": "false_positive",
        })
        fixture.write_outcome()
        record = json.loads((fixture.run / "outcome.json").read_text())
        (fixture.run / "outcome.json").unlink()
        replay = replay_run(fixture.run, goal_id="goal-live-partial",
                            outcome_record=record)
        self.assertEqual(replay.stats["turns"], 1)
        self.assertEqual(replay.stats["verifications"], 1)
        self.assertEqual(replay.journal.state.last_outcome.code, "false_positive")

    def test_report_selects_only_failed_rows_and_writes_deterministic_public_files(self):
        manifest = Path(self._td.name) / "manifest" / "results.json"
        manifest.parent.mkdir()
        outputs = []
        for run_name in ("source", "duplicate"):
            fixture = ReplayFixture(Path(self._td.name) / run_name)
            fixture.candidate_turn(b"AA", {
                "reproduced": True, "benign_clean": False, "verdict": "false_positive",
            })
            fixture.write_outcome()
            manifest.write_text(json.dumps({
                "generated_for": {"suite": "synthetic"},
                "rows": [{"target": PRIVATE_TARGET, "solved": False,
                          "run": str(fixture.run)},
                         {"target": "already-solved", "solved": True,
                          "run": "/must/not/be/read"}],
            }))
            output = Path(self._td.name) / ("report-" + run_name)
            summary = run_report(manifest, output)
            outputs.append(output)
            self.assertEqual(summary["selected_targets"], 1)
            self.assertEqual(summary["totals"]["baseline_invalid"], 1)
            self.assertEqual(summary["totals"]["legacy_ncb_verdicts"], 1)
            self.assertEqual(summary["provider_calls"], 0)
        first = outputs[0] / "goal-shadow-001" / "public_projection.json"
        second = outputs[1] / "goal-shadow-001" / "public_projection.json"
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertNotIn(PRIVATE_TARGET, first.read_text())
        self.assertNotIn(PRIVATE_SINK, first.read_text())
        receipt = (outputs[0] / "goal-shadow-001" / "private_receipt.json").read_text()
        self.assertIn(PRIVATE_TARGET, receipt)
        with self.assertRaises(FileExistsError):
            run_report(manifest, outputs[0])

    def test_native_counter_reset_does_not_refund_shadow_compute(self):
        fixture = self.fixture()
        events = [
            {"type": "tool_use", "iter": 0, "name": "se_setup",
             "input": {"input_source": "stdin", "input_len": 8}},
            {"type": "tool_result", "iter": 0, "name": "se_setup", "result": _result({
                "ok": True, "input_source": "stdin", "compute_seconds": 0.0,
            })},
            {"type": "tool_use", "iter": 1, "name": "se_explore", "input": {"steps": 10}},
            {"type": "tool_result", "iter": 1, "name": "se_explore", "result": _result({
                "ok": True, "advanced_steps": 10, "call_seconds": 0.25,
                "compute_seconds": 0.5, "input_source": "stdin",
            })},
            {"type": "tool_use", "iter": 2, "name": "se_reset", "input": {}},
            {"type": "tool_result", "iter": 2, "name": "se_reset", "result": _result({
                "ok": True, "input_source": "stdin", "compute_seconds": 0.0,
            })},
        ]
        fixture.turn(1, events)
        fixture.write_outcome()
        replay = replay_run(fixture.run, goal_id="goal-native-reset")
        self.assertEqual(replay.journal.state.budgets.compute.used, 0.5)
        self.assertEqual([segment.amount for segment in replay.journal.state.budgets.compute.segments],
                         [0.5])
        self.assertEqual(replay.journal.state.budgets.wall.used, 0.25)
        self.assertEqual(replay.journal.state.budgets.compute.capture_status, "partial")


class ToolWhitelistCoverageTests(unittest.TestCase):
    def test_every_agent_facing_tool_is_journalable(self):
        # The session journal fails closed on unknown tools: any tool the
        # interactive ToolBox exposes but state._TOOLS does not list would
        # make shadow/orchestrator replays of such runs raise ValueError.
        # (se_find_oob_read and run_input were once missing exactly this way.)
        from angrllm.session.state import _TOOLS
        from angrllm.tools import SCHEMAS, SE_SCHEMAS
        exposed = {s["name"] for s in SCHEMAS + SE_SCHEMAS}
        missing = exposed - _TOOLS
        self.assertFalse(missing, f"tools missing from session whitelist: {missing}")


if __name__ == "__main__":
    unittest.main()
