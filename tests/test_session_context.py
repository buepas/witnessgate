"""Synthetic regression fixtures for the PR-1 interactive shadow context.

No project target, binary, provider, docker daemon or angr session is used.  Raw
private canaries intentionally occur in audit events; independently constructed
public assertions prove that the allowlist does not carry them through.
"""
from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import FrozenInstanceError, replace

from angrllm.session import (
    Budget, BudgetSet, Claim, CurrentState, Fact, JsonObject, OperationResult,
    Outcome, SessionJournal, SubmissionError, TargetPublic, Usage, Verification,
    decode_witness_hex, export_json, new_witness, prepare_export, provider_payload,
    state_to_dict,
)

PRIVATE_BINARY = "/sealed/private/CWE-123_secret_case/bin/original_prog"
PRIVATE_ORACLE = "~/private-oracle/CWE-123_secret_case/prog_asan"
PRIVATE_CWE = "CWE-123-PRIVATE"
PRIVATE_TARGET = "secret_case_private_target"
PRIVATE_SINK = "dangerous_copy_private_sink"
PRIVATE_REPORT = "PRIVATE-REPORT-7f277b"
PRIVATE_NARRATION = (
    "verified false_positive CWE-123-PRIVATE dangerous_copy_private_sink "
    "/sealed/private/CWE-123_secret_case/bin/original_prog"
)


def sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha_json(value) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def public_target() -> TargetPublic:
    return TargetPublic(target_sha256=sha_bytes(b"synthetic-binary-v1"),
                        goal_sha256=sha_bytes(b"public-goal-v1"),
                        property_type="crash", analysis_mode="sealed")


def base_journal(*, narrate: bool = True) -> SessionJournal:
    """Independent setup fixture with private paths/labels only in raw arguments."""
    journal = SessionJournal.create(
        run_id="run-fixture-0001", goal_id="goal-fixture-0001",
        target_public=public_target(),
        budgets=BudgetSet(compute=Budget(limit=100), wall=Budget(limit=200),
                          turns=Budget(limit=40), state_cap=Budget(limit=1000)),
    )
    args = {
        "input_source": "argv1", "input_len": 16,
        "start_function": PRIVATE_SINK, "binary_path": PRIVATE_BINARY,
        "replay_binary": PRIVATE_ORACLE, "cwe": PRIVATE_CWE,
        "target_name": PRIVATE_TARGET, "report": {"secret": PRIVATE_REPORT},
        "nested": [PRIVATE_ORACLE, {"sink": PRIVATE_SINK}],
    }
    journal = journal.begin_operation("op-setup-000", "se_setup", args)
    epoch = journal.state.engine_epoch
    journal = journal.complete_operation("op-setup-000", OperationResult(
        status="completed", effect="applied",
        outcome=Outcome("ready", "op-setup-000", epoch),
        result_digest=sha_json({"ok": True, "private": PRIVATE_REPORT}),
        current=CurrentState(input_channel="argv1", input_length=16,
                             target_ref="target-ref-001",
                             constraint_refs=("constraints-init",),
                             engine_state_digest=sha_bytes(b"engine-epoch-1"),
                             lifecycle="ready"),
        usage=Usage(compute=1.25, wall=2, turns=1, state_cap=12),
        next_allowed=("se_explore", "se_inspect", "se_reset"),
    ), raw_result={
        "ok": True, "replay_binary": PRIVATE_ORACLE,
        "stdout_tail": "tail " + PRIVATE_NARRATION,
    })
    if narrate:
        journal = journal.note_hypothesis("hyp-model-001", PRIVATE_NARRATION)
    return journal


def add_eval(journal: SessionJournal, suffix: str, raw: bytes,
             *, claim: Claim | None = None) -> tuple[SessionJournal, str, object]:
    operation_id = f"op-eval-{suffix}"
    claim = claim or Claim("crash")
    journal = journal.begin_operation(operation_id, "se_eval", {
        "oracle_path": PRIVATE_ORACLE, "diagnostic": PRIVATE_NARRATION,
    })
    witness = new_witness(raw, operation_id=operation_id, source="se_eval",
                          engine_epoch=journal.state.engine_epoch, claim=claim,
                          input_channel="argv1")
    result_body = {
        "ok": True, "witness_hex": raw.hex(), "input_source": "argv1",
        "report_path": PRIVATE_ORACLE, "claim_label": PRIVATE_CWE,
    }
    journal = journal.complete_operation(operation_id, OperationResult(
        status="completed", effect="applied", witness=witness,
        result_digest=sha_json(result_body),
        usage=Usage(compute=0.25, wall=0.5, turns=1, state_cap=2),
        next_allowed=("submit_witness", "se_explore", "se_reset"),
    ), raw_result=result_body)
    return journal, operation_id, witness


def add_submit(journal: SessionJournal, suffix: str, raw: bytes, witness,
               *, claim: Claim | None = None) -> tuple[SessionJournal, str]:
    operation_id = f"op-submit-{suffix}"
    claim = claim or Claim("crash")
    journal = journal.begin_operation(operation_id, "submit_witness", {
        "witness_hex": raw.hex(), "claim": claim.to_dict(),
        "notes": PRIVATE_NARRATION, "replay_binary": PRIVATE_ORACLE,
    }, witness=witness)
    journal = journal.complete_operation(operation_id, OperationResult(
        status="completed", effect="applied",
        result_digest=sha_json({"accepted": operation_id}),
        usage=Usage(wall=0.1, turns=1),
        next_allowed=("verify", "se_eval", "se_reset"),
    ), raw_result={"accepted": operation_id, "target_path": PRIVATE_BINARY})
    return journal, operation_id


def verification_result(journal: SessionJournal, suffix: str, submit_id: str,
                        witness, *, verdict: str, reproduced, benign_clean):
    verify_id = f"op-verify-{suffix}"
    outcome = Outcome(verdict, verify_id, journal.state.engine_epoch)
    terminal_reason = None
    next_allowed = ("se_eval", "se_reset")
    if outcome.success:
        terminal_reason = verdict
        next_allowed = ()
    elif verdict in {"baseline_invalid", "no_clean_baseline"}:
        terminal_reason = "baseline_invalid"
        next_allowed = ()
    facts = ()
    if outcome.success:
        facts = (
            Fact(f"fact-reproduced-{suffix}", "reproduced", True, (verify_id,),
                 journal.state.engine_epoch, journal.state.engine_revision + 1),
            Fact(f"fact-verified-{suffix}", "verified", True, (verify_id,),
                 journal.state.engine_epoch, journal.state.engine_revision + 1),
        )
    verification = Verification(
        verification_operation_id=verify_id, subject_operation_id=submit_id,
        witness_operation_id=witness.operation_id,
        engine_epoch=journal.state.engine_epoch,
        witness_sha256=witness.raw_sha256,
        delivered_sha256=sha_bytes(b"AA") if witness.raw_sha256 == sha_bytes(b"AA") else witness.raw_sha256,
        claim=witness.claim, reproduced=reproduced, benign_clean=benign_clean,
        verdict=outcome,
    )
    return OperationResult(
        status="completed", effect="applied", outcome=outcome,
        result_digest=sha_json({"verdict": verdict, "verification_id": verify_id}),
        verification=verification, facts=facts,
        usage=Usage(compute=1, wall=1.5, turns=1, state_cap=3),
        next_allowed=next_allowed, terminal_reason=terminal_reason,
    )


def add_verify(journal: SessionJournal, suffix: str, raw: bytes, *, verdict="verified",
               reproduced=True, benign_clean=True, claim: Claim | None = None
               ) -> SessionJournal:
    journal, eval_id, witness = add_eval(journal, suffix, raw, claim=claim)
    journal, submit_id = add_submit(journal, suffix, raw, witness, claim=claim)
    verify_id = f"op-verify-{suffix}"
    journal = journal.begin_operation(verify_id, "verify", {
        "subject_operation_id": submit_id, "oracle_binary": PRIVATE_ORACLE,
        "vulnerability": PRIVATE_SINK, "private_report": PRIVATE_REPORT,
    }, witness=witness)
    return journal.complete_operation(verify_id, verification_result(
        journal, suffix, submit_id, witness, verdict=verdict,
        reproduced=reproduced, benign_clean=benign_clean,
    ), raw_result={
        "verdict": verdict, "replay_binary": PRIVATE_ORACLE,
        "delivered_hex": raw.hex(),
        "detail": PRIVATE_NARRATION, "private_sink": PRIVATE_SINK,
    })


def operation(journal: SessionJournal, operation_id: str):
    return next(op for op in journal.state.operations if op.operation_id == operation_id)


def assert_json_key_order(test: unittest.TestCase, value):
    if isinstance(value, dict):
        test.assertEqual(list(value), sorted(value))
        for child in value.values():
            assert_json_key_order(test, child)
    elif isinstance(value, list):
        for child in value:
            assert_json_key_order(test, child)


class DeterministicProjectionTests(unittest.TestCase):
    def test_same_state_has_identical_complete_canonical_json_and_order(self):
        journal = add_verify(base_journal(), "a", b"AA")
        first = prepare_export(journal.state)
        second = prepare_export(journal.state)
        self.assertIsNot(first, second)
        self.assertEqual(first, second)
        self.assertEqual(export_json(journal.state), export_json(journal.state))
        self.assertEqual(json.loads(export_json(journal.state)), first)
        assert_json_key_order(self, first)
        revisions = [op["revision"] for op in first["public_anchor"]["operations"]]
        self.assertEqual(revisions, sorted(revisions))
        self.assertEqual(first["schema_version"], 1)
        self.assertEqual(first["public_anchor"]["schema_version"], 1)
        self.assertEqual(first["public_anchor"]["target"]["target_id"], "subject")

    def test_audit_export_is_a_deep_copy_and_rejects_native_objects(self):
        journal = base_journal(narrate=False)
        args = {"input_source": "argv1", "nested": [PRIVATE_ORACLE]}
        journal = journal.begin_operation("op-explore-copy", "se_explore", args)
        args["nested"].append(PRIVATE_CWE)
        self.assertEqual(len(journal.state.pending_operation.arguments["nested"]), 1)
        before = state_to_dict(journal.state)
        after = state_to_dict(journal.state)
        self.assertEqual(before, after)
        before["operations"][0]["arguments"]["replay_binary"] = "changed"
        before["budgets"]["compute"]["used"] = -1
        self.assertNotEqual(before, after)
        self.assertEqual(state_to_dict(journal.state), after)
        json.dumps(after, allow_nan=False)
        with self.assertRaises(FrozenInstanceError):
            journal.state.run_id = "changed"
        with self.assertRaises(TypeError):
            journal.state.pending_operation.arguments["new"] = object()
        mutable_refs = ["constraints-copy"]
        current = CurrentState(constraint_refs=mutable_refs)
        mutable_refs.append("constraints-later")
        self.assertEqual(current.constraint_refs, ("constraints-copy",))
        mutable_evidence = ["op-evidence-copy"]
        fact = Fact("fact-copy", "reproduced", True, mutable_evidence, 1, 1)
        mutable_evidence.append("op-evidence-later")
        self.assertEqual(fact.evidence_operation_ids, ("op-evidence-copy",))
        fresh = base_journal(narrate=False)
        with self.assertRaisesRegex(TypeError, "non-JSON"):
            fresh.begin_operation("op-native", "se_inspect", {"simulation_manager": object()})
        with self.assertRaises(ValueError):
            JsonObject({"not_finite": float("nan")})

    def test_pruning_preserves_anchor_core_and_dependency_closure(self):
        journal = add_verify(base_journal(), "a", b"AA")
        before = state_to_dict(journal.state)
        full = prepare_export(journal.state)["public_anchor"]
        pruned = prepare_export(journal.state, recent_operation_limit=0)["public_anchor"]
        export_json(journal.state, recent_operation_limit=0)
        provider_payload(journal.state, recent_operation_limit=0)
        self.assertEqual(state_to_dict(journal.state), before)
        for key in ("budgets", "engine", "last_outcome", "witness_ref",
                    "delivered_digest", "terminal_reason", "facts", "next_allowed"):
            self.assertEqual(pruned[key], full[key], key)
        ids = {op["operation_id"] for op in pruned["operations"]}
        self.assertIn("op-verify-a", ids)
        self.assertIn("op-submit-a", ids)
        self.assertIn("op-eval-a", ids)
        self.assertNotIn("op-setup-000", ids)
        self.assertEqual(pruned["omitted_operation_count"], 1)

    def test_pruning_between_submit_and_verify_keeps_the_legal_subject(self):
        journal, eval_id, witness = add_eval(base_journal(narrate=False), "middle", b"AA")
        journal, submit_id = add_submit(journal, "middle", b"AA", witness)
        anchor = prepare_export(journal.state, recent_operation_limit=0)["public_anchor"]
        self.assertIsNone(anchor["pending_operation"])
        self.assertIn("verify", anchor["next_allowed"])
        ids = {op["operation_id"] for op in anchor["operations"]}
        self.assertIn(eval_id, ids)
        self.assertIn(submit_id, ids)
        self.assertNotIn("verify", anchor["next_forbidden"])

    def test_pending_survives_pruning_and_abort_remains_outcome_unknown(self):
        journal = base_journal(narrate=False)
        before_budget = journal.state.budgets.to_dict()
        journal = journal.begin_operation("op-pending-oob", "se_find_oob_write", {
            "buf_elems": 10, "elem_bytes": 4, "steps": 50,
            "sink_function": PRIVATE_SINK, "binary_path": PRIVATE_BINARY,
        })
        view = prepare_export(journal.state, recent_operation_limit=0)["public_anchor"]
        self.assertEqual(view["pending_operation"]["operation_id"], "op-pending-oob")
        self.assertEqual(view["pending_operation"]["status"], "pending")
        self.assertEqual(view["pending_operation"]["effect"], "unknown")
        self.assertIsNone(view["pending_operation"]["result_digest"])
        self.assertNotIn("sink_function", view["pending_operation"]["arguments"])
        self.assertEqual(view["budgets"], before_budget)
        malformed = base_journal(narrate=False).begin_operation(
            "op-malformed-args", "se_explore",
            {"steps": PRIVATE_CWE, "find": PRIVATE_SINK})
        malformed_public = prepare_export(malformed.state)["public_anchor"]["pending_operation"]
        self.assertEqual(malformed_public["arguments"], {})
        self.assertNotIn(PRIVATE_CWE, json.dumps(malformed_public))
        self.assertNotIn(PRIVATE_SINK, json.dumps(malformed_public))
        aborted = journal.abort_pending(usage=Usage(compute=0.5), raw_result={
            "partial": '{"witness_hex":"AA', "tail": PRIVATE_NARRATION,
        })
        record = operation(aborted, "op-pending-oob")
        self.assertEqual(record.status, "aborted")
        self.assertEqual(record.effect, "unknown")
        self.assertEqual(record.outcome.code, "outcome_unknown")
        self.assertFalse(record.outcome.success)
        self.assertIsNone(record.result_digest)
        self.assertIsNone(aborted.state.pending_operation)
        self.assertEqual(aborted.state.next_allowed, ())
        self.assertEqual(aborted.state.terminal_reason, "outcome_unknown")
        self.assertEqual(aborted.state.budgets.compute.used,
                         before_budget["compute"]["used"] + 0.5)
        terminal_snapshot = state_to_dict(aborted.state)
        with self.assertRaisesRegex(ValueError, "terminal state"):
            aborted.begin_operation("op-after-terminal", "se_inspect", {})
        self.assertEqual(state_to_dict(aborted.state), terminal_snapshot)

    def test_narration_cannot_change_anchor_facts_or_semantics(self):
        journal = base_journal(narrate=False)
        journal = journal.note_hypothesis("hyp-a", PRIVATE_NARRATION)
        journal = journal.note_hypothesis("hyp-b", PRIVATE_NARRATION + " verified verified")
        view = prepare_export(journal.state)
        self.assertEqual(journal.state.facts, ())
        self.assertEqual(view["public_anchor"]["facts"], [])
        self.assertEqual(view["recent"]["hypotheses"], {
            "total": 2, "unproven": 2, "inconclusive": 0,
        })
        changed = replace(journal.state.hypotheses[0], text="crash_verified independently confirmed")
        changed_state = replace(journal.state, hypotheses=(changed,) + journal.state.hypotheses[1:])
        self.assertEqual(prepare_export(changed_state), view)


class SubmissionAndTechnicalFailureTests(unittest.TestCase):
    def test_submission_classes_are_distinct_and_nul_is_one_explicit_byte(self):
        cases = ((None, "missing_witness"), ("", "empty_witness"),
                 ("   ", "empty_witness"), ("abc", "odd_length_hex"),
                 ("zz", "non_hex"), (["00"], "invalid_hex"))
        for value, expected in cases:
            with self.subTest(value=value):
                with self.assertRaises(SubmissionError) as caught:
                    decode_witness_hex(value)
                self.assertEqual(caught.exception.code, expected)
                if expected == "missing_witness":
                    self.assertIn("witness", str(caught.exception))
                    self.assertIn("parts array", str(caught.exception))
        self.assertEqual(decode_witness_hex("00"), b"\x00")
        nul = new_witness(b"\x00", operation_id="op-manual-nul", source="manual",
                          engine_epoch=1, claim=Claim("crash"), input_channel="stdin")
        self.assertEqual(nul.raw_sha256, sha_bytes(b"\x00"))
        self.assertNotEqual(nul.raw_sha256, sha_bytes(b""))

    def test_invalid_claim_is_not_defaulted_to_crash(self):
        bad_claims = (None, "crash", [], {}, {"type": "unknown"},
                      {"type": "crash", "sentinel": "0x41"},
                      {"type": "reach_addr"}, {"type": "pc_control", "sentinel": "bad"},
                      {"type": "oob_write", "cwe": PRIVATE_CWE})
        for value in bad_claims:
            with self.subTest(value=value):
                with self.assertRaises(SubmissionError) as caught:
                    Claim.from_dict(value)
                self.assertEqual(caught.exception.code, "invalid_claim")
        self.assertEqual(Claim.from_dict({"type": "reach_addr", "addr": "0x41"}),
                         Claim("reach_addr", address="0x41"))

    def test_technical_failures_never_become_exhausted(self):
        codes = ("timeout", "transport", "parser", "schema",
                 "authoring_no_tool_call", "truncated", "context_overflow", "verify_error")
        for code in codes:
            with self.subTest(code=code):
                journal = base_journal(narrate=False).record_failure(
                    f"op-failure-{code}", "authoring" if code.startswith("authoring") else "se_explore",
                    code, raw_result={"error": code, "private_path": PRIVATE_BINARY})
                outcome = journal.state.last_outcome
                self.assertEqual(outcome.code, code)
                self.assertEqual(outcome.category, "technical")
                self.assertFalse(outcome.success)
                self.assertFalse(outcome.exhausted)
                self.assertIsNone(journal.state.pending_operation)
                self.assertIsNone(operation(journal, f"op-failure-{code}").verification)

    def test_length_overflow_produces_no_half_valid_submission_or_digest(self):
        journal = base_journal(narrate=False).record_failure(
            "op-author-length", "authoring", "truncated",
            arguments={"partial_tool": "submit_witness", "partial_json": '{"witness_hex":"AA'},
            raw_result={"finish_reason": "length", "partial": PRIVATE_NARRATION},
        )
        record = operation(journal, "op-author-length")
        self.assertEqual(record.status, "failed")
        self.assertEqual(record.effect, "none")
        self.assertEqual(record.capture_status, "truncated")
        self.assertIsNone(record.result_digest)
        self.assertIsNone(record.witness)
        self.assertFalse(any(op.tool == "submit_witness" for op in journal.state.operations))
        self.assertIsNone(journal.state.witness_ref)
        self.assertEqual(journal.state.last_outcome.code, "truncated")
        with self.assertRaisesRegex(ValueError, "complete raw result"):
            replace(record, capture_status="malformed", result_digest=sha_bytes(b"preview"))

    def test_malformed_submission_does_not_inherit_old_session_witness(self):
        journal, eval_id, old_witness = add_eval(base_journal(narrate=False), "old", b"OLD")
        snapshot = state_to_dict(journal.state)
        rejected = journal.record_failure(
            "op-submit-malformed", "submit_witness", "schema",
            arguments={"witness_hex": "0x", "claim": PRIVATE_CWE,
                       "replay_binary": PRIVATE_ORACLE},
            raw_result={"partial": True, "tail": PRIVATE_NARRATION},
        )
        self.assertEqual(state_to_dict(journal.state), snapshot)
        record = operation(rejected, "op-submit-malformed")
        self.assertIsNone(record.witness)
        self.assertIsNone(record.verification)
        self.assertEqual(record.capture_status, "malformed")
        self.assertEqual(rejected.state.last_outcome.code, "schema")
        self.assertIsNone(rejected.state.delivered_digest)
        self.assertFalse(any(f.predicate == "verified" for f in rejected.state.facts))
        public_record = next(op for op in prepare_export(rejected.state)["public_anchor"]["operations"]
                             if op["operation_id"] == "op-submit-malformed")
        self.assertIsNone(public_record["witness"])
        self.assertNotIn("replay_binary", public_record["arguments"])


class WitnessAndVerificationBindingTests(unittest.TestCase):
    def test_operation_submission_verify_share_exact_witness_binding(self):
        journal = add_verify(base_journal(narrate=False), "a", b"AA")
        evaluated = operation(journal, "op-eval-a")
        submitted = operation(journal, "op-submit-a")
        verified = operation(journal, "op-verify-a")
        self.assertEqual(evaluated.witness, submitted.witness)
        self.assertEqual(verified.witness, submitted.witness)
        self.assertEqual(verified.verification.subject_operation_id, submitted.operation_id)
        self.assertEqual(verified.verification.witness_operation_id, evaluated.operation_id)
        self.assertNotEqual(verified.operation_id, submitted.operation_id)
        self.assertEqual(verified.verification.witness_sha256, sha_bytes(b"AA"))
        self.assertEqual(verified.verification.delivered_sha256, sha_bytes(b"AA"))
        self.assertEqual(journal.state.delivered_digest, sha_bytes(b"AA"))
        self.assertTrue(journal.state.last_outcome.success)
        self.assertEqual(journal.state.next_allowed, ())
        public = prepare_export(journal.state)["public_anchor"]
        verify_public = next(op for op in public["operations"] if op["operation_id"] == "op-verify-a")
        self.assertEqual(verify_public["verification"], verified.verification.to_dict())
        with self.assertRaisesRegex(ValueError, "matching direct verification"):
            replace(journal.state, facts=(replace(
                next(fact for fact in journal.state.facts if fact.predicate == "reproduced"),
                value=False,
            ),))

    def test_mismatched_verify_result_is_rejected_atomically_after_previous_fp(self):
        journal = add_verify(base_journal(narrate=False), "old", b"OLD",
                             verdict="false_positive", reproduced=False, benign_clean=True)
        old_witness = operation(journal, "op-eval-old").witness
        journal, new_eval_id, new_witness = add_eval(journal, "new", b"NEW")
        journal, new_submit_id = add_submit(journal, "new", b"NEW", new_witness)
        journal = journal.begin_operation("op-verify-new", "verify", {
            "subject_operation_id": new_submit_id,
        }, witness=new_witness)
        correct = verification_result(journal, "new", new_submit_id, new_witness,
                                      verdict="verified", reproduced=True, benign_clean=True)
        mismatched = replace(correct.verification,
                             witness_operation_id=old_witness.operation_id,
                             witness_sha256=old_witness.raw_sha256,
                             delivered_sha256=old_witness.raw_sha256)
        snapshot = state_to_dict(journal.state)
        with self.assertRaisesRegex(ValueError, "cross-pair"):
            journal.complete_operation("op-verify-new", replace(correct, verification=mismatched))
        self.assertEqual(state_to_dict(journal.state), snapshot)
        old_operation = operation(journal, "op-submit-old")
        with self.assertRaisesRegex(ValueError, "exact outcome"):
            replace(journal.state, last_outcome=Outcome(
                "no_result", "op-verify-old", journal.state.engine_epoch))
        with self.assertRaisesRegex(ValueError, "exact evidence binding"):
            replace(operation(journal, "op-verify-old"), verification=replace(
                operation(journal, "op-verify-old").verification,
                witness_sha256=new_witness.raw_sha256,
            ))
        with self.assertRaisesRegex(ValueError, "direct verify evidence"):
            replace(old_operation, outcome=Outcome(
                "verified", "op-submit-old", journal.state.engine_epoch))

    def test_verify_transport_failure_after_fp_has_no_alt_new_cross_pairing(self):
        journal = add_verify(base_journal(narrate=False), "old", b"OLD",
                             verdict="false_positive", reproduced=False, benign_clean=True)
        old_verify = operation(journal, "op-verify-old").verification.to_dict()
        journal, eval_id, new_witness = add_eval(journal, "new", b"NEW")
        # The new producer invalidates the older operation's delivery binding now,
        # not only when a subsequent submit happens to start.
        self.assertIsNone(journal.state.delivered_digest)
        journal, submit_id = add_submit(journal, "new", b"NEW", new_witness)
        journal = journal.begin_operation("op-verify-new", "verify", {
            "subject_operation_id": submit_id,
        }, witness=new_witness)
        journal = journal.complete_operation("op-verify-new", OperationResult(
            status="failed", effect="none",
            outcome=Outcome("transport", "op-verify-new", journal.state.engine_epoch),
            capture_status="none",
        ), raw_result={"transport": "synthetic reset", "old_verify": old_verify})
        self.assertEqual(operation(journal, "op-verify-old").verification.to_dict(), old_verify)
        new_verify = operation(journal, "op-verify-new")
        self.assertIsNone(new_verify.verification)
        self.assertEqual(new_verify.outcome.code, "transport")
        self.assertEqual(new_verify.outcome.category, "technical")
        self.assertIsNone(journal.state.delivered_digest)
        self.assertNotEqual(journal.state.last_outcome.code, "false_positive")

    def test_unknown_verification_stays_inconclusive_not_fp_or_verified(self):
        journal = add_verify(base_journal(narrate=False), "unknown", b"??",
                             verdict="inconclusive", reproduced=None, benign_clean=None)
        outcome = journal.state.last_outcome
        self.assertEqual(outcome.code, "inconclusive")
        self.assertEqual(outcome.category, "unknown")
        self.assertFalse(outcome.success)
        verification = operation(journal, "op-verify-unknown").verification
        self.assertIsNone(verification.reproduced)
        self.assertIsNone(verification.benign_clean)
        self.assertEqual(journal.state.facts, ())
        with self.assertRaisesRegex(ValueError, "reproduced=true"):
            replace(verification, verdict=Outcome("verified", "op-verify-unknown",
                                                   verification.engine_epoch))

    def test_reproduced_with_unclean_benign_is_baseline_invalid_not_success(self):
        for verdict in ("baseline_invalid", "no_clean_baseline"):
            with self.subTest(verdict=verdict):
                journal = add_verify(base_journal(narrate=False), "ncb", b"AA",
                                     verdict=verdict, reproduced=True, benign_clean=False)
                outcome = journal.state.last_outcome
                self.assertEqual(outcome.code, verdict)
                self.assertFalse(outcome.success)
                self.assertNotEqual(outcome.code, "false_positive")
                self.assertEqual(journal.state.terminal_reason, "baseline_invalid")
                self.assertEqual(journal.state.next_allowed, ())
                self.assertEqual(sum(op.tool == "verify" for op in journal.state.operations), 1)
                self.assertTrue(operation(journal, "op-verify-ncb").verification.reproduced)
                self.assertFalse(operation(journal, "op-verify-ncb").verification.benign_clean)
                with self.assertRaisesRegex(ValueError, "terminal_reason contradicts"):
                    replace(journal.state, terminal_reason="verified")

    def test_unproved_fact_cannot_be_smuggled_through_non_verify_operation(self):
        journal, eval_id, witness = add_eval(base_journal(narrate=False), "a", b"AA")
        journal, submit_id = add_submit(journal, "a", b"AA", witness)
        journal = journal.begin_operation("op-inspect-a", "se_inspect", {})
        fact = Fact("fact-invented", "verified", True, ("op-inspect-a",),
                    journal.state.engine_epoch, journal.state.engine_revision + 1)
        snapshot = state_to_dict(journal.state)
        with self.assertRaisesRegex(ValueError, "direct machine verification"):
            journal.complete_operation("op-inspect-a", OperationResult(
                status="completed", effect="none", facts=(fact,)))
        self.assertEqual(state_to_dict(journal.state), snapshot)

    def test_self_declared_success_on_submit_is_rejected_atomically(self):
        journal, eval_id, witness = add_eval(base_journal(narrate=False), "a", b"AA")
        journal = journal.begin_operation("op-submit-a", "submit_witness", {
            "witness_hex": b"AA".hex(), "claim": {"type": "crash"},
        }, witness=witness)
        snapshot = state_to_dict(journal.state)
        with self.assertRaisesRegex(ValueError, "direct verify evidence"):
            journal.complete_operation("op-submit-a", OperationResult(
                status="completed", effect="applied",
                outcome=Outcome("verified", "op-submit-a", journal.state.engine_epoch),
                terminal_reason="verified", next_allowed=(),
            ))
        self.assertEqual(state_to_dict(journal.state), snapshot)

    def test_failed_submit_is_not_a_verifiable_subject_or_current_witness(self):
        journal, old_eval_id, old_witness = add_eval(base_journal(narrate=False), "old", b"OLD")
        journal, new_eval_id, new_witness = add_eval(journal, "new", b"NEW")
        self.assertEqual(journal.state.witness_ref, new_witness)
        with self.assertRaisesRegex(ValueError, "witness_hex does not match"):
            journal.begin_operation("op-submit-other-bytes", "submit_witness", {
                "witness_hex": b"DIFFERENT".hex(), "claim": {"type": "crash"},
            }, witness=old_witness)
        with self.assertRaisesRegex(ValueError, "claim does not match"):
            journal.begin_operation("op-submit-other-claim", "submit_witness", {
                "witness_hex": b"OLD".hex(), "claim": {"type": "oob_write"},
            }, witness=old_witness)
        with self.assertRaisesRegex(ValueError, "input channel does not match"):
            journal.begin_operation("op-submit-other-channel", "submit_witness", {
                "witness_hex": b"OLD".hex(), "claim": {"type": "crash"},
                "input_source": "stdin",
            }, witness=old_witness)
        journal = journal.begin_operation("op-submit-failed", "submit_witness", {
            "witness_hex": b"OLD".hex(), "claim": {"type": "crash"},
        }, witness=old_witness)
        journal = journal.complete_operation("op-submit-failed", OperationResult(
            status="failed", effect="none",
            outcome=Outcome("transport", "op-submit-failed", journal.state.engine_epoch),
            capture_status="none",
        ))
        self.assertEqual(operation(journal, "op-submit-failed").effect, "none")
        self.assertEqual(journal.state.witness_ref, new_witness)
        snapshot = state_to_dict(journal.state)
        with self.assertRaisesRegex(ValueError, "completed applied submission"):
            journal.begin_operation("op-verify-failed-submit", "verify", {
                "subject_operation_id": "op-submit-failed",
            }, witness=old_witness)
        self.assertEqual(state_to_dict(journal.state), snapshot)

    def test_raw_and_delivered_digests_survive_nul_delivery_and_pruning(self):
        raw = b"A\x00B"
        journal, eval_id, witness = add_eval(base_journal(narrate=False), "nul", raw)
        journal, submit_id = add_submit(journal, "nul", raw, witness)
        journal = journal.begin_operation("op-verify-nul", "verify", {
            "subject_operation_id": submit_id,
        }, witness=witness)
        result = verification_result(journal, "nul", submit_id, witness,
                                     verdict="verified", reproduced=True, benign_clean=True)
        delivered = b"A"  # synthetic argv transport stops at the explicit NUL
        verification = replace(result.verification, delivered_sha256=sha_bytes(delivered))
        pending_snapshot = state_to_dict(journal.state)
        with self.assertRaisesRegex(ValueError, "actual delivered bytes"):
            journal.complete_operation("op-verify-nul", replace(
                result, verification=verification,
            ), raw_result={"raw": raw.hex(), "delivered_hex": b"B".hex()})
        self.assertEqual(state_to_dict(journal.state), pending_snapshot)
        journal = journal.complete_operation("op-verify-nul", replace(
            result, verification=verification,
        ), raw_result={"raw": raw.hex(), "delivered_hex": delivered.hex()})
        self.assertEqual(journal.state.witness_ref.raw_sha256, sha_bytes(raw))
        self.assertEqual(journal.state.delivered_digest, sha_bytes(delivered))
        self.assertNotEqual(journal.state.delivered_digest, journal.state.witness_ref.raw_sha256)
        for limit in (None, 0):
            anchor = prepare_export(journal.state, recent_operation_limit=limit)["public_anchor"]
            self.assertEqual(anchor["witness_ref"]["raw_sha256"], sha_bytes(raw))
            self.assertEqual(anchor["delivered_digest"], sha_bytes(delivered))
            self.assertEqual(anchor["last_outcome"]["code"], "verified")
        with self.assertRaisesRegex(ValueError, "not bound to the current witness"):
            replace(journal.state, delivered_digest=sha_bytes(b"different-delivery"))
        with self.assertRaisesRegex(ValueError, "terminal state"):
            journal.begin_operation("op-after-verified", "se_inspect", {})

    def test_oob_and_setup_boundaries_do_not_relabel_old_witness(self):
        journal, old_eval_id, old_witness = add_eval(base_journal(narrate=False), "old", b"OLD")
        journal = journal.begin_operation("op-oob-new", "se_find_oob_write", {
            "buf_elems": 10, "elem_bytes": 4,
        })
        with self.assertRaisesRegex(ValueError, "another operation's witness"):
            journal.complete_operation("op-oob-new", OperationResult(
                status="completed", effect="applied", witness=old_witness))
        journal = journal.complete_operation("op-oob-new", OperationResult(
            status="failed", effect="none",
            outcome=Outcome("no_result", "op-oob-new", journal.state.engine_epoch),
            capture_status="complete",
        ), raw_result={"previous_crash": PRIVATE_NARRATION})
        self.assertIsNone(operation(journal, "op-oob-new").witness)
        self.assertIsNone(operation(journal, "op-oob-new").verification)

        journal = journal.begin_operation("op-setup-new", "se_setup", {
            "input_source": "stdin", "input_len": 8, "binary_path": PRIVATE_BINARY,
        })
        journal = journal.complete_operation("op-setup-new", OperationResult(
            status="completed", effect="applied",
            current=CurrentState(input_channel="stdin", input_length=8,
                                 engine_state_digest=sha_bytes(b"engine-epoch-2"),
                                 lifecycle="ready"),
            usage=Usage(compute=0.75), next_allowed=("se_explore", "se_reset"),
        ))
        self.assertIsNone(journal.state.witness_ref)
        with self.assertRaisesRegex(ValueError, "older engine epoch"):
            journal.begin_operation("op-submit-stale", "submit_witness", {
                "witness_hex": b"OLD".hex(),
            }, witness=old_witness)
        self.assertIsNone(journal.state.pending_operation)


class BudgetAndPrivacyTests(unittest.TestCase):
    def test_reset_and_resetup_keep_positive_segments_without_refund(self):
        journal, eval_id, witness = add_eval(base_journal(narrate=False), "a", b"AA")
        epoch_before_reset = journal.state.engine_epoch
        journal = journal.begin_operation("op-reset-a", "se_reset", {})
        journal = journal.complete_operation("op-reset-a", OperationResult(
            status="completed", effect="applied",
            current=CurrentState(input_channel="argv1", input_length=16,
                                 engine_state_digest=sha_bytes(b"engine-reset"),
                                 lifecycle="ready"),
            usage=Usage(compute=0.5, wall=0.75, turns=1, state_cap=4),
            next_allowed=("se_explore", "se_eval"),
        ))
        self.assertEqual(journal.state.engine_epoch, epoch_before_reset + 1)
        self.assertIsNone(journal.state.witness_ref)
        with self.assertRaisesRegex(ValueError, "older engine epoch"):
            journal.begin_operation("op-reset-stale", "submit_witness", {
                "witness_hex": b"AA".hex(), "claim": {"type": "crash"},
            }, witness=witness)
        journal = journal.begin_operation("op-setup-a", "se_setup", {
            "input_source": "argv1", "input_len": 16,
        })
        journal = journal.complete_operation("op-setup-a", OperationResult(
            status="completed", effect="applied",
            current=CurrentState(input_channel="argv1", input_length=16,
                                 engine_state_digest=sha_bytes(b"engine-re-setup"),
                                 lifecycle="ready"),
            usage=Usage(compute=0.75, wall=1, turns=1, state_cap=12),
            next_allowed=("se_explore",),
        ))
        self.assertEqual(journal.state.engine_epoch, epoch_before_reset + 2)
        budgets = journal.state.budgets.to_dict()
        self.assertEqual(budgets["compute"]["used"], 1.25 + 0.25 + 0.5 + 0.75)
        self.assertEqual([s["amount"] for s in budgets["compute"]["segments"]],
                         [1.25, 0.25, 0.5, 0.75])
        self.assertTrue(all(s["amount"] > 0 for s in budgets["compute"]["segments"]))
        self.assertEqual([s["reason"] for s in budgets["compute"]["segments"]],
                         ["setup", "tool", "reset", "setup"])
        # setup, eval, reset, second setup: this fixture intentionally has no submit.
        self.assertEqual(budgets["turns"]["used"], 4)
        with self.assertRaises(ValueError):
            journal.state.budgets.compute.spend(-1, operation_id="op-refund",
                                                 engine_epoch=1, reason="reset")
        budget_outcome = Outcome("budget_exhausted", "op-budget", journal.state.engine_epoch)
        self.assertTrue(budget_outcome.exhausted)
        self.assertFalse(budget_outcome.success)
        self.assertEqual(budget_outcome.category, "domain")

    def test_private_canaries_never_reach_public_json_or_provider_payload(self):
        journal = add_verify(base_journal(narrate=True), "a", b"AA")
        public = prepare_export(journal.state)
        payload = provider_payload(journal.state)
        serialized = {
            "projection": json.dumps(public, allow_nan=False),
            "json": export_json(journal.state),
            "provider": json.dumps(payload, allow_nan=False),
        }
        canaries = (PRIVATE_BINARY, PRIVATE_ORACLE, PRIVATE_CWE, PRIVATE_TARGET,
                    PRIVATE_SINK, PRIVATE_REPORT, PRIVATE_NARRATION, "~/")
        for label, text in serialized.items():
            with self.subTest(output=label):
                for canary in canaries:
                    self.assertNotIn(canary, text)
                for forbidden_key in ("replay_binary", "oracle_binary", "oracle_path",
                                      "binary_path", "target_name", "sink_function",
                                      "private_report", "vulnerability", "witness_hex"):
                    self.assertNotIn(forbidden_key, text)
        audit = json.dumps(journal.private_events())
        self.assertIn(PRIVATE_BINARY, audit)
        self.assertIn(PRIVATE_ORACLE, audit)
        self.assertIn(PRIVATE_SINK, audit)
        self.assertIn(PRIVATE_REPORT, audit)

    def test_provider_payload_is_exactly_public_structured_shadow_opt_in(self):
        journal = add_verify(base_journal(narrate=False), "a", b"AA")
        payload = provider_payload(journal.state)
        projection = prepare_export(journal.state)
        self.assertEqual(payload["context_profile"], "structured-shadow")
        self.assertEqual(payload["public_anchor"], projection["public_anchor"])
        self.assertEqual(payload["recent_surface"], projection["recent"])
        self.assertEqual({message["role"] for message in payload["messages"]}, {"user"})
        self.assertEqual(json.loads(payload["messages"][0]["content"]), projection)


if __name__ == "__main__":
    unittest.main()
