"""Append-only, immutable event journal for the interactive shadow state.

Methods return a new ``SessionJournal``.  Existing events, operations, state and
budgets are never mutated.  Raw JSON evidence is retained only in private journal
events; public projections consume the typed ``WorkingState`` allowlists instead.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Any, Mapping

from .state import (
    BudgetSet, Claim, CurrentState, Fact, Hypothesis, JsonObject, Operation,
    OperationResult, Outcome, PendingOperation, SUBMISSION_OUTCOMES,
    TECHNICAL_OUTCOMES, TargetPublic, Usage, WitnessRef, WorkingState,
    decode_witness_hex, _identifier, _sorted_json,
)


@dataclass(frozen=True)
class JournalEvent:
    sequence: int
    revision: int
    engine_epoch: int
    kind: str
    operation_id: str | None
    payload: JsonObject

    def __post_init__(self):
        if self.sequence < 0 or self.revision < 0 or self.engine_epoch < 0:
            raise ValueError("journal sequence/revision/epoch must be nonnegative")
        if not isinstance(self.payload, JsonObject):
            raise TypeError("journal payload must be immutable JSON")

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "sequence": self.sequence,
            "revision": self.revision,
            "engine_epoch": self.engine_epoch,
            "kind": self.kind,
            "operation_id": self.operation_id,
            "payload": self.payload.to_dict(),
        })


@dataclass(frozen=True)
class SessionJournal:
    state: WorkingState
    events: tuple[JournalEvent, ...] = ()

    @classmethod
    def create(cls, *, run_id: str, goal_id: str, target_public: TargetPublic,
               budgets: BudgetSet | None = None, current: CurrentState | None = None,
               next_allowed: tuple[str, ...] = ("se_setup",)) -> "SessionJournal":
        state = WorkingState(run_id=run_id, goal_id=goal_id,
                             target_public=target_public,
                             budgets=budgets or BudgetSet(),
                             current=current or CurrentState(),
                             next_allowed=next_allowed)
        event = JournalEvent(sequence=0, revision=0, engine_epoch=0,
                             kind="session_created", operation_id=None,
                             payload=JsonObject({"run_id": run_id, "goal_id": goal_id}))
        return cls(state=state, events=(event,))

    def private_events(self) -> list[dict[str, Any]]:
        """Audit export, explicitly separate from every public/provider DTO."""
        return [event.to_dict() for event in self.events]

    def _event(self, state: WorkingState, kind: str, operation_id: str | None,
               payload: Mapping[str, Any]) -> "SessionJournal":
        event = JournalEvent(sequence=len(self.events), revision=state.engine_revision,
                             engine_epoch=state.engine_epoch, kind=kind,
                             operation_id=operation_id, payload=JsonObject(payload))
        return SessionJournal(state=state, events=self.events + (event,))

    def _operation(self, operation_id: str) -> Operation | None:
        return next((operation for operation in self.state.operations
                     if operation.operation_id == operation_id), None)

    def begin_operation(self, operation_id: str, tool: str,
                        arguments: Mapping[str, Any] | None = None, *,
                        witness: WitnessRef | None = None) -> "SessionJournal":
        """Open exactly one actual tool call; no previous witness is inferred.

        ``submit_witness`` and ``verify`` always need an explicit WitnessRef.
        Verification additionally names its subject submission in the arguments.
        This is representation integrity only; it does not execute submission logic.
        """
        _identifier(operation_id, "operation_id")
        if self.state.pending_operation is not None:
            raise ValueError("another operation is already pending; interrupt it explicitly")
        if self._operation(operation_id) is not None:
            raise ValueError("operation_id has already been used")
        raw_arguments = JsonObject(arguments or {})
        epoch = self.state.engine_epoch

        if tool == "submit_witness":
            if witness is None:
                raise ValueError("submit_witness requires an explicit WitnessRef; no session fallback")
            self._require_current_witness(witness)
            if "witness_hex" in raw_arguments:
                supplied = decode_witness_hex(raw_arguments["witness_hex"])
                if hashlib.sha256(supplied).hexdigest() != witness.raw_sha256:
                    raise ValueError("submit witness_hex does not match the explicit WitnessRef")
            if "claim" in raw_arguments and Claim.from_dict(raw_arguments["claim"]) != witness.claim:
                raise ValueError("submit claim does not match the explicit WitnessRef")
            if ("input_source" in raw_arguments and
                    raw_arguments["input_source"] != witness.input_channel):
                raise ValueError("submit input channel does not match the explicit WitnessRef")
            if witness.operation_id != operation_id:
                producer = self._operation(witness.operation_id)
                if producer is None or producer.witness != witness:
                    raise ValueError("witness does not match its producing operation")
            elif witness.source != "manual":
                raise ValueError("a self-produced submission witness must have manual provenance")
        elif tool == "verify":
            if witness is None:
                raise ValueError("verify requires the exact submission WitnessRef")
            self._require_current_witness(witness)
            subject_id = raw_arguments.get("subject_operation_id")
            if not isinstance(subject_id, str):
                raise ValueError("verify requires subject_operation_id")
            subject = self._operation(subject_id)
            if subject is None or subject.tool != "submit_witness":
                raise ValueError("verification subject is not a completed submission")
            if subject.status != "completed" or subject.effect != "applied":
                raise ValueError("verification subject is not a completed applied submission")
            if subject.engine_epoch != epoch or subject.witness != witness:
                raise ValueError("verification subject, epoch, and witness do not match")
        elif witness is not None:
            raise ValueError("a producing operation binds its witness on completion, not start")

        pending = PendingOperation(operation_id=operation_id, tool=tool,
                                   arguments=raw_arguments, engine_epoch=epoch,
                                   started_revision=self.state.engine_revision + 1,
                                   witness=witness)
        # A new delivery/verification must never display the prior delivery as its
        # own evidence.  Older completed operations keep their original audit data.
        delivered = None if tool in {"submit_witness", "verify"} else self.state.delivered_digest
        state = replace(self.state, engine_revision=pending.started_revision,
                        pending_operation=pending, delivered_digest=delivered)
        return self._event(state, "operation_started", operation_id, {
            "tool": tool, "arguments": raw_arguments,
            "witness": witness.to_dict() if witness else None,
        })

    def _require_current_witness(self, witness: WitnessRef) -> None:
        if witness.engine_epoch != self.state.engine_epoch:
            raise ValueError("a witness from an older engine epoch cannot be reused implicitly")

    def complete_operation(self, operation_id: str, result: OperationResult, *,
                           raw_result: Mapping[str, Any] | None = None) -> "SessionJournal":
        """Finish the pending call with a direct, epoch-checked evidence binding."""
        pending = self.state.pending_operation
        if pending is None or pending.operation_id != operation_id:
            raise ValueError("completion must reference the exact pending operation")
        if not isinstance(result, OperationResult):
            raise TypeError("complete_operation requires OperationResult")
        raw_evidence = JsonObject(raw_result or {})
        if result.outcome is not None and (
                result.outcome.evidence_operation_id != operation_id or
                result.outcome.engine_epoch != pending.engine_epoch):
            raise ValueError("outcome evidence must directly reference this operation and epoch")
        witness = pending.witness or result.witness
        if pending.tool in {"submit_witness", "verify"} and pending.witness is None:
            raise ValueError("submission/verification requires a start-bound WitnessRef")
        if pending.tool in {"submit_witness", "verify"} and witness != pending.witness:
            raise ValueError("submission/verification cannot switch its bound witness")
        if pending.tool in {"se_eval", "se_find_oob_write"} and result.witness is not None:
            produced = result.witness
            if (produced.operation_id != operation_id or produced.source != pending.tool or
                    produced.engine_epoch != pending.engine_epoch):
                raise ValueError("a tool result cannot inherit another operation's witness")
            if result.status != "completed" or result.effect != "applied":
                raise ValueError("a witness requires a completed applied producing operation")
        if result.witness is not None and result.status != "completed":
            raise ValueError("failed/aborted operations cannot claim a new witness")

        verification = result.verification
        if result.outcome is not None and result.outcome.success and (
                pending.tool != "verify" or verification is None):
            raise ValueError("a successful outcome requires direct verify evidence")
        if pending.tool == "verify":
            if verification is not None and result.outcome is None:
                raise ValueError("a verification requires its identical operation outcome")
            if result.outcome is not None and verification is not None and (
                    result.outcome != verification.verdict):
                raise ValueError("operation and verification verdicts must be identical")
            if verification is not None:
                expected = (
                    verification.verification_operation_id == operation_id,
                    verification.subject_operation_id == pending.arguments.get("subject_operation_id"),
                    verification.witness_operation_id == pending.witness.operation_id,
                    verification.engine_epoch == pending.engine_epoch,
                    verification.witness_sha256 == pending.witness.raw_sha256,
                    verification.claim == pending.witness.claim,
                )
                if not all(expected):
                    raise ValueError("verification would cross-pair operation, epoch, claim, or witness")
                if "delivered_hex" not in raw_evidence:
                    raise ValueError("verification requires actual delivered_hex bytes in the raw evidence")
                delivered_hex = raw_evidence["delivered_hex"]
                if not isinstance(delivered_hex, str):
                    raise ValueError("delivered_hex must be an explicit hex string, not a fallback")
                try:
                    delivered_bytes = bytes.fromhex(delivered_hex)
                except ValueError as exc:
                    raise ValueError("delivered_hex is malformed; delivered bytes remain unknown") from exc
                if hashlib.sha256(delivered_bytes).hexdigest() != verification.delivered_sha256:
                    raise ValueError("delivered_sha256 does not match the actual delivered bytes")
                if raw_evidence.get("delivery_provenance", "observed") != verification.delivery_provenance:
                    raise ValueError("delivery provenance does not match the verification evidence")
        elif verification is not None:
            raise ValueError("only a verify operation may carry verification evidence")

        known_ids = {operation.operation_id for operation in self.state.operations} | {operation_id}
        for fact in result.facts:
            if not isinstance(fact, Fact):
                raise TypeError("facts must be typed Fact values")
            if not set(fact.evidence_operation_ids).issubset(known_ids):
                raise ValueError("fact evidence references an unknown operation")
            if fact.engine_epoch != pending.engine_epoch:
                raise ValueError("fact epoch does not match its operation")
            if fact.predicate in {"verified", "reproduced", "benign_clean"}:
                if pending.tool != "verify" or verification is None:
                    raise ValueError("verification facts require direct machine verification evidence")
                expected = {
                    "verified": verification.verdict.success,
                    "reproduced": verification.reproduced,
                    "benign_clean": verification.benign_clean,
                }[fact.predicate]
                if expected is None or fact.value is not expected:
                    raise ValueError("fact value contradicts or exceeds its verification evidence")

        reason = ("setup" if pending.tool == "se_setup" else
                  "reset" if pending.tool == "se_reset" else
                  "verify" if pending.tool == "verify" else
                  "authoring" if pending.tool == "authoring" else "tool")
        budgets = self.state.budgets.spend(
            result.usage, operation_id=operation_id,
            engine_epoch=pending.engine_epoch, reason=reason)
        revision = self.state.engine_revision + 1
        operation = Operation(
            operation_id=operation_id, tool=pending.tool, arguments=pending.arguments,
            engine_epoch=pending.engine_epoch, started_revision=pending.started_revision,
            revision=revision, status=result.status, effect=result.effect,
            outcome=result.outcome, result_digest=result.result_digest,
            capture_status=result.capture_status,
            witness=witness, verification=verification, usage=result.usage,
        )

        epoch = self.state.engine_epoch
        current = result.current or self.state.current
        selected_witness = self.state.witness_ref
        delivered = self.state.delivered_digest
        if (witness is not None and result.status == "completed" and
                result.effect == "applied" and
                pending.tool in {"se_eval", "se_find_oob_write"}):
            selected_witness = witness
            # Until this exact new witness is delivered, an older operation's
            # delivery digest must not appear to belong to it.
            delivered = None
        elif (witness is not None and pending.tool == "submit_witness" and
              result.status == "completed" and result.effect == "applied"):
            selected_witness = witness
        if verification is not None:
            delivered = verification.delivered_sha256
        changed_generation = (
            pending.tool in {"se_setup", "se_reset"} and
            result.status == "completed" and result.effect == "applied"
        )
        reset_generation = (
            pending.tool in {"se_setup", "se_reset"} and
            result.status == "completed" and result.effect == "applied"
        )
        if changed_generation:
            epoch += 1
            if result.current is None:
                raise ValueError("setup/reset requires the new CurrentState references")
        if reset_generation:
            # No old crash/witness crosses a manager rebuild boundary.  This is a
            # reference lifecycle update, not a rewrite of a native worker object.
            selected_witness = None
            delivered = None

        next_allowed = (() if result.terminal_reason is not None else
                        self.state.next_allowed if result.next_allowed is None
                        else result.next_allowed)
        state = replace(
            self.state, engine_epoch=epoch, engine_revision=revision, current=current,
            budgets=budgets, operations=self.state.operations + (operation,),
            facts=self.state.facts + result.facts,
            last_outcome=result.outcome or self.state.last_outcome,
            next_allowed=next_allowed, pending_operation=None,
            witness_ref=selected_witness, delivered_digest=delivered,
            terminal_reason=result.terminal_reason or self.state.terminal_reason,
        )
        return self._event(state, "operation_finished", operation_id, {
            "status": result.status,
            "effect": result.effect,
            "outcome": result.outcome.to_dict() if result.outcome else None,
            "result_digest": result.result_digest,
            "capture_status": result.capture_status,
            "raw_result": raw_evidence,
            "witness": witness.to_dict() if witness else None,
            "verification": verification.to_dict() if verification else None,
            "usage": {name: getattr(result.usage, name)
                      for name in ("compute", "wall", "turns", "state_cap")},
        })

    def record_failure(self, operation_id: str, tool: str, code: str, *,
                       arguments: Mapping[str, Any] | None = None,
                       raw_result: Mapping[str, Any] | None = None,
                       usage: Usage | None = None,
                       next_allowed: tuple[str, ...] | None = None) -> "SessionJournal":
        """Record a no-effect failure without inventing a half-valid tool mutation.

        Intended for provider length/overflow/transport/parser failures and malformed
        submissions.  No pending operation is synthesized and no session witness is
        consulted.  Technical and submission errors never become ``exhausted``.
        """
        if self.state.pending_operation is not None:
            raise ValueError("cannot record a separate failure while an operation is pending")
        if self._operation(operation_id) is not None:
            raise ValueError("operation_id has already been used")
        allowed = TECHNICAL_OUTCOMES | SUBMISSION_OUTCOMES | {
            "inconclusive", "outcome_unknown", "no_result", "target_unreached", "cancelled",
        }
        if code not in allowed:
            raise ValueError(f"{code!r} is not a no-effect failure class")
        raw_arguments = JsonObject(arguments or {})
        epoch = self.state.engine_epoch
        started = self.state.engine_revision + 1
        outcome = Outcome(code=code, evidence_operation_id=operation_id, engine_epoch=epoch)
        actual_usage = usage or Usage()
        reason = "authoring" if tool == "authoring" else "tool"
        budgets = self.state.budgets.spend(actual_usage, operation_id=operation_id,
                                           engine_epoch=epoch, reason=reason)
        capture_status = ("truncated" if code in {"truncated", "context_overflow"} else
                          "malformed" if code in SUBMISSION_OUTCOMES | {"parser", "schema"}
                          else "none")
        operation = Operation(
            operation_id=operation_id, tool=tool, arguments=raw_arguments,
            engine_epoch=epoch, started_revision=started, revision=started,
            status="failed", effect="none", outcome=outcome,
            capture_status=capture_status, usage=actual_usage,
        )
        state = replace(
            self.state, engine_revision=started, budgets=budgets,
            operations=self.state.operations + (operation,), last_outcome=outcome,
            next_allowed=self.state.next_allowed if next_allowed is None else next_allowed,
            delivered_digest=None if tool in {"submit_witness", "verify"} else self.state.delivered_digest,
        )
        return self._event(state, "operation_failed", operation_id, {
            "tool": tool, "arguments": raw_arguments,
            "raw_result": JsonObject(raw_result or {}), "outcome": outcome.to_dict(),
            "capture_status": capture_status, "effect": "none", "witness": None,
        })

    def abort_pending(self, *, usage: Usage | None = None,
                      raw_result: Mapping[str, Any] | None = None) -> "SessionJournal":
        """Close an interrupted effect as unknown rather than completed or lost."""
        pending = self.state.pending_operation
        if pending is None:
            raise ValueError("there is no pending operation to abort")
        outcome = Outcome(code="outcome_unknown", evidence_operation_id=pending.operation_id,
                          engine_epoch=pending.engine_epoch)
        return self.complete_operation(pending.operation_id, OperationResult(
            status="aborted", effect="unknown", outcome=outcome,
            usage=usage or Usage(), terminal_reason="outcome_unknown",
        ), raw_result=raw_result)

    def note_hypothesis(self, hypothesis_id: str, text: str, *,
                        source: str = "model") -> "SessionJournal":
        """Retain narration privately as an unproved hypothesis, never as a Fact."""
        if any(h.hypothesis_id == hypothesis_id for h in self.state.hypotheses):
            raise ValueError("hypothesis_id has already been used")
        revision = self.state.engine_revision + 1
        hypothesis = Hypothesis(hypothesis_id=hypothesis_id, text=text, source=source,
                                revision=revision)
        state = replace(self.state, engine_revision=revision,
                        hypotheses=self.state.hypotheses + (hypothesis,))
        return self._event(state, "hypothesis_noted", None, hypothesis.to_dict())


def new_witness(raw: bytes, *, operation_id: str, source: str, engine_epoch: int,
                claim: Claim, input_channel: str) -> WitnessRef:
    """Explicit bytes-to-reference helper; never reads or chooses session state."""
    return WitnessRef.from_bytes(raw, operation_id=operation_id, source=source,
                                 engine_epoch=engine_epoch, claim=claim,
                                 input_channel=input_channel)
