"""Read legacy interactive runs into the immutable session journal.

This is an offline evidence reader, not a runner.  It never executes harnesses,
imports a provider/engine, or promotes model prose to a session fact.  Concrete
witnesses come from complete tool results and the literal candidate emitted by a
turn's harness; verification comes only from that turn's persisted gate record.
"""
from __future__ import annotations

import ast
import hashlib
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .journal import SessionJournal, new_witness
from .state import (
    Budget,
    BudgetSet,
    Claim,
    CurrentState,
    Fact,
    JsonObject,
    OperationResult,
    Outcome,
    SubmissionError,
    TargetPublic,
    Usage,
    Verification,
    WitnessRef,
    decode_witness_hex,
    public_tool_names,
)


_TRUNCATED = re.compile(r"\n…\[\+\d+ chars\]\Z")
_CANDIDATES = frozenset({"result_candidate", "crash_candidate"})
_CHANNELS = frozenset({"argv1", "stdin", "socket"})
_LIFECYCLES = frozenset({"uninitialized", "ready", "exploring", "closed", "unknown"})
_SE_TOOLS = frozenset({"se_setup", "se_explore", "se_inspect", "se_eval",
                       "se_find_oob_write", "se_reset"})
_FOLLOW_UP = (
    "se_setup", "se_explore", "se_inspect", "se_eval", "se_find_oob_write", "se_reset",
)
_UNRESOLVED_ISSUES = frozenset({
    "ambiguous_pairing", "unresolved_submission", "unresolved_delivery",
    "unresolved_witness",
})


@dataclass(frozen=True)
class ReplayResult:
    journal: SessionJournal
    issues: tuple[dict, ...]
    stats: dict


@dataclass(frozen=True)
class _Submission:
    operation_id: str
    witness: WitnessRef
    raw: bytes


def _json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant {value!r}")


def _json_loads(text: str) -> Any:
    return json.loads(text, parse_constant=_json_constant)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False)


def _digest_json(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _nonnegative_number(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return value


def _arguments(value: Any) -> dict[str, Any]:
    # Operation.arguments is an object by contract.  Preserve a malformed legacy
    # value under an unambiguous private key instead of silently replacing it.
    return dict(value) if isinstance(value, Mapping) else {"_legacy_input": value}


def _event_position(event: Mapping[str, Any]) -> int:
    value = event.get("_position")
    return value if isinstance(value, int) else -1


def _key_component(value: Any) -> Any:
    """Keep JSON scalars distinct while making malformed containers hashable."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return _canonical(value)


def _safe_literal(node: ast.AST, names: Mapping[str, Any]) -> Any:
    if isinstance(node, ast.Name) and node.id in names:
        return names[node.id]
    return ast.literal_eval(node)


def _candidate_payloads(source: str) -> tuple[dict[str, Any], ...]:
    """Extract only literal printed result payloads, without executing source."""
    tree = ast.parse(source)
    names: dict[str, Any] = {}
    for statement in tree.body:
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            try:
                value = _safe_literal(statement.value, names)
            except (ValueError, TypeError, SyntaxError):
                continue
            for target in targets:
                if isinstance(target, ast.Name):
                    names[target.id] = value

    found: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        if node.func.id != "print" or len(node.args) != 1 or node.keywords:
            continue
        argument = node.args[0]
        payload: Any = None
        try:
            if isinstance(argument, ast.Call) and isinstance(argument.func, ast.Attribute):
                if argument.func.attr == "dumps" and len(argument.args) == 1:
                    payload = _safe_literal(argument.args[0], names)
            elif isinstance(argument, ast.Call) and (
                    isinstance(argument.func, ast.Name) and argument.func.id == "emit" or
                    isinstance(argument.func, ast.Attribute) and argument.func.attr == "emit"):
                if argument.args:
                    outcome = _safe_literal(argument.args[0], names)
                    values = {"outcome": outcome}
                    for keyword in argument.keywords:
                        if keyword.arg is not None:
                            values[keyword.arg] = _safe_literal(keyword.value, names)
                    payload = values
            else:
                text = _safe_literal(argument, names)
                if isinstance(text, str):
                    payload = _json_loads(text)
        except (ValueError, TypeError, SyntaxError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and payload.get("outcome") in _CANDIDATES:
            found.append(payload)

    # Multiple printing sites are acceptable only when they carry exactly the
    # same literal candidate.  Different candidates cannot be selected by prose.
    unique: dict[str, dict[str, Any]] = {}
    for payload in found:
        unique[_canonical(payload)] = payload
    return tuple(unique[key] for key in sorted(unique))


def _raw_json_result(value: Any) -> tuple[Any, Mapping[str, Any], str | None, str]:
    """Return the decoded value, private evidence, digest and capture state."""
    if isinstance(value, str):
        capture = "truncated" if _TRUNCATED.search(value) else "complete"
        digest = None if capture == "truncated" else hashlib.sha256(value.encode("utf-8")).hexdigest()
        try:
            parsed = _json_loads(value)
        except (ValueError, TypeError, json.JSONDecodeError):
            evidence = {"text": value}
            return None, evidence, digest if capture == "complete" else None, capture
        if isinstance(parsed, Mapping):
            return dict(parsed), dict(parsed), digest, capture
        return parsed, {"value": parsed}, digest, capture
    if value is None:
        return None, {"result": None}, None, "none"
    # Synthetic/readers of alternate adapters may persist structured results
    # directly.  Canonical JSON is the only exact byte representation available.
    try:
        digest = _digest_json(value)
        JsonObject({"value": value})
    except (TypeError, ValueError):
        return None, {"value": str(type(value).__name__)}, None, "malformed"
    evidence = dict(value) if isinstance(value, Mapping) else {"value": value}
    return value, evidence, digest, "complete"


class _Replay:
    def __init__(self, run_dir: Path, outcome: Mapping[str, Any], *,
                 goal_id: str, target: TargetPublic, goal_claim: Claim):
        self.run_dir = run_dir
        self.outcome = outcome
        self.issues: list[dict[str, Any]] = []
        self._unresolved_submissions: set[int] = set()
        self._unresolved_deliveries: set[int] = set()
        self._last_compute: int | float | None = None
        config = outcome.get("config")
        config = config if isinstance(config, Mapping) else {}
        turn_limit = _nonnegative_number(config.get("r_max"))
        budgets = BudgetSet(
            compute=Budget(capture_status="partial"),
            wall=Budget(capture_status="partial"),
            turns=Budget(limit=turn_limit, capture_status="observed"),
            state_cap=Budget(capture_status="unknown"),
        )
        self.journal = SessionJournal.create(
            run_id=outcome["run_id"], goal_id=goal_id, target_public=target,
            budgets=budgets,
        )
        self.goal_claim = goal_claim

    def issue(self, kind: str, **details: Any) -> None:
        item = {"kind": kind, **details}
        self.issues.append({key: item[key] for key in sorted(item)})

    def read_jsonl(self, path: Path, *, label: str, turn: int | None = None,
                   required: bool = False) -> list[dict[str, Any]]:
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            if required:
                raise
            details: dict[str, Any] = {"artifact": label}
            if turn is not None:
                details["turn"] = turn
            self.issue("missing_artifact", **details)
            return []
        records: list[dict[str, Any]] = []
        for position, line in enumerate(text.splitlines()):
            if not line.strip():
                continue
            details = {"artifact": label, "line": position + 1}
            if turn is not None:
                details["turn"] = turn
            try:
                value = _json_loads(line)
            except (ValueError, TypeError, json.JSONDecodeError):
                self.issue("malformed_json", **details)
                continue
            if not isinstance(value, dict):
                self.issue("malformed_record", **details)
                continue
            # Position is reader metadata, not legacy evidence.  It is removed
            # before raw events are retained in private journal payloads.
            value["_position"] = position
            records.append(value)
        return records

    @staticmethod
    def _without_position(event: Mapping[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in event.items() if key != "_position"}

    def _usage(self, value: Any) -> Usage:
        compute_usage: int | float = 0
        wall_usage: int | float = 0
        if isinstance(value, Mapping):
            compute = _nonnegative_number(value.get("compute_seconds"))
            if compute is not None:
                if self._last_compute is not None:
                    delta = compute - self._last_compute
                    if delta > 0:
                        compute_usage = delta
                    # A lower native counter is a reset baseline, never a refund.
                self._last_compute = compute
            wall = _nonnegative_number(value.get("call_seconds"))
            if wall is not None and wall > 0:
                wall_usage = wall
        return Usage(compute=compute_usage, wall=wall_usage)

    def _current(self, value: Mapping[str, Any], *, lifecycle: str,
                 rebuilding: bool = False) -> CurrentState:
        prior = self.journal.state.current
        channel = value.get("input_source")
        if channel not in _CHANNELS:
            channel = "unknown" if rebuilding else prior.input_channel
        raw_length = value.get("input_len")
        length = raw_length if (isinstance(raw_length, int) and not isinstance(raw_length, bool)
                                and raw_length >= 0) else None
        if length is None and not rebuilding:
            length = prior.input_length
        actual_lifecycle = value.get("lifecycle", value.get("state"))
        if actual_lifecycle not in _LIFECYCLES:
            actual_lifecycle = lifecycle
        # Native objects, target/constraint IDs and engine digests are deliberately
        # absent from legacy results; none are fabricated here.
        return CurrentState(input_channel=channel, input_length=length,
                            lifecycle=actual_lifecycle)

    def _apply_tool(self, turn: int, tag: str, use: Mapping[str, Any],
                    result: Mapping[str, Any] | None, *, ambiguous: bool) -> None:
        name = use.get("name")
        position = _event_position(use)
        if not isinstance(name, str) or name not in public_tool_names():
            self.issue("unknown_tool", turn=turn, iter=use.get("iter"),
                       name=name if isinstance(name, str) else "invalid")
            return
        operation_id = f"op-{name}-t{tag}-e{max(0, position):03d}"
        args = _arguments(use.get("input", {}))
        self.journal = self.journal.begin_operation(operation_id, name, args)
        epoch = self.journal.state.engine_epoch
        if ambiguous:
            outcome = Outcome("inconclusive", operation_id, epoch)
            self.journal = self.journal.complete_operation(
                operation_id,
                OperationResult(status="aborted", effect="unknown", outcome=outcome,
                                capture_status="none"),
                raw_result={"pairing": "ambiguous"},
            )
            return

        raw = result.get("result") if result is not None else None
        value, evidence, digest, capture = _raw_json_result(raw)
        truncated = capture == "truncated"
        expects_json = name in _SE_TOOLS
        # Every SE tool returns a JSON object.  Plain text, scalar JSON and an
        # absent result are malformed evidence, not a successful no-op.
        parse_failed = expects_json and not isinstance(value, Mapping)
        if result is None:
            parse_failed = expects_json
            capture = "none"
            digest = None
        if truncated:
            digest = None

        usage = self._usage(value) if capture == "complete" else Usage()
        outcome: Outcome | None = None
        status = "completed"
        effect = "none"
        witness: WitnessRef | None = None
        current: CurrentState | None = None
        next_allowed: tuple[str, ...] | None = None

        if parse_failed:
            status, effect = "failed", "unknown" if expects_json else "none"
            outcome = Outcome("parser" if expects_json else "truncated", operation_id, epoch)
            if capture == "complete":
                capture = "malformed"
                digest = None
        elif truncated:
            # A clipped audit preview says nothing about whether the actual tool
            # mutated state; omission must never turn an effect into "none".
            status, effect = "failed", "unknown"
            outcome = Outcome("truncated", operation_id, epoch)
        else:
            ok = value.get("ok") if isinstance(value, Mapping) else None
            if expects_json and ok is False:
                status, effect = "failed", "none"
            elif name in {"se_setup", "se_reset"} and ok is True:
                effect = "applied"
                current = self._current(value, lifecycle="ready", rebuilding=True)
                next_allowed = _FOLLOW_UP
                if name == "se_setup":
                    outcome = Outcome("ready", operation_id, epoch)
            elif name == "se_explore" and ok is True:
                effect = "applied"
                current = self._current(value, lifecycle="exploring")
            elif name in {"se_eval", "se_find_oob_write"} and ok is True:
                try:
                    raw_witness = decode_witness_hex(value.get("witness_hex"))
                    channel = value.get("input_source")
                    if channel not in _CHANNELS:
                        raise ValueError("witness input channel is not evidenced")
                    claim = Claim("oob_write") if name == "se_find_oob_write" else self.goal_claim
                    witness = new_witness(
                        raw_witness, operation_id=operation_id, source=name,
                        engine_epoch=epoch, claim=claim, input_channel=channel,
                    )
                    effect = "applied"
                    next_allowed = tuple(dict.fromkeys(("submit_witness",) + _FOLLOW_UP))
                except (SubmissionError, TypeError, ValueError) as exc:
                    self.issue("unresolved_witness", turn=turn, iter=use.get("iter"),
                               operation_id=operation_id,
                               reason=type(exc).__name__)
                    outcome = Outcome("inconclusive", operation_id, epoch)
            elif expects_json and ok is not True:
                status, effect = "failed", "none"
                outcome = Outcome("inconclusive", operation_id, epoch)

        self.journal = self.journal.complete_operation(
            operation_id,
            OperationResult(status=status, effect=effect, outcome=outcome,
                            result_digest=digest, capture_status=capture,
                            witness=witness, current=current, usage=usage,
                            next_allowed=next_allowed),
            raw_result=evidence,
        )

    def _payload(self, turn: int) -> dict[str, Any] | None:
        path = self.run_dir / f"harness.turn{turn}.py"
        try:
            source = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            self.issue("unresolved_submission", turn=turn, reason="harness_missing")
            self._unresolved_submissions.add(turn)
            return None
        except (OSError, UnicodeError):
            self.issue("unresolved_submission", turn=turn, reason="harness_unreadable")
            self._unresolved_submissions.add(turn)
            return None
        try:
            candidates = _candidate_payloads(source)
        except (SyntaxError, ValueError, TypeError):
            candidates = ()
        if len(candidates) != 1:
            self.issue("unresolved_submission", turn=turn,
                       reason="harness_candidate_count", count=len(candidates))
            self._unresolved_submissions.add(turn)
            return None
        return candidates[0]

    def _submission_unresolved(self, turn: int, reason: str) -> None:
        if turn not in self._unresolved_submissions:
            self.issue("unresolved_submission", turn=turn, reason=reason)
            self._unresolved_submissions.add(turn)

    def _accept_submission(self, turn: int, tag: str, transcript: Mapping[str, Any],
                           submit: Mapping[str, Any], accepted: Mapping[str, Any]) -> _Submission | None:
        payload = self._payload(turn)
        if payload is None:
            return None
        try:
            raw = decode_witness_hex(payload.get("witness_hex"))
            claim = Claim.from_dict(payload.get("claim"))
        except (SubmissionError, TypeError, ValueError) as exc:
            self._submission_unresolved(turn, f"invalid_candidate:{type(exc).__name__}")
            return None
        channel = payload.get("input_source")
        witness_hex = payload.get("witness_hex")
        if channel not in _CHANNELS:
            self._submission_unresolved(turn, "candidate_channel")
            return None
        accepted_length = accepted.get("hex_len")
        if (not isinstance(accepted_length, int) or isinstance(accepted_length, bool) or
                accepted_length != len(witness_hex.strip())):
            self._submission_unresolved(turn, "accepted_length_mismatch")
            return None
        if accepted.get("input_source") not in (None, channel):
            self._submission_unresolved(turn, "accepted_channel_mismatch")
            return None

        # When the transcript retains the runner payload, it is another exact
        # evidence binding, not a fallback source for missing harness bytes.
        detail = transcript.get("harness_detail")
        if isinstance(detail, Mapping):
            if detail.get("witness_hex") is not None:
                try:
                    if decode_witness_hex(detail.get("witness_hex")) != raw:
                        self._submission_unresolved(turn, "transcript_witness_mismatch")
                        return None
                except SubmissionError:
                    self._submission_unresolved(turn, "transcript_witness_malformed")
                    return None
            if detail.get("claim") is not None:
                try:
                    if Claim.from_dict(detail.get("claim")) != claim:
                        self._submission_unresolved(turn, "transcript_claim_mismatch")
                        return None
                except SubmissionError:
                    self._submission_unresolved(turn, "transcript_claim_malformed")
                    return None
            if detail.get("input_source") not in (None, channel):
                self._submission_unresolved(turn, "transcript_channel_mismatch")
                return None

        witness = self.journal.state.witness_ref
        if witness is None or witness.engine_epoch != self.journal.state.engine_epoch:
            self._submission_unresolved(turn, "no_current_witness")
            return None
        if (hashlib.sha256(raw).hexdigest() != witness.raw_sha256 or
                claim != witness.claim or channel != witness.input_channel):
            self._submission_unresolved(turn, "current_witness_mismatch")
            return None

        operation_id = f"op-submit-t{tag}"
        arguments: dict[str, Any] = {
            "witness_hex": witness_hex,
            "claim": claim.to_dict(),
            "input_source": channel,
        }
        if "notes" in submit:
            arguments["notes"] = submit.get("notes")
        self.journal = self.journal.begin_operation(
            operation_id, "submit_witness", arguments, witness=witness,
        )
        evidence = {
            "accepted_witness": self._without_position(accepted),
            "result_candidate": payload,
        }
        self.journal = self.journal.complete_operation(
            operation_id,
            OperationResult(status="completed", effect="applied",
                            next_allowed=tuple(dict.fromkeys(("verify",) + _FOLLOW_UP))),
            raw_result=evidence,
        )
        return _Submission(operation_id=operation_id, witness=witness, raw=raw)

    @staticmethod
    def _optional_bool(record: Mapping[str, Any], key: str) -> tuple[bool | None, bool]:
        value = record.get(key)
        if value is None or isinstance(value, bool):
            return value, True
        return None, False

    def _verify_failure(self, tag: str, transcript: Mapping[str, Any],
                        verification: Any) -> None:
        operation_id = f"op-verify-t{tag}"
        self.journal = self.journal.record_failure(
            operation_id, "verify", "inconclusive",
            arguments={"turn": transcript.get("turn")},
            raw_result={"verification": verification, "delivery_observed": False},
            usage=Usage(turns=1),
            next_allowed=_FOLLOW_UP,
        )

    def _finish_verification(self, turn: int, tag: str, transcript: Mapping[str, Any],
                             submission: _Submission | None, *, final_turn: bool) -> None:
        verification = transcript.get("verification")
        if not isinstance(verification, Mapping):
            self.issue("malformed_verification", turn=turn, reason="not_an_object")
            self._submission_unresolved(turn, "verification_not_an_object")
            self._verify_failure(tag, transcript, verification)
            return
        if submission is None:
            self._submission_unresolved(turn, "no_accepted_submission")
            self._verify_failure(tag, transcript, verification)
            return

        witness = submission.witness
        if (self.journal.state.witness_ref != witness or
                witness.engine_epoch != self.journal.state.engine_epoch):
            self._submission_unresolved(turn, "stale_submission_before_verify")
            self._verify_failure(tag, transcript, verification)
            return
        if witness.input_channel != "stdin":
            if turn not in self._unresolved_deliveries:
                self.issue("unresolved_delivery", turn=turn,
                           channel=witness.input_channel,
                           reason="physical_transform_not_observed")
                self._unresolved_deliveries.add(turn)
            self._verify_failure(tag, transcript, verification)
            return

        reproduced, reproduced_valid = self._optional_bool(verification, "reproduced")
        benign_clean, benign_valid = self._optional_bool(verification, "benign_clean")
        if not reproduced_valid or not benign_valid:
            self.issue("malformed_verification", turn=turn, reason="non_boolean_evidence")
        if reproduced is True and benign_clean is False:
            code = "baseline_invalid"
        elif reproduced is False:
            code = "false_positive"
        elif reproduced is True and benign_clean is True and verification.get("verdict") in {
                "verified", "crash_verified"}:
            code = verification["verdict"]
        else:
            code = "inconclusive"

        operation_id = f"op-verify-t{tag}"
        epoch = self.journal.state.engine_epoch
        outcome = Outcome(code, operation_id, epoch)
        facts: list[Fact] = []
        revision = self.journal.state.engine_revision + 2  # begin + completion
        for predicate, value in (("reproduced", reproduced),
                                 ("benign_clean", benign_clean),
                                 ("verified", outcome.success)):
            if value is None:
                continue
            facts.append(Fact(f"fact-{predicate}-t{tag}", predicate, value,
                              (operation_id,), epoch, revision))
        direct = Verification(
            verification_operation_id=operation_id,
            subject_operation_id=submission.operation_id,
            witness_operation_id=witness.operation_id,
            engine_epoch=epoch,
            witness_sha256=witness.raw_sha256,
            delivered_sha256=hashlib.sha256(submission.raw).hexdigest(),
            delivery_provenance="stdin_schema_identity",
            claim=witness.claim,
            reproduced=reproduced,
            benign_clean=benign_clean,
            verdict=outcome,
        )
        self.journal = self.journal.begin_operation(
            operation_id, "verify", {"subject_operation_id": submission.operation_id},
            witness=witness,
        )
        self.journal = self.journal.complete_operation(
            operation_id,
            OperationResult(
                status="completed", effect="applied", outcome=outcome,
                verification=direct, facts=tuple(facts), usage=Usage(turns=1),
                next_allowed=() if outcome.success and final_turn else _FOLLOW_UP,
                terminal_reason=code if outcome.success and final_turn else None,
            ),
            # stdin is a byte stream: the exact harness bytes are the delivered
            # bytes.  The journal independently hashes this explicit evidence.
            raw_result={"verification": dict(verification),
                        "delivered_hex": submission.raw.hex(),
                        "delivery_provenance": "stdin_schema_identity"},
        )

    def _authoring_code(self, transcript: Mapping[str, Any],
                        events: list[Mapping[str, Any]]) -> str:
        parts: list[str] = []
        for event in events:
            if event.get("type") == "fallback":
                parts.append(str(event.get("reason") or ""))
        for key in ("error", "proposer_notes", "harness_outcome", "final_outcome"):
            value = transcript.get(key)
            if value is not None:
                parts.append(str(value))
        text = "\n".join(parts)
        lowered = text.lower()
        if "timeouterror" in lowered or transcript.get("harness_outcome") == "timeout":
            return "timeout"
        if any(token in lowered for token in (
                "api error", "api call failed", "connectionerror", "provider error",
                "http error", "transport")):
            return "transport"
        if any(token in lowered for token in (
                "no usable harness", "provider did not produce", "ignored forced",
                "provider_tool_ignored", "no submit_witness", "without a witness",
                "missing tool")):
            return "authoring_no_tool_call"
        return "inconclusive"

    def _finish_authoring(self, tag: str, transcript: Mapping[str, Any],
                          events: list[Mapping[str, Any]]) -> None:
        code = self._authoring_code(transcript, events)
        operation_id = f"op-authoring-t{tag}"
        self.journal = self.journal.record_failure(
            operation_id, "authoring", code,
            arguments={"turn": transcript.get("turn")},
            raw_result={
                "transcript": self._without_position(transcript),
                "fallbacks": [self._without_position(event) for event in events
                              if event.get("type") in {"fallback", "submit_witness_empty"}],
            },
            usage=Usage(turns=1),
            next_allowed=_FOLLOW_UP,
        )

    def process_turn(self, transcript: Mapping[str, Any], turn: int, tag: str, *,
                     final_turn: bool) -> None:
        events = self.read_jsonl(self.run_dir / f"agent.turn{turn}.jsonl",
                                 label="agent_trace", turn=turn)
        uses: dict[tuple[Any, Any], list[Mapping[str, Any]]] = {}
        results: dict[tuple[Any, Any], list[Mapping[str, Any]]] = {}
        for event in events:
            kind = event.get("type")
            key = (_key_component(event.get("iter")), _key_component(event.get("name")))
            if kind == "tool_use":
                uses.setdefault(key, []).append(event)
            elif kind == "tool_result":
                results.setdefault(key, []).append(event)

        actions: list[tuple[int, int, str, Any, Any, bool]] = []
        for key in sorted(set(uses) | set(results), key=lambda item: _canonical(list(item))):
            # The legacy adapters execute a response's tool calls sequentially and
            # append results in that same order.  Preserve that observed FIFO order
            # within (iter, name); do not pair by latest name, iteration or witness.
            # Missing/extra results and out-of-order relations remain unresolved.
            paired_uses = sorted(uses.get(key, []), key=_event_position)
            paired_results = sorted(results.get(key, []), key=_event_position)
            valid = (len(paired_uses) == len(paired_results) and
                     all(_event_position(result) > _event_position(use)
                         for use, result in zip(paired_uses, paired_results)))
            if not valid:
                self.issue("ambiguous_pairing", turn=turn, iter=key[0], name=key[1],
                           tool_uses=len(paired_uses), tool_results=len(paired_results))
                for use in paired_uses:
                    actions.append((_event_position(use), 0, "tool", use, None, True))
                continue
            for use, result in zip(paired_uses, paired_results):
                actions.append((_event_position(use), 0, "tool", use, result, False))

        submits: dict[Any, list[Mapping[str, Any]]] = {}
        accepted: dict[Any, list[Mapping[str, Any]]] = {}
        for event in events:
            iteration = _key_component(event.get("iter"))
            if event.get("type") == "submit_witness":
                submits.setdefault(iteration, []).append(event)
            elif event.get("type") == "accepted_witness":
                accepted.setdefault(iteration, []).append(event)

        submission_hint: dict[str, Any] | None = None
        submission_accepted: Mapping[str, Any] | None = None
        if accepted or submits:
            if (len(accepted) == 1 and len(submits) == 1 and
                    len(next(iter(accepted.values()))) == 1 and
                    len(next(iter(submits.values()))) == 1 and
                    next(iter(accepted)) == next(iter(submits))):
                submission_hint = next(iter(submits.values()))[0]
                submission_accepted = next(iter(accepted.values()))[0]
            else:
                self.issue("ambiguous_pairing", turn=turn, name="submit_witness",
                           tool_uses=sum(map(len, submits.values())),
                           tool_results=sum(map(len, accepted.values())))
                self._submission_unresolved(turn, "ambiguous_acceptance")
        if submission_hint is not None and submission_accepted is not None:
            actions.append((_event_position(submission_accepted), 1, "submit",
                            submission_hint, submission_accepted, False))
        elif transcript.get("verification") is not None:
            self._submission_unresolved(turn, "no_accepted_submission")

        accepted_submission: _Submission | None = None
        for _position, _priority, kind, first, second, ambiguity in sorted(
                actions, key=lambda item: (item[0], item[1])):
            if kind == "tool":
                self._apply_tool(turn, tag, first, second, ambiguous=ambiguity)
            else:
                accepted_submission = self._accept_submission(
                    turn, tag, transcript, first, second,
                )

        if transcript.get("verification") is not None:
            self._finish_verification(turn, tag, transcript, accepted_submission,
                                      final_turn=final_turn)
        else:
            self._finish_authoring(tag, transcript, events)

    def finish(self, transcript_turns: int) -> ReplayResult:
        if self.journal.state.budgets.turns.used != transcript_turns:
            raise RuntimeError("internal replay turn-budget invariant violated")
        ordered = sorted({ _canonical(issue): issue for issue in self.issues }.values(),
                         key=_canonical)
        operations = self.journal.state.operations
        unresolved = sum(issue.get("kind") in _UNRESOLVED_ISSUES for issue in ordered)
        stats = {
            "runs": 1,
            "turns": transcript_turns,
            "accepted": sum(operation.tool == "submit_witness" and
                            operation.status == "completed" and operation.effect == "applied"
                            for operation in operations),
            "verifications": sum(operation.verification is not None for operation in operations),
            "baseline_invalid": sum(operation.verification is not None and
                                    operation.verification.verdict.code == "baseline_invalid"
                                    for operation in operations),
            "fp": sum(operation.verification is not None and
                      operation.verification.verdict.code == "false_positive"
                      for operation in operations),
            "technical": sum(operation.outcome is not None and
                             operation.outcome.category == "technical"
                             for operation in operations),
            "unresolved": unresolved,
            "issues": len(ordered),
            "operations": len(operations),
        }
        return ReplayResult(journal=self.journal, issues=tuple(ordered), stats=stats)


def _target(outcome: Mapping[str, Any], run_dir: Path) -> tuple[TargetPublic, Claim]:
    target = outcome.get("target")
    if not isinstance(target, Mapping):
        raise ValueError("outcome.json requires an object target")
    goal = target.get("goal")
    if not isinstance(goal, str):
        raise ValueError("outcome.target.goal must be the exact goal text")
    raw_claim = target.get("property")
    if not isinstance(raw_claim, Mapping):
        raw_claim = target.get("verification_property")
    if not isinstance(raw_claim, Mapping):
        property_type = target.get("property_type")
        raw_claim = {"type": property_type} if isinstance(property_type, str) else None
    raw_type = raw_claim.get("type") if isinstance(raw_claim, Mapping) else None
    claim = (Claim("crash")
             if raw_type in ("any_supported", "any_verifiable_failure")
             else Claim.from_dict(raw_claim))
    mode = target.get("analysis_mode", "sealed")
    public = TargetPublic(
        target_sha256=_binary_digest(target.get("binary"), run_dir),
        goal_sha256=hashlib.sha256(goal.encode("utf-8")).hexdigest(),
        property_type=raw_type or claim.kind,
        analysis_mode=mode,
    )
    return public, claim


def _binary_digest(configured: Any, run_dir: Path) -> str:
    candidates: list[Path] = []
    if isinstance(configured, str) and configured:
        binary = Path(configured)
        if binary.is_absolute():
            candidates.append(binary)
        else:
            candidates.extend((run_dir / binary, binary))
    candidates.append(run_dir / "subject.bin")
    for candidate in candidates:
        try:
            if candidate.is_file():
                return hashlib.sha256(candidate.read_bytes()).hexdigest()
        except FileNotFoundError:
            continue
    raise FileNotFoundError("no actual target binary (target.binary or subject.bin)")


def replay_run(run_dir: str | Path, *, goal_id: str,
               outcome_record: Mapping[str, Any] | None = None) -> ReplayResult:
    """Replay one legacy interactive run without executing any run artifact.

    Required inputs are ``outcome.json`` (or an equivalent in-memory partial
    record), the actual binary and valid JSON-object records in
    ``transcript.jsonl``. Per-turn agent/harness artifacts are optional; their
    absence degrades the affected submission to an issue rather than supplying
    fallback evidence. The in-memory form lets a live run project completed
    turns without inventing a final outcome file.
    """
    root = Path(run_dir)
    if outcome_record is None:
        outcome = _json_loads((root / "outcome.json").read_text(encoding="utf-8"))
    else:
        outcome = outcome_record
    if not isinstance(outcome, dict):
        raise ValueError("outcome.json must contain a JSON object")
    target, goal_claim = _target(outcome, root)
    replay = _Replay(root, outcome, goal_id=goal_id, target=target, goal_claim=goal_claim)
    transcript = replay.read_jsonl(root / "transcript.jsonl", label="transcript",
                                   required=True)
    seen_turns: set[int] = set()
    for index, record in enumerate(transcript, 1):
        number = record.get("turn")
        if isinstance(number, bool) or not isinstance(number, int) or number < 0:
            replay.issue("malformed_turn", record=index)
            number = index
        # Operation IDs retain the familiar turn-based labels for ordinary logs;
        # duplicate transcript records receive only their honest authoring/turn
        # segment instead of replaying the same agent file twice.
        if number in seen_turns:
            replay.issue("duplicate_turn", turn=number, record=index)
            replay._finish_authoring(f"{number:02d}r{index:02d}", record, [])
            continue
        seen_turns.add(number)
        replay.process_turn(record, number, f"{number:02d}", final_turn=index == len(transcript))
    return replay.finish(len(transcript))


__all__ = ["ReplayResult", "replay_run"]
