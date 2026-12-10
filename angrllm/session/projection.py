"""Deterministic public projection for interactive-session working state.

Every emitted field is selected explicitly.  In particular, this module never
recursively publishes target/spec/audit objects, raw tool results, hypotheses,
errors or argument dictionaries.  Private raw evidence remains in SessionJournal.

``prepare_export`` is pure: no journal revision, budget, epoch or witness value is
written, and no model/provider call is made.  ``recent`` is subordinate presentation
only; ``anchor_sha256`` binds the authoritative Public Anchor independently of it.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from .state import (
    SCHEMA_VERSION, JsonObject, Operation, PendingOperation, WorkingState,
    public_tool_names, _sorted_json,
)

# Scalar values that are safe to show per actual tool.  Paths, function/sink names,
# addresses, witness_hex, claims embedded in raw arguments and notes are never on
# this list.  Exact raw arguments remain identifiable by arguments_sha256.
_PUBLIC_ARGUMENTS: Mapping[str, frozenset[str]] = {
    "se_setup": frozenset({"input_source", "input_len"}),
    "se_explore": frozenset({"steps"}),
    "se_find_oob_write": frozenset({"buf_elems", "elem_bytes", "steps"}),
    "list_functions": frozenset({"limit", "min_size"}),
    "se_inspect": frozenset(),
    "se_eval": frozenset(),
    "se_reset": frozenset(),
    "verify": frozenset({"subject_operation_id"}),
}


def _arguments_digest(arguments: JsonObject) -> str:
    """Digest exact JSON bytes, not a lossy public subset or a truncated preview."""
    return hashlib.sha256(arguments.canonical_json().encode("utf-8")).hexdigest()


def _public_arguments(pending_or_operation: PendingOperation | Operation) -> dict[str, Any]:
    allowed = _PUBLIC_ARGUMENTS.get(pending_or_operation.tool, frozenset())
    raw = pending_or_operation.arguments
    result: dict[str, Any] = {}
    for key in sorted(allowed):
        value = raw.get(key)
        # Field names alone are not enough: malformed values fail closed too.
        # No free-form string can masquerade as a numeric public argument.
        if key == "input_source":
            if value in {"auto", "argv1", "stdin", "socket"}:
                result[key] = value
        elif isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            result[key] = value
    if pending_or_operation.tool == "verify":
        subject = raw.get("subject_operation_id")
        if isinstance(subject, str):
            result["subject_operation_id"] = subject
    return _sorted_json(result)


def _operation_core(pending_or_operation: PendingOperation | Operation) -> dict[str, Any]:
    return {
        "operation_id": pending_or_operation.operation_id,
        "tool": pending_or_operation.tool,
        "engine_epoch": pending_or_operation.engine_epoch,
        "started_revision": pending_or_operation.started_revision,
        "arguments": _public_arguments(pending_or_operation),
        "arguments_sha256": _arguments_digest(pending_or_operation.arguments),
        "witness": (pending_or_operation.witness.to_dict()
                    if pending_or_operation.witness else None),
    }


def _public_pending(pending: PendingOperation | None) -> dict[str, Any] | None:
    if pending is None:
        return None
    return _sorted_json({
        **_operation_core(pending),
        "status": "pending",
        "effect": "unknown",
        "result_digest": None,
        "capture_status": "none",
    })


def _public_operation(operation: Operation) -> dict[str, Any]:
    return _sorted_json({
        **_operation_core(operation),
        "schema_version": operation.schema_version,
        "revision": operation.revision,
        "status": operation.status,
        "effect": operation.effect,
        "result_digest": operation.result_digest,
        "capture_status": operation.capture_status,
        "outcome": operation.outcome.to_dict() if operation.outcome else None,
        "verification": operation.verification.to_dict() if operation.verification else None,
        "usage": {name: getattr(operation.usage, name)
                  for name in ("compute", "wall", "turns", "state_cap")},
    })


def _linked_operation_ids(operation: Operation) -> set[str]:
    linked: set[str] = set()
    if operation.witness is not None:
        linked.add(operation.witness.operation_id)
    if operation.verification is not None:
        verification = operation.verification
        linked.update({
            verification.verification_operation_id,
            verification.subject_operation_id,
            verification.witness_operation_id,
        })
    return linked


def _selected_operations(state: WorkingState, recent_operation_limit: int | None) -> tuple[Operation, ...]:
    operations = tuple(sorted(state.operations, key=lambda op: (op.revision, op.operation_id)))
    if recent_operation_limit is None:
        return operations
    if isinstance(recent_operation_limit, bool) or not isinstance(recent_operation_limit, int):
        raise TypeError("recent_operation_limit must be a nonnegative integer or None")
    if recent_operation_limit < 0:
        raise ValueError("recent_operation_limit must be nonnegative")

    recent = operations[-recent_operation_limit:] if recent_operation_limit else ()
    required = {operation.operation_id for operation in recent}
    for fact in state.facts:
        required.update(fact.evidence_operation_ids)
    if state.last_outcome is not None:
        required.add(state.last_outcome.evidence_operation_id)
    if state.witness_ref is not None:
        required.add(state.witness_ref.operation_id)
    if state.pending_operation is not None:
        required.add(state.pending_operation.operation_id)
        if state.pending_operation.witness is not None:
            required.add(state.pending_operation.witness.operation_id)
        subject = state.pending_operation.arguments.get("subject_operation_id")
        if isinstance(subject, str):
            required.add(subject)
    if "verify" in state.next_allowed:
        # The submit/verify boundary can be between calls: no verify exists yet
        # to pull its subject into the closure, but next_allowed still needs it.
        subject = next((operation for operation in reversed(operations)
                        if operation.tool == "submit_witness" and
                        operation.status == "completed" and operation.effect == "applied" and
                        operation.engine_epoch == state.engine_epoch and
                        operation.witness == state.witness_ref), None)
        if subject is not None:
            required.add(subject.operation_id)

    # Preserve complete operation/witness/verify chains, not just the newest ID.
    # The loop is finite because IDs can only be added from the fixed operation set.
    by_id = {operation.operation_id: operation for operation in operations}
    while True:
        expanded = set(required)
        for operation_id in tuple(required):
            operation = by_id.get(operation_id)
            if operation is not None:
                expanded.update(_linked_operation_ids(operation))
        if expanded == required:
            break
        required = expanded
    return tuple(operation for operation in operations if operation.operation_id in required)


def prepare_export(state: WorkingState, *, recent_operation_limit: int | None = None,
                   include_recent: bool = True) -> dict[str, Any]:
    """Project WorkingState onto a deterministic, provider-safe JSON value.

    ``recent_operation_limit`` is presentation pruning only.  Pending operations,
    facts, outcomes and the full witness/verification dependency closure are kept.
    No omission can undo an applied effect or change a counter in the anchor.
    """
    if not isinstance(state, WorkingState):
        raise TypeError("prepare_export requires WorkingState")
    selected = _selected_operations(state, recent_operation_limit)
    omitted = len(state.operations) - len(selected)
    allowed = tuple(sorted(state.next_allowed))
    forbidden = tuple(sorted(public_tool_names() - set(allowed)))

    anchor = _sorted_json({
        "schema_version": SCHEMA_VERSION,
        "identity": {"run_id": state.run_id, "goal_id": state.goal_id},
        "target": state.target_public.to_dict(),
        "engine": {
            "epoch": state.engine_epoch,
            "revision": state.engine_revision,
            "current": state.current.to_dict(),
        },
        "budgets": state.budgets.to_dict(),
        "facts": [fact.to_dict() for fact in sorted(
            state.facts, key=lambda fact: (fact.revision, fact.fact_id))],
        "operations": [_public_operation(operation) for operation in selected],
        "operation_count_total": len(state.operations),
        "omitted_operation_count": omitted,
        "last_outcome": state.last_outcome.to_dict() if state.last_outcome else None,
        "next_allowed": list(allowed),
        "next_forbidden": list(forbidden),
        "pending_operation": _public_pending(state.pending_operation),
        "witness_ref": state.witness_ref.to_dict() if state.witness_ref else None,
        "delivered_digest": state.delivered_digest,
        "terminal_reason": state.terminal_reason,
    })
    anchor_json = json.dumps(anchor, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True, allow_nan=False)

    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "public_anchor": anchor,
        "anchor_sha256": hashlib.sha256(anchor_json.encode("utf-8")).hexdigest(),
    }
    if include_recent:
        # Counts and typed outcomes are sufficient for the optional recent surface.
        # Free narration/hypothesis text is intentionally not a Public DTO field.
        recent_ops = selected[-3:]
        statuses = ("unproven", "inconclusive")
        result["recent"] = _sorted_json({
            "operations": [_public_operation(operation) for operation in recent_ops],
            "outcomes": [operation.outcome.to_dict() for operation in recent_ops
                         if operation.outcome is not None],
            "hypotheses": {
                "total": len(state.hypotheses),
                **{status: sum(h.status == status for h in state.hypotheses)
                   for status in statuses},
            },
        })
    return _sorted_json(result)


def export_json(state: WorkingState, *, recent_operation_limit: int | None = None,
                include_recent: bool = True) -> str:
    """Canonical JSON bytes-as-text for the exact Public Projection."""
    return json.dumps(prepare_export(
        state, recent_operation_limit=recent_operation_limit, include_recent=include_recent),
        sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def provider_payload(state: WorkingState, *, recent_operation_limit: int | None = None) -> dict[str, Any]:
    """Opt-in structured-shadow payload builder, with no provider I/O.

    The only message role is ``user`` and its content is the canonical public DTO.
    Nothing from the private journal or WorkingState audit serializer is consulted.
    """
    projection = prepare_export(state, recent_operation_limit=recent_operation_limit)
    content = json.dumps(projection, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False)
    return _sorted_json({
        "schema_version": SCHEMA_VERSION,
        "context_profile": "structured-shadow",
        "public_anchor": projection["public_anchor"],
        "recent_surface": projection["recent"],
        "messages": [{"role": "user", "content": content}],
    })
