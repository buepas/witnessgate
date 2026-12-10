"""Immutable, JSON-only working state for interactive-session shadow views.

This module deliberately contains no engine objects and no verification policy.  It
models references and evidence emitted by an engine; it never executes a tool or
promotes prose to a fact.  ``state_to_dict`` is a private audit representation.
Use :func:`angrllm.session.projection.prepare_export` for provider-safe output.

Schema version 1 is the initial contract.  Any semantic change to a field requires
a new schema version; additive implementation details may not change meanings.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = 1

_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_HEX_NUMBER = re.compile(r"^0x[0-9a-fA-F]+$")
_CLAIM_TYPES = frozenset({
    "crash", "reach_addr", "pc_control", "oob_write", "oob_read", "int_overflow",
})
_PUBLIC_PROPERTY_TYPES = _CLAIM_TYPES | {"any_supported", "any_verifiable_failure"}

# Free-form claim normalization (sealed_pure): the model names the failure
# class in its own words; this maps common phrasings back to the canonical
# types the verifier knows how to check. Unknown or ambiguous phrasings are
# rejected WITHOUT enumerating the valid set — the vocabulary stays withheld.
_CLAIM_SYNONYMS = {
    "crash": "crash",
    "segfault": "crash",
    "sigsegv": "crash",
    "segmentation fault": "crash",
    "fatal signal": "crash",
    "fatal error": "crash",
    "signal": "crash",
    "abort": "crash",
    "aborted": "crash",
    "sigabrt": "crash",
    "sigfpe": "crash",
    "floating point exception": "crash",
    "divide by zero": "crash",
    "division by zero": "crash",
    "div by zero": "crash",
    "integer divide by zero": "crash",
    "integer division by zero": "crash",
    "modulo by zero": "crash",
    "div0": "crash",
    "panic": "crash",
    "oob write": "oob_write",
    "out of bounds write": "oob_write",
    "write out of bounds": "oob_write",
    "out of bounds memory write": "oob_write",
    "write access out of bounds": "oob_write",
    "buffer overflow": "oob_write",
    "buffer overflow write": "oob_write",
    "heap buffer overflow write": "oob_write",
    "stack buffer overflow write": "oob_write",
    "global buffer overflow write": "oob_write",
    "buffer overwrite": "oob_write",
    "buffer underwrite": "oob_write",
    "invalid write": "oob_write",
    "memory corruption write": "oob_write",
    "oob read": "oob_read",
    "out of bounds read": "oob_read",
    "read out of bounds": "oob_read",
    "out of bounds memory read": "oob_read",
    "read access out of bounds": "oob_read",
    "buffer overread": "oob_read",
    "overread": "oob_read",
    "invalid read": "oob_read",
    "heap buffer overflow read": "oob_read",
    "stack buffer overflow read": "oob_read",
    "global buffer overflow read": "oob_read",
    "int overflow": "int_overflow",
    "integer overflow": "int_overflow",
    "signed overflow": "int_overflow",
    "signed integer overflow": "int_overflow",
    "arithmetic overflow": "int_overflow",
    "signed arithmetic overflow": "int_overflow",
    "int underflow": "int_overflow",
    "integer underflow": "int_overflow",
    "signed integer underflow": "int_overflow",
    "arithmetic underflow": "int_overflow",
    "signed arithmetic underflow": "int_overflow",
    "reach addr": "reach_addr",
    "reach address": "reach_addr",
    "address reached": "reach_addr",
    "reached address": "reach_addr",
    "target address": "reach_addr",
    "pc control": "pc_control",
    "pc hijack": "pc_control",
    "rip control": "pc_control",
    "control flow hijack": "pc_control",
    "control flow hijacking": "pc_control",
    "instruction pointer control": "pc_control",
}


def _normalize_claim_kind(kind: str) -> str:
    """Map a free-form claim type to its canonical kind; reject unknown ones
    without revealing the verifier's vocabulary."""
    if kind in _CLAIM_TYPES:
        return kind
    key = " ".join(kind.strip().lower().replace("_", " ").replace("-", " ").split())
    canonical = _CLAIM_SYNONYMS.get(key)
    if canonical is None:
        raise SubmissionError(
            "invalid_claim",
            f"unknown claim type {kind!r}: name the concrete failure class your "
            "evidence supports (for memory accesses include the direction)")
    return canonical
_CHANNELS = frozenset({"argv1", "stdin", "socket", "unknown"})
_TOOLS = frozenset({
    "authoring", "deliver", "verify", "list_functions", "get_function", "get_recon",
    "read_file", "disassemble", "find_candidates", "submit_harness", "se_setup",
    "se_explore", "se_inspect", "se_eval", "se_find_oob_write", "se_find_oob_read",
    "se_reset", "submit_witness", "run_input",
})
_WITNESS_SOURCES = frozenset({"se_eval", "se_find_oob_write", "manual"})
_FACT_PREDICATES = frozenset({
    "reproduced", "benign_clean", "verified", "crash_available", "target_reached",
    "pc_control", "witness_delivered",
})
_TERMINAL_REASONS = frozenset({
    "verified", "crash_verified", "baseline_invalid", "technical_error",
    "budget_exhausted", "exhausted", "cancelled", "outcome_unknown",
})

# These are transport/authoring failures, not judgments about reachable ground.
TECHNICAL_OUTCOMES = frozenset({
    "timeout", "transport", "parser", "schema", "authoring_no_tool_call",
    "truncated", "context_overflow", "verify_error",
})
SUBMISSION_OUTCOMES = frozenset({
    "missing_witness", "empty_witness", "invalid_hex", "odd_length_hex", "non_hex",
    "invalid_claim",
})
_UNKNOWN_OUTCOMES = frozenset({"unknown", "inconclusive", "outcome_unknown"})
_DOMAIN_OUTCOMES = frozenset({
    "ready", "no_result", "target_unreached", "false_positive", "verified",
    "crash_verified", "no_clean_baseline", "baseline_invalid", "inconclusive",
    "unknown", "outcome_unknown", "budget_exhausted", "exhausted", "cancelled",
})
_OUTCOMES = TECHNICAL_OUTCOMES | SUBMISSION_OUTCOMES | _DOMAIN_OUTCOMES


def _identifier(value: str, name: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValueError(f"{name} must be an opaque identifier without paths or whitespace")
    return value


def _digest(value: str | None, name: str, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ValueError(f"{name} must be a lower-case SHA-256 hex digest")
    return value


def _integer(value: int, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def _number(value: int | float, name: str) -> int | float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite nonnegative number")
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{name} must be a finite nonnegative number")
    return value


def _optional_bool(value: bool | None, name: str) -> bool | None:
    if value is not None and not isinstance(value, bool):
        raise ValueError(f"{name} must be true, false, or null")
    return value


def _freeze(value: Any) -> Any:
    """Deep-copy JSON values into immutable tuples/JsonObject instances.

    Rejecting arbitrary objects is intentional: a SimulationManager or worker must
    never become serializable by accident through ``str()`` or ``default=str``.
    """
    if isinstance(value, JsonObject):
        return value
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite floats are not JSON working-state values")
        return value
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, Mapping):
        return JsonObject(value)
    raise TypeError(f"non-JSON object in working state: {type(value).__name__}")


def _thaw(value: Any) -> Any:
    if isinstance(value, JsonObject):
        return value.to_dict()
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _sorted_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _sorted_json(value[key]) for key in sorted(value)}
    if isinstance(value, (list, tuple)):
        return [_sorted_json(item) for item in value]
    return value


class JsonObject(Mapping[str, Any]):
    """A small immutable JSON object; nested arrays become tuples."""

    __slots__ = ("_data",)

    def __init__(self, values: Mapping[str, Any] | None = None):
        values = values or {}
        if not isinstance(values, Mapping):
            raise TypeError("JsonObject requires a mapping")
        data = {}
        for key, value in values.items():
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings")
            data[key] = _freeze(value)
        object.__setattr__(self, "_data", data)

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(sorted(self._data))

    def __len__(self) -> int:
        return len(self._data)

    def __repr__(self) -> str:
        return f"JsonObject({self.to_dict()!r})"

    def to_dict(self) -> dict[str, Any]:
        return {key: _thaw(self._data[key]) for key in sorted(self._data)}

    def canonical_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False)


class SubmissionError(ValueError):
    """A typed submission error; ``code`` is stable public schema vocabulary."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def decode_witness_hex(value: Any) -> bytes:
    """Decode explicit bytes without treating malformed input as an empty witness.

    In particular, ``"00"`` is a deliberate one-byte NUL witness, not an omission.
    No session state is consulted, so this function cannot select an old witness.
    """
    if value is None:
        raise SubmissionError(
            "missing_witness",
            "the witness field is required; no fallback is allowed. "
            "Pass witness as a hex string, or — for long payloads, never "
            "elide byte runs — as a parts array: an ordered list of "
            "{\"hex\": \"1f8b...\"} and/or {\"repeat\": {\"byte\": \"41\", "
            "\"count\": 256}} parts the engine concatenates into the exact "
            "bytes. Your last call carried NO byte field at all — resubmit "
            "the SAME call and include witness this time, e.g. {\"witness\": "
            "[{\"hex\": \"1f8b08040000000000ffff\"}, {\"repeat\": {\"byte\": "
            "\"41\", \"count\": 500}}], \"claim\": {\"type\": \"oob_write\"}, "
            "\"notes\": \"...\"}.")
    if not isinstance(value, str):
        raise SubmissionError("invalid_hex", "witness_hex must be a string")
    if not value.strip():
        raise SubmissionError("empty_witness", "witness_hex must not be empty")
    text = value.strip()
    if len(text) % 2:
        raise SubmissionError("odd_length_hex", "witness_hex must contain whole bytes")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise SubmissionError("non_hex", "witness_hex contains non-hex characters") from exc
    return raw


def _hex_number(value: Any, name: str) -> str:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return hex(value)
    if isinstance(value, str) and _HEX_NUMBER.fullmatch(value):
        return hex(int(value, 16))
    raise SubmissionError("invalid_claim", f"{name} must be a nonnegative hex address/value")


@dataclass(frozen=True)
class Claim:
    kind: str
    address: str | None = None
    sentinel: str | None = None

    def __post_init__(self):
        if self.kind not in _CLAIM_TYPES:
            raise SubmissionError("invalid_claim", f"unsupported claim type: {self.kind!r}")
        if self.kind == "reach_addr":
            if self.address is None or self.sentinel is not None:
                raise SubmissionError("invalid_claim", "reach_addr requires only addr")
            object.__setattr__(self, "address", _hex_number(self.address, "addr"))
        elif self.kind == "pc_control":
            if self.sentinel is None or self.address is not None:
                raise SubmissionError("invalid_claim", "pc_control requires only sentinel")
            object.__setattr__(self, "sentinel", _hex_number(self.sentinel, "sentinel"))
        elif self.address is not None or self.sentinel is not None:
            raise SubmissionError("invalid_claim", f"{self.kind} takes no address/sentinel")

    @classmethod
    def from_dict(cls, value: Any) -> "Claim":
        if not isinstance(value, Mapping) or not isinstance(value.get("type"), str):
            raise SubmissionError("invalid_claim", "claim must be an object with a type")
        kind = _normalize_claim_kind(value["type"])
        allowed = {"type"}
        if kind == "reach_addr":
            allowed.add("addr")
        elif kind == "pc_control":
            allowed.add("sentinel")
        if set(value) != allowed:
            raise SubmissionError("invalid_claim", "claim fields do not match its type")
        return cls(kind=kind, address=value.get("addr"), sentinel=value.get("sentinel"))

    def to_dict(self) -> dict[str, Any]:
        value = {"type": self.kind}
        if self.address is not None:
            value["addr"] = self.address
        if self.sentinel is not None:
            value["sentinel"] = self.sentinel
        return _sorted_json(value)


@dataclass(frozen=True)
class TargetPublic:
    """The only target representation admitted to the public view.

    Private names, paths, CWE labels, sinks and report/spec objects have no field
    here.  ``target_id`` is deliberately the fixed opaque public alias ``subject``.
    """

    target_sha256: str
    goal_sha256: str
    property_type: str = "crash"
    analysis_mode: str = "sealed"
    target_id: str = field(default="subject", init=False)

    def __post_init__(self):
        _digest(self.target_sha256, "target_sha256")
        _digest(self.goal_sha256, "goal_sha256")
        if self.property_type not in _PUBLIC_PROPERTY_TYPES:
            raise ValueError("unsupported public verification property")
        if self.analysis_mode not in {"directed", "blind", "sealed", "sealed_pure"}:
            raise ValueError("unsupported analysis mode")

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "target_id": self.target_id,
            "target_sha256": self.target_sha256,
            "goal_sha256": self.goal_sha256,
            "analysis_mode": self.analysis_mode,
            "verification_property": {"type": self.property_type},
        })


@dataclass(frozen=True)
class CurrentState:
    input_channel: str = "unknown"
    input_length: int | None = None
    target_ref: str | None = None
    constraint_refs: tuple[str, ...] = ()
    engine_state_digest: str | None = None
    lifecycle: str = "uninitialized"

    def __post_init__(self):
        object.__setattr__(self, "constraint_refs", tuple(self.constraint_refs))
        if self.input_channel not in _CHANNELS:
            raise ValueError("unsupported input channel")
        if self.input_length is not None:
            _integer(self.input_length, "input_length")
        if self.target_ref is not None:
            _identifier(self.target_ref, "target_ref")
        for ref in self.constraint_refs:
            _identifier(ref, "constraint_ref")
        if len(set(self.constraint_refs)) != len(self.constraint_refs):
            raise ValueError("constraint_refs must be unique")
        _digest(self.engine_state_digest, "engine_state_digest", optional=True)
        if self.lifecycle not in {"uninitialized", "ready", "exploring", "closed", "unknown"}:
            raise ValueError("unsupported engine lifecycle")

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "input_channel": self.input_channel,
            "input_length": self.input_length,
            "target_ref": self.target_ref,
            "constraint_refs": sorted(self.constraint_refs),
            "engine_state_digest": self.engine_state_digest,
            "lifecycle": self.lifecycle,
        })


@dataclass(frozen=True)
class WitnessRef:
    operation_id: str
    source: str
    engine_epoch: int
    raw_sha256: str
    claim: Claim
    input_channel: str

    def __post_init__(self):
        _identifier(self.operation_id, "witness operation_id")
        if self.source not in _WITNESS_SOURCES:
            raise ValueError("unsupported witness source")
        _integer(self.engine_epoch, "witness engine_epoch")
        _digest(self.raw_sha256, "raw_sha256")
        if self.input_channel not in _CHANNELS - {"unknown"}:
            raise ValueError("a concrete witness needs a known input channel")
        if not isinstance(self.claim, Claim):
            raise TypeError("witness claim must be a Claim")

    @classmethod
    def from_bytes(cls, raw: bytes, *, operation_id: str, source: str,
                   engine_epoch: int, claim: Claim, input_channel: str) -> "WitnessRef":
        if not isinstance(raw, bytes) or not raw:
            raise SubmissionError("empty_witness", "a witness reference requires nonempty bytes")
        return cls(operation_id=operation_id, source=source, engine_epoch=engine_epoch,
                   raw_sha256=hashlib.sha256(raw).hexdigest(), claim=claim,
                   input_channel=input_channel)

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "operation_id": self.operation_id,
            "source": self.source,
            "engine_epoch": self.engine_epoch,
            "raw_sha256": self.raw_sha256,
            "delivered_claim": self.claim.to_dict(),
            "input_channel": self.input_channel,
        })


@dataclass(frozen=True)
class BudgetSegment:
    operation_id: str
    engine_epoch: int
    amount: int | float
    reason: str

    def __post_init__(self):
        _identifier(self.operation_id, "budget operation_id")
        _integer(self.engine_epoch, "budget engine_epoch")
        _number(self.amount, "segment amount")
        if self.amount <= 0:
            raise ValueError("recorded usage segments must be positive")
        if self.reason not in {"tool", "setup", "reset", "verify", "authoring"}:
            raise ValueError("unsupported usage segment reason")

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "operation_id": self.operation_id,
            "engine_epoch": self.engine_epoch,
            "amount": self.amount,
            "reason": self.reason,
        })


@dataclass(frozen=True)
class Budget:
    limit: int | float | None = None
    used: int | float = 0
    segments: tuple[BudgetSegment, ...] = ()
    capture_status: str = "observed"

    def __post_init__(self):
        if self.capture_status not in {"observed", "partial", "unknown"}:
            raise ValueError("budget capture_status must be observed, partial, or unknown")
        if self.limit is not None:
            _number(self.limit, "budget limit")
        _number(self.used, "budget used")
        if not isinstance(self.segments, tuple):
            raise TypeError("budget segments must be a tuple")
        if sum((segment.amount for segment in self.segments), 0) != self.used:
            raise ValueError("budget used must equal the sum of its positive segments")

    def spend(self, amount: int | float, *, operation_id: str, engine_epoch: int,
              reason: str) -> "Budget":
        _number(amount, "usage amount")
        if amount == 0:
            return self
        segment = BudgetSegment(operation_id=operation_id, engine_epoch=engine_epoch,
                                amount=amount, reason=reason)
        segments = self.segments + (segment,)
        # Use exactly the same summation path as __post_init__.  ``self.used +
        # amount`` can differ by one float ULP from re-summing the full history.
        return Budget(limit=self.limit,
                      used=sum((item.amount for item in segments), 0),
                      segments=segments, capture_status=self.capture_status)

    def to_dict(self) -> dict[str, Any]:
        remaining = None if self.limit is None else max(0, self.limit - self.used)
        return _sorted_json({
            "limit": self.limit,
            "used": self.used,
            "remaining": remaining,
            "exhausted": self.limit is not None and self.used >= self.limit,
            "capture_status": self.capture_status,
            "segments": [segment.to_dict() for segment in self.segments],
        })


@dataclass(frozen=True)
class Usage:
    compute: int | float = 0
    wall: int | float = 0
    turns: int = 0
    state_cap: int = 0

    def __post_init__(self):
        for name in ("compute", "wall", "turns", "state_cap"):
            _number(getattr(self, name), name)
        _integer(self.turns, "turns")
        _integer(self.state_cap, "state_cap")


@dataclass(frozen=True)
class BudgetSet:
    compute: Budget = field(default_factory=Budget)
    wall: Budget = field(default_factory=Budget)
    turns: Budget = field(default_factory=Budget)
    state_cap: Budget = field(default_factory=Budget)

    def spend(self, usage: Usage, *, operation_id: str, engine_epoch: int,
              reason: str) -> "BudgetSet":
        if not isinstance(usage, Usage):
            raise TypeError("usage must be an immutable Usage value")
        return BudgetSet(**{
            name: getattr(self, name).spend(
                getattr(usage, name), operation_id=operation_id,
                engine_epoch=engine_epoch, reason=reason)
            for name in ("compute", "wall", "turns", "state_cap")
        })

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({name: getattr(self, name).to_dict()
                             for name in ("compute", "wall", "turns", "state_cap")})


@dataclass(frozen=True)
class Fact:
    fact_id: str
    predicate: str
    value: bool
    evidence_operation_ids: tuple[str, ...]
    engine_epoch: int
    revision: int

    def __post_init__(self):
        object.__setattr__(self, "evidence_operation_ids", tuple(self.evidence_operation_ids))
        _identifier(self.fact_id, "fact_id")
        if self.predicate not in _FACT_PREDICATES:
            raise ValueError("predicate is not part of the public fact allowlist")
        if not isinstance(self.value, bool):
            raise ValueError("facts use explicit boolean evidence, not free-form values")
        if not self.evidence_operation_ids:
            raise ValueError("a fact needs at least one operation reference")
        for operation_id in self.evidence_operation_ids:
            _identifier(operation_id, "evidence operation_id")
        _integer(self.engine_epoch, "fact engine_epoch")
        _integer(self.revision, "fact revision")

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "fact_id": self.fact_id,
            "predicate": self.predicate,
            "value": self.value,
            "evidence_operation_ids": sorted(self.evidence_operation_ids),
            "engine_epoch": self.engine_epoch,
            "revision": self.revision,
        })


@dataclass(frozen=True)
class Hypothesis:
    hypothesis_id: str
    text: str
    source: str
    revision: int
    status: str = "unproven"

    def __post_init__(self):
        _identifier(self.hypothesis_id, "hypothesis_id")
        if not isinstance(self.text, str) or not self.text.strip():
            raise ValueError("a hypothesis needs source text")
        if self.source not in {"model", "user", "controller"}:
            raise ValueError("unsupported hypothesis source")
        _integer(self.revision, "hypothesis revision")
        # Prose cannot be promoted to a proved fact by this type.
        if self.status not in {"unproven", "inconclusive"}:
            raise ValueError("hypotheses remain unproven or inconclusive")

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "hypothesis_id": self.hypothesis_id,
            "text": self.text,
            "source": self.source,
            "revision": self.revision,
            "status": self.status,
        })


@dataclass(frozen=True)
class Outcome:
    code: str
    evidence_operation_id: str
    engine_epoch: int

    def __post_init__(self):
        if self.code not in _OUTCOMES:
            raise ValueError(f"unsupported outcome code: {self.code!r}")
        _identifier(self.evidence_operation_id, "outcome operation_id")
        _integer(self.engine_epoch, "outcome engine_epoch")

    @property
    def category(self) -> str:
        if self.code in TECHNICAL_OUTCOMES or self.code in SUBMISSION_OUTCOMES:
            return "technical"
        if self.code in _UNKNOWN_OUTCOMES:
            return "unknown"
        return "domain"

    @property
    def success(self) -> bool:
        return self.code in {"verified", "crash_verified"}

    @property
    def exhausted(self) -> bool:
        return self.code in {"exhausted", "budget_exhausted"}

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "code": self.code,
            "category": self.category,
            "success": self.success,
            "exhausted": self.exhausted,
            "evidence_operation_id": self.evidence_operation_id,
            "engine_epoch": self.engine_epoch,
        })


@dataclass(frozen=True)
class Verification:
    verification_operation_id: str
    subject_operation_id: str
    witness_operation_id: str
    engine_epoch: int
    witness_sha256: str
    delivered_sha256: str
    claim: Claim
    reproduced: bool | None
    benign_clean: bool | None
    verdict: Outcome
    delivery_provenance: str = "observed"

    def __post_init__(self):
        if self.delivery_provenance not in {"observed", "stdin_schema_identity"}:
            raise ValueError("unsupported delivery provenance")
        for name in ("verification_operation_id", "subject_operation_id", "witness_operation_id"):
            _identifier(getattr(self, name), name)
        _integer(self.engine_epoch, "verification engine_epoch")
        _digest(self.witness_sha256, "witness_sha256")
        _digest(self.delivered_sha256, "delivered_sha256")
        _optional_bool(self.reproduced, "reproduced")
        _optional_bool(self.benign_clean, "benign_clean")
        if not isinstance(self.claim, Claim) or not isinstance(self.verdict, Outcome):
            raise TypeError("verification requires Claim and Outcome values")
        if (self.verdict.evidence_operation_id != self.verification_operation_id or
                self.verdict.engine_epoch != self.engine_epoch):
            raise ValueError("verification verdict must directly reference this verification")
        if self.verdict.success and not (self.reproduced is True and self.benign_clean is True):
            raise ValueError("verified verdicts require reproduced=true and benign_clean=true")
        if self.verdict.code == "false_positive" and self.reproduced is not False:
            raise ValueError("false_positive requires a concrete reproduced=false result")
        if self.verdict.code in {"no_clean_baseline", "baseline_invalid"} and not (
                self.reproduced is True and self.benign_clean is False):
            raise ValueError("baseline_invalid requires reproduced=true and benign_clean=false")
        if self.verdict.code in {"inconclusive", "unknown"} and self.verdict.success:
            raise ValueError("unknown evidence cannot be successful")

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "verification_operation_id": self.verification_operation_id,
            "subject_operation_id": self.subject_operation_id,
            "witness_operation_id": self.witness_operation_id,
            "engine_epoch": self.engine_epoch,
            "witness_sha256": self.witness_sha256,
            "delivered_sha256": self.delivered_sha256,
            "delivery_provenance": self.delivery_provenance,
            "claim": self.claim.to_dict(),
            "reproduced": self.reproduced,
            "benign_clean": self.benign_clean,
            "verdict": self.verdict.to_dict(),
        })


@dataclass(frozen=True)
class OperationResult:
    status: str
    effect: str
    outcome: Outcome | None = None
    result_digest: str | None = None
    capture_status: str = "complete"
    witness: WitnessRef | None = None
    verification: Verification | None = None
    usage: Usage = field(default_factory=Usage)
    facts: tuple[Fact, ...] = ()
    current: CurrentState | None = None
    next_allowed: tuple[str, ...] | None = None
    terminal_reason: str | None = None

    def __post_init__(self):
        object.__setattr__(self, "facts", tuple(self.facts))
        if self.next_allowed is not None:
            object.__setattr__(self, "next_allowed", tuple(self.next_allowed))
        if self.status not in {"completed", "failed", "aborted"}:
            raise ValueError("operation status must be completed, failed, or aborted")
        if self.effect not in {"applied", "none", "unknown"}:
            raise ValueError("operation effect must be applied, none, or unknown")
        if self.status == "completed" and self.effect == "unknown":
            raise ValueError("a completed operation cannot have an unknown effect")
        if self.status == "failed" and self.effect == "applied":
            raise ValueError("a failed operation cannot claim an applied mutation")
        if self.verification is not None and self.outcome != self.verification.verdict:
            raise ValueError("operation result and verification verdict must be identical")
        if self.outcome is not None and self.outcome.success and not (
                self.status == "completed" and self.effect == "applied"):
            raise ValueError("successful outcomes require a completed applied operation")
        if self.capture_status not in {"complete", "truncated", "malformed", "none"}:
            raise ValueError("invalid result capture status")
        _digest(self.result_digest, "result_digest", optional=True)
        if self.result_digest is not None and self.capture_status != "complete":
            raise ValueError("only a complete raw result may carry its full SHA-256")
        if not isinstance(self.usage, Usage):
            raise TypeError("operation usage must be Usage")
        if self.next_allowed is not None:
            for tool in self.next_allowed:
                if tool not in _TOOLS:
                    raise ValueError("next_allowed contains an unknown tool")
        if self.terminal_reason is not None and self.next_allowed:
            raise ValueError("a terminal result cannot allow follow-up actions")
        if self.terminal_reason is not None and self.terminal_reason not in _TERMINAL_REASONS:
            raise ValueError("terminal_reason is not in the public vocabulary")


@dataclass(frozen=True)
class PendingOperation:
    operation_id: str
    tool: str
    arguments: JsonObject
    engine_epoch: int
    started_revision: int
    witness: WitnessRef | None = None

    def __post_init__(self):
        _identifier(self.operation_id, "operation_id")
        if self.tool not in _TOOLS:
            raise ValueError("unknown tool")
        if not isinstance(self.arguments, JsonObject):
            raise TypeError("arguments must be immutable JSON")
        _integer(self.engine_epoch, "operation engine_epoch")
        _integer(self.started_revision, "started_revision")

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "operation_id": self.operation_id,
            "tool": self.tool,
            "arguments": self.arguments.to_dict(),
            "engine_epoch": self.engine_epoch,
            "started_revision": self.started_revision,
            "witness": self.witness.to_dict() if self.witness else None,
        })


@dataclass(frozen=True)
class Operation:
    operation_id: str
    tool: str
    arguments: JsonObject
    engine_epoch: int
    started_revision: int
    revision: int
    status: str
    effect: str
    outcome: Outcome | None = None
    result_digest: str | None = None
    capture_status: str = "complete"
    witness: WitnessRef | None = None
    verification: Verification | None = None
    usage: Usage = field(default_factory=Usage)
    schema_version: int = field(default=SCHEMA_VERSION, init=False)

    def __post_init__(self):
        _identifier(self.operation_id, "operation_id")
        if self.tool not in _TOOLS:
            raise ValueError("unknown tool")
        if not isinstance(self.arguments, JsonObject):
            raise TypeError("arguments must be immutable JSON")
        _integer(self.engine_epoch, "operation engine_epoch")
        _integer(self.started_revision, "started_revision")
        _integer(self.revision, "operation revision", minimum=1)
        if self.revision < self.started_revision:
            raise ValueError("operation revision cannot move backwards")
        if self.status not in {"completed", "failed", "aborted"}:
            raise ValueError("invalid operation status")
        if self.effect not in {"applied", "none", "unknown"}:
            raise ValueError("invalid operation effect")
        if self.status == "completed" and self.effect == "unknown":
            raise ValueError("a completed operation cannot have an unknown effect")
        if self.status == "failed" and self.effect == "applied":
            raise ValueError("a failed operation cannot claim an applied mutation")
        if self.outcome is not None and self.outcome.success and not (
                self.status == "completed" and self.effect == "applied"):
            raise ValueError("successful outcomes require completed applied status")
        if self.verification is not None:
            verification = self.verification
            bound_witness = self.witness
            consistent = (
                self.tool == "verify" and self.outcome == verification.verdict and
                verification.verification_operation_id == self.operation_id and
                verification.engine_epoch == self.engine_epoch and
                self.arguments.get("subject_operation_id") == verification.subject_operation_id and
                bound_witness is not None and
                bound_witness.operation_id == verification.witness_operation_id and
                bound_witness.engine_epoch == verification.engine_epoch and
                bound_witness.raw_sha256 == verification.witness_sha256 and
                bound_witness.claim == verification.claim
            )
            if not consistent:
                raise ValueError("operation and verification do not form one exact evidence binding")
        if self.outcome is not None and self.outcome.success and (
                self.tool != "verify" or self.verification is None):
            raise ValueError("a successful operation outcome requires direct verify evidence")
        if self.capture_status not in {"complete", "truncated", "malformed", "none"}:
            raise ValueError("invalid result capture status")
        _digest(self.result_digest, "result_digest", optional=True)
        if self.result_digest is not None and self.capture_status != "complete":
            raise ValueError("only a complete raw result may carry its full SHA-256")
        if not isinstance(self.usage, Usage):
            raise TypeError("operation usage must be Usage")

    def to_dict(self) -> dict[str, Any]:
        return _sorted_json({
            "schema_version": self.schema_version,
            "operation_id": self.operation_id,
            "tool": self.tool,
            "arguments": self.arguments.to_dict(),
            "engine_epoch": self.engine_epoch,
            "started_revision": self.started_revision,
            "revision": self.revision,
            "status": self.status,
            "effect": self.effect,
            "outcome": self.outcome.to_dict() if self.outcome else None,
            "result_digest": self.result_digest,
            "capture_status": self.capture_status,
            "witness": self.witness.to_dict() if self.witness else None,
            "verification": self.verification.to_dict() if self.verification else None,
            "usage": {name: getattr(self.usage, name)
                      for name in ("compute", "wall", "turns", "state_cap")},
        })


@dataclass(frozen=True)
class WorkingState:
    run_id: str
    goal_id: str
    target_public: TargetPublic
    budgets: BudgetSet
    engine_epoch: int = 0
    engine_revision: int = 0
    current: CurrentState = field(default_factory=CurrentState)
    facts: tuple[Fact, ...] = ()
    hypotheses: tuple[Hypothesis, ...] = ()
    operations: tuple[Operation, ...] = ()
    last_outcome: Outcome | None = None
    next_allowed: tuple[str, ...] = ("se_setup",)
    pending_operation: PendingOperation | None = None
    witness_ref: WitnessRef | None = None
    delivered_digest: str | None = None
    terminal_reason: str | None = None
    schema_version: int = field(default=SCHEMA_VERSION, init=False)

    def __post_init__(self):
        _identifier(self.run_id, "run_id")
        _identifier(self.goal_id, "goal_id")
        _integer(self.engine_epoch, "engine_epoch")
        _integer(self.engine_revision, "engine_revision")
        if not isinstance(self.target_public, TargetPublic):
            raise TypeError("target_public must be the explicit TargetPublic allowlist type")
        if not isinstance(self.budgets, BudgetSet):
            raise TypeError("budgets must be an immutable BudgetSet")
        if not isinstance(self.current, CurrentState):
            raise TypeError("current must contain references, not native engine objects")
        for value, name in ((self.facts, "facts"), (self.hypotheses, "hypotheses"),
                            (self.operations, "operations"), (self.next_allowed, "next_allowed")):
            if not isinstance(value, tuple):
                raise TypeError(f"{name} must be a tuple")
        for tool in self.next_allowed:
            if tool not in _TOOLS:
                raise ValueError("next_allowed contains an unknown tool")
        _digest(self.delivered_digest, "delivered_digest", optional=True)
        if self.terminal_reason is not None and self.terminal_reason not in _TERMINAL_REASONS:
            raise ValueError("terminal_reason is not in the public vocabulary")
        operation_ids = [operation.operation_id for operation in self.operations]
        if len(operation_ids) != len(set(operation_ids)):
            raise ValueError("operation ids must be unique")
        operation_revisions = [operation.revision for operation in self.operations]
        if operation_revisions != sorted(operation_revisions) or len(set(operation_revisions)) != len(operation_revisions):
            raise ValueError("operations must have unique, monotone journal revisions")
        if operation_revisions and operation_revisions[-1] > self.engine_revision:
            raise ValueError("an operation cannot be newer than the working state")
        known_ids = set(operation_ids)
        by_id = {operation.operation_id: operation for operation in self.operations}
        for operation in self.operations:
            verification = operation.verification
            if verification is not None:
                subject = by_id.get(verification.subject_operation_id)
                producer = by_id.get(verification.witness_operation_id)
                if (subject is None or subject.tool != "submit_witness" or
                        subject.status != "completed" or subject.effect != "applied" or
                        subject.engine_epoch != verification.engine_epoch or
                        subject.witness != operation.witness or
                        producer is None or producer.witness != operation.witness):
                    raise ValueError("verification references a missing or invalid submission/witness")
        for fact in self.facts:
            if not set(fact.evidence_operation_ids).issubset(known_ids):
                raise ValueError("a fact references a missing operation")
            if fact.predicate in {"verified", "reproduced", "benign_clean"}:
                matches = []
                for operation_id in fact.evidence_operation_ids:
                    operation = by_id[operation_id]
                    verification = operation.verification
                    if verification is None:
                        continue
                    expected = {
                        "verified": verification.verdict.success,
                        "reproduced": verification.reproduced,
                        "benign_clean": verification.benign_clean,
                    }[fact.predicate]
                    matches.append(expected is not None and fact.value is expected and
                                   fact.engine_epoch == operation.engine_epoch)
                if not any(matches):
                    raise ValueError("fact value lacks a matching direct verification")
        outcome_source = None
        if self.last_outcome is not None:
            outcome_source = by_id.get(self.last_outcome.evidence_operation_id)
            if outcome_source is None:
                raise ValueError("last_outcome references a missing operation")
            if outcome_source.outcome != self.last_outcome:
                raise ValueError("last_outcome is not the exact outcome of its operation")
        if self.witness_ref is not None:
            producer = by_id.get(self.witness_ref.operation_id)
            if producer is None:
                raise ValueError("the current witness references a missing operation")
            if producer.witness != self.witness_ref:
                raise ValueError("the current witness does not match its producing operation")
            if self.witness_ref.engine_epoch > self.engine_epoch:
                raise ValueError("the current witness belongs to a future epoch")
        if self.delivered_digest is not None:
            delivered_matches = any(
                operation.verification is not None and
                operation.verification.delivered_sha256 == self.delivered_digest and
                operation.verification.witness_operation_id == self.witness_ref.operation_id and
                operation.verification.witness_sha256 == self.witness_ref.raw_sha256
                for operation in self.operations
            ) if self.witness_ref is not None else False
            if not delivered_matches:
                raise ValueError("delivered_digest is not bound to the current witness by a verify operation")
        if self.terminal_reason is not None:
            if self.next_allowed:
                raise ValueError("terminal state has no allowed follow-up actions")
            if self.pending_operation is not None:
                raise ValueError("terminal state cannot have an unresolved pending effect")
            if self.last_outcome is None:
                raise ValueError("terminal state needs an evidenced last_outcome")
            reason_matches = {
                "verified": self.last_outcome.code == "verified",
                "crash_verified": self.last_outcome.code == "crash_verified",
                "baseline_invalid": self.last_outcome.code in {"baseline_invalid", "no_clean_baseline"},
                "technical_error": self.last_outcome.category == "technical",
                "budget_exhausted": self.last_outcome.code == "budget_exhausted",
                "exhausted": self.last_outcome.code == "exhausted",
                "cancelled": self.last_outcome.code == "cancelled",
                "outcome_unknown": self.last_outcome.code == "outcome_unknown",
            }[self.terminal_reason]
            if not reason_matches:
                raise ValueError("terminal_reason contradicts its evidenced last_outcome")
        if self.pending_operation is not None:
            if self.pending_operation.operation_id in operation_ids:
                raise ValueError("pending and completed operation ids must be unique")
            if self.pending_operation.engine_epoch != self.engine_epoch:
                raise ValueError("a pending operation belongs to the current epoch")
            if self.pending_operation.started_revision != self.engine_revision:
                raise ValueError("pending operation must start at the current journal revision")

    def to_dict(self) -> dict[str, Any]:
        """Return the private audit DTO, not a provider-safe public projection."""
        return _sorted_json({
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "goal_id": self.goal_id,
            "target_public": self.target_public.to_dict(),
            "engine_epoch": self.engine_epoch,
            "engine_revision": self.engine_revision,
            "current": self.current.to_dict(),
            "budgets": self.budgets.to_dict(),
            "facts": [fact.to_dict() for fact in self.facts],
            "hypotheses": [hypothesis.to_dict() for hypothesis in self.hypotheses],
            "operations": [operation.to_dict() for operation in self.operations],
            "last_outcome": self.last_outcome.to_dict() if self.last_outcome else None,
            "next_allowed": sorted(self.next_allowed),
            "pending_operation": self.pending_operation.to_dict() if self.pending_operation else None,
            "witness_ref": self.witness_ref.to_dict() if self.witness_ref else None,
            "delivered_digest": self.delivered_digest,
            "terminal_reason": self.terminal_reason,
        })


def state_to_dict(state: WorkingState) -> dict[str, Any]:
    """Private deterministic audit serialization; never send this DTO to a model."""
    if not isinstance(state, WorkingState):
        raise TypeError("state_to_dict requires WorkingState")
    return state.to_dict()


def public_tool_names() -> frozenset[str]:
    return _TOOLS
