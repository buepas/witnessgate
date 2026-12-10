"""Advisory repeat detection based on operations and evidence, not model prose."""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any

_VOLATILE_RESULT_FIELDS = frozenset({
    "advanced_steps", "call_seconds", "cfg_seconds", "compute_seconds",
    "session_seconds", "steps_total",
})


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, default=str)


def _semantic(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _semantic(child) for key, child in sorted(value.items())
                if key not in _VOLATILE_RESULT_FIELDS}
    if isinstance(value, list):
        return [_semantic(child) for child in value]
    return value


def _decoded_result(result: Any) -> Any:
    if isinstance(result, str):
        try:
            return json.loads(result)
        except (ValueError, TypeError):
            return result
    return result


class OperationRepeatGuard:
    def __init__(self):
        self._counts: Counter[str] = Counter()

    @staticmethod
    def _digest(value: Any) -> str:
        return hashlib.sha256(_canonical(value).encode()).hexdigest()

    def observe(self, tool: str, arguments: dict, result: Any) -> dict | None:
        decoded = _decoded_result(result)
        operation = self._digest({
            "tool": tool,
            "arguments": arguments,
            "semantic_result": _semantic(decoded),
        })
        self._counts[operation] += 1
        notice = None
        if self._counts[operation] >= 2:
            notice = {
                "kind": "identical_operation_result",
                "count": self._counts[operation],
                "operation_digest": operation,
                "message": "This operation already produced the same semantic result. "
                           "Change the operation or arguments, or use the existing evidence; "
                           "repeating it does not establish progress.",
            }

        if tool in {"se_eval", "se_find_oob_write"} and isinstance(decoded, dict):
            witness_hex = decoded.get("witness_hex")
            if isinstance(witness_hex, str) and witness_hex:
                witness = self._digest({"tool": tool, "witness_hex": witness_hex})
                self._counts[witness] += 1
                if self._counts[witness] >= 2:
                    notice = {
                        "kind": "repeated_witness",
                        "count": self._counts[witness],
                        "operation_digest": witness,
                        "message": "The solver returned these exact witness bytes before, "
                                   "even if the search arguments changed. Submit the current "
                                   "exact witness or pursue a genuinely different state; do "
                                   "not spend compute deriving the same bytes again.",
                    }
        return notice


def add_repeat_notice(result: str, notice: dict) -> str:
    decoded = _decoded_result(result)
    if isinstance(decoded, dict):
        decoded["repeat_guard"] = notice
        return json.dumps(decoded, sort_keys=True, default=str)
    return str(result) + "\n[repeat_guard] " + json.dumps(notice, sort_keys=True)
