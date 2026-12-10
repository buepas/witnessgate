"""Separate gate activity from independently assessed finding correctness.

The gate's own verdict is not ground truth. A false-positive rate is only
defined here for explicitly labelled negative targets; rejection counts are
operational diagnostics, not false reported findings.
"""
from __future__ import annotations

import json
from pathlib import Path

from angrllm.outcome import is_candidate, is_success


def transcript_counts(path: Path) -> dict:
    candidates = rejected = accepted = inconclusive = 0
    if path.exists():
        for line in path.read_text().splitlines():
            event = json.loads(line)
            check = event.get("verification") or {}
            verdict = check.get("verdict")
            outcome = str(event.get("final_outcome", ""))
            candidate = bool(check) or is_candidate(event.get("harness_outcome", "")) or is_success(event.get("harness_outcome", ""))
            # Legacy logs can wrap a rejected verdict in inconclusive:... .
            reject = verdict == "false_positive" or outcome.split(":")[-1] == "false_positive"
            candidates += int(candidate or reject)
            rejected += int(reject)
            accepted += int(verdict in {"verified", "crash_verified"})
            inconclusive += int(verdict == "inconclusive")
    return {"had_candidate": candidates > 0, "gate_candidates": candidates,
            "gate_rejects": rejected, "gate_accepts": accepted,
            "gate_inconclusive": inconclusive, "had_false_positive": rejected > 0,
            "reported_false_positive": None}


def assessment_metrics(rows: list[dict]) -> dict:
    attempts = [a for row in rows for a in row.get("attempts", [])]
    assessed = [a for a in attempts if a.get("success") and type(a.get("independent_correct")) is bool]
    wrong = sum(a["independent_correct"] is False for a in assessed)
    negatives = [r for r in rows if r.get("ground_truth") == "negative"
                 or (r.get("oracle") or {}).get("kind") == "negative"]
    accepted_negative = sum(bool(r.get("solved")) for r in negatives)
    return {
        "metric_schema": 2,
        "gate_rejected_candidates": sum(a.get("gate_rejects", 0) for a in attempts),
        "runs_with_candidate": sum(bool(a.get("had_candidate")) for a in attempts),
        "runs_with_gate_rejections": sum(bool(a.get("gate_rejects", 0)) for a in attempts),
        "independently_assessed_findings": len(assessed),
        "independent_false_findings": wrong if assessed else None,
        "false_discovery_rate": wrong / len(assessed) if assessed else None,
        "negative_controls": len(negatives),
        "accepted_negative_controls": accepted_negative if negatives else None,
        "false_positive_rate": accepted_negative / len(negatives) if negatives else None,
        # Compatibility names retain unknown, rather than fabricate a zero.
        "reported_false_positives": wrong if assessed else None,
        "runs_false_positive": wrong if assessed else None,
    }


def display(value):
    return "N/A (not independently assessed)" if value is None else str(value)
