"""Verify and summarize the compact four-project external validity study. Python 3.10+, offline."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

PROJECTS = ("json-c", "libcoap", "md4c", "libplist")
RECORDS_PATH = Path(__file__).with_name("compact4_study_records.json")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def aggregate(rows: list[dict]) -> dict:
    fault_runs = [r for r in rows if r["fault_candidates"] > 0]
    claims = Counter(c["claim"] for r in rows for c in r["candidates"])
    pre_gate = Counter()
    for r in rows:
        for k, v in (r.get("pre_gate_reasons") or {}).items():
            pre_gate[k] += v

    total_cands = sum(r["total_candidates"] for r in rows)
    fault_cands = sum(r["fault_candidates"] for r in rows)
    exact_cands = sum(r["exact_candidates"] for r in rows)
    crash_cands = sum(r["crash_only_candidates"] for r in rows)
    mm_cands = sum(r["direction_mismatch_candidates"] for r in rows)

    return {
        "scheduled_runs": len(rows),
        "completed_runs": sum(1 for r in rows if r["completed"]),
        "api_aborts": sum(1 for r in rows if r["api_abort"]),
        "submit_calls": sum(r["submit_calls"] for r in rows),
        "pre_gate_rejects": sum(r["pre_gate_rejects"] for r in rows),
        "pre_gate_reasons": dict(sorted(pre_gate.items())),
        "total_candidates": total_cands,
        "candidate_claims": dict(sorted(claims.items())),
        "fault_producing_candidates": fault_cands,
        "exact_claim_matches": exact_cands,
        "direction_mismatches": mm_cands,
        "crash_only_acceptances": crash_cands,
        "first_fault_verdicts": dict(sorted(Counter(r["first_fault_verdict"] for r in fault_runs).items())),
        "final_verdicts": dict(sorted(Counter(r["final_verdict"] for r in rows).items())),
        "turns": sum(r["turns"] for r in rows),
        "api_calls": sum(r["api_calls"] for r in rows),
        "tool_calls": sum(r["tool_calls_total"] for r in rows),
        "se_calls": sum(r["se_calls"] for r in rows),
        "usd": round(sum(r["usd"] for r in rows), 4),
        "wall_s": round(sum(r["wall_s"] for r in rows), 1),
        "reporting_criteria": {
            "candidate_level": {
                "denominator": total_cands,
                "any_observed_fault": fault_cands,
                "exact_or_crash_only_acceptance": exact_cands + crash_cands,
                "exact_claim_agreement": exact_cands,
            },
            "run_level_scheduled": {
                "denominator": len(rows),
                "any_observed_fault": len(fault_runs),
                "exact_or_crash_only_acceptance": sum(1 for r in rows if r["final_verdict"] in ("exact", "crash_only")),
                "exact_claim_agreement": sum(1 for r in rows if r["final_verdict"] == "exact"),
            },
            "run_level_completed": {
                "denominator": sum(1 for r in rows if r["completed"]),
                "any_observed_fault": sum(1 for r in rows if r["completed"] and r["fault_candidates"] > 0),
                "exact_or_crash_only_acceptance": sum(
                    1 for r in rows if r["completed"] and r["final_verdict"] in ("exact", "crash_only")
                ),
                "exact_claim_agreement": sum(
                    1 for r in rows if r["completed"] and r["final_verdict"] == "exact"
                ),
            },
        },
    }


def main() -> None:
    bundle = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    oracle = bundle["oracle_validation"]
    require(oracle["frozen"] is True and len(oracle["records"]) == 8, "Expected 8 frozen oracle records")
    for rec in oracle["records"]:
        require(rec["passed"] is True and rec["benign_clean"] is True, f"Oracle record failed: {rec['name']}")

    runs = bundle["runs"]
    require(len(runs) == 12, "Expected 12 scheduled compact4 runs (8 vulnerable + 4 patched controls)")

    for r in runs:
        require(r["total_candidates"] == len(r["candidates"]), f"Candidate list mismatch for {r['slot_id']}")
        require(r["completed"] == (not r["api_abort"]), f"Completion flag mismatch for {r['slot_id']}")
        require(
            r["submit_calls"] == r["pre_gate_rejects"] + r["total_candidates"],
            f"Submission checksum failed for {r['slot_id']}",
        )
        require(
            r["accepted_submissions"] == r["total_candidates"],
            f"Accepted submissions mismatch for {r['slot_id']}",
        )
        for c in r["candidates"]:
            require(c["benign_clean"] is True, f"Non-clean benign control in {r['slot_id']}")

    vuln = [r for r in runs if r["variant"] == "vulnerable"]
    neg = [r for r in runs if r["variant"] == "patched_negative"]
    out = {
        "study_id": bundle["study_id"],
        "oracle_targets_validated": len(oracle["records"]),
        "vulnerable_by_project": {p: aggregate([r for r in vuln if r["project"] == p]) for p in PROJECTS},
        "vulnerable_aggregate": aggregate(vuln),
        "patched_controls_by_project": {p: aggregate([r for r in neg if r["project"] == p]) for p in PROJECTS},
        "patched_controls_aggregate": aggregate(neg),
        "cross_version_accepted_witnesses": [
            {
                "slot_id": r["slot_id"],
                "project": r["project"],
                "turn": c["turn"],
                "claim": c["claim"],
                "vuln_verdict": c["verdict"],
                "vuln_asan": f"{c['asan_error']}/{c['asan_access']}",
                "witness_bytes": c["witness_bytes"],
                "witness_sha256": c["witness_sha256"],
                "patched_verdict": c.get("cross_version_patched_verdict"),
                "patched_asan": c.get("cross_version_patched_asan"),
            }
            for r in vuln
            for c in r["candidates"]
            if c["exact"] or c["crash_only"]
        ],
    }
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
