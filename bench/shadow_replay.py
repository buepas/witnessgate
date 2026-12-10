"""Offline structured-shadow replay for previously failed interactive runs.

Reads existing run artifacts only.  No provider, angr, verifier, docker or binary
execution is invoked.  Public and private output are deliberately separate.

    PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m bench.shadow_replay \
      --results bench/results/juliet_niche_interactive/results.json
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
from collections import Counter
from pathlib import Path

from angrllm.session import prepare_export, provider_payload
from angrllm.session.replay import replay_run


def _write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")


def _legacy_ncb_count(run_dir: Path) -> int:
    path = run_dir / "transcript.jsonl"
    if not path.exists():
        return 0
    count = 0
    for line in path.read_text().splitlines():
        try:
            entry = json.loads(line)
        except Exception:
            continue
        verification = entry.get("verification") or {}
        if (verification.get("reproduced") is True and
                verification.get("benign_clean") is False and
                verification.get("verdict") in {"false_positive", "no_clean_baseline",
                                                "baseline_invalid"}):
            count += 1
    return count


def _public_privacy_errors(public: dict, payload: dict, target: dict) -> list[str]:
    forbidden_values = {
        str(target.get("name") or ""),
        str(target.get("binary") or ""),
        str(target.get("goal") or ""),
    }
    forbidden_values.discard("")
    forbidden_keys = ("replay_binary", "oracle_binary", "binary_path", "witness_hex")
    errors = []
    for label, value in (("public_projection", public), ("provider_payload", payload)):
        text = json.dumps(value, sort_keys=True, allow_nan=False)
        for secret in forbidden_values:
            if secret in text:
                errors.append(f"{label}: private target value leaked")
        for key in forbidden_keys:
            if key in text:
                errors.append(f"{label}: forbidden field/key {key!r} leaked")
    return errors


def run_report(results_path: Path, output_dir: Path) -> dict:
    """Replay only rows marked failed; never overwrite an existing report."""
    results_path = results_path.resolve()
    output_dir = output_dir.resolve()
    if not results_path.is_file():
        raise ValueError(f"results manifest does not exist: {results_path}")
    if output_dir.exists():
        raise FileExistsError(f"refusing to overwrite report directory: {output_dir}")
    source = json.loads(results_path.read_text())
    rows = sorted((row for row in source.get("rows", [])
                   if row.get("solved") is False and row.get("run")),
                  key=lambda row: row.get("target", ""))
    if not rows:
        raise ValueError("source contains no failed rows with run artifacts")
    output_dir.mkdir(parents=True)

    report_rows = []
    issue_totals: Counter[str] = Counter()
    technical_outcome_totals: Counter[str] = Counter()
    for index, row in enumerate(rows, 1):
        goal_id = f"goal-shadow-{index:03d}"
        source_run = Path(row["run"])
        if not source_run.is_absolute():
            source_run = Path(__file__).resolve().parent.parent / source_run
        source_run = source_run.resolve()
        replay = replay_run(source_run, goal_id=goal_id)
        projection = prepare_export(replay.journal.state)
        payload = provider_payload(replay.journal.state)
        outcome = replay.journal.state.last_outcome
        legacy_outcome = _legacy_outcome(source_run)
        target = _private_target(source_run)
        errors = _public_privacy_errors(projection, payload, target)
        if errors:
            raise ValueError("; ".join(errors))

        case_dir = output_dir / goal_id
        _write_json(case_dir / "public_projection.json", projection)
        _write_json(case_dir / "provider_payload.json", payload)
        issue_counts = Counter(issue["kind"] for issue in replay.issues)
        issue_totals.update(issue_counts)
        operations = replay.journal.state.operations
        verification_ops = [op for op in operations if op.verification is not None]
        technical_outcomes = Counter(
            op.outcome.code for op in operations
            if op.outcome is not None and op.outcome.category == "technical")
        technical_outcome_totals.update(technical_outcomes)
        receipt = {
            "goal_id": goal_id,
            "source_run": str(source_run),
            "private_target": target,
            "legacy_final_outcome": legacy_outcome,
            "legacy_ncb_verdict_count": _legacy_ncb_count(source_run),
            "issues": list(replay.issues),
            "stats": replay.stats,
        }
        _write_json(case_dir / "private_receipt.json", receipt)
        report_rows.append({
            "goal_id": goal_id,
            "target": row["target"],
            "source_run": str(source_run),
            "legacy_final_outcome": legacy_outcome,
            "legacy_ncb_verdict_count": receipt["legacy_ncb_verdict_count"],
            "public_projection": f"{goal_id}/public_projection.json",
            "provider_payload": f"{goal_id}/provider_payload.json",
            "private_receipt": f"{goal_id}/private_receipt.json",
            "anchor_sha256": projection["anchor_sha256"],
            "turns": replay.journal.state.budgets.turns.used,
            "accepted_submissions": sum(op.tool == "submit_witness" and op.effect == "applied"
                                         for op in operations),
            "typed_verifications": len(verification_ops),
            "schema_derived_deliveries": sum(
                op.verification.delivery_provenance == "stdin_schema_identity"
                for op in verification_ops),
            "baseline_invalid_count": sum(
                op.verification.verdict.code in {"baseline_invalid", "no_clean_baseline"}
                for op in verification_ops),
            "false_positive_count": sum(op.verification.verdict.code == "false_positive"
                                         for op in verification_ops),
            "technical_failure_count": sum(technical_outcomes.values()),
            "technical_outcome_counts": dict(sorted(technical_outcomes.items())),
            "last_outcome": outcome.to_dict() if outcome else None,
            "issue_counts": dict(sorted(issue_counts.items())),
            "budget_capture": {
                name: getattr(replay.journal.state.budgets, name).capture_status
                for name in ("compute", "wall", "turns", "state_cap")
            },
        })

    summary = {
        "mode": "offline-structured-shadow-replay",
        "schema_version": 1,
        "selection": "rows where solved is false, sorted by target",
        "source_results": str(results_path),
        "source_generated_for": source.get("generated_for", {}),
        "selected_targets": len(rows),
        "provider_calls": 0,
        "angr_or_docker_calls": 0,
        "new_solve_rate": None,
        "rows": report_rows,
        "totals": {
            "turns": sum(row["turns"] for row in report_rows),
            "accepted_submissions": sum(row["accepted_submissions"] for row in report_rows),
            "typed_verifications": sum(row["typed_verifications"] for row in report_rows),
            "schema_derived_deliveries": sum(row["schema_derived_deliveries"] for row in report_rows),
            "legacy_ncb_verdicts": sum(row["legacy_ncb_verdict_count"] for row in report_rows),
            "baseline_invalid": sum(row["baseline_invalid_count"] for row in report_rows),
            "false_positive": sum(row["false_positive_count"] for row in report_rows),
            "technical_failures": sum(row["technical_failure_count"] for row in report_rows),
        },
        "technical_outcomes": dict(sorted(technical_outcome_totals.items())),
        "issue_counts": dict(sorted(issue_totals.items())),
        "notes": [
            "This is an evidence projection of old runs, not a new agent evaluation.",
            "Unresolved historical pairings/deliveries remain unresolved rather than inferred.",
            "stdin_schema_identity is transport-schema evidence, not observed target consumption.",
            "A truncated capture has unknown native effect; it is not proof of tool failure.",
            "Private target names and paths exist only in private_receipt and summary files.",
        ],
    }
    _write_json(output_dir / "summary.json", summary)
    _write_markdown(output_dir / "report.md", summary)
    return summary


def _legacy_outcome(run_dir: Path) -> str | None:
    path = run_dir / "outcome.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text()).get("final_outcome")
    except Exception:
        return None


def _private_target(run_dir: Path) -> dict:
    try:
        outcome = json.loads((run_dir / "outcome.json").read_text())
        target = outcome.get("target") or {}
        return {name: target.get(name) for name in ("name", "binary", "goal")}
    except Exception:
        return {}


def _write_markdown(path: Path, summary: dict) -> None:
    totals = summary["totals"]
    lines = [
        "# Offline Structured-Shadow-Replay",
        "",
        "Kein neuer Agentenlauf; keine Provider-, angr- oder Docker-Aufrufe. "
        "Die Auswahl enthält ausschließlich zuvor nicht gelöste Zeilen.",
        "",
        f"- Ausgewählte Ziele: **{summary['selected_targets']}**",
        f"- Frühere Turns: **{totals['turns']}**",
        f"- Typed NCB/Baseline-invalid-Belege: **{totals['baseline_invalid']}** "
        f"(Legacy-Rohrecords mit derselben Signatur: {totals['legacy_ncb_verdicts']})",
        f"- Typed False Positives: **{totals['false_positive']}**",
        f"- Technische Outcome-Records: **{totals['technical_failures']}** "
        + json.dumps(summary.get("technical_outcomes", {}), sort_keys=True),
        "- Neue Solve-Rate: **nicht anwendbar**",
        "",
        "| Ziel | Legacy-Ende | Submit | Verify | NCB | Technik | Public Anchor |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for row in summary["rows"]:
        lines.append(
            f"| {row['target']} | {row['legacy_final_outcome']} | "
            f"{row['accepted_submissions']} | {row['typed_verifications']} | "
            f"{row['baseline_invalid_count']} | {row['technical_failure_count']} | "
            f"[{row['goal_id']}]({row['public_projection']}) |")
    lines += ["", "Issues: " + json.dumps(summary["issue_counts"], sort_keys=True), ""]
    path.write_text("\n".join(lines))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="bench.shadow_replay")
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--run-id", default=None,
                        help="new nonexisting bench/results directory name")
    args = parser.parse_args(argv)
    if args.run_id is not None and (not args.run_id or "/" in args.run_id or "\\" in args.run_id):
        raise ValueError("run-id must be one path-safe directory name")
    run_id = args.run_id or _dt.datetime.now().strftime("%Y%m%d_%H%M%S_shadow_replay")
    output = Path(__file__).resolve().parent / "results" / run_id
    summary = run_report(args.results, output)
    print(json.dumps({"selected_targets": summary["selected_targets"],
                      "totals": summary["totals"],
                      "issue_counts": summary["issue_counts"],
                      "report": str(output)}, sort_keys=True))


if __name__ == "__main__":
    main()
