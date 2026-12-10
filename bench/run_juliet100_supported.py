"""Full supported-set run over the frozen Juliet100 oracle matrix.

After the stratified smoke panel passes (notes/GOAL_juliet100_supported_100.md),
this runs ALL supported matrix entries sealed-interactive against FRESH
evaluator build variants (`bench.juliet100_oracle.build_variant`) — the same
staging and the same end-state classification as the gating panel, never the
stale original target specs.

The frozen matrix is read evaluator-side only. Triggers, expected verdicts and
matrix paths never reach the agent: staged specs carry the claim only as the
private `property`, which sealed mode withholds (`any_supported`).

Rows are persisted atomically after EVERY target, so a killed run never loses
completed evidence. Continuations always use a fresh run-id and carry completed
rows forward via --resume-from; rows whose end-state class is technical_error
are NOT completed (no model attempt ever happened) and are re-run. In-flight
artifacts from a killed run are never appended to by a later attempt.

Default is a dry-run. Provider calls and docker builds start only with
--execute. Exit status is 0 only when every supported target is solved.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import subprocess
from pathlib import Path

from bench import juliet100_oracle
from bench.run_juliet100_smoke import classify_row, stage_panel
from bench.testbench import run_testbench

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results"
EXPECTED_SUPPORTED = 85


def supported_entries(matrix: dict) -> list[dict]:
    """Every supported matrix entry, in matrix order; the goal's full set."""
    if not matrix.get("frozen"):
        raise ValueError("the oracle matrix must be frozen before the full run")
    if matrix.get("unvalidated_count"):
        raise ValueError("the oracle matrix still has unvalidated targets")
    entries = [entry for entry in matrix["targets"] if entry["supported"] is True]
    if len(entries) != EXPECTED_SUPPORTED:
        raise ValueError(f"expected {EXPECTED_SUPPORTED} supported targets, "
                         f"got {len(entries)} — the frozen matrix changed?")
    if len({entry["target"] for entry in entries}) != len(entries):
        raise ValueError("duplicate targets in the matrix")
    return entries


def run_verdict(classes: dict[str, str]) -> str:
    """Verdict over the full supported set; only all-solved passes."""
    if any(cls == "model_failure" for cls in classes.values()):
        return "failed"
    if any(cls == "technical_error" for cls in classes.values()):
        return "blocked:technical"
    if any(cls == "excluded" for cls in classes.values()):
        return "incomplete:excluded"
    return "passed"


def completed_targets(rows: list[dict]) -> set[str]:
    """Targets with a real end state; technical_error rows never reached the
    model (provider/infra failure), so a continuation re-runs them."""
    return {row["target"] for row in rows if classify_row(row) != "technical_error"}


def _code_provenance() -> dict:
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    diff = subprocess.check_output(["git", "diff"], cwd=REPO)
    return {
        "head": head,
        "uncommitted_diff_sha256": hashlib.sha256(diff).hexdigest(),
        "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "matrix_sha256": juliet100_oracle._sha256(juliet100_oracle.MATRIX),
    }


def _write_results(path: Path, payload: dict) -> None:
    """Atomic rewrite: a reader never sees a half-written results file."""
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def _load_previous(resume_from: Path | None, entries: list[dict]) -> list[dict]:
    """Completed rows carried into a fresh continuation run-id."""
    if resume_from is None:
        return []
    root = resume_from.resolve()
    source = root / "supported_results.json"
    if not source.exists():
        raise FileNotFoundError(f"no resumable results in {root}")
    data = json.loads(source.read_text())
    recorded = data.get("matrix_sha256")
    current = juliet100_oracle._sha256(juliet100_oracle.MATRIX)
    if recorded != current:
        raise ValueError("resume source belongs to a different matrix revision")
    names = {entry["target"] for entry in entries}
    if set(data.get("targets", [])) != names:
        raise ValueError("resume source belongs to a different target selection")
    rows = data.get("rows", [])
    seen = set()
    for row in rows:
        name = row.get("target")
        if name not in names:
            raise ValueError(f"resume source contains an unknown target: {name}")
        if name in seen:
            raise ValueError(f"duplicate target in resume source: {name}")
        seen.add(name)
    return rows


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="bench.run_juliet100_supported")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--provider", default="fhnw_cap")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--r-max", type=int, default=15)
    parser.add_argument("--resume-from", type=Path, default=None,
                        help="existing run whose completed rows are carried into a fresh continuation")
    parser.add_argument("--chunk-size", type=int, default=0,
                        help="run at most N not-yet-completed targets (0 = all remaining)")
    parser.add_argument("--only", action="append", default=None, metavar="SUBSTR",
                        help="run only targets containing this substring (repeatable); "
                        "for targeted re-runs after a search-space change")
    parser.add_argument("--run-id", default=None,
                        help="new output ID; existing non-empty IDs are rejected")
    args = parser.parse_args(argv)
    if args.chunk_size < 0:
        raise ValueError("chunk-size must be nonnegative")

    matrix = juliet100_oracle.build_inventory()
    entries = supported_entries(matrix)
    if args.only:
        entries = [entry for entry in entries
                   if any(o in entry["target"] for o in args.only)]
        if not entries:
            raise ValueError(f"--only matched no supported target: {args.only}")
    previous = _load_previous(args.resume_from, entries)
    # technical_error rows never reached the model (provider/infra failure), so
    # they are not "completed": a continuation re-runs them. Solved, excluded
    # and model_failure rows are real end states and are carried as-is.
    completed = completed_targets(previous)
    remaining = [entry for entry in entries if entry["target"] not in completed]
    selected = remaining[:args.chunk_size] if args.chunk_size else remaining
    run_id = args.run_id or dt.datetime.now().strftime(
        "%Y%m%d_%H%M%S_juliet100_supported_continuation" if args.resume_from else
        "%Y%m%d_%H%M%S_juliet100_supported")
    print(f"RUN_ID={run_id}", flush=True)
    print(f"MATRIX_SHA256={juliet100_oracle._sha256(juliet100_oracle.MATRIX)}", flush=True)
    print(f"SUPPORTED={len(entries)} PRIOR_COMPLETED={len(previous)} "
          f"CURRENT_TARGETS={len(selected)} "
          f"REMAINING_AFTER={len(remaining) - len(selected)}", flush=True)
    print(f"PROVIDER={args.provider} MODE=interactive SEALED WORKERS={args.workers} "
          f"R_MAX={args.r_max}", flush=True)
    if not args.execute:
        print("DRY_RUN_ONLY", flush=True)
        return 0

    out = RESULTS / run_id
    if out.exists() and any(out.iterdir()):
        raise FileExistsError("run-id must name a fresh output directory")
    panel_root = out / "panel"
    panel_root.mkdir(parents=True)
    results_path = out / "supported_results.json"
    provenance = _code_provenance()
    new_rows: list[dict] = []

    def persist(running: bool) -> None:
        # Merge by target (new rows replace re-run technical_error rows), in
        # stable matrix order.
        by_target = {row["target"]: row for row in previous}
        by_target.update({row["target"]: row for row in new_rows})
        rows = [by_target[entry["target"]] for entry in entries
                if entry["target"] in by_target]
        _write_results(results_path, {
            "run_id": run_id,
            "suite": "juliet100_supported",
            "targets": [entry["target"] for entry in entries],
            "resumed_from": str(args.resume_from) if args.resume_from else None,
            "matrix_sha256": juliet100_oracle._sha256(juliet100_oracle.MATRIX),
            "code": provenance,
            "progress": {"done": len(rows), "total": len(entries),
                         "running": running,
                         "complete": len(rows) == len(entries)},
            "rows": rows,
        })

    persist(running=bool(selected))
    staged = stage_panel(selected, panel_root)

    def progress(done, total, row):
        if row is not None:
            new_rows.append(row)
            persist(running=True)
            combined = len({r["target"] for r in previous}
                           | {r["target"] for r in new_rows})
            print(f"PROGRESS={done}/{total} COMBINED={combined}/{len(entries)} "
                  f"TARGET={row['target']} SOLVED={row['solved']}", flush=True)

    if staged:
        run_testbench(
            staged,
            provider_name=args.provider,
            k=1,
            workers=args.workers,
            run_id=run_id,
            progress=progress,
            resume=False,
            analysis_mode="sealed",
            suite_name="juliet100_supported",
            r_max=args.r_max,
            agent_mode="interactive",
        )
    persist(running=False)

    classes = {row["target"]: classify_row(row) for row in previous + new_rows}
    verdict = run_verdict(classes)
    summary = {
        "run_id": run_id,
        "verdict": verdict,
        "classes": classes,
        "solved": sum(1 for cls in classes.values() if cls == "solved"),
        "n_targets": len(classes),
        "total_usd": round(sum(a.get("usd") or 0 for row in new_rows
                               for a in row.get("attempts", [])), 4),
        "code": provenance,
    }
    (out / "supported_summary.json").write_text(json.dumps(summary, indent=2,
                                                           sort_keys=True) + "\n")
    print("SUPPORTED=" + json.dumps(summary, sort_keys=True), flush=True)
    return 0 if verdict == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
