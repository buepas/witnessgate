"""Hint-free (sealed_pure) comparison panel over the Juliet100 supported set.

Runs a selection of supported matrix entries with the sealed_pure analysis
mode: the public contract withholds the verifier's claim vocabulary
(`supported_claim_types` is absent, the property is `any_verifiable_failure`),
the claim is free-form and mapped back evaluator-side by a normalizer whose
rejection messages never enumerate the valid set. Everything else — staging,
gate replay, ASan/UBSan oracles, end-state classification — is identical to
`bench.run_juliet100_supported`, so rows are directly comparable to the
hinted (sealed) baseline of the same targets.

The frozen matrix is read evaluator-side only. Triggers, expected verdicts and
matrix paths never reach the agent.

Rows are persisted atomically after EVERY target, so a killed run never loses
completed evidence. Continuations always use a fresh run-id and carry completed
rows forward via --resume-from; rows whose end-state class is technical_error
are NOT completed (no model attempt ever happened) and are re-run.

Default is a dry-run. Provider calls and docker builds start only with
--execute.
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
from bench.run_juliet100_supported import supported_entries, run_verdict, completed_targets
from bench.testbench import run_testbench

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results"
ANALYSIS_MODE = "sealed_pure"
SUITE = "juliet100_pure"


def _code_provenance() -> dict:
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    diff = subprocess.check_output(["git", "diff"], cwd=REPO)
    return {
        "head": head,
        "uncommitted_diff_sha256": hashlib.sha256(diff).hexdigest(),
        "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "matrix_sha256": juliet100_oracle._sha256(juliet100_oracle.MATRIX),
        "analysis_mode": ANALYSIS_MODE,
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
    source = root / "pure_results.json"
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
    parser = argparse.ArgumentParser(prog="bench.run_juliet100_pure")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--provider", default="fhnw_cap")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--r-max", type=int, default=15)
    parser.add_argument("--resume-from", type=Path, default=None,
                        help="existing run whose completed rows are carried into a fresh continuation")
    parser.add_argument("--only", action="append", default=None, metavar="SUBSTR",
                        help="run only targets containing this substring (repeatable)")
    parser.add_argument("--run-id", default=None,
                        help="new output ID; existing non-empty IDs are rejected")
    args = parser.parse_args(argv)

    matrix = juliet100_oracle.build_inventory()
    entries = supported_entries(matrix)
    if args.only:
        entries = [entry for entry in entries
                   if any(o in entry["target"] for o in args.only)]
        if not entries:
            raise ValueError(f"--only matched no supported target: {args.only}")
    previous = _load_previous(args.resume_from, entries)
    completed = completed_targets(previous)
    remaining = [entry for entry in entries if entry["target"] not in completed]
    selected = remaining
    run_id = args.run_id or dt.datetime.now().strftime(
        "%Y%m%d_%H%M%S_juliet100_pure_continuation" if args.resume_from else
        "%Y%m%d_%H%M%S_juliet100_pure")
    print(f"RUN_ID={run_id}", flush=True)
    print(f"MATRIX_SHA256={juliet100_oracle._sha256(juliet100_oracle.MATRIX)}", flush=True)
    print(f"SELECTED={len(selected)} MODE={ANALYSIS_MODE} PROVIDER={args.provider} "
          f"WORKERS={args.workers} R_MAX={args.r_max}", flush=True)
    if not args.execute:
        print("DRY_RUN_ONLY", flush=True)
        return 0

    out = RESULTS / run_id
    if out.exists() and any(out.iterdir()):
        raise FileExistsError("run-id must name a fresh output directory")
    panel_root = out / "panel"
    panel_root.mkdir(parents=True)
    results_path = out / "pure_results.json"
    provenance = _code_provenance()
    new_rows: list[dict] = []

    def persist(running: bool) -> None:
        by_target = {row["target"]: row for row in previous}
        by_target.update({row["target"]: row for row in new_rows})
        rows = [by_target[entry["target"]] for entry in entries
                if entry["target"] in by_target]
        _write_results(results_path, {
            "run_id": run_id,
            "suite": SUITE,
            "analysis_mode": ANALYSIS_MODE,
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
            print(f"PROGRESS={done}/{total} "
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
            analysis_mode=ANALYSIS_MODE,
            suite_name=SUITE,
            r_max=args.r_max,
            agent_mode="interactive",
        )
    persist(running=False)

    classes = {row["target"]: classify_row(row) for row in previous + new_rows}
    verdict = run_verdict(classes)
    summary = {
        "run_id": run_id,
        "analysis_mode": ANALYSIS_MODE,
        "verdict": verdict,
        "classes": classes,
        "solved": sum(1 for cls in classes.values() if cls == "solved"),
        "n_targets": len(classes),
        "total_usd": round(sum(a.get("usd") or 0 for row in new_rows
                               for a in row.get("attempts", [])), 4),
        "code": provenance,
    }
    (out / "pure_summary.json").write_text(json.dumps(summary, indent=2,
                                                      sort_keys=True) + "\n")
    print("PURE=" + json.dumps(summary, sort_keys=True), flush=True)
    return 0 if verdict == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
