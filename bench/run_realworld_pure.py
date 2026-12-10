"""Hint-free (sealed_pure) runner for the real-world CVE suite.

Same protocol as bench.run_juliet100_pure — sealed_pure analysis mode,
free-form claims, vocabulary-free rejections, identical gate replay — but over
the evaluator-only real-world oracle matrix (bench.realworld_oracle). Rows are
persisted atomically after EVERY target; continuations use a fresh run-id and
carry completed rows forward via --resume-from (technical_error rows are
re-run).

Default is a dry-run. Provider calls and docker builds start only with
--execute.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from bench import realworld_oracle
from bench.run_juliet100_smoke import classify_row
from bench.run_juliet100_supported import run_verdict, completed_targets
from bench.testbench import run_testbench

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results"
ANALYSIS_MODE = "sealed_pure"
SUITE = "realworld_pure"


def _code_provenance() -> dict:
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    diff = subprocess.check_output(["git", "diff"], cwd=REPO)
    return {
        "head": head,
        "uncommitted_diff_sha256": hashlib.sha256(diff).hexdigest(),
        "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "matrix_sha256": realworld_oracle._sha256(realworld_oracle.MATRIX),
        "analysis_mode": ANALYSIS_MODE,
    }


def _write_results(path: Path, payload: dict) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def suite_entries(matrix: dict) -> list[dict]:
    """Every supported matrix entry; the matrix must be frozen (validated)."""
    if not matrix.get("frozen"):
        raise ValueError("the realworld oracle matrix must be frozen first "
                         "(bench.realworld_oracle validate)")
    return [entry for entry in matrix["targets"] if entry["supported"] is True]


def _load_previous(resume_from: Path | None, entries: list[dict]) -> list[dict]:
    if resume_from is None:
        return []
    root = resume_from.resolve()
    source = root / "pure_results.json"
    if not source.exists():
        raise FileNotFoundError(f"no resumable results in {root}")
    data = json.loads(source.read_text())
    recorded = data.get("matrix_sha256")
    current = realworld_oracle._sha256(realworld_oracle.MATRIX)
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


def stage_panel(entries: list[dict], panel_root: Path) -> tuple[list[str], dict[str, str]]:
    """Stage under NEUTRAL names: the staged path reaches the agent's context
    as the binary location, so a CVE-bearing directory name would hand the
    model the exact public writeup before any analysis (observed: the model
    quoted CVE-2021-42716 from the path). The mapping back to real target
    names stays evaluator-side in the returned dict."""
    staged = []
    neutral_to_target: dict[str, str] = {}
    for entry in entries:
        spec = realworld_oracle.build_target(entry)
        neutral = "subject_" + hashlib.sha256(entry["target"].encode()).hexdigest()[:12]
        dest = panel_root / neutral
        if dest.exists():
            raise FileExistsError(f"staged panel target already exists: {dest}")
        dest.mkdir(parents=True)
        shutil.copytree(spec.target_dir / "bin", dest / "bin")
        shutil.copy2(spec.target_dir / "spec.json", dest / "spec.json")
        staged.append(str(dest))
        neutral_to_target[neutral] = entry["target"]
    return staged, neutral_to_target


def _main_isolated(args, entries: list[dict], selected: list[dict],
                   run_id: str, out: Path) -> int:
    """Run every selected target in its own subprocess, then merge the rows.

    A fresh process per target means the SE session's RSS memory budget really
    applies per target — sequential targets in one process would otherwise
    start on the previous target's RSS plateau. Each part is a regular run
    directory (<run_id>_partNN) with its own provenance; the parent run only
    aggregates, so no evidence is rewritten.
    """
    import os
    import sys
    out.mkdir(parents=True)
    live_status = out / "live_status.json"
    rows: list[dict] = []
    for i, entry in enumerate(selected, 1):
        part_id = f"{run_id}_part{i:02d}"
        env = dict(os.environ)
        env["ANGRLLM_LIVE_STATUS"] = str(live_status)
        cmd = [sys.executable, "-m", "bench.run_realworld_pure", "--execute",
               "--run-id", part_id, "--workers", "1",
               "--provider", args.provider, "--r-max", str(args.r_max),
               "--only", entry["target"]]
        print(f"ISOLATE {i}/{len(selected)} TARGET={entry['target']} PART={part_id}",
              flush=True)
        subprocess.run(cmd, cwd=REPO, env=env, check=False)
        part_results = RESULTS / part_id / "pure_results.json"
        if not part_results.exists():
            rows.append({"target": entry["target"], "solved": False,
                         "error": f"part run {part_id} produced no results "
                                  "(process died)"})
            continue
        part = json.loads(part_results.read_text())
        part_rows = [r for r in part.get("rows", []) if r["target"] == entry["target"]]
        if not part_rows:
            rows.append({"target": entry["target"], "solved": False,
                         "error": f"part run {part_id} contains no row"})
            continue
        rows.extend(part_rows)
        done_row = rows[-1]
        print(f"PROGRESS={i}/{len(selected)} TARGET={entry['target']} "
              f"SOLVED={done_row.get('solved')}", flush=True)

    results_path = out / "pure_results.json"
    matrix_sha = realworld_oracle._sha256(realworld_oracle.MATRIX)
    _write_results(results_path, {
        "run_id": run_id,
        "suite": SUITE,
        "analysis_mode": ANALYSIS_MODE,
        "targets": [entry["target"] for entry in entries],
        "resumed_from": str(args.resume_from) if args.resume_from else None,
        "matrix_sha256": matrix_sha,
        "code": _code_provenance(),
        "isolated": True,
        "progress": {"done": len(rows), "total": len(entries),
                     "running": False,
                     "complete": len(rows) == len(entries)},
        "rows": rows,
    })
    classes = {row["target"]: classify_row(row) for row in rows}
    verdict = run_verdict(classes)
    summary = {
        "run_id": run_id,
        "analysis_mode": ANALYSIS_MODE,
        "verdict": verdict,
        "classes": classes,
        "solved": sum(1 for cls in classes.values() if cls == "solved"),
        "n_targets": len(classes),
        "total_usd": round(sum(a.get("usd") or 0 for row in rows
                               for a in row.get("attempts", [])), 4),
        "code": _code_provenance(),
        "isolated": True,
    }
    (out / "pure_summary.json").write_text(json.dumps(summary, indent=2,
                                                      sort_keys=True) + "\n")
    print("PURE=" + json.dumps(summary, sort_keys=True), flush=True)
    return 0 if verdict == "passed" else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="bench.run_realworld_pure")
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
    parser.add_argument("--isolate", action="store_true",
                        help="run each target in its own subprocess (fresh RSS per "
                             "target, so the session memory budget is honest per "
                             "target instead of sharing one process plateau)")
    args = parser.parse_args(argv)

    matrix = realworld_oracle.build_inventory()
    entries = suite_entries(matrix)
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
        "%Y%m%d_%H%M%S_realworld_pure_continuation" if args.resume_from else
        "%Y%m%d_%H%M%S_realworld_pure")
    print(f"RUN_ID={run_id}", flush=True)
    print(f"MATRIX_SHA256={realworld_oracle._sha256(realworld_oracle.MATRIX)}", flush=True)
    print(f"SELECTED={len(selected)} MODE={ANALYSIS_MODE} PROVIDER={args.provider} "
          f"WORKERS={args.workers} R_MAX={args.r_max}", flush=True)
    if not args.execute:
        print("DRY_RUN_ONLY", flush=True)
        return 0

    out = RESULTS / run_id
    if out.exists() and any(out.iterdir()):
        raise FileExistsError("run-id must name a fresh output directory")

    if args.isolate:
        return _main_isolated(args, entries, selected, run_id, out)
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
            "matrix_sha256": realworld_oracle._sha256(realworld_oracle.MATRIX),
            "code": provenance,
            "progress": {"done": len(rows), "total": len(entries),
                         "running": running,
                         "complete": len(rows) == len(entries)},
            "rows": rows,
        })

    persist(running=bool(selected))
    staged, neutral_to_target = stage_panel(selected, panel_root)
    (out / "staging_map.json").write_text(json.dumps(
        {"neutral_to_target": neutral_to_target}, indent=2, sort_keys=True) + "\n")

    def progress(done, total, row):
        if row is not None:
            row["target"] = neutral_to_target.get(row["target"], row["target"])
            new_rows.append(row)
            persist(running=True)
            print(f"PROGRESS={done}/{total} "
                  f"TARGET={row['target']} SOLVED={row['solved']}", flush=True)

    if staged:
        if args.workers == 1:
            os.environ.setdefault("ANGRLLM_LIVE_STATUS",
                                  str(out / "live_status.json"))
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
