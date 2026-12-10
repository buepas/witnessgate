"""Run or continue the exact stratified 100-target sealed-interactive cohort.

Default is a dry-run. Provider calls start only with --execute. Continuations
always use a fresh run-id and atomically merge completed rows after every target;
in-flight artifacts from a killed run are never appended to by a later attempt.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import subprocess
from pathlib import Path

from bench.testbench import run_testbench, _aggregate

REPO = Path(__file__).resolve().parent.parent
JULIET = REPO / "targets" / "juliet"
RESULTS = REPO / "bench" / "results"
COHORT = (
    ("CWE121", 5, 10),
    ("CWE122", 5, 10),
    ("CWE123", 5, 4),
    ("CWE124", 5, 10),
    ("CWE126", 5, 10),
    ("CWE127", 5, 10),
    ("CWE134", 15, 10),
    ("CWE190", 20, 13),
    ("CWE191", 20, 10),
    ("CWE369", 10, 15),
    ("CWE617", 5, 9),
)


def selected_targets() -> list[Path]:
    targets = []
    for prefix, count, step in COHORT:
        group = sorted(path for path in JULIET.iterdir()
                       if path.is_dir() and path.name.startswith(prefix + "_"))
        chosen = group[::step][:count]
        if len(chosen) != count:
            raise ValueError(f"{prefix}: selected {len(chosen)} of {count} targets")
        targets.extend(chosen)
    if len(targets) != 100:
        raise ValueError(f"cohort must contain exactly 100 targets, got {len(targets)}")
    for target in targets:
        if not (target / "spec.json").is_file() or not (target / "bin" / "prog").is_file():
            raise FileNotFoundError(f"incomplete Juliet target: {target}")
    return targets


def selection_sha256(targets: list[Path]) -> str:
    names = [target.relative_to(REPO).as_posix() for target in targets]
    return hashlib.sha256("\n".join(names).encode()).hexdigest()


def _code_provenance() -> dict:
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    diff = subprocess.check_output(["git", "diff"], cwd=REPO)
    return {
        "head": head,
        "uncommitted_diff_sha256": hashlib.sha256(diff).hexdigest(),
        "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    }


def _write_selection(path: Path, targets: list[Path], run_id: str,
                     resume_from: Path | None) -> None:
    value = {
        "run_id": run_id,
        "suite": "juliet100",
        "cohort": [
            {"prefix": prefix, "count": count, "step": step}
            for prefix, count, step in COHORT
        ],
        "selection_sha256": selection_sha256(targets),
        "targets": [target.relative_to(REPO).as_posix() for target in targets],
        "code": _code_provenance(),
        "resumed_from": str(resume_from) if resume_from else None,
    }
    if path.exists():
        raise FileExistsError("refusing to reuse a run-id; every continuation needs a fresh one")
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def _load_previous(resume_from: Path | None, targets: list[Path]) -> list[dict]:
    if resume_from is None:
        return []
    root = resume_from.resolve()
    selection = root / "selection.json"
    if selection.exists():
        recorded = json.loads(selection.read_text()).get("selection_sha256")
        if recorded != selection_sha256(targets):
            raise ValueError("resume source belongs to a different target selection")
    combined = root / "combined_results.json"
    plain = root / "results.json"
    source = combined if combined.exists() else plain
    if not source.exists():
        raise FileNotFoundError(f"no resumable results in {root}")
    data = json.loads(source.read_text())
    rows = data.get("rows", [])
    by_target = {}
    for row in rows:
        name = row.get("target")
        if not isinstance(name, str) or not name:
            raise ValueError("resume source contains a row without a target")
        if name in by_target:
            raise ValueError(f"duplicate target in resume source: {name}")
        by_target[name] = row
    return [by_target[target.name] for target in targets if target.name in by_target]


def _write_combined(path: Path, previous: list[dict], current: list[dict],
                    generated_for: dict, *, running: bool) -> dict:
    by_target = {row["target"]: row for row in previous}
    by_target.update({row["target"]: row for row in current})
    rows = sorted(by_target.values(), key=lambda row: row["target"])
    report = _aggregate(rows, generated_for, total_targets=100)
    report["progress"] = {
        "done": len(rows), "total": 100,
        "running": running, "complete": len(rows) == 100,
    }
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n")
    temporary.replace(path)
    return report


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(prog="bench.run_juliet100_interactive")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--provider", default="fhnw_cap")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--r-max", type=int, default=15)
    parser.add_argument("--context-profile", choices=["legacy", "structured-shadow"],
                        default="legacy")
    parser.add_argument("--repeat-guard", action="store_true")
    parser.add_argument("--resume-from", type=Path, default=None,
                        help="existing run whose completed rows are carried into a fresh continuation")
    parser.add_argument("--chunk-size", type=int, default=0,
                        help="run at most N not-yet-completed targets (0 = all remaining)")
    parser.add_argument("--run-id", default=None,
                        help="new output ID; existing non-empty IDs are rejected")
    args = parser.parse_args(argv)
    if args.chunk_size < 0:
        raise ValueError("chunk-size must be nonnegative")

    targets = selected_targets()
    previous = _load_previous(args.resume_from, targets)
    completed = {row["target"] for row in previous}
    remaining = [target for target in targets if target.name not in completed]
    selected = remaining[:args.chunk_size] if args.chunk_size else remaining
    run_id = args.run_id or dt.datetime.now().strftime(
        "%Y%m%d_%H%M%S_juliet100_interactive_continuation" if args.resume_from else
        "%Y%m%d_%H%M%S_juliet100_interactive_postfix")
    print(f"RUN_ID={run_id}", flush=True)
    print(f"TARGETS={len(targets)} SELECTION_SHA256={selection_sha256(targets)}", flush=True)
    print(f"PRIOR_COMPLETED={len(previous)} CURRENT_TARGETS={len(selected)} "
          f"REMAINING_AFTER={len(remaining) - len(selected)}", flush=True)
    print(f"PROVIDER={args.provider} MODE=interactive SEALED "
          f"WORKERS={args.workers} R_MAX={args.r_max} "
          f"CONTEXT={args.context_profile} REPEAT_GUARD={args.repeat_guard}", flush=True)
    if not args.execute:
        print("DRY_RUN_ONLY", flush=True)
        return

    out = RESULTS / run_id
    if out.exists() and any(out.iterdir()):
        raise FileExistsError("run-id must name a fresh output directory")
    out.mkdir(parents=True, exist_ok=True)
    _write_selection(out / "selection.json", targets, run_id, args.resume_from)

    generated_for = {
        "proposer": args.provider, "k": 1, "workers": args.workers,
        "analysis_mode": "sealed", "suite": "juliet100",
        "r_max": args.r_max, "agent_mode": "interactive",
        "context_profile": args.context_profile,
        "repeat_guard": args.repeat_guard,
    }
    combined_path = out / "combined_results.json"
    _write_combined(combined_path, previous, [], generated_for, running=bool(selected))
    new_rows = []

    def progress(done, total, row):
        if row is None:
            return
        new_rows.append(row)
        _write_combined(combined_path, previous, new_rows, generated_for, running=True)
        print(f"PROGRESS={done}/{total} COMBINED={len(previous) + len(new_rows)}/100 "
              f"TARGET={row['target']} SOLVED={row['solved']}", flush=True)

    if selected:
        report = run_testbench(
            [str(target.resolve()) for target in selected],
            provider_name=args.provider,
            k=1,
            workers=args.workers,
            run_id=run_id,
            progress=progress,
            resume=False,
            analysis_mode="sealed",
            suite_name="juliet100",
            r_max=args.r_max,
            agent_mode="interactive",
            context_profile=args.context_profile,
            repeat_guard=args.repeat_guard,
        )
        new_rows = list(report["rows"])
    combined = _write_combined(combined_path, previous, new_rows, generated_for,
                               running=False)
    print("FINAL=" + json.dumps({
        "run_id": run_id,
        "solved": combined["solved"],
        "n_targets": combined["n_targets"],
        "completed_targets": combined["completed_targets"],
        "complete": combined["progress"]["complete"],
        "total_runtime_s": combined["total_runtime_s"],
        "total_usd": combined["total_usd"],
        "total_turns": combined["total_turns"],
        "combined_results": str(combined_path),
    }, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
