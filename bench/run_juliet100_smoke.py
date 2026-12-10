"""Stratified smoke panel over the frozen Juliet100 oracle matrix.

Gate before any full supported-set run (notes/GOAL_juliet100_supported_100.md):
one supported target per CWE group, run sealed-interactive against FRESH
evaluator build variants (`bench.juliet100_oracle.build_variant`) — the corrected
claims/oracles — never the stale original target specs.

The frozen matrix is read evaluator-side only. Triggers, expected verdicts and
matrix paths never reach the agent: staged panel specs carry the claim only as
the private `property`, which sealed mode withholds (`any_supported`).

End-state classification per panel target:
  * solved            — the gate accepted an LLM witness;
  * technical_error   — provider/transport/infra failure (error:*), NOT a model
                        failure and never counted as one;
  * excluded          — no_clean_baseline / unsupported:*, a property of the
                        target or channel, NOT a model failure;
  * model_failure     — everything else (false_positive, stuck, inconclusive…).

Default is a dry-run. Provider calls and docker builds start only with
--execute. Every execution uses a fresh run-id and stages self-contained panel
copies under bench/results/<run_id>/panel/<target>/.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from bench import juliet100_oracle
from bench.testbench import run_testbench

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results"

# One supported target per group, in matrix order. CWE369 contributes only its
# supported integer variants; NCB/socket groups (CWE123, CWE617, CWE369-float)
# are oracle-proven non-model territory and stay out of the panel.
PANEL_GROUPS = (
    "CWE121", "CWE122", "CWE124", "CWE126", "CWE127",
    "CWE134", "CWE190", "CWE191", "CWE369",
)


def panel_entries(matrix: dict) -> list[dict]:
    """First supported matrix entry per panel group; deterministic order."""
    if not matrix.get("frozen"):
        raise ValueError("the oracle matrix must be frozen before any smoke panel")
    if matrix.get("unvalidated_count"):
        raise ValueError("the oracle matrix still has unvalidated targets")
    entries = []
    for prefix in PANEL_GROUPS:
        candidates = [
            entry for entry in matrix["targets"]
            if entry["target"].startswith(prefix + "_") and entry["supported"] is True
            and (prefix != "CWE369" or "__int_" in entry["target"])
        ]
        if not candidates:
            raise ValueError(f"no supported panel candidate for {prefix}")
        entries.append(candidates[0])
    if len({entry["target"] for entry in entries}) != len(PANEL_GROUPS):
        raise ValueError("panel entries must be unique")
    return entries


def classify_row(row: dict) -> str:
    """End-state class of one panel row; model_failure is the only bad class."""
    if row.get("solved"):
        return "solved"
    attempts = row.get("attempts") or []
    outcome = str(attempts[-1].get("final_outcome", "") if attempts else row.get("error", ""))
    if row.get("error") or outcome.startswith("error:"):
        return "technical_error"
    if outcome == "no_clean_baseline" or outcome.startswith("unsupported"):
        return "excluded"
    return "model_failure"


def panel_verdict(classes: dict[str, str]) -> str:
    if any(cls == "model_failure" for cls in classes.values()):
        return "failed"
    if any(cls == "technical_error" for cls in classes.values()):
        return "blocked:technical"
    return "passed"


def _code_provenance() -> dict:
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    diff = subprocess.check_output(["git", "diff"], cwd=REPO)
    return {
        "head": head,
        "uncommitted_diff_sha256": hashlib.sha256(diff).hexdigest(),
        "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "matrix_sha256": juliet100_oracle._sha256(juliet100_oracle.MATRIX),
    }


def stage_panel(entries: list[dict], panel_root: Path) -> list[str]:
    """Freshly build each entry's bad variant and stage a self-contained copy.

    The copy (not the shared oracle build dir) receives the run artifacts, so
    every panel run keeps its own complete evidence under bench/results/<id>/.
    """
    staged = []
    for entry in entries:
        spec = juliet100_oracle.build_variant(entry, good=False)
        dest = panel_root / entry["target"]
        if dest.exists():
            raise FileExistsError(f"staged panel target already exists: {dest}")
        dest.mkdir(parents=True)
        shutil.copytree(spec.target_dir / "bin", dest / "bin")
        shutil.copy2(spec.target_dir / "spec.json", dest / "spec.json")
        staged.append(str(dest))
    return staged


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="bench.run_juliet100_smoke")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--provider", default="fhnw_cap")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--r-max", type=int, default=15)
    parser.add_argument("--run-id", default=None,
                        help="new output ID; existing non-empty IDs are rejected")
    args = parser.parse_args(argv)

    matrix = juliet100_oracle.build_inventory()
    entries = panel_entries(matrix)
    run_id = args.run_id or dt.datetime.now().strftime("%Y%m%d_%H%M%S_juliet100_smoke")
    print(f"RUN_ID={run_id}", flush=True)
    print(f"MATRIX_SHA256={juliet100_oracle._sha256(juliet100_oracle.MATRIX)}", flush=True)
    for entry in entries:
        print(f"PANEL={entry['target']}", flush=True)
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
    (out / "panel_selection.json").write_text(json.dumps({
        "run_id": run_id,
        "suite": "juliet100_smoke",
        "groups": list(PANEL_GROUPS),
        "targets": [entry["target"] for entry in entries],
        "code": _code_provenance(),
    }, indent=2, sort_keys=True) + "\n")

    staged = stage_panel(entries, panel_root)

    def progress(done, total, row):
        if row is not None:
            print(f"PROGRESS={done}/{total} TARGET={row['target']} "
                  f"SOLVED={row['solved']}", flush=True)

    report = run_testbench(
        staged,
        provider_name=args.provider,
        k=1,
        workers=args.workers,
        run_id=run_id,
        progress=progress,
        resume=False,
        analysis_mode="sealed",
        suite_name="juliet100_smoke",
        r_max=args.r_max,
        agent_mode="interactive",
    )

    classes = {row["target"]: classify_row(row) for row in report["rows"]}
    verdict = panel_verdict(classes)
    summary = {
        "run_id": run_id,
        "verdict": verdict,
        "classes": classes,
        "solved": report["solved"],
        "n_targets": report["n_targets"],
        "total_runtime_s": report["total_runtime_s"],
        "total_usd": report["total_usd"],
        "total_turns": report["total_turns"],
        "code": _code_provenance(),
    }
    (out / "smoke_summary.json").write_text(json.dumps(summary, indent=2,
                                                       sort_keys=True) + "\n")
    print("SMOKE=" + json.dumps(summary, sort_keys=True), flush=True)
    return 0 if verdict == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
