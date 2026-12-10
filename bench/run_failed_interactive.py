"""Run the exact previously-failed juliet_niche interactive selection.

Default is a local dry-run.  The server is contacted only with --execute.
"""
from __future__ import annotations

import datetime as dt
import json
import sys
from pathlib import Path

from bench.testbench import run_testbench

REPO = Path(__file__).resolve().parent.parent
SOURCE = REPO / "bench" / "results" / "juliet_niche_interactive" / "results.json"


def main() -> None:
    source_rows = json.loads(SOURCE.read_text())["rows"]
    failed = [row for row in source_rows if row["solved"] is False]
    failed.sort(key=lambda row: row["target"])
    assert len(failed) == 14, len(failed)

    completed = set()
    resume_from = None
    if "--resume-from" in sys.argv:
        index = sys.argv.index("--resume-from") + 1
        if index >= len(sys.argv):
            raise ValueError("--resume-from requires a results directory")
        resume_from = Path(sys.argv[index])
        previous_path = resume_from.resolve() / "results.json"
        previous = json.loads(previous_path.read_text())
        completed = {row["target"] for row in previous.get("rows", [])}
    selected = [row for row in failed if row["target"] not in completed]
    targets = [str((REPO / row["run"]).resolve().parent.parent) for row in selected]
    assert targets, "all selected targets are already present in the checkpoint"

    suffix = "_interactive_failed_continuation" if resume_from else "_interactive_failed_retry"
    run_id = dt.datetime.now().strftime("%Y%m%d_%H%M%S") + suffix
    print("RUN_ID=" + run_id, flush=True)
    print(f"TARGETS={len(targets)} PROVIDER=fhnw_cap MODE=interactive SEALED "
          "WORKERS=2 R_MAX=15", flush=True)
    if resume_from is not None:
        print(f"RESUME_FROM={resume_from} COMPLETED_SKIPPED={len(completed)}", flush=True)
    if "--execute" not in sys.argv:
        print("DRY_RUN_ONLY", flush=True)
        return

    report = run_testbench(
        targets,
        provider_name="fhnw_cap",
        k=1,
        workers=2,
        run_id=run_id,
        progress=None,
        resume=False,
        analysis_mode="sealed",
        suite_name="juliet_niche",
        r_max=15,
        agent_mode="interactive",
    )
    result = {
        "run_id": run_id,
        "solved": report["solved"],
        "n_targets": report["n_targets"],
        "total_runtime_s": report["total_runtime_s"],
        "total_usd": report["total_usd"],
        "total_turns": report["total_turns"],
    }
    print("FINAL=" + json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
