"""Parallel batch runner for large-scale evaluation.

Runs the orchestrator over a whole target set CONCURRENTLY
(ThreadPoolExecutor) to make "run the entire Juliet suite" feasible, and
produces the same results.json schema as run_bench (so juliet_report and the
dashboard work unchanged) plus a per-target wall-clock `runtime_s` metric.

Robustness for long jobs:
  * incremental **checkpointing** — results.json is rewritten after every target,
    so an interrupted 3-hour run keeps its partial data;
  * **resume** — targets already present in an existing checkpoint are skipped;
  * a **progress** callback for live UIs.

Concurrency is now safe because verifier stages each witness at a unique path
(see verifier._stage_witness); this module therefore does NOT need a global lock
around verification.
"""
from __future__ import annotations

import datetime as _dt
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from angrllm.config import Config
from angrllm.orchestrator import run_target
from .metrics import assessment_metrics, display, transcript_counts

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results"




def _run_one(tdir: str, proposer, config: Config, k: int, batch_id: str,
             should_cancel=None) -> dict:
    """Run one target for up to k attempts; return a results row (+ runtime)."""
    t0 = time.time()
    attempts, solved, summary = [], False, None
    for attempt in range(1, k + 1):
        if should_cancel is not None and should_cancel():
            break
        summary = run_target(tdir, proposer, config,
                             run_id=f"{batch_id}_a{attempt}", verbose=False,
                             should_cancel=should_cancel)
        run_dir = Path(tdir).resolve() / "runs" / summary["run_id"]
        tpath = run_dir / "transcript.jsonl"
        counts = transcript_counts(tpath)
        attempts.append({
            "attempt": attempt, "final_outcome": summary["final_outcome"],
            "success": summary["success"], "turns": summary["turns_used"],
            "usd": summary["cost"]["usd"], **counts,
            "analysis_mode": summary.get("analysis_mode")
                             or (summary.get("target") or {}).get("analysis_mode", "directed"),
            "loop_metrics": summary.get("loop_metrics") or summary.get("loop", {}),
        })
        if summary["success"]:
            solved = True
            break
    if summary is None:  # cancelled before any attempt ran
        return {"target": Path(tdir).name, "cwe": "", "exec_mode": "", "solved": False,
                "attempts_used": 0, "attempts": [], "runtime_s": round(time.time() - t0, 1),
                "run": "", "cancelled": True}
    last_run = Path(tdir).resolve() / "runs" / summary["run_id"]
    return {
        "target": summary["target"]["name"], "cwe": summary["target"].get("cwe", ""),
        "exec_mode": summary["target"]["exec_mode"], "solved": solved,
        "analysis_mode": summary.get("analysis_mode")
                         or (summary.get("target") or {}).get("analysis_mode", "directed"),
        "attempts_used": len(attempts), "attempts": attempts,
        "runtime_s": round(time.time() - t0, 1),
        "run": last_run.relative_to(REPO).as_posix() if REPO in last_run.parents else "",
    }


def _aggregate(rows: list, generated_for: dict, total_targets: int | None = None) -> dict:
    done = len(rows)
    n = total_targets if total_targets is not None else done
    solved = sum(1 for r in rows if r["solved"])
    usd = sum(a["usd"] for r in rows for a in r["attempts"])
    turns = sum(a["turns"] for r in rows for a in r["attempts"])
    runtime = sum(r.get("runtime_s", 0) for r in rows)
    first_shot = sum(
        1 for r in rows for a in r["attempts"]
        if a.get("success") and (a.get("loop_metrics") or {}).get("first_shot_success")
    )
    refinement = sum(
        1 for r in rows for a in r["attempts"]
        if a.get("success") and (a.get("loop_metrics") or {}).get("refinement_success")
    )
    refinement_turns = sum(
        (a.get("loop_metrics") or {}).get("refinement_turns", 0)
        for r in rows for a in r["attempts"]
    )
    strategy_changes = sum(
        (a.get("loop_metrics") or {}).get("strategy_changes", 0)
        for r in rows for a in r["attempts"]
    )
    return {
        "generated_for": generated_for,
        "n_targets": n, "completed_targets": done, "solved": solved,
        "solve_rate": round(solved / n, 3) if n else 0.0,
        **assessment_metrics(rows),
        "total_usd": round(usd, 4),
        "usd_per_verified_bug": round(usd / solved, 4) if solved else None,
        "total_turns": turns, "total_runtime_s": round(runtime, 1),
        "first_shot_solves": first_shot,
        "refinement_solves": refinement,
        "refinement_rate": round(refinement / solved, 3) if solved else 0.0,
        "refinement_turns": refinement_turns,
        "strategy_changes": strategy_changes,
        "rows": sorted(rows, key=lambda r: r["target"]),
    }


def run_testbench(targets: list, provider_name: str | None = None, k: int = 1,
                  model: str | None = None, workers: int = 4,
                  run_id: str | None = None, progress=None, resume: bool = True,
                  should_cancel=None, analysis_mode: str = "spec",
                  suite_name: str = "", r_max: int | None = None,
                  agent_mode: str = "harness", context_profile: str = "legacy",
                  repeat_guard: bool = False) -> dict:
    """Run a batch and return the final report dict. Writes bench/results/<id>/."""
    from angrllm.agent.factory import make_proposer
    from angrllm import providers
    config = Config(model=model) if model else Config()
    config.analysis_mode = analysis_mode
    config.agent_mode = agent_mode or "harness"   # harness | interactive, for every target
    config.context_profile = context_profile
    config.repeat_guard = repeat_guard
    if r_max is not None:
        config.r_max = int(r_max)
    batch_id = run_id or _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = RESULTS / batch_id
    out.mkdir(parents=True, exist_ok=True)
    proposer = make_proposer(config, provider_name)   # sets config.model from the provider
    gen = {"proposer": providers.get(provider_name)[0], "k": k,
           "model": config.model, "workers": workers,
           "analysis_mode": analysis_mode, "suite": suite_name,
           "r_max": config.r_max, "agent_mode": config.agent_mode,
           "context_profile": config.context_profile,
           "repeat_guard": config.repeat_guard}

    # resume: reuse rows already checkpointed for this batch id
    done = {}
    ckpt = out / "results.json"
    if resume and ckpt.exists():
        try:
            for r in json.loads(ckpt.read_text()).get("rows", []):
                done[r["target"]] = r
        except Exception:
            pass
    remaining = [t for t in targets if Path(t).name not in done]
    rows = list(done.values())
    lock = threading.Lock()

    def write(running: bool):
        rep = _aggregate(rows, gen, total_targets=len(targets))
        rep["progress"] = {"done": len(rows), "total": len(targets), "running": running}
        (out / "results.json").write_text(json.dumps(rep, indent=2))
        return rep

    write(True)
    if progress:
        progress(len(rows), len(targets), None)

    def work(tdir):
        if should_cancel is not None and should_cancel():
            return None  # stop launching new targets; in-flight ones already return
        try:
            row = _run_one(tdir, proposer, config, k, batch_id, should_cancel=should_cancel)
        except Exception as e:  # a broken target must not kill the batch
            row = {"target": Path(tdir).name, "cwe": "", "exec_mode": "", "solved": False,
                   "attempts_used": 0, "attempts": [], "runtime_s": 0.0, "error": str(e)[:200]}
        if row is None:
            return None
        with lock:
            rows.append(row)
            write(True)
            if progress:
                progress(len(rows), len(targets), row)
        return row

    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        list(ex.map(work, remaining))

    rep = write(False)
    (out / "report.md").write_text(_render_md(rep, batch_id))
    return rep


def _render_md(rep: dict, batch_id: str) -> str:
    g = rep["generated_for"]
    lines = [
        f"# Testbench — proposer={g['proposer']} k={g['k']} model={g['model']} workers={g['workers']} mode={g.get('analysis_mode', 'spec')}",
        f"- targets: **{rep['n_targets']}**, solved: **{rep['solved']}** "
        f"(solve rate {rep['solve_rate']})",
        f"- independently assessed false findings: {display(rep.get('independent_false_findings'))}",
        f"- false-positive rate on labelled negative targets: {display(rep.get('false_positive_rate'))}",
        f"- gate-rejected candidates: {rep.get('gate_rejected_candidates', 0)} "
        f"(bad angr witnesses the gate caught mid-run and forced a refine on)",
        f"- first-shot solves: **{rep.get('first_shot_solves', 0)}**, "
        f"refinement solves: **{rep.get('refinement_solves', 0)}** "
        f"(refinement rate {rep.get('refinement_rate', 0)})",
        f"- total runtime: {rep['total_runtime_s']}s  ·  cost ${rep['total_usd']}  ·  "
        f"$/verified: {rep['usd_per_verified_bug']}",
        "",
        "| target | cwe | exec | solved | outcome | turns | runtime(s) |",
        "|---|---|---|:--:|---|--:|--:|",
    ]
    for r in rep["rows"]:
        last = r["attempts"][-1] if r["attempts"] else {"final_outcome": r.get("error", "—"), "turns": 0}
        mark = "✅" if r["solved"] else "❌"
        lines.append(f"| {r['target']} | {r['cwe']} | {r['exec_mode']} | {mark} | "
                     f"`{last['final_outcome']}` | {last.get('turns', 0)} | {r.get('runtime_s', 0)} |")
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="bench.testbench")
    ap.add_argument("--provider", default=None, help="LLM provider name (default: active)")
    ap.add_argument("--k", type=int, default=1)
    ap.add_argument("--model", default=None)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--r-max", type=int, default=None,
                    help="max refinement turns per run (default: Config.r_max)")
    ap.add_argument("--mode", choices=["spec", "directed", "blind", "sealed", "sealed_pure"], default="spec")
    ap.add_argument("--targets", nargs="+", required=True)
    args = ap.parse_args(argv)

    def prog(done, total, row):
        note = f" {row['target']} -> {'ok' if row['solved'] else 'no'}" if row else ""
        print(f"[testbench] {done}/{total}{note}")

    rep = run_testbench(args.targets, args.provider, args.k, args.model, args.workers,
                        progress=prog, analysis_mode=args.mode, r_max=args.r_max)
    print(f"\n[testbench] {rep['solved']}/{rep['n_targets']} solved · "
          f"FP {rep['false_positive_rate']} · {rep['total_runtime_s']}s · ${rep['total_usd']}")


if __name__ == "__main__":
    main()
