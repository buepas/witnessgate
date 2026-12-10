"""Benchmark runner — run the stack across a set of targets and report metrics.

Gate rejections count candidates that were not accepted. Finding correctness
requires an independent assessment and is unknown unless one is supplied.

Also reports (SYNTHESIS.md D.2, D.7): solve rate, pass@k, mean turns, and
$/target + $/verified-bug.

    python -m bench.run_bench                      # scripted, MANIFEST targets
    python -m bench.run_bench --proposer anthropic --k 3
    python -m bench.run_bench --targets targets/foo targets/bar
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
from pathlib import Path

from angrllm.config import Config
from angrllm.orchestrator import run_target
from .metrics import assessment_metrics, display, transcript_counts

REPO = Path(__file__).resolve().parent.parent
MANIFEST = Path(__file__).resolve().parent / "MANIFEST.json"


def _proposer(name: str, config: Config):
    # `name` is now an LLM provider name (or None/"" for the active provider).
    from angrllm.agent.factory import make_proposer
    return make_proposer(config, name or None)


def run(targets: list[str], proposer_name: str, k: int, config: Config) -> dict:
    rows = []
    for tdir in targets:
        attempts = []
        solved = False
        for attempt in range(1, k + 1):
            proposer = _proposer(proposer_name, config)
            # One case blowing up (angr load failure, provider outage, a bug in
            # the loop) must NOT abort the whole sweep — record it as a failed
            # attempt and move on, so a 50-case Juliet run always finishes.
            try:
                summary = run_target(tdir, proposer, config, verbose=False)
            except Exception as e:
                import traceback
                traceback.print_exc()
                attempts.append({
                    "attempt": attempt,
                    "final_outcome": f"error:run_target:{type(e).__name__}",
                    "success": False, "turns": 0, "usd": 0.0,
                    "had_candidate": False, "had_false_positive": False,
                    "error": f"{type(e).__name__}: {e}",
                })
                summary = {"target": {"binary": str(Path(tdir) / "bin" / "prog"),
                                      "cwe": "", "exec_mode": ""},
                           "run_id": "crashed", "final_outcome": "error:run_target",
                           "success": False, "turns_used": 0, "cost": {"usd": 0.0}}
                continue
            run_dir = Path(tdir).resolve() / "runs" / summary["run_id"]
            tpath = run_dir / "transcript.jsonl"
            attempts.append({
                "attempt": attempt,
                "final_outcome": summary["final_outcome"],
                "success": summary["success"],
                "turns": summary["turns_used"],
                "usd": summary["cost"]["usd"],
                **transcript_counts(tpath),
            })
            if summary["success"]:
                solved = True
                break
        rows.append({
            "target": Path(tdir).name,
            "cwe": summary["target"].get("cwe", ""),
            "exec_mode": summary["target"]["exec_mode"],
            "solved": solved,
            "attempts_used": len(attempts),
            "attempts": attempts,
        })

    # ---- aggregate ----
    n = len(rows)
    solved = sum(1 for r in rows if r["solved"])
    total_usd = sum(a["usd"] for r in rows for a in r["attempts"])
    total_turns = sum(a["turns"] for r in rows for a in r["attempts"])
    report = {
        "generated_for": {"proposer": proposer_name, "k": k, "model": config.model},
        "n_targets": n,
        "solved": solved,
        "solve_rate": round(solved / n, 3) if n else 0,
        **assessment_metrics(rows),
        "total_usd": round(total_usd, 4),
        "usd_per_verified_bug": round(total_usd / solved, 4) if solved else None,
        "total_turns": total_turns,
        "rows": rows,
    }
    return report


def render_md(report: dict) -> str:
    g = report["generated_for"]
    lines = [
        f"# angr-llm benchmark — proposer={g['proposer']} k={g['k']} model={g['model']}",
        "",
        f"- targets: **{report['n_targets']}**, solved (verified): **{report['solved']}** "
        f"(solve rate {report['solve_rate']})",
        f"- gate-rejected candidates: {report.get('gate_rejected_candidates', 0)}",
        f"- independently assessed false findings: {display(report.get('independent_false_findings'))}",
        f"- false-positive rate on labelled negative targets: {display(report.get('false_positive_rate'))}",
        f"- total cost: ${report['total_usd']}  |  $/verified-bug: {report['usd_per_verified_bug']}",
        f"- total turns: {report['total_turns']}",
        "",
        "| target | cwe | exec | solved | attempts | candidate | gate rejection |",
        "|---|---|---|:---:|:---:|:---:|:---:|",
    ]
    for r in report["rows"]:
        cand = any(a["had_candidate"] for a in r["attempts"])
        fp = any(a["had_false_positive"] for a in r["attempts"])
        last = r["attempts"][-1]
        lines.append(
            f"| {r['target']} | {r['cwe']} | {r['exec_mode']} | "
            f"{'✅' if r['solved'] else '❌ ' + last['final_outcome']} | {r['attempts_used']} | "
            f"{'yes' if cand else '—'} | {'YES' if fp else 'no'} |"
        )
    lines += [
        "",
        "A verified solve means: angr produced a witness AND re-running the real "
        "binary with it crashed, while a benign control input did not. "
        "`gate rejection = YES` means the verifier rejected a candidate — "
        "exactly the V1 failure mode, now caught.",
    ]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bench.run_bench")
    ap.add_argument("--proposer", default="scripted", choices=["scripted", "anthropic"])
    ap.add_argument("--k", type=int, default=1, help="pass@k attempts per target")
    ap.add_argument("--model", default=Config().model)
    ap.add_argument("--targets", nargs="*", help="override the manifest target list")
    args = ap.parse_args(argv)

    config = Config(model=args.model)
    targets = args.targets or json.loads(MANIFEST.read_text())["targets"]
    report = run([str(REPO / t) if not Path(t).is_absolute() else t for t in targets],
                 args.proposer, args.k, config)

    out = Path(__file__).resolve().parent / "results" / _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(report, indent=2))
    md = render_md(report)
    (out / "report.md").write_text(md)
    print(md)
    print(f"\n[bench] wrote {out}/results.json and report.md")


if __name__ == "__main__":
    main()
