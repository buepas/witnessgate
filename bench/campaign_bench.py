"""Campaign-based benchmark — run the NEW multi-exploit engine across a set of
targets and report solve/FP metrics.

Differs from ``bench.run_bench`` (which drives the old per-goal ``run_target``
directly): this drives :func:`angrllm.campaign.run_campaign`, so every target
is actually hunted by the **result-open** two-tier loop (LLM strategist picks
each goal from the decompiled code and decides when it is exhausted). That is
what makes it a fair test of the mission on a *diverse* suite (many bug
classes, not just the overflow family).

    python -m bench.campaign --targets targets/exploits/* --planner llm
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
from pathlib import Path

from angrllm.config import Config
from angrllm.campaign import run_campaign

REPO = Path(__file__).resolve().parent.parent


def _binary_for(target: Path) -> Path:
    """Resolve the binary to feed the campaign (spec.json if present, else bin/prog)."""
    spec = target / "spec.json"
    if spec.exists():
        try:
            data = json.loads(spec.read_text())
            return (target / data["binary"]).resolve()
        except Exception:
            pass
    for cand in ("bin/prog", "bin/cwe120_smoke"):
        p = target / cand
        if p.exists():
            return p.resolve()
    raise FileNotFoundError(f"no binary found under {target}")


def _had_false_positive(campaign_row: dict) -> bool:
    """Scan this goal's inner-run transcript for a verifier rejection."""
    run = campaign_row.get("run") or ""
    tdir = REPO / run
    tpath = tdir / "transcript.jsonl"
    if not tpath.exists():
        return False
    for line in tpath.read_text().splitlines():
        try:
            e = json.loads(line)
        except Exception:
            continue
        if e.get("final_outcome") == "false_positive":
            return True
    return False


def run(targets: list[str], provider: str, planner: str, config: Config,
        max_findings: int, max_rounds: int, cost_cap: float, r_max: int) -> dict:
    rows = []
    for t in targets:
        t = Path(t).resolve()
        try:
            binary = _binary_for(t)
        except FileNotFoundError as e:
            rows.append({"target": t.name, "error": str(e), "verified": 0,
                         "goals": 0, "cost": 0.0, "false_positive": False})
            continue
        report = run_campaign(
            binary, config, provider_name=provider, planner_mode=planner,
            inner_mode="blind", max_findings=max_findings, max_rounds=max_rounds,
            cost_cap_usd=cost_cap, per_goal_r_max=r_max, verbose=False)
        fp = any(_had_false_positive(r) for r in report["runs"])
        rows.append({
            "target": t.name,
            "verified": report["n_verified"],
            "goals": report["n_goals"],
            "termination": report["termination"],
            "cost": round(report["cost_usd"], 4),
            "false_positive": fp,
            "runs": [{"function": r["goal"]["function"], "claim": r["goal"]["claim"].get("type"),
                      "outcome": r["final_outcome"], "success": r["success"]} for r in report["runs"]],
        })

    n = len(rows)
    solved = sum(1 for r in rows if r.get("verified", 0) > 0)
    total_usd = sum(r.get("cost", 0.0) for r in rows)
    fp_targets = sum(1 for r in rows if r.get("false_positive"))
    report_all = {
        "generated_for": {"planner": planner, "provider": provider,
                          "max_findings": max_findings, "model": config.model},
        "n_targets": n,
        "solved": solved,
        "solve_rate": round(solved / n, 3) if n else 0,
        "targets_with_false_positive": fp_targets,
        "total_usd": round(total_usd, 4),
        "usd_per_verified_bug": round(total_usd / solved, 4) if solved else None,
        "rows": rows,
    }
    return report_all


def render_md(report_all: dict) -> str:
    g = report_all["generated_for"]
    lines = [
        f"# angr-llm campaign benchmark — planner={g['planner']} provider={g['provider']} model={g['model']}",
        "",
        f"- targets: **{report_all['n_targets']}**, solved (verified): **{report_all['solved']}** "
        f"(solve rate {report_all['solve_rate']})",
        f"- targets hitting a verifier false-positive: {report_all['targets_with_false_positive']}",
        f"- total cost: ${report_all['total_usd']}  |  $/verified-bug: {report_all['usd_per_verified_bug']}",
        "",
        "| target | verified | goals | FP | cost | goals detail |",
        "|---|---|:---:|:---:|---:|---|",
    ]
    for r in report_all["rows"]:
        if r.get("error"):
            lines.append(f"| {r['target']} | ERROR {r['error']} | — | — | — | — |")
            continue
        detail = "; ".join(
            f"{x['function']}()={x['outcome']}" + ("✅" if x["success"] else "")
            for x in r.get("runs", [])) or "—"
        lines.append(
            f"| {r['target']} | {r['verified']} | {r.get('goals', 0)} | "
            f"{'YES' if r.get('false_positive') else 'no'} | ${r['cost']} | {detail} |")
    lines += [
        "",
        "Each target is hunted by the result-open two-tier loop: an LLM "
        "strategist picks goals from the decompiled code and decides when the "
        "campaign is exhausted; every candidate is verified by re-running the "
        "real binary (FP means the verifier rejected an angr crash claim).",
    ]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bench.campaign")
    ap.add_argument("--targets", nargs="+", required=True,
                    help="target dirs (each with a binary) to hunt")
    ap.add_argument("--provider", default=None, help="LLM provider (default active)")
    ap.add_argument("--model", default=Config().model)
    ap.add_argument("--planner", choices=["auto", "llm", "autospec"], default="llm")
    ap.add_argument("--max-findings", type=int, default=1)
    ap.add_argument("--max-rounds", type=int, default=2)
    ap.add_argument("--cost-cap", type=float, default=0.6, help="USD per target")
    ap.add_argument("--r-max", type=int, default=6)
    args = ap.parse_args(argv)

    config = Config(model=args.model)
    # a shell glob (targets/exploits/*) picks up manifest files too; only act on real dirs
    targets = [t for t in args.targets if Path(t).is_dir()]
    report_all = run(targets, args.provider, args.planner, config,
                     args.max_findings, args.max_rounds, args.cost_cap, args.r_max)
    out = Path(__file__).resolve().parent / "results" / ("campaign_" + _dt.datetime.now().strftime("%Y%m%d_%H%M%S"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(report_all, indent=2))
    md = render_md(report_all)
    (out / "report.md").write_text(md)
    print(md)
    print(f"\n[bench] wrote {out}/report.md + results.json")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
