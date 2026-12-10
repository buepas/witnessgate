"""Roll up a Juliet benchmark run into a thesis-ready, per-CWE table.

Combines two sources:
  * ``targets/juliet/classification.json`` — how many cases exist per CWE and
    how many are input-driven (solvable-in-principle by the CWE-120 PC-control
    harness) vs. fixed-data (deliberately skipped; needs the V2 OOB-write mode).
    This is the HONEST denominator — we never claim coverage of cases we skip.
  * a ``bench/results/<ts>/results.json`` — the actual solve / false-positive
    outcomes for the Juliet targets that were built and run.

    python -m bench.juliet_report                 # latest results.json
    python -m bench.juliet_report --results bench/results/20260708_101500
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
JULIET_DIR = REPO / "targets" / "juliet"
RESULTS_ROOT = REPO / "bench" / "results"


def _digits(cwe: str) -> str:
    """'CWE-121' / 'CWE121' -> '121' so the two sources' labels line up."""
    m = re.search(r"(\d+)", cwe or "")
    return m.group(1) if m else cwe


def _latest_results() -> Path | None:
    dirs = sorted(p for p in RESULTS_ROOT.glob("*/") if (p / "results.json").exists())
    return dirs[-1] if dirs else None


def build_report(results_dir: Path) -> dict:
    results = json.loads((results_dir / "results.json").read_text())
    manifest = _load(JULIET_DIR / "manifest.json").get("targets", [])
    classification = _load(JULIET_DIR / "classification.json")

    juliet_names = {Path(t).name for t in manifest}
    # Per-CWE accumulators over the Juliet rows that were actually run.
    per: dict[str, dict] = {}
    for row in results.get("rows", []):
        if row["target"] not in juliet_names:
            continue
        key = _digits(row.get("cwe", ""))
        b = per.setdefault(key, {"run": 0, "solved": 0, "candidates": 0,
                                 "false_pos": 0, "usd": 0.0, "turns": 0, "runtime": 0.0})
        b["run"] += 1
        b["solved"] += 1 if row.get("solved") else 0
        b["runtime"] += row.get("runtime_s", 0) or 0
        for a in row.get("attempts", []):
            b["candidates"] += 1 if a.get("had_candidate") else 0
            b["false_pos"] += 1 if a.get("had_false_positive") else 0
            b["usd"] += a.get("usd", 0) or 0
            b["turns"] += a.get("turns", 0) or 0

    # Union of CWEs seen in classification and in the run.
    cwes = sorted(set(_digits(k) for k in classification) | set(per), key=int)
    rows = []
    for c in cwes:
        cls = classification.get(f"CWE{c}") or classification.get(f"CWE-{c}") or {}
        b = per.get(c, {"run": 0, "solved": 0, "candidates": 0,
                        "false_pos": 0, "usd": 0.0, "turns": 0, "runtime": 0.0})
        rows.append({
            "cwe": f"CWE-{c}",
            "total_cases": cls.get("total_cases"),
            "input_driven": cls.get("input_driven"),
            "fixed_data_skipped": cls.get("fixed_data_skipped"),
            "built": cls.get("built"),
            "run": b["run"],
            "solved": b["solved"],
            "solve_rate": round(b["solved"] / b["run"], 3) if b["run"] else None,
            "false_pos": b["false_pos"],
            "false_positive_rate": None,
            "runs_with_gate_rejections": b["false_pos"],
            "usd": round(b["usd"], 4),
            "runtime_s": round(b.get("runtime", 0.0), 1),
            "avg_runtime_s": round(b["runtime"] / b["run"], 1) if b["run"] else None,
        })
    return {"results_dir": results_dir.relative_to(REPO).as_posix(),
            "generated_for": results.get("generated_for", {}),
            "rows": rows}


def _load(path: Path) -> dict:
    if path.exists():
        try:
            return json.loads(path.read_text())
        except Exception:
            return {}
    return {}


def render_md(report: dict) -> str:
    gf = report.get("generated_for", {})
    lines = [
        f"# Juliet evaluation — proposer={gf.get('proposer','?')} "
        f"k={gf.get('k','?')} model={gf.get('model','?')}",
        f"_source: {report['results_dir']}_",
        "",
        "Coverage is reported honestly: only **input-driven** cases (attacker input "
        "reaches the sink) are solvable by the CWE-120 PC-control harness; the "
        "**fixed-data** majority needs the V2 OOB-write mode and is skipped, not failed.",
        "",
        "| CWE | cases | input-driven | fixed-data (skipped) | built | run | solved | solve-rate | runs with rejection | avg runtime(s) | $ |",
        "|---|--:|--:|--:|--:|--:|--:|:--:|:--:|--:|--:|",
    ]
    tot = {k: 0 for k in ("total_cases", "input_driven", "fixed_data_skipped",
                          "built", "run", "solved", "false_pos")}
    tot_usd = 0.0
    tot_cand = 0
    tot_runtime = 0.0
    for r in report["rows"]:
        lines.append(
            f"| {r['cwe']} | {r['total_cases']} | {r['input_driven']} | "
            f"{r['fixed_data_skipped']} | {r['built']} | {r['run']} | {r['solved']} | "
            f"{r['solve_rate']} | {r['runs_with_gate_rejections']} | {r.get('avg_runtime_s')} | {r['usd']} |")
        for k in tot:
            tot[k] += (r.get(k) or 0)
        tot_usd += r["usd"]
        tot_runtime += r.get("runtime_s", 0) or 0
    run, solved = tot["run"], tot["solved"]
    lines.append(
        f"| **total** | {tot['total_cases']} | {tot['input_driven']} | "
        f"{tot['fixed_data_skipped']} | {tot['built']} | {run} | {solved} | "
        f"{round(solved/run,3) if run else None} | "
        f"{tot['false_pos']} | "
        f"{round(tot_runtime/run,1) if run else None} | {round(tot_usd,4)} |")
    lines.append("Finding correctness and false-positive rates are not independently assessed here.")
    lines.append("")
    lines.append(f"**Verified solves:** {solved}/{run} run  ·  "
                 f"**runs with gate rejection:** {tot['false_pos']}  ·  total ${round(tot_usd,4)}")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bench.juliet_report")
    ap.add_argument("--results", default="", help="bench/results/<ts> dir (default: latest)")
    args = ap.parse_args(argv)

    results_dir = Path(args.results).resolve() if args.results else _latest_results()
    if not results_dir or not (results_dir / "results.json").exists():
        print("[juliet_report] no results.json found — run bench.run_bench first")
        return 1

    report = build_report(results_dir)
    md = render_md(report)
    out = results_dir / "juliet_report.md"
    out.write_text(md)
    (results_dir / "juliet_report.json").write_text(json.dumps(report, indent=2))
    print(md)
    print(f"\n[juliet_report] written -> {out.relative_to(REPO).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
