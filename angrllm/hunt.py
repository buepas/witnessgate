"""Autonomous vulnerability hunt: unknown binary in → verified exploits out.

The front of the whole system. Given a binary with no spec, it:
  1. stages the binary,
  2. triages it into ranked candidate analysis tasks (autospec: dangerous-call
     sinks → goal + verifiable property),
  3. runs the agentic angr loop on the top candidates, and
  4. reports ONLY the findings the verification gate independently confirmed
     (0 % false positives is the whole point — an unconfirmed candidate is never
     reported as a finding).

    python -m angrllm hunt ./unknown.elf [--proposer auto] [--k 3] [--r-max 4]
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import shutil
from pathlib import Path
from typing import Optional

from .autospec import triage
from .config import Config
from .orchestrator import run_target

REPO = Path(__file__).resolve().parent.parent
HUNTS = REPO / "targets" / "hunts"


def _ts() -> str:
    return _dt.datetime.now().strftime("%Y%m%d_%H%M%S")


def hunt(binary_path: str | Path, provider_name: str | None = None,
         config: Optional[Config] = None, *, top_k: int = 3,
         per_target_r_max: int = 4, cwe: str = "",
         run_id: Optional[str] = None, verbose: bool = True,
         analysis_mode: str = "blind") -> dict:
    config = config or Config()
    binary_path = Path(binary_path).resolve()
    run_id = run_id or _ts()
    hunt_dir = HUNTS / f"{binary_path.stem}_{run_id}"
    (hunt_dir / "bin").mkdir(parents=True, exist_ok=True)
    staged = hunt_dir / "bin" / "prog"
    shutil.copy(binary_path, staged)
    staged.chmod(0o755)

    def say(m):
        if verbose:
            print(m)

    # No class is assumed: the agent sees a generic goal and decides itself what
    # to investigate. An explicit `cwe` only narrows the derived property.
    say(f"[hunt] {binary_path.name} -> exploration"
        + (f" (cwe hint: {cwe})" if cwe else ""))
    tasks = triage(staged, hunt_dir)
    say(f"[hunt] {len(tasks)} candidate task(s); running top {min(top_k, len(tasks))}")

    from .agent.factory import make_proposer
    from . import providers
    cfg = Config(**{**config.to_dict()})
    cfg.r_max = per_target_r_max
    proposer = make_proposer(cfg, provider_name)
    resolved = providers.get(provider_name)[0]

    runs, findings, total_usd = [], [], 0.0
    for i, t in enumerate(tasks[:top_k]):
        cand = t["candidate"]
        cdir = hunt_dir / f"cand{i}_{cand['function']}"
        (cdir / "bin").mkdir(parents=True, exist_ok=True)
        cbin = cdir / "bin" / "prog"
        if not cbin.exists():
            os.link(staged, cbin)  # hardlink: cheap, self-contained target
        # Reuse the shared decompile so explore doesn't redo it per candidate.
        for art in ("symbols.json", "decompiled.c"):
            src = hunt_dir / art
            if src.exists() and not (cdir / art).exists():
                shutil.copy(src, cdir / art)
        spec = dict(t["spec"])
        spec["binary"] = "bin/prog"
        # blind by default: the spec still carries the triage result for the
        # verifier, but the agent gets it withheld (spec.py agent_goal_text) and
        # has to find the site itself from the index and the decompilation.
        spec["analysis_mode"] = analysis_mode
        (cdir / "spec.json").write_text(json.dumps(spec, indent=2))

        say(f"[hunt] candidate {i}: {cand['dangerous_call']} in {cand['function']}() "
            f"-> {spec['property']['type']}")
        summary = run_target(cdir, proposer, cfg, run_id=f"{run_id}_c{i}", verbose=verbose)
        total_usd += summary["cost"]["usd"]
        rec = {
            "candidate": i,
            "sink_function": cand["function"],
            "dangerous_call": cand["dangerous_call"],
            "property": spec["property"],
            "final_outcome": summary["final_outcome"],
            "success": summary["success"],
            "run": (cdir / "runs" / f"{run_id}_c{i}").relative_to(REPO).as_posix(),
            "witness_hex": summary.get("witness_hex"),
        }
        runs.append(rec)
        if summary["success"]:
            findings.append(rec)

    report = {
        "binary": str(binary_path),
        "hunt_id": run_id,
        "hunt_dir": hunt_dir.relative_to(REPO).as_posix(),
        "proposer": resolved,
        "n_candidates": len(tasks),
        "n_run": len(runs),
        "n_verified": len(findings),
        "findings": findings,
        "runs": runs,
        "cost_usd": round(total_usd, 4),
    }
    (hunt_dir / "hunt.json").write_text(json.dumps(report, indent=2))
    (hunt_dir / "hunt.md").write_text(_render(report))
    say(f"[hunt] done: {len(findings)}/{len(runs)} candidates VERIFIED "
        f"({len(tasks)} triaged) · ${report['cost_usd']}")
    return report


def _render(r: dict) -> str:
    lines = [
        f"# Hunt report — {Path(r['binary']).name}",
        f"- proposer: **{r['proposer']}**  ·  triaged: {r['n_candidates']}  ·  "
        f"run: {r['n_run']}  ·  **verified findings: {r['n_verified']}**  ·  ${r['cost_usd']}",
        "",
        "Only verification-gate-confirmed findings are listed — a candidate that "
        "did not independently reproduce is NOT a finding.",
        "",
        "| # | sink | property | outcome | verified |",
        "|--:|---|---|---|:--:|",
    ]
    for rec in r["runs"]:
        ok = "✅" if rec["success"] else "—"
        lines.append(f"| {rec['candidate']} | {rec['dangerous_call']} @ {rec['sink_function']}() "
                     f"| {rec['property']['type']} | `{rec['final_outcome']}` | {ok} |")
    if r["findings"]:
        lines += ["", "## Verified exploits"]
        for f in r["findings"]:
            w = (f.get("witness_hex") or "")[:64]
            lines.append(f"- **{f['dangerous_call']} @ {f['sink_function']}()** "
                         f"({f['property']['type']}) — witness `{w}…` — run `{f['run']}`")
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="angrllm.hunt")
    ap.add_argument("binary")
    ap.add_argument("--proposer", default="auto", choices=["auto", "scripted", "anthropic"])
    ap.add_argument("--model", default=Config().model)
    ap.add_argument("--k", type=int, default=3, help="how many top candidates to run")
    ap.add_argument("--r-max", type=int, default=4, help="max refine turns per candidate")
    args = ap.parse_args(argv)
    report = hunt(args.binary, proposer_name=args.proposer, config=Config(model=args.model),
                  top_k=args.k, per_target_r_max=args.r_max)
    print("\n=== HUNT ===")
    print(_render(report))
    raise SystemExit(0 if report["findings"] else 1)


if __name__ == "__main__":
    main()
