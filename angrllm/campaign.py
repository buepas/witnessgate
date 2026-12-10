"""The multi-exploit campaign — the outer loop that realises the mission.

Binary in -> decompiled -> an LLM **strategist** (the planner) looks at it and
*itself* decides what to attack next, the agentic angr inner loop runs and
verifies each goal, and the campaign keeps going — finding MULTIPLE distinct
verified exploits in the same binary — until the planner concludes there is
nothing more (exhausted) or a hard budget is hit.

The two tiers:

* **Planner (outer decision)** — answer to "what do we go after now?" and
  "is it done?". Result-open: not bounded by a preset vulnerability-class
  table. See :mod:`.planner`.
* **Inner loop (per goal)** — the existing explore -> author -> run -> verify ->
  refine loop in :mod:`.orchestrator`, run once per goal. It never declares
  success itself; the verification gate replays every witness against the real
  binary.

Each verified exploit becomes a distinct entry in ``findings``. Termination is
hierarchical: planner-exhausted (result-open) -> Autospec-exhausted
(deterministic fallback) -> a budget guard (max_findings / max_rounds /
cost cap) so the loop can never run away spending money.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from . import providers
from .autospec import binary_format, ensure_artifacts
from .config import Config, CostMeter
from .planner import CampaignGoal, CampaignContext, PlannerError, make_planner

REPO = Path(__file__).resolve().parent.parent
HUNTS = REPO / "targets" / "hunts"

DEFAULT_MAX_FINDINGS = 3
DEFAULT_MAX_ROUNDS = 8
DEFAULT_COST_CAP_USD = 1.5
DEFAULT_PER_GOAL_R_MAX = 6


def _ts() -> str:
    return _dt.datetime.now().strftime("%Y%m%d_%H%M%S")


def _say(verbose: bool, m: str) -> None:
    if verbose:
        print(m)


def _materialize_goal(hunt_dir: Path, idx: int, goal: CampaignGoal,
                      staged: Path, fmt: dict, input_source: str,
                      inner_mode: str = "blind") -> Path:
    """Create a self-contained candidate dir + spec.json for one goal.

    Returns the candidate dir (== run_target's target_dir)."""
    cdir = hunt_dir / f"goal{idx}_{goal.function or 'any'}"
    (cdir / "bin").mkdir(parents=True, exist_ok=True)
    cbin = cdir / "bin" / "prog"
    if not cbin.exists():
        os.link(staged, cbin)  # hardlink: cheap, self-contained
    for art in ("symbols.json", "decompiled.c"):
        src = hunt_dir / art
        if src.exists() and not (cdir / art).exists():
            shutil.copy(src, cdir / art)
    claim = goal.claim or {"type": "crash"}
    ctype = claim.get("type", "crash")
    prop = dict(claim)
    if ctype == "pc_control" and "sentinel" not in prop:
        pass  # angr harness will supply the sentinel; verify falls back to crash
    spec = {
        "binary": "bin/prog",
        "sink_function": goal.function,
        "sink_description": (goal.sink_description
                             or f"planner-selected {goal.function}() claiming {ctype}"),
        "entry_function": "main",
        "goal": goal.goal_text or (
            f"Find an input that demonstrates the claimed property ({ctype}) "
            f"revolving around {goal.function}(). Inspect the code and build "
            f"the angr analysis yourself; this goal is result-open."),
        "property": prop,
        "buffer_size_bytes": goal.buffer_size,
        "pseudocode": "decompiled.c",
        "symbols": "symbols.json",
        "exec": {
            "mode": fmt["mode"],
            "platform": fmt["platform"],
            "image": fmt["image"],
            "input_source": goal.input_source or input_source,
            "benign_input": "AAAA",
        },
        "expected_outcome": "verified",
        "analysis_mode": inner_mode,
        "source": "campaign",
    }
    (cdir / "spec.json").write_text(json.dumps(spec, indent=2))
    return cdir


def _read_planner_context(hunt_dir: Path, binary_path: Path) -> CampaignContext:
    """Populate the planner context with decompiled code + symbols."""
    dec = hunt_dir / "decompiled.c"
    sym = hunt_dir / "symbols.json"
    decompiled = dec.read_text(errors="replace") if dec.exists() else ""
    symbols = {}
    if sym.exists():
        try:
            symbols = json.loads(sym.read_text(errors="replace"))
        except Exception:
            symbols = {}
    return CampaignContext(binary_path=binary_path, target_dir=hunt_dir,
                           decompiled=decompiled, symbols=symbols)


def _strip_staged(staged: Path, verbose: bool = True) -> bool:
    """Strip local symbols from the staged (agent-visible) ELF so author labels
    can't leak the bug class into recon/the planner. Best-effort, ELF-only: uses
    the Linux `strip` inside the gcc:13 docker image the verifier already relies
    on (the host `strip` is often Mach-O-only and cannot touch a Linux ELF). A
    missing or failing stripper leaves the binary as-is and warns — it never
    aborts the hunt. Returns True iff the binary was stripped."""
    try:
        with open(staged, "rb") as fh:
            if fh.read(4) != b"\x7fELF":
                return False  # PE / Mach-O — not handled here
    except Exception:
        return False
    if not shutil.which("docker"):
        _say(verbose, "[campaign] WARN: docker not found — staged binary NOT "
                      "stripped; author symbols may leak the bug class")
        return False
    try:
        r = subprocess.run(
            ["docker", "run", "--rm", "-v", f"{staged.parent}:/w", "gcc:13",
             "strip", f"/w/{staged.name}"],
            capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            _say(verbose, f"[campaign] WARN: strip failed "
                          f"({(r.stderr or '').strip()[:120]}); symbols may leak")
            return False
        return True
    except Exception as e:
        _say(verbose, f"[campaign] WARN: strip errored ({type(e).__name__}: "
                      f"{str(e)[:80]}); symbols may leak")
        return False


def run_campaign(binary_path: str | Path, config: Optional[Config] = None, *,
                 provider_name: str | None = None,
                 planner_mode: str = "auto",
                 inner_mode: str = "directed",
                 max_findings: Optional[int] = None,
                 max_rounds: Optional[int] = None,
                 cost_cap_usd: Optional[float] = None,
                 per_goal_r_max: Optional[int] = None,
                 run_id: Optional[str] = None,
                 verbose: bool = True) -> dict:
    config = config or Config()
    max_findings = max_findings or DEFAULT_MAX_FINDINGS
    max_rounds = max_rounds or DEFAULT_MAX_ROUNDS
    cost_cap_usd = cost_cap_usd or DEFAULT_COST_CAP_USD
    per_goal_r_max = per_goal_r_max or DEFAULT_PER_GOAL_R_MAX

    binary_path = Path(binary_path).resolve()
    run_id = run_id or _ts()
    hunt_dir = HUNTS / f"{binary_path.stem}_{run_id}"
    (hunt_dir / "bin").mkdir(parents=True, exist_ok=True)
    staged = hunt_dir / "bin" / "prog"
    shutil.copy(binary_path, staged)
    staged.chmod(0o755)
    # Blind the AGENT-visible subject: strip local symbols BEFORE recon/decompile
    # run, so author-supplied labels (Juliet's `CWE121…_bad` function names, etc.)
    # cannot leak the bug class or the vulnerable function into symbols.json, the
    # decompiled.c, or the planner's function list. A hunt that is handed the
    # `_bad` label is not undirected. Dynamic imports (fgets@plt, memcpy@plt)
    # survive strip, so the agent still sees realistic library calls. The verifier
    # replays against the ORIGINAL binary via the private spec, so stripping the
    # staged copy never weakens verification.
    _strip_staged(staged, verbose)

    _say(verbose, f"[campaign] {binary_path.name} -> decompile")
    ensure_artifacts(staged, hunt_dir)  # shared decompiled.c + symbols.json
    fmt = binary_format(staged)
    input_source = _guess_input_source(hunt_dir)
    _say(verbose, f"[campaign] format={fmt['format']} input={input_source} "
                  f"limit: findings={max_findings} rounds={max_rounds} cost_cap=${cost_cap_usd}")

    # The proposer (harness author) for the inner loop; the planner (strategist).
    from .agent.factory import make_proposer
    cfg = Config(**{**config.to_dict()})
    cfg.r_max = per_goal_r_max
    proposer = make_proposer(cfg, provider_name)
    meter = CostMeter(model=config.model)
    # Read-only toolbox so the LLM planner can PROBE the binary before choosing a
    # goal (B3), instead of a one-shot guess. Lazy — no files read at construction.
    from .spec import Spec, ExecConfig
    from .tools import ToolBox
    planner_toolbox = ToolBox(
        Spec(name=hunt_dir.name, target_dir=hunt_dir, binary="bin/prog",
             exec=ExecConfig(mode=fmt["mode"], platform=fmt["platform"],
                             image=fmt["image"], input_source=input_source),
             analysis_mode="blind"),
        cfg.repo_root, analysis_mode="blind", binary_path=staged)
    planner = make_planner(config, planner_mode, provider_name=provider_name,
                           meter=meter, toolbox=planner_toolbox)

    ctx = _read_planner_context(hunt_dir, staged)
    runs, findings = [], []
    # `meter` is the planner's cumulative cost (it writes into this object every
    # round). Inner-run cost lives in each rec["cost"]. Total = planner + inners,
    # each counted ONCE (OFFEN P0 #8: the old code added the planner meter to both
    # an accumulator AND rec["cost"], and reset the meter the planner still held).
    reason = "planner:exhausted"

    for round_no in range(1, max_rounds + 1):
        # --- budget guards ------------------------------------------------
        if len(findings) >= max_findings:
            reason = f"budget:max_findings({max_findings})"
            _say(verbose, f"[campaign] stop: reached max_findings={max_findings}")
            break
        if cost_cap_usd and (meter.usd() + sum(r["cost"] for r in runs)) >= cost_cap_usd:
            reason = f"budget:cost_cap(${cost_cap_usd})"
            _say(verbose, "[campaign] stop: cost cap reached")
            break

        # --- planner decides the next goal --------------------------------
        try:
            goal = planner.next_goal(ctx)
        except PlannerError as e:
            # A provider/parse failure is NOT exhaustion — record it honestly so
            # the run isn't scored as "covered everything" (OFFEN P0 #10).
            reason = f"planner:{e.kind}"
            _say(verbose, f"[campaign] planner {e.kind} (round {round_no}): {e} "
                          f"— stopping (NOT exhausted)")
            break
        if goal is None:
            reason = "planner:exhausted"
            _say(verbose, f"[campaign] planner: exhausted (round {round_no}) — nothing more to hunt")
            break
        if goal.key in ctx.attempted_keys:
            reason = "planner:repeat"
            _say(verbose, f"[campaign] planner repeated goal {goal.key}; stopping")
            break
        ctx.attempted_keys.add(goal.key)

        cdir = _materialize_goal(hunt_dir, len(runs) + 1, goal, staged, fmt,
                                 input_source, inner_mode=inner_mode)
        _say(verbose, f"[campaign] goal {len(runs) + 1}: {goal.function}() "
                      f"claim={goal.claim.get('type')} ({goal.kind})")
        try:
            from .orchestrator import run_target
            summary = run_target(cdir, proposer, cfg, run_id=f"{run_id}_g{len(runs)}",
                                 verbose=verbose)
        except Exception as e:
            summary = {"final_outcome": f"error:{type(e).__name__}", "success": False,
                       "cost": {"usd": 0.0}, "turns_used": 1}

        # Inner-run cost only; the planner's cost stays in `meter` (cumulative,
        # never reset — the planner holds this exact object and keeps writing to it).
        cost_usd = summary.get("cost", {}).get("usd", 0.0)

        goal_no = len(runs)
        inner_run_id = f"{run_id}_g{goal_no}"
        rel_run = os.path.relpath(cdir / "runs" / inner_run_id, REPO) \
            if (cdir / "runs" / inner_run_id).exists() else ""
        rec = {
            "goal": goal.to_dict(),
            "key": list(goal.key),
            "inner_mode": inner_mode,
            "final_outcome": summary.get("final_outcome"),
            "success": summary.get("success", False),
            "turns": summary.get("turns_used"),
            "run": rel_run,
            "cost": round(cost_usd, 4),
            "witness_hex": summary.get("witness_hex"),
        }
        ctx.attempted.append({"key": goal.key, "goal": goal.to_dict(),
                              "final_outcome": summary.get("final_outcome")})
        runs.append(rec)
        if rec["success"]:
            findings.append(rec)
            _say(verbose, f"[campaign] ✓ VERIFIED exploit: {goal.function}() "
                          f"claim={goal.claim.get('type')}")
        # Feed the planner its real state so its next decision (and its budget
        # awareness) is grounded — _build_plan_prompt reads exactly these fields,
        # which were previously never populated (the feedback gap behind #1).
        ctx.findings = findings
        ctx.n_goals = len(runs)
        ctx.cost_usd = round(meter.usd() + sum(r["cost"] for r in runs), 4)
    else:
        # the loop's range finished without a break -> hard round cap reached
        reason = f"budget:max_rounds({max_rounds})"
        _say(verbose, f"[campaign] stop: reached max_rounds={max_rounds}")

    report = {
        "binary": str(binary_path),
        "campaign_id": run_id,
        "hunt_dir": os.path.relpath(hunt_dir, REPO),
        "planner": f"{planner_mode}",
        "proposer": proposer.name,
        "provider": providers.get(provider_name)[0],
        "n_goals": len(runs),
        "n_verified": len(findings),
        "findings": findings,
        "runs": runs,
        "termination": reason,
        "cost_usd": round(meter.usd() + sum(r["cost"] for r in runs), 4),
    }
    (hunt_dir / "hunt.json").write_text(json.dumps(report, indent=2))
    (hunt_dir / "hunt.md").write_text(_render(report))
    _say(verbose, f"[campaign] done: {len(findings)}/{len(runs)} verified · "
                  f"{reason} · ${report['cost_usd']}")
    return report


def _guess_input_source(hunt_dir: Path) -> str:
    """Best-effort stdin-vs-argv input source from the decompiled symbols."""
    sym = hunt_dir / "symbols.json"
    if not sym.exists():
        return "argv1"
    try:
        data = json.loads(sym.read_text(errors="replace"))
    except Exception:
        return "argv1"
    readers = {"fgets", "gets", "scanf", "fscanf", "getchar", "fread",
               "read", "getline"}
    for info in data.values():
        for c in info.get("callees", []):
            n = c[1:] if c.startswith("_") else c
            if n in readers:
                return "stdin"
    return "argv1"


def _render(r: dict) -> str:
    lines = [
        f"# Campaign report — {Path(r['binary']).name}",
        f"- planner: **{r['planner']}** · proposer: {r['proposer']} · "
        f"goals: {r['n_goals']} · **verified exploits: {r['n_verified']}** · "
        f"termination: `{r['termination']}` · ${r['cost_usd']}",
        "",
        "Only verification-gate-confirmed exploits are listed — a goal that did "
        "not independently reproduce is not a finding.",
        "",
        "| # | function | claim | outcome | verified |",
        "|--:|---|---|---|:--:|",
    ]
    for i, rec in enumerate(r["runs"]):
        ok = "✅" if rec["success"] else "—"
        lines.append(
            f"| {i + 1} | {rec['goal']['function']}() | "
            f"`{rec['goal']['claim'].get('type')}` | `{rec['final_outcome']}` | {ok} |")
    if r["findings"]:
        lines += ["", "## Verified exploits"]
        for f in r["findings"]:
            w = (f.get("witness_hex") or "")[:64]
            lines.append(
                f"- **{f['goal']['function']}()** "
                f"(`{f['goal']['claim'].get('type')}`) — witness `{w}…` · run `{f['run']}`")
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="angrllm.campaign")
    ap.add_argument("binary")
    ap.add_argument("--provider", default=None)
    ap.add_argument("--model", default=Config().model)
    ap.add_argument("--planner", choices=["auto", "llm", "autospec"], default="auto")
    ap.add_argument("--inner-mode", choices=["blind", "directed", "sealed"],
                    default="directed",
                    help="info policy for the inner agent (directed = the planner's chosen "
                         "goal reaches the agent; blind hides it and is the undirected baseline)")
    ap.add_argument("--max-findings", type=int, default=DEFAULT_MAX_FINDINGS)
    ap.add_argument("--max-rounds", type=int, default=DEFAULT_MAX_ROUNDS)
    ap.add_argument("--cost-cap", type=float, default=DEFAULT_COST_CAP_USD)
    ap.add_argument("--r-max", type=int, default=DEFAULT_PER_GOAL_R_MAX)
    ap.add_argument("--agent-mode", choices=["harness", "interactive"], default="harness",
                    help="inner agent: harness (baseline) or interactive live-angr session")
    args = ap.parse_args(argv)
    report = run_campaign(
        args.binary, Config(model=args.model, agent_mode=args.agent_mode), provider_name=args.provider,
        planner_mode=args.planner, inner_mode=args.inner_mode,
        max_findings=args.max_findings,
        max_rounds=args.max_rounds, cost_cap_usd=args.cost_cap,
        per_goal_r_max=args.r_max)
    print("\n=== CAMPAIGN ===")
    print(json.dumps({k: report[k] for k in
                      ("n_verified", "n_goals", "findings", "termination", "cost_usd")},
                     indent=2))
    raise SystemExit(0 if report["n_verified"] else 1)


if __name__ == "__main__":
    main()
