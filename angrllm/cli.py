"""Command-line entrypoint.

    python -m angrllm run    targets/v1_smoke_elf [--provider <name>] [--model ...]
    python -m angrllm hunt   ./unknown.elf [--provider <name>]
    python -m angrllm explore targets/v1_smoke_elf
    python -m angrllm verify  targets/v1_smoke_elf --witness path/to/witness.bin

The proposer is always an LLM; `--provider` selects a backend from the registry
(providers.json; anthropic / any OpenAI-compatible server like LM Studio).
Omit it to use the active provider.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import Config
from .spec import Spec


def cmd_run(args):
    config = Config(model=args.model, analysis_mode=args.mode,
                    agent_mode=getattr(args, "agent_mode", "harness"),
                    context_profile=args.context_profile,
                    repeat_guard=args.repeat_guard)
    if args.r_max:
        config.r_max = args.r_max
    from .agent.factory import make_proposer
    from .orchestrator import run_target
    proposer = make_proposer(config, args.provider)
    summary = run_target(args.target, proposer, config)
    print("\n=== FINAL ===")
    print(json.dumps({k: summary[k] for k in
                      ("final_outcome", "success", "turns_used", "cost")}, indent=2))
    sys.exit(0 if summary["success"] else 1)


def cmd_explore(args):
    from .explore import explore
    spec = Spec.load(args.target)
    recon = explore(spec, write_md=spec.target_dir / "exploration.md")
    print(json.dumps(recon.to_dict(), indent=2))


def cmd_hunt(args):
    from .campaign import run_campaign
    config = Config(model=args.model, agent_mode=getattr(args, "agent_mode", "harness"),
                    context_profile=args.context_profile, repeat_guard=args.repeat_guard)
    report = run_campaign(
        args.binary, config, provider_name=args.provider, planner_mode=args.planner,
        inner_mode=args.inner_mode, max_findings=args.max_findings,
        max_rounds=args.max_rounds, cost_cap_usd=args.cost_cap,
        per_goal_r_max=args.r_max or 6)
    print("\n=== HUNT ===")
    print(json.dumps({"n_verified": report["n_verified"],
                      "goals": report["n_goals"],
                      "findings": report["findings"],
                      "termination": report["termination"],
                      "cost_usd": report["cost_usd"]}, indent=2))
    sys.exit(0 if report["n_verified"] else 1)


def cmd_verify(args):
    from . import verifier
    spec = Spec.load(args.target)
    witness = Path(args.witness).read_bytes()
    claim = dict(spec.prop)
    if args.sentinel:
        claim = {"type": "pc_control", "sentinel": args.sentinel}
    vr = verifier.validate(spec, str(Path('.').resolve()), witness, claim)
    print(json.dumps(vr.to_dict(), indent=2))
    sys.exit(0 if vr.verdict in {"verified", "crash_verified"} else 1)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="angrllm")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run the full agentic loop on a target")
    r.add_argument("target")
    r.add_argument("--provider", default=None, help="LLM provider name (default: active)")
    r.add_argument("--model", default=Config().model)
    r.add_argument("--r-max", type=int, default=0)
    r.add_argument("--mode", choices=["spec", "directed", "blind", "sealed", "sealed_pure"],
                   default="spec", help="information policy visible to the LLM")
    r.add_argument("--agent-mode", choices=["harness", "interactive"], default="harness",
                   help="harness: author a whole harness.py each turn (baseline); "
                        "interactive: drive a LIVE angr session via se_* tools")
    r.add_argument("--context-profile", choices=["legacy", "structured-shadow"],
                   default="legacy")
    r.add_argument("--repeat-guard", action="store_true",
                   help="advisory reminders for identical operation+result repetitions")
    r.set_defaults(func=cmd_run)

    h = sub.add_parser("hunt", help="agentic campaign: unknown binary in -> multiple verified exploits out, LLM decides next goal and when to stop")
    h.add_argument("binary")
    h.add_argument("--provider", default=None, help="LLM provider name (default: active)")
    h.add_argument("--model", default=Config().model)
    h.add_argument("--planner", choices=["auto", "llm", "autospec"], default="auto",
                   help="who chooses the next goal: llm (result-open strategist) or autospec (deterministic fallback)")
    h.add_argument("--inner-mode", choices=["blind", "directed", "sealed"], default="directed",
                   help="info policy for the inner agent (directed = the planner's chosen goal "
                        "reaches the agent; blind hides it and is the undirected baseline)")
    h.add_argument("--max-findings", type=int, default=3, help="stop after this many verified exploits")
    h.add_argument("--max-rounds", type=int, default=8, help="hard cap on goals to attack")
    h.add_argument("--cost-cap", type=float, default=1.5, help="stop once cumulative cost (USD) reaches this")
    h.add_argument("--r-max", type=int, default=6, help="max refine turns per goal (inner loop)")
    h.add_argument("--agent-mode", choices=["harness", "interactive"], default="harness",
                   help="inner agent: harness (baseline) or interactive live-angr session")
    h.add_argument("--context-profile", choices=["legacy", "structured-shadow"],
                   default="legacy")
    h.add_argument("--repeat-guard", action="store_true",
                   help="advisory reminders for identical operation+result repetitions")
    h.set_defaults(func=cmd_hunt)

    e = sub.add_parser("explore", help="static recon only")
    e.add_argument("target")
    e.set_defaults(func=cmd_explore)

    v = sub.add_parser("verify", help="replay a witness against the real binary")
    v.add_argument("target")
    v.add_argument("--witness", required=True)
    v.add_argument("--sentinel", default="")
    v.set_defaults(func=cmd_verify)

    args = ap.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
