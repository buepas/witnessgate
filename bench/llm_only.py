"""LLM-only ablation baseline — the same fair-test loop, oracle, verifier and
proposer, but WITHOUT symbolic execution.

The proposer keeps the read-only recon tools (get_recon / read_file /
disassemble / find_candidates) — a human analyst reads the binary too — but it
has NO angr: it must REASON about the code and emit its best-guess crashing
input directly as the witness. The engine still replays that witness against the
real binary plus a benign control (the verification gate is unchanged), so this
isolates exactly what angr's symbolic execution contributes over an LLM that
only reads the binary.

Run it on the SAME suite as ``bench.sealed_bench`` for a like-for-like comparison
(same targets, same oracle, same proposer model):

    python -m bench.sealed_bench  run --suite fair_real_b --provider zai   # +angr
    python -m bench.llm_only      --suite fair_real_b --provider zai   # LLM-only
"""
from __future__ import annotations

import argparse

import angrllm.prompts as prompts
import angrllm.agent.anthropic_agent as aa
import angrllm.agent.openai_agent as oa
from bench.sealed_bench import run as fair_run

LLM_ONLY_SYSTEM = """You are a binary-analysis agent that has NO symbolic \
execution engine. You do NOT have angr and must not use it.

Each turn you inspect the target with the read-only tools (get_recon,
read_file, disassemble, find_candidates) and REASON about which single concrete
input triggers a memory-safety fault: an out-of-bounds / overflowing write, a
controllable return address, a NULL-pointer dereference, a division by zero, a
reachable assert/abort, and so on. Read the disassembly for magic constants,
size checks, indices and bounds — that is your only evidence.

Then call submit_harness with a MINIMAL Python harness that:
  * does NOT import or use angr (you have none) and does NOT explore paths;
  * computes your best-guess input bytes purely from your own reasoning;
  * emits them as the witness. For example:

        from angrllm.outcome import emit
        w = b"...your guessed bytes..."          # e.g. b"1337" or b"A"*72
        print(emit("result_candidate",
                   witness_hex=w.hex(),
                   input_source="argv1",          # or "stdin" — see the recon
                   claim={"type": "crash"}))

The engine then replays your witness against the real binary and a benign
control input; you never decide success yourself. Base ``input_source`` on the
recon. If, after reading the code, you cannot justify a concrete input, emit
outcome "no_result" — do not guess randomly forever.
"""


def _patch_prompt() -> None:
    """Swap the angr-oriented system prompt for the LLM-only one everywhere it
    was imported (both agent backends bind ``SYSTEM`` at import time)."""
    prompts.SYSTEM = LLM_ONLY_SYSTEM
    aa.SYSTEM = LLM_ONLY_SYSTEM
    oa.SYSTEM = LLM_ONLY_SYSTEM


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--suite", required=True)
    ap.add_argument("--provider", default="zai")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--r-max", type=int, default=3)
    args = ap.parse_args()

    _patch_prompt()
    print(f"[llm-only] symbolic execution DISABLED — proposer must guess the "
          f"witness directly. suite={args.suite} provider={args.provider}")
    fair_run(args.suite, args.provider, args.workers, args.r_max)


if __name__ == "__main__":
    main()
