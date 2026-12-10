"""Outcome ontology — the finite state machine the agent reasons over.

Generalized from the original CWE-120-only ontology to a **property-agnostic**
set, so the same agentic loop can pursue any analysis goal (reach an address,
trigger any crash, control PC, …) — not just stack overflows.

Two layers:
  - script-level (emitted by the angr script): everything up to
    ``result_candidate`` — the script produced a concrete witness plus a
    ``claim`` describing the property it believes holds.
  - engine-level (set only by the validator): ``verified`` (the claim was
    independently reproduced against the real binary) or ``false_positive``.

The script NEVER claims ``verified``; only the engine's validator may, after
replaying the witness. That separation is the whole point of the project.

Backward compatibility: the CWE-120 names (``crash_candidate``,
``crash_verified``, ``python_error``, ``constraint_unsat``) are still valid and
map to their generic canonical names via ``ALIASES`` — old specs, recipes,
runs, and benchmark reports keep working unchanged.
"""
from __future__ import annotations

import json
from typing import Any

OUTCOMES = {
    # --- script / engine-level (emitted by the angr script) ---
    "script_error":        "The angr script raised before finishing (bad API call, syntax, import).",
    "python_error":        "(alias of script_error) harness crashed before angr finished.",
    "angr_load_failed":    "angr.Project() failed (bad path, unsupported arch, etc).",
    "simgr_dead_at_start": "simgr produced 0 active states immediately after construction.",
    "target_unreached":    "Analysis completed / hit the step limit without reaching the target.",
    "site_reached":        "Target site reached but no property-satisfying state was produced.",
    "unsat":               "The property constraint is UNSAT under the current setup.",
    "constraint_unsat":    "(alias of unsat) property constraint is UNSAT.",
    "no_result":           "Script finished without producing a witness for the goal.",
    "provider_tool_ignored": "The LLM provider ignored a forced submit_harness tool call.",
    "result_candidate":    "Script produced a concrete witness + a claim. NOT yet verified.",
    "crash_candidate":     "(alias of result_candidate) controllable-PC / crash witness produced.",
    "timeout":             "Subprocess exceeded the wall-clock timeout.",
    "no_outcome_emitted":  "Script ran but printed no final outcome JSON line.",
    "no_witness":          "Harness claimed a candidate/verified result without witness_hex, so nothing could be replayed.",
    "missing_witness":     "Interactive submission omitted the required witness field (hex string or parts array).",
    "empty_witness":       "Interactive submission supplied an empty witness_hex.",
    "invalid_hex":         "Interactive submission witness_hex was not a string.",
    "odd_length_hex":      "Interactive submission witness_hex did not contain whole bytes.",
    "non_hex":             "Interactive submission witness_hex contained non-hex characters.",
    "invalid_claim":       "Interactive submission claim was missing or did not match its claim schema.",
    "invalid_submission":  "Interactive submission arguments were not an object.",
    "unbound_witness":     "Interactive submission had no current solver-produced session witness.",
    "witness_mismatch":    "Interactive submission bytes differed from the current session witness.",
    "missing_rationale":   "Manual witness submission omitted the required construction rationale in notes.",
    "channel_conflict":    "Submission stated a channel contradicting the live session's channel.",
    "unsupported_channel": "Interactive witness used a channel the replay gate does not support.",
    "unsupported:socket_input": "The target requires socket input, which the current symbolic-input and replay gate do not support.",
    "cancelled":           "Run was stopped by the user before finishing.",
    # --- validator-level (set only by verifier.validate) ---
    "verified":            "Witness replayed against the real binary and the claimed property HELD. SUCCESS.",
    "crash_verified":      "(alias of verified) witness reproduced a real fatal crash.",
    "false_positive":      "Script claimed a result but replay did not confirm the property.",
    "inconclusive":        "Replay ran into the timeout: nothing refuted, the witness may be correct on a slow target.",
    "no_clean_baseline":   "The witness reproduced the property, but the BENIGN control input also exhibited it (the target's sink fires on every input, e.g. an unconditional wild write), so input-specificity cannot be shown. Outside the differential oracle's domain — neither a success nor the witness's fault.",
    # --- engine-level terminal conclusion ---
    "exhausted":       "All discovered candidates were attempted without producing a verifiable witness — no exploitable sink found.",
}

# Engine-level terminal non-success: the agent ran out of EXPLORABLE ground with a
# justification (all discovered candidates were attempted; none yielded a witness),
# as opposed to a bare budget stop (inconclusive).
EXHAUSTED = "exhausted"

# Legacy CWE-120 name -> generic canonical name.
ALIASES = {
    "crash_candidate": "result_candidate",
    "crash_verified":  "verified",
    "python_error":    "script_error",
    "constraint_unsat": "unsat",
}


def canonical(outcome: str) -> str:
    return ALIASES.get(outcome, outcome)


# Terminal outcomes. NCB is a terminal non-success for the current target/policy;
# false_positive deliberately remains refinable.
SUCCESS = "verified"
TERMINAL = {"verified", "no_clean_baseline"}


def is_success(outcome: str) -> bool:
    return canonical(outcome) == "verified"


def is_candidate(outcome: str) -> bool:
    """True for a script result awaiting independent validation."""
    return canonical(outcome) == "result_candidate"


def is_exhausted(outcome: str) -> bool:
    """True for the justified negative conclusion (vs a bare budget stop)."""
    return canonical(outcome) == "exhausted"


def emit(outcome: str, **extra: Any) -> str:
    """Return a JSON string to be printed as the LAST line of the script's stdout.

    A ``result_candidate`` should carry ``witness_hex`` and a ``claim`` dict
    (e.g. ``{"type": "crash"}`` / ``{"type": "reach_addr", "addr": "0x401200"}``
    / ``{"type": "pc_control", "sentinel": "0x..."}``) so the engine knows what
    to verify.
    """
    if outcome not in OUTCOMES:
        raise ValueError(f"Unknown outcome {outcome!r}. Valid: {sorted(OUTCOMES)}")
    payload = {"outcome": outcome, "description": OUTCOMES[outcome], **extra}
    return json.dumps(payload)


# Per-outcome diagnostic guidance handed back to the proposer for the next turn.
NEXT_ACTION = {
    "script_error":        "Read _stderr_tail; fix imports/syntax/the wrong angr API call.",
    "python_error":        "Read _stderr_tail; fix imports/syntax/the wrong angr API call.",
    "angr_load_failed":    "Check the binary path is absolute and the arch is supported.",
    "simgr_dead_at_start": "Wrong entry state, or argv/stdin setup missing.",
    "target_unreached":    "If you used explore(), the hit state is in simgr.found and was REMOVED from simgr.active — reading only simgr.active reports 0 states although the target was reached. Read simgr.found first. Otherwise: raise the step/exploration budget, recheck the target addr, or trim the avoid list. If states vanish WITHOUT appearing in errored/deadended, a libc model gave up: `scanf`/`printf` with a symbolic stdin stream is the common case — put a CONCRETE byte prefix into the input (e.g. b'A'*24) or hook the call, instead of constraining a fully symbolic stream.",
    "site_reached":        "Target reached but the property state wasn't produced. Loosen constraints / step further / raise input length so the effect materializes.",
    "unsat":               "The start state or the input range does not match the claim. Check: does the non-NUL prefix cover exactly the bytes you must overwrite (buffer + saved rbp, e.g. 24) and stop there? Is the entry state the right one (entry_state for a main/argv target, call_state only for a function with its own args)? Does the saved-address read use the right register/offset for this frame?",
    "constraint_unsat":    "Constraint too tight or input too short. Increase length / loosen constraints.",
    "no_result":           "Broaden the search: different entry state, longer symbolic input, or a different property angle.",
    "provider_tool_ignored": "Provider/tool-call compatibility failure. Switch provider or use a non-tool fallback path; this is not an angr harness failure.",
    "result_candidate":    "Engine will now validate the witness against the real binary.",
    "crash_candidate":     "Engine will now validate the witness against the real binary.",
    "timeout":             "auto_load_libs=False? Hook noisy libc fns; tighten the avoid list; lower the step budget.",
    "no_outcome_emitted":  "Make sure print(emit(...)) is the final stdout line.",
    "no_witness":          "Add witness_hex from state.solver.eval(..., cast_to=bytes) to the emitted payload — a claim without a witness cannot be replayed.",
    "missing_witness":     "Copy the exact witness_hex returned by the current se_eval/se_find_oob_write/se_find_oob_read call into the witness field — for long payloads pass witness as a parts array ({\"hex\": ...} / {\"repeat\": {\"byte\": \"41\", \"count\": N}}) instead of eliding; no fallback is allowed.",
    "empty_witness":       "Do not submit an empty string. Copy the exact current solver-produced witness_hex.",
    "invalid_hex":         "Submit witness_hex as a string containing the exact current solver-produced bytes.",
    "odd_length_hex":      "Copy complete byte pairs from the current tool result; do not hand-edit the hex.",
    "non_hex":             "Copy only the exact hexadecimal witness_hex from the current tool result.",
    "invalid_claim":       "Submit a supported claim object matching the demonstrated property; do not invent claim fields.",
    "invalid_submission":  "Call submit_witness with the session-bound witness: run se_eval/se_find_oob_write/se_find_oob_read and copy its exact bytes — manually constructed witnesses (source='manual') are not accepted.",
    "unbound_witness":     "Run se_eval, se_find_oob_write or se_find_oob_read in the current session epoch, then copy its exact witness_hex.",
    "witness_mismatch":    "Do not substitute or edit bytes. Submit the current solver-produced witness_hex exactly.",
    "missing_rationale":   "Manual submissions require notes explaining concretely how the bytes were constructed from the program's input logic.",
    "channel_conflict":    "The session channel differs from your input_source; switch it via se_setup(input_source=...).",
    "unsupported_channel": "This input channel cannot be replayed by the current gate; stop instead of replaying on another channel.",
    "unsupported:socket_input": "Socket-input targets are outside the current symbolic-input/replay capability; record them as unsupported.",
    "inconclusive":        "Replay hit the wall-clock limit before a verdict. Raise verify_timeout_s, make the witness reach the crash sooner (lower a loop counter, shorten the prefix), or re-run — do NOT treat it as disproven.",
    "false_positive":      "The witness did not reproduce the claimed property. Make the effect concrete (force the necessary bytes/path) and re-derive the witness; do NOT relax the verification.",
    "no_clean_baseline":   "The benign control also crashed, so the gate has no clean baseline to prove input-specificity against. This is a property of the TARGET (its sink fires unconditionally) or a mis-chosen benign input — not a flaw in your witness; re-deriving it will not help. Move to a different sink/target.",
    "exhausted":           "All discovered candidates were attempted with no verifiable witness. Confirm no candidate remains untried; only then report 'nothing to find'. This is the justified negative.",
}


def next_action(outcome: str) -> str:
    return NEXT_ACTION.get(outcome, NEXT_ACTION.get(canonical(outcome), ""))


if __name__ == "__main__":
    for k in OUTCOMES:
        print(emit(k))
