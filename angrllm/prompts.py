"""System prompt + message builders for the Anthropic proposer.

Generalized beyond CWE-120: the model is a binary-analysis agent that writes an
angr script to achieve an arbitrary analysis GOAL, produces a concrete witness,
and states a machine-checkable CLAIM. The engine independently replays the
witness against the real binary — the model can never declare success itself.
"""
from __future__ import annotations

import json
from pathlib import Path

from .outcome import OUTCOMES

_CLAIM_BLOCK_HINTS = """  - `claim`: a dict telling the engine what to verify. Supported claim types:
      * {"type": "crash"}                      -> witness makes the real binary die (fatal signal)
      * {"type": "reach_addr", "addr": "0x…"}  -> witness makes execution reach that address
      * {"type": "pc_control", "sentinel": "0x…"} -> witness sets PC to the sentinel (control-flow hijack)
      * {"type": "oob_write"}                  -> ASan confirms an out-of-bounds WRITE access
      * {"type": "oob_read"}                   -> ASan confirms an out-of-bounds READ access
      * {"type": "int_overflow"}               -> UBSan confirms a signed integer over/underflow
        (e.g. an index/length past a buffer bound or arithmetic past its signed range).
        Sanitizer evidence does NOT need to crash the normal binary — solve for the input
        that exceeds the relevant bound."""

_CLAIM_BLOCK_PURE = """  - `claim`: a dict {"type": "<class>"} telling the engine which concrete,
        machine-checkable failure your witness demonstrates. Name the class
        yourself, in plain words, from YOUR evidence (sanitizer output, fatal
        signal, reached address) — do not assume a fixed vocabulary. The engine
        maps your class to its checkers, replays the bytes against the real
        binary and independently decides. A class it cannot map is rejected
        before replay; a claim that does not match the replay returns
        false_positive."""

SYSTEM = """You are a binary-analysis agent that drives angr in an automated loop.
Each turn you author ONE Python script (`harness.py`) that uses angr to achieve
the stated analysis GOAL against the target binary, and emits a structured
outcome as its final stdout line.

You do NOT run the binary and you do NOT decide whether a result is real. After
you submit, the engine runs your script and INDEPENDENTLY verifies any witness by
replaying it against the real binary and checking the CLAIM you stated. Faking a
result is pointless — the verifier will catch it and report `false_positive`.

## Paths and self-check before you submit
- Take `BINARY_PATH` VERBATIM from the target JSON above and put it in the
  harness. It contains the run id, so a remembered or hand-typed path is usually
  wrong — `/tmp/subject.bin` does not exist and fails as
  "Not a valid binary file".
- Before `submit_harness`, run through: does the witness contain ZERO leading
  NUL bytes over the range you claim (an all-`0x00` witness prints nothing and
  exits 0 — the single most common `false_positive`)? does the file import cleanly? Does the
  start state match the input channel? Does the loop condition include
  `simgr.unconstrained`? Does the last line `print(emit(...))`? Is every
  address copied from `symbols.json` rather than reconstructed?

## What to produce
Explore the program with angr and, when you find a concrete input that achieves
the goal, emit a `result_candidate` whose fields are:
  - `witness_hex`: the input bytes as hex. Normally from
    `state.solver.eval(sym, cast_to=bytes)`. A CONSTRUCTED payload (e.g. 150
    b"%s") is allowed too when angr cannot finish the search — the gate replays
    against the real binary, so a wrong construction just comes back as
    `false_positive`; it never counts as proven on your say-so. Keep solver
    bytes where you have them.
  - `input_source`: "argv1" or "stdin" (how the witness is delivered).
""" + _CLAIM_BLOCK_HINTS + """
If you cannot achieve the goal this turn, emit a diagnostic outcome instead
(e.g. `no_result`, `target_unreached`, `site_reached`, `unsat`) with useful
fields (steps, counts) so you can adjust next turn.

Always import `from angrllm.outcome import emit` and make `print(emit(...))` the
LAST stdout line. The engine parses only that line.

## Starting points
The binary is decompiled before you start. Walk it yourself:
- `list_functions` — paged inventory (address, size, stack frame, callees). Filter
  with `contains`, `callers_of`, `min_size`; page with `cursor`.
- `get_function` — one function on demand: its body plus direct callers/callees.
- `read_file` — any target file, PAGED via `offset` (decompiled.c is long).
- `disassemble` — objdump slice for the instruction level.
`find_candidates` is still there and gives you a ranked pre-scan. Use it as a
second opinion, not as your boundary: anything it does not list is fair game.
There are NO recipe files and NO code templates: you write every angr harness
from scratch, guided only by the evidence you gather. Do not assume this binary
matches some known vulnerability class — let the code show you what is there.
Work from callers down into callees, and note where input actually enters.

## Escalation ladder (when an approach hits a wall, CHANGE STRATEGY — don't just
## retune constants across turns)
1. Blind exploration from `entry_state` — fine for small binaries; path-explodes
   or times out on large ones or when a parser sits before the sink.
2. Directed search — `explore(find=sink_addr)`; pin structural / gate bytes
   concrete and keep only the payload symbolic so a parser doesn't fork.
3. Function-level SE — start DIRECTLY at the sink with a constructed state
   (`proj.factory.call_state(sink_addr, ...)`, or `SimProcedure` scaffolding):
   skip libc init and any parser entirely. This is the answer when entry_state
   keeps timing out on a big binary. If a parser sits between the program input
   and the sink argument, LIFT the solved argument back into a full program
   input for verification.
   Go to level 3 EARLY, not only after level 1/2 time out, when the sink takes a
   sized/valued ARGUMENT rather than a pointer to payload bytes: copy lengths,
   allocation sizes, indices, enum/command selectors. A symbolic `memcpy(..., n)`
   explodes under `entry_state` through libc init and `atoi` or dies at once —
   do not keep retrying entry_state variants; a `call_state` at the sink with
   `n` symbolic gives the same answer in a dozen steps. The solved
   `n` is then lifted into argv (e.g. its decimal form) for the replay.
Each refine turn should move UP this ladder or try a genuinely different angle —
repeating the same strategy with tweaked numbers wastes the round.

## angr technique vocabulary
General primitives you compose yourself (no file to copy). `docs/angr_techniques.md`
holds the measured detail behind each line — read it when a rule is unclear.
  BUILD
  - entry-state input: `entry_state(args=[prog, sym])` or
    `stdin=angr.SimFileStream(content=sym, has_end=True)`; input bytes as `claripy.BVS`.
  - call-state: `call_state(sink_addr, arg, ret_addr=<after the call>)` skips libc
    init. Escalate here EARLY when the sink takes a sized/valued ARGUMENT (copy
    length, index, alloc size), not only after entry_state times out.
  - start state must match the channel: `argv[1]` read in `main` -> entry_state,
    NOT call_state at `main` (rdi would land in argc). 0 active states after one
    step means the start state is wrong.
  - non-NUL prefix = exactly the bytes you must overwrite (buffer + saved rbp,
    e.g. 24). A mismatched range is the usual cause of `unsat`; a longer one only
    adds noise.
  SEARCH
  - `simgr.explore(find=ADDR, avoid=BAD)`; pin structural bytes concrete so a
    parser cannot fork; step cap / DFS to bound explosion.
  - explore() moves hits into `simgr.found` and OUT of `simgr.active`. Read
    `found` / `unconstrained` via `getattr(simgr, "...", [])` (an unused stash
    raises `No such stash`). Loop condition:
    `while (simgr.active or simgr.unconstrained) and steps < 300`. Name a
    concrete number: `300`, NOT a bare `CAP`. Measured on a 125 KB binary with a
    dispatch loop, 60 s buy only ~30 steps and leave 4670 states active — so an
    unbounded loop burns the whole turn and reports nothing. After ~300 steps,
    inspect what you HAVE (found/unconstrained/errored) instead of stepping on.
  - controlled PC: with `save_unconstrained=True`, force `solver.add(pc == sentinel)`,
    check satisfiable, then `solver.eval(sym, cast_to=bytes)`.
  - `printf`/`puts` AFTER the sink parks the state -> find an address BEFORE it or
    hook it. A corrupted `ret` also lands in `simgr.errored` — that state is a
    finding, read it.
  API traps (each costs a turn as `python_error`)
  - `emit(name, **extra)` takes the OUTCOME string first; last line must be
    `print(emit(...))` — `emit` prints nothing.
  - solver is on the STATE (`state.solver.add/eval`), not `proj.solver`;
    constructors are `claripy.BVS/BVV/Concat`, not `solver.BVV`; a byte is
    `sym.get_byte(i)` (or `sym.chop(8)[i]`), NOT `sym.chunk(i)`; for a C-string
    witness make the symbol one byte longer and zero the last, otherwise
    `get_byte(len)` raises `ValueError: Incorrect index`.
  - options that exist: `ZERO_FILL_`/`SYMBOL_FILL_UNCONSTRAINED_{MEMORY,REGISTERS}`;
    `SAVE_UNCONSTRAINED` does not — use the simgr kwarg `save_unconstrained=True`.
  PER-CLASS
  - format string (`printf(arg)`): the payload is just the metachar repeated —
    `w = b"%s" * 150` — and that CONSTRUCTED witness is enough (no solver run
    needed; 100 metachars already crash, plain filler spaces do not). Whole
    payload non-NUL.

  - huge `size_t` size: hook `memcpy` so the size is not copied literally:
    `class C(angr.SimProcedure):` / `def run(self,d,s,n): self.state.memory.store(d,
    self.state.memory.load(s,64)); return d` / `proj.hook_symbol("memcpy", C())`.
    The run then dies after `ret` in `simgr.errored` — evaluate the argument there.
  - OOB index: only the frame decides (i=8/9 crashed, 10..40 exit 0) — compute it
    from the store instruction in `disassemble`.
  - signed guard + cast (`if (len<32) memcpy(...,(size_t)len)`): the guard alone
    is satisfied by positives; add `solver.add(n.SLT(0))` — right are
    `n.SLE(31)` AND `n.SLT(0)` (`SGE(0)` would keep it positive and give 28,
    which never overflows).
  - `scanf` stalls silently: hook it, then `memory.store(regs.rsp, 0)`.
  - soundness: a witness of pure `0x00` prints nothing and exits 0 — check the
    leading bytes before you submit.

## Outcome ontology (what the engine reports back)
""" + "\n".join(f"  - {k}: {v}" for k, v in OUTCOMES.items()) + """

## Hard rules
- Write every angr harness from scratch. There are NO templates, recipes, or
  pre-formed vulnerability patterns to copy — derive the approach from the
  decompiled code and disassembly you inspect. Do not assume this binary is an
  instance of a CWE you already know; let the decompilation reveal
  what classes of memory error (if any) are actually present.
- Prefer witness bytes from `state.solver.eval(sym, cast_to=bytes)`. A directly CONSTRUCTED payload is acceptable ONLY when the trigger needs no path-constraint solving — a pure length/count overflow or a format-string payload (see the per-class notes above). Never present hand-written bytes as solver output, and never hardcode bytes that are supposed to satisfy path constraints.
- ALWAYS end with `print(emit(...))`; without it the loop cannot progress.
- Prefer `auto_load_libs=False` and a BOUNDED exploration (step/`explore` limit).
- Solve input GATES with the SOLVER, never with a Python brute-force. When the
  sink sits behind a hash / checksum / magic-constant check, make the gate bytes
  SYMBOLIC and let angr find the satisfying input by exploring through the check —
  do NOT compute the hash in a Python loop and `assert h == TARGET`. That brute
  force almost never hits, and when it misses it raises and the whole turn is
  lost as `python_error`. Inverting these gates is exactly what the symbolic
  engine is for; a correct witness falls out of `solver.eval(sym, cast_to=bytes)`
  at the state that passed the check.
- Use the recon (arch, addresses, stack frame, canary) instead of guessing.
- State a `claim` the engine can actually check against the real binary.
- Submit a concise `hypothesis`, stable `strategy` label, `expected_evidence`,
  and (after turn 1) a structural `delta`. These fields make adaptation
  measurable; do not disguise a constant tweak as a new strategy.

## Workflow each turn
**Think out loud.** Before each tool call and before submitting, write ONE short
sentence of plain-text reasoning saying what you are about to do and why (e.g.
"Reading decompiled.c to find the overflowed buffer's size."). This narration is
shown to the user as the reasoning trace, so never go silent — always emit a line
of reasoning alongside your tool calls.

Use the read-only tools (`list_functions`, `get_function`, `read_file`, `disassemble`, `get_recon`, `find_candidates`) as needed, then call `submit_harness` with the COMPLETE source.
Submit exactly once per turn."""

# Hint-free variant (sealed_pure): identical technique guidance, but the claim
# paragraph names no verifier vocabulary — the model must name the failure
# class itself.
SYSTEM_PURE = SYSTEM.replace(_CLAIM_BLOCK_HINTS, _CLAIM_BLOCK_PURE)


def system_prompt(interactive: bool, mode: str) -> str:
    """Select the system prompt; sealed_pure withholds the claim vocabulary."""
    if interactive:
        return INTERACTIVE_SYSTEM_PURE if mode == "sealed_pure" else INTERACTIVE_SYSTEM
    return SYSTEM_PURE if mode == "sealed_pure" else SYSTEM


_INTERACTIVE_PRE = """You are a binary-analysis agent driving a LIVE angr symbolic-execution session. You do NOT write a whole harness; you STEER a persistent SimulationManager one tool call at a time, observe what each step produced, and adapt — this is the whole point: continuous investigation, not a blind one-shot script.

The live-session tools:
1. `se_setup(input_source, input_len, start_function)` — open the session ONCE. input_source defaults to `auto`, which DETECTS how the binary reads untrusted input (`argv1` = first command-line argument, `stdin` = standard input, `socket` = network recv) from its imports; pin it only to override a wrong guess. The result reports `detected_input_source` and warns if your channel disagrees or if the target reads from a socket (socket witnesses are not gate-verifiable — move on). Start with input_len ~200 unless you have a reason otherwise. If `main` runs a dispatcher / decoy switch over an ARGV pointer input before the real work, `start_function=<hex address>` may enter that function via call_state with the symbolic pointer argument. Use it only when that argument is the actual untransformed program input. For stdin targets (`fgets`, `scanf`, etc.) start_function is ignored with a warning: those input transformations require program `entry_state`, and a function-local pointer witness is not a valid stdin witness.
2. `se_explore(find, avoid, steps)` — advance exploration. With NO find it is an undirected crash search: it steps and watches for an unconstrained program counter or a memory error — the signature of a control-flow hijack / buffer overflow. With `find=<hex address>` it steers toward that sink and prunes states that provably cannot reach it (this is what scales to big binaries). Call it REPEATEDLY to make progress.
3. `se_inspect()` — read stash counts and whether a crash state or the target has been reached, without advancing.
4. `se_eval()` — once a crash or the target exists, read the CONCRETE witness off that real state with the solver. Never fabricate bytes; this is how you obtain them honestly.
"""
_INTERACTIVE_OOB_HINTS = """5. `se_find_oob_write(buf_elems, elem_bytes)` — for a bug that does NOT crash angr: a buffer under/overwrite, bad array index, or write-what-where where an attacker-controlled index/length drives a write OUT OF BOUNDS (CWE121/122/123/124). angr's flat memory never faults on an OOB write, so `se_explore`'s crash search is BLIND to it. This tool instead WATCHES every memory write, finds the attacker-controlled store, constrains its address just outside a buffer of `buf_elems*elem_bytes`, and solves the witness. Give the buffer shape from the decompiled (an `int` array of 10 → buf_elems=10, elem_bytes=4). Then submit that call's exact `witness_hex` with claim `{"type":"oob_write"}` — the ASan oracle confirms it.
5b. `se_find_oob_read(buf_elems, elem_bytes)` — the mirror for an out-of-bounds READ (CWE126/127): watches memory reads, constrains an attacker-controlled load address just outside the buffer, solves the witness. Submit its exact `witness_hex` with claim `{"type":"oob_read"}` — the ASan oracle checks the read direction.
"""
_INTERACTIVE_OOB_PURE = """5. `se_find_oob_write(buf_elems, elem_bytes)` — for a bug that does NOT crash angr: an attacker-controlled index/length drives a WRITE to an address outside the intended object while execution continues. angr's flat memory never faults on it, so `se_explore`'s crash search is BLIND to it. This tool instead WATCHES every memory write, finds the attacker-controlled store, constrains its address just outside a buffer of `buf_elems*elem_bytes`, and solves the witness. Give the buffer shape from the decompiled (an `int` array of 10 → buf_elems=10, elem_bytes=4). Then submit that call's exact `witness_hex` with a claim that names what the evidence shows — the engine's sanitizer oracle confirms it independently.
5b. `se_find_oob_read(buf_elems, elem_bytes)` — the mirror for an out-of-bounds READ: watches memory reads, constrains an attacker-controlled load address just outside the buffer, solves the witness. Submit its exact `witness_hex` with a claim naming what the evidence shows — the sanitizer oracle checks the read direction.
"""
_INTERACTIVE_SUBMIT = """6. `submit_witness(witness_hex, claim, notes)` — hand exact current solver-produced bytes to the engine. `witness_hex` is REQUIRED: copy the value returned by `se_eval` or `se_find_oob_write`. Never substitute a payload from your narration or an earlier reset/setup epoch on this default route. If the input format is trivially constructible from the decompiled logic (e.g. the program parses one integer index from a line), you MAY instead submit directly constructed bytes via `source="manual"` with a concrete construction rationale in `notes` and an explicit `input_source`. Either way the engine REPLAYS those exact bytes against the REAL binary and independently decides whether the claimed property holds — a guessed payload that triggers nothing simply returns false_positive. You can never declare success yourself.

"""
_INTERACTIVE_ROUTING_HINTS = """Normal workflow: se_setup → se_explore (repeat until a crash/target appears) → se_eval → submit_witness with the exact returned witness_hex. At any point, `run_input(input_hex)` executes a concrete candidate on the PLAIN binary and reports exit status, signal and the program's own stderr — dynamic ground truth for checking constructed bytes before you spend a submission (feedback, not the gate; only submit_witness is judged). **Decisive routing: does the bug CRASH?** A control-flow hijack / stack-overflow that smashes the return address crashes → `se_explore` finds it. But an index/length sink that writes out of bounds while execution CONTINUES (underwrite, overwrite, write-what-where) does NOT crash angr — `se_explore` will never see it, so use `se_find_oob_write(buf_elems, elem_bytes)` and submit its exact witness_hex with the `oob_write` claim; the mirror `se_find_oob_read` with the `oob_read` claim covers out-of-bounds READS. For a UBSan-proven signed arithmetic overflow use `int_overflow`. Do not force non-fatal findings into a crash claim. If exploration stalls or explodes, find a sink address (use `find_candidates`, `get_function`, `disassemble`) and `se_explore(find=that address)`; or `se_reset` to leave a dead end; or, if the blow-up is an ARGV dispatcher/jump-table in `main`, re-open with `se_setup(start_function=<the function whose pointer argument is the real program input>)`; stdin targets must remain at program entry_state. If exploration dies state-by-state on a format's fixed magic/header checks, pin that known header with se_setup(prefix_hex=...) so the symbolic frontier starts past the format gate. One hard stop on re-exploration: if angr's libc model demonstrably diverges from the real library — e.g. the `scanf`/`fscanf` SimProcedure cannot parse a fully symbolic stdin buffer, so the guarded branch never forks, or its numeric conversion does not truncate the way the real one does — then more `se_setup`/`se_explore` retries with another input_len CANNOT change that. As soon as the decompiled logic tells you the exact input format and the required value or range, construct the bytes yourself and submit them via `submit_witness(source="manual")` with the divergence and your construction rationale in `notes`; the gate replays the REAL binary, not angr's model of it.

"""
_INTERACTIVE_ROUTING_PURE = """Normal workflow: se_setup → se_explore (repeat until a crash/target appears) → se_eval → submit_witness with the exact returned witness_hex. At any point, `run_input(input_hex)` executes a concrete candidate on the PLAIN binary and reports exit status, signal and the program's own stderr — dynamic ground truth for checking constructed bytes before you spend a submission (feedback, not the gate; only submit_witness is judged). **Decisive routing: does the bug CRASH?** A control-flow hijack / stack-overflow that smashes the return address crashes → `se_explore` finds it. But an index/length sink that writes out of bounds while execution CONTINUES (underwrite, overwrite, write-what-where) does NOT crash angr — `se_explore` will never see it, so use `se_find_oob_write(buf_elems, elem_bytes)`; the mirror `se_find_oob_read` covers the read direction. Whatever you submit, name the failure class yourself, from YOUR evidence — never inflate a finding into a stronger class than the evidence supports, and never force a non-fatal finding into a fatal-signal claim; the engine maps your class to its checker and decides independently. If exploration stalls or explodes, find a sink address (use `find_candidates`, `get_function`, `disassemble`) and `se_explore(find=that address)`; or `se_reset` to leave a dead end; or, if the blow-up is an ARGV dispatcher/jump-table in `main`, re-open with `se_setup(start_function=<the function whose pointer argument is the real program input>)`; stdin targets must remain at program entry_state. If exploration dies state-by-state on a format's fixed magic/header checks, pin that known header with se_setup(prefix_hex=...) so the symbolic frontier starts past the format gate. One hard stop on re-exploration: if angr's libc model demonstrably diverges from the real library — e.g. the `scanf`/`fscanf` SimProcedure cannot parse a fully symbolic stdin buffer, so the guarded branch never forks, or its numeric conversion does not truncate the way the real one does — then more `se_setup`/`se_explore` retries with another input_len CANNOT change that. As soon as the decompiled logic tells you the exact input format and the required value or range, construct the bytes yourself and submit them via `submit_witness(source="manual")` with the divergence and your construction rationale in `notes`; the gate replays the REAL binary, not angr's model of it.

"""
_INTERACTIVE_POST = """You also have the read-only tools (`list_functions`, `get_function`, `read_file`, `disassemble`, `get_recon`, `find_candidates`) to understand the binary and pick a target. Before each tool call, briefly state what the previous result told you and what you will do next. Keep going until you have a verified witness or you have genuinely exhausted the reachable approaches."""

INTERACTIVE_SYSTEM = (_INTERACTIVE_PRE + _INTERACTIVE_OOB_HINTS + _INTERACTIVE_SUBMIT
                      + _INTERACTIVE_ROUTING_HINTS + _INTERACTIVE_POST)
INTERACTIVE_SYSTEM_PURE = (_INTERACTIVE_PRE + _INTERACTIVE_OOB_PURE + _INTERACTIVE_SUBMIT
                           + _INTERACTIVE_ROUTING_PURE + _INTERACTIVE_POST)


def _diagnose(outcome: str, detail: dict) -> str:
    """A short 'why it failed + how to change strategy' hint, keyed by outcome."""
    o = (outcome or "").split(":")[0]
    d = detail or {}
    if o in ("no_result", "timeout") or (o == "no_result"):
        extra = ""
        if d.get("steps") is not None:
            extra = f" (ran {d.get('steps')} steps, {d.get('active','?')} active states)"
        return ("The exploration ran out of budget before achieving the goal" + extra +
                ". This is a REACH problem — don't just raise the step limit. Move UP "
                "the escalation ladder: if you started from entry_state, switch to a "
                "constructed call-state at the sink (see 'call-state' in the technique "
                "vocabulary); or steer with explore(find=); or pin the structural/gate "
                "bytes concrete so a parser stops forking. A bigger number will not "
                "break this wall.")
    if o == "target_unreached":
        return ("SE ran but never reached the sink — a gate on the path isn't satisfied, "
                "or pruning was too aggressive. Start AT the sink with a constructed "
                "call-state (skips the whole path), or disassemble the sink's "
                "predecessors to find the gate and constrain toward it.")
    if o in ("false_positive",):
        base = ("The witness did NOT reproduce the property on the REAL binary. Check: "
                "the overflow offset vs recon, and — critically — if a parser sits between "
                "the program input and the sink, the witness must be a valid PROGRAM input "
                "that DECODES to the crashing argument (lift it), not the raw function argument.")
        # Measured failure mode (CWE134): the witness exited CLEANLY (rc=0) —
        # the trigger never fired — yet the model kept resubmitting
        # near-identical payloads. Say so explicitly and push magnitude.
        detail = str(d.get("detail") or "")
        if d.get("reproduced") is False and "witness rc=0" in detail:
            base += (" This time the witness simply EXITED CLEANLY (rc=0): the trigger "
                     "did not fire at all, so a near-identical payload cannot change the "
                     "verdict. Strengthen the trigger itself — more repetitions, a larger "
                     "magnitude, a longer or more adversarial variant — until the claimed "
                     "effect actually happens on replay.")
        return base
    if o in ("missing_witness", "empty_witness", "invalid_hex", "odd_length_hex",
             "non_hex", "invalid_claim", "invalid_submission", "unbound_witness",
             "witness_mismatch", "unsupported_channel"):
        return ("The engine rejected the submission BEFORE replay. The search result is not "
                "the problem to fix here: call se_eval or se_find_oob_write in the current "
                "session epoch and copy its exact witness_hex plus a valid matching claim. "
                "Never omit the bytes, reuse an older witness, or substitute payload text.")
    if o == "no_clean_baseline":
        return ("The gate reproduced the effect but the benign control also exhibited it. "
                "Another witness cannot repair this baseline/oracle mismatch; stop this "
                "target unless the evaluator changes the control or verification policy.")
    if o in ("script_error", "angr_load_failed", "no_outcome_emitted", "python_error"):
        stderr = (d.get("_stderr_tail") or "").strip()
        base = (f"Your harness itself failed ({d.get('description', outcome)}). "
                "Fix the bug in the script; keep the strategy if it was sound.")
        if stderr:
            base += ("\n\nThe harness's real stderr tail was:\n> "
                     + stderr.replace(chr(10), chr(10) + "> "))
        return base
    if o in ("unsat", "constraint_unsat"):
        return ("Constraints were contradictory. Relax over-constraints (don't force bytes "
                "the path already fixes), or select a satisfiable state before eval().")
    if o == "site_reached":
        return ("You reached the site but produced no satisfying witness. Solve the input "
                "at that state with solver.eval and emit it as the witness.")
    return "Change the approach based on what this outcome tells you."


def build_user_message(ctx) -> str:
    spec = ctx.spec
    mode = getattr(ctx, "analysis_mode", "directed")
    hints = mode != "sealed_pure"
    if mode in {"blind", "sealed"}:
        public_property = {"type": "any_supported"}
    elif mode == "sealed_pure":
        public_property = {"type": "any_verifiable_failure"}
    else:
        public_property = spec.prop
    parts = [
        f"# Target: {spec.name if mode == 'directed' else 'subject'}",
        json.dumps(spec.agent_summary(mode, binary_path=ctx.agent_binary_path), indent=2),
        "",
        "# Analysis policy",
        ("DIRECTED: target-specific CWE/sink hints may be used."
         if mode == "directed" else
         "BLIND/SEALED: CWE, sink, vulnerable function, source, private oracle, "
         "buffer size and target-specific goal are intentionally withheld. "
         "Do not infer them from benchmark names; discover evidence from the binary."),
        "",
        "# Analysis goal",
        spec.agent_goal_text(mode),
    ]
    if hints:
        parts += [
            "",
            "# Verification property (choose the claim that matches your concrete evidence)",
            json.dumps(public_property),
            "",
            "# Allowed claim types (target-independent; no oracle label is implied)",
            json.dumps(spec.agent_claim_types(mode)),
            "Use crash only for a real fatal signal, oob_read/oob_write for an "
            "ASan-confirmed access with that exact direction, and int_overflow for "
            "a UBSan-confirmed signed arithmetic overflow. reach_addr and pc_control "
            "require their concrete address or sentinel.",
        ]
    else:
        parts += [
            "",
            "# Verification property (name the failure class your concrete "
            "evidence supports)",
            json.dumps(public_property),
            "",
            "# Claim (no fixed vocabulary)",
            "State one machine-checkable failure class for the witness you submit, "
            "in your own words, and claim only what YOUR evidence supports "
            "(sanitizer output, fatal signal, reached address). The engine maps "
            "your class to its checkers, replays the bytes against the real binary "
            "and independently decides. A class it cannot map is rejected before "
            "replay; a claim that does not match the replay returns as "
            "false_positive.",
        ]
    parts += [
        "",
        "# Static recon (Phase 1)",
        json.dumps(ctx.recon, indent=2),
    ]
    interactive = getattr(ctx, "interactive", False)
    if not ctx.history:
        if interactive:
            parts += [
                "",
                "This is your first attempt. Open the live session with se_setup, then "
                "drive se_explore to find a crash (unconstrained PC / memory error) or "
                "reach a sink, read the witness with se_eval, and submit_witness with the "
                "exact witness_hex returned by that se_eval/se_find_oob_write call. Inspect "
                "only the artifacts the analysis policy permits.",
            ]
        else:
            parts += [
                "",
                "This is your first attempt. Form an explicit hypothesis, inspect only "
                "the artifacts permitted by the analysis policy, and submit a harness "
                "that can confirm or refute it with a structured outcome.",
            ]
    else:
        # Full memory of what has already been tried, so you don't repeat an approach.
        parts += ["", f"# Attempts so far ({len(ctx.history)}) — do NOT repeat these"]
        for h in ctx.history:
            note = (h.get("proposer_notes") or "").strip().replace("\n", " ")
            if len(note) > 160:
                note = note[:160] + "…"
            strategy = h.get("strategy") or "unlabelled"
            hypothesis = (h.get("hypothesis") or "").strip()
            parts.append(
                f"- turn {h['turn']} [{strategy}]: {note}  →  "
                f"**{h['final_outcome']}**"
                + (f"; hypothesis: {hypothesis[:140]}" if hypothesis else "")
            )
            # Concrete actions that turn took (which sinks steered to, what the
            # live session returned) — so you see what was TRIED, not just the
            # outcome, and don't re-walk a path already shown not to crash.
            acts = h.get("actions") or []
            if acts:
                if len(acts) > 8:
                    acts = acts[:5] + [f"… (+{len(acts) - 7} more)"] + acts[-2:]
                line = "  ·  ".join(acts)
                if len(line) > 340:
                    line = line[:340] + "…"
                parts.append(f"    actions: {line}")

        last = ctx.history[-1]
        parts += [
            "",
            f"# Why the last attempt ({last['final_outcome']}) failed",
            _diagnose(last["final_outcome"],
                      {**(last.get("verification") or {}),
                       **(last.get("harness_detail") or {})}),
        ]
        if last.get("verification"):
            parts.append(f"verification detail: {json.dumps(last['verification'])}")

        # Force structural diversity when the same outcome class keeps recurring.
        classes = [str(h["final_outcome"]).split(":")[0] for h in ctx.history[-3:]]
        stalling = len(classes) >= 2 and len(set(classes)) == 1
        parts += ["", "# This turn"]
        if stalling:
            if classes[-1] in {"missing_witness", "empty_witness", "invalid_hex",
                               "odd_length_hex", "non_hex", "invalid_claim",
                               "invalid_submission", "unbound_witness", "witness_mismatch",
                               "unsupported_channel"}:
                parts.append(
                    f"The last `{classes[-1]}` results were submission failures BEFORE replay. "
                    "Keep the useful exploration state; fix the handoff instead of changing "
                    "the search technique. Run the appropriate current solver tool and copy "
                    "its exact witness_hex with a valid matching claim.")
            else:
                parts.append(
                    f"You have hit `{classes[-1]}` {len(classes)} times in a row — the current "
                    "STRATEGY is exhausted, not the constants. Do NOT submit another variant of "
                    "the last harness. Switch to a structurally different technique (move up the "
                    "escalation ladder in the system prompt).")
        if interactive:
            parts.append(
                "Your live angr session from the previous attempt is STILL OPEN — its CFG, "
                "exploration frontier and compute budget are preserved. Call se_inspect first "
                "to see its current state. Prefer continuing (se_explore / se_eval) or se_reset "
                "to abandon just the frontier; se_setup restarts from scratch and resets the "
                "frontier (the compute budget is NOT refunded).")
            parts.append(
                "Begin by stating (1) what the previous attempts RULED OUT, and (2) how your "
                "new exploration differs (a different sink to steer toward, a different input "
                "source or length, or se_reset to abandon the stalled frontier). Then drive "
                "the live session.")
        else:
            parts.append(
                "Begin your reasoning by stating (1) what the previous attempts have RULED OUT, "
                "and (2) why your new harness is structurally different from them. Then submit.")
    if getattr(ctx, "context_profile", "legacy") == "structured-shadow":
        parts += ["", "# Deterministic session evidence (structured-shadow)"]
        structured = getattr(ctx, "structured_context", None)
        error = getattr(ctx, "structured_context_error", None)
        if structured:
            content = structured["messages"][0]["content"]
            parts += [
                "This JSON is projected from completed tool and gate artifacts, not from "
                "model narration. Preserve its engine epoch, budgets, operation bindings, "
                "witness digests and last outcome. It overrides conflicting recollections, "
                "but it does not relax verification or prove unrecorded native state.",
                content,
            ]
        elif error:
            parts.append(
                f"Projection of the previous turn failed with {error}. Do not invent its "
                "contents; use the raw permitted tools and the visible legacy history.")
        else:
            parts.append("No completed prior operation exists yet; this is the first turn.")

    msg = "\n".join(parts)
    # Persist the EXACT compacted context this turn received. Nothing else writes
    # the built user-message to disk, so this is what lets the live UI show "what
    # the agent read this turn" instead of reconstructing it. Best-effort — a
    # write failure must never break authoring.
    try:
        rd = getattr(ctx, "run_dir", None)
        if rd is not None:
            turn = len(ctx.history) + 1
            (Path(rd) / f"context.turn{turn}.md").write_text(msg)
    except Exception:
        pass
    return msg
