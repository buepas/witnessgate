"""The LLM action space (ConcoLLMic-style tool table, SYNTHESIS.md D.3).

Read-only inspection tools plus the terminal `submit_harness`. The proposer's
loop dispatches these; only `submit_harness` ends a turn. Verification is NOT a
tool — the engine owns it, so the LLM cannot reach it.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

from .spec import Spec

MAX_CHARS = 12000
_OBJDUMP_PAGE_LINES = 150   # ~10.5k chars/page, stays under MAX_CHARS
MAX_PAGE_CHARS = 4000

SCHEMAS = [
    {
        "name": "list_functions",
        "description": "Paged inventory of the binary's functions (name, address, "
                       "size, stack frame, callees). Start here instead of a "
                       "pre-ranked list: this is the raw map you explore yourself. "
                       "Page with the returned cursor.",
        "input_schema": {
            "type": "object",
            "properties": {
                "cursor": {"type": "string", "description": "opaque cursor from a previous page"},
                "limit": {"type": "integer", "description": "entries per page (default 40, max 200)"},
                "contains": {"type": "string", "description": "only names containing this substring"},
                "callers_of": {"type": "string", "description": "only functions that call this name"},
                "min_size": {"type": "integer", "description": "only functions at least this many bytes"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_function",
        "description": "One function on demand: metadata, decompiled body and its "
                       "direct callees/callers. The decompilation happens for THIS "
                       "function only; a failed body is a partial error, not the "
                       "end of the analysis.",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "function name or 0x address"},
                "max_chars": {"type": "integer", "description": "body cap (default 6000)"},
            },
            "required": ["name"], "additionalProperties": False,
        },
    },
    {
        "name": "get_recon",
        "description": "Return the static recon (arch, PIE, canary, sink/entry "
                       "facts permitted by the run's analysis policy and the "
                       "public target contract.",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "read_file",
        "description": "Read a file under the target directory (e.g. decompiled.c, "
                       "symbols.json, exploration.md). Paged: pass `offset` to "
                       "continue past the returned `end`. Without an offset the "
                       "head is returned; default page is ~4k chars.",
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "path relative to the target dir"},
                "offset": {"type": "integer", "description": "byte offset to start at"},
                "limit": {"type": "integer", "description": "max chars this page (default 4000, max 12000)"},
            },
            "required": ["path"], "additionalProperties": False,
        },
    },
    {
        "name": "disassemble",
        "description": "objdump -d of the target binary. Optionally slice to one "
                       "function by name or address. Long function slices are PAGED: "
                       "the result says '[name lines X-Y of N]' and you continue with "
                       "`offset` — mid-function code is always reachable, never cut "
                       "off at the function head. A hex address returns a window "
                       "around that exact point. In blind/sealed mode, an empty "
                       "request returns an entry-point slice, not a full dump. "
                       "Runs in the target's exec environment.",
        "input_schema": {
            "type": "object",
            "properties": {
                "function": {"type": "string", "description": "function name or hex address to slice to (optional)"},
                "offset": {"type": "integer", "description": "line offset to continue a long function slice (optional)"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "find_candidates",
        "description": "Exploratory static sink-candidate scan: return a RANKED list "
                       "of plausible exploitable conditions found in the binary (each "
                       "with its dangerous call, function, stack-frame size, input "
                       "source and a score with reasons). It is CWE-agnostic — a true "
                       "structural scan, NOT bounded by any pre-chosen vulnerability "
                       "class. Use it to choose WHICH condition to attack next: call it "
                       "before authoring a harness, but treat it as evidence to build "
                       "on, not a limit — you may also attack conditions it did not flag.",
        "input_schema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "max candidates to return (default 8)"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "submit_harness",
        "description": "Submit the COMPLETE source of harness.py for this turn. "
                       "Ends the turn. The engine will run and verify it.",
        "input_schema": {
            "type": "object",
            "properties": {
                "source": {"type": "string", "description": "the full harness.py source"},
                "notes": {"type": "string", "description": "one line on what you changed and why"},
                "hypothesis": {"type": "string", "description": "what must be true for this attempt to work"},
                "strategy": {"type": "string", "description": "short stable strategy label, e.g. entry-crash-search or call-state-lift"},
                "expected_evidence": {"type": "string", "description": "which outcome would confirm or refute the hypothesis"},
                "delta": {"type": "string", "description": "how this differs structurally from the previous failed attempt"},
            },
            "required": ["source"], "additionalProperties": False,
        },
    },
]

# --- interactive angr tools (the autonomy redesign, UMBAU scope §3.1) --------
# A LIVE SimulationManager the agent drives one call at a time, instead of
# authoring a whole harness blind. Exposed only when the ToolBox is interactive.
# A witness found here is NOT trusted: submit_witness hands it to the same
# verification gate, which replays it against the real binary.
SE_SCHEMAS = [
    {
        "name": "se_setup",
        "description": "Open a LIVE angr symbolic-execution session on the target "
                       "binary and create a symbolic program input. Call this ONCE "
                       "before any other se_* tool. input_source defaults to 'auto', which "
                       "DETECTS the channel from the binary's imports (argv1 = first "
                       "command-line argument, stdin = standard input, socket = network "
                       "recv); pin it only to override a wrong guess. The result reports "
                       "detected_input_source, and warns if your channel disagrees with it "
                       "or if the target reads from a socket (not gate-verifiable). The "
                       "session PERSISTS across "
                       "your tool calls this turn, so you steer exploration step by step "
                       "rather than writing a whole harness up front. OPTIONAL "
                       "start_function enters at a function (address or symbol) via "
                       "call_state, treating its first pointer argument as the symbolic "
                       "input buffer — the fast path past heavy program prologues into the "
                       "parser you actually want to explore. For stdin targets this is "
                       "honest only when the program copies stdin verbatim into that "
                       "buffer (byte identity); the gate replays every witness from "
                       "program entry and rejects anything else. A wrong choice is cheap: "
                       "se_reset(start_function=...) re-enters elsewhere, "
                       "se_reset('entry') returns to program entry. OPTIONAL "
                       "prefix_hex pins the first input bytes to concrete values "
                       "(hex string, e.g. a fixed file signature the parser "
                       "checks first) while the rest stays symbolic — this lets "
                       "exploration start PAST the format's magic/header checks "
                       "instead of dying state-by-state on them. The pinned "
                       "bytes are part of every witness the solver produces, so "
                       "a pinned witness still verifies from program entry.",
        "input_schema": {
            "type": "object",
            "properties": {
                "input_source": {"type": "string", "enum": ["auto", "argv1", "stdin", "socket"],
                                 "description": "where the symbolic input is injected; "
                                 "'auto' (default) detects it from the binary"},
                "input_len": {"type": "integer", "description": "symbolic input length in "
                              "bytes (default 200, max 65536; larger inputs cost memory — "
                              "the session stops with 'memory_budget' past its RSS ceiling)"},
                "start_function": {"type": "string", "description": "optional: hex address "
                                   "(e.g. 0x401180) or symbol name of a function to enter at "
                                   "via call_state, its pointer arg = the symbolic input; "
                                   "omit to start at the program entry"},
                "prefix_hex": {"type": "string", "description": "optional: hex bytes to pin "
                               "at the input head (concrete prefix, rest stays symbolic); "
                               "must fit within input_len"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "se_explore",
        "description": "Advance the live exploration. With no arguments it runs an "
                       "UNDIRECTED crash search: it steps the manager and watches for an "
                       "unconstrained program counter or a memory error — the signature "
                       "of a control-flow hijack / overflow. Pass find=<hex address> to "
                       "steer toward a sink: a CFG is built and states that provably "
                       "cannot reach it are pruned, so the frontier stays bounded on "
                       "large binaries. Returns stash counts and why it stopped. Call it "
                       "repeatedly; it stops early on a crash or on reaching the target. "
                       "On a memory_budget or state_explosion stop with find set, the "
                       "result carries a reentry_suggestion: the concrete function your "
                       "target sits in, with a ready-made se_reset(start_function=...) "
                       "call — act on it instead of rebuilding the same entry-side "
                       "search that just hit the wall.",
        "input_schema": {
            "type": "object",
            "properties": {
                "find": {"type": "string", "description": "hex address of a sink to steer toward (optional)"},
                "avoid": {"type": "string", "description": "hex address to prune away from (optional)"},
                "steps": {"type": "integer", "description": "max steps to advance this call (default 300)"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "se_inspect",
        "description": "Report the current session state WITHOUT advancing it: stash "
                       "counts (active / deadended / errored / unconstrained), a sample "
                       "of active block addresses, whether a crash state or the target "
                       "has been reached, and whether a witness is ready.",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "se_eval",
        "description": "Read a CONCRETE witness off the best crashing or reached state "
                       "with the constraint solver (solver.eval). This is the correct, "
                       "non-fabricated way to get the input bytes: they are whatever "
                       "drives execution into that real state. Returns the witness as "
                       "hex — solver-produced bytes are always COMPLETE, unlike "
                       "hand-written payloads that risk eliding long byte runs. "
                       "Requires se_explore to have produced a crash "
                       "(unconstrained/errored) or reached the target first.",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "se_find_oob_write",
        "description": "Find a NON-FAULTING out-of-bounds write (buffer under/overwrite, "
                       "write-what-where) that the crash search is BLIND to — angr's flat "
                       "memory never faults on an OOB write. It watches every memory write; "
                       "when a write's address is attacker-controlled it constrains that "
                       "address just OUTSIDE a buffer of buf_elems*elem_bytes and solves the "
                       "input. Give buf_elems / elem_bytes from the decompiled buffer (an "
                       "int[10] -> buf_elems=10, elem_bytes=4). On success call submit_witness "
                       "with claim {\"type\":\"oob_write\"}; the ASan oracle confirms it. Use "
                       "this for CWE121/122/123/124 index/length sinks where nothing crashes. "
                       "On success, copy its exact witness_hex into submit_witness.",
        "input_schema": {
            "type": "object",
            "properties": {
                "buf_elems": {"type": "integer", "description": "element count of the target buffer (default 10)"},
                "elem_bytes": {"type": "integer", "description": "bytes per element (int=4, char=1; default 4)"},
                "steps": {"type": "integer", "description": "max steps to search (default 3000)"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "se_find_oob_read",
        "description": "Find a NON-FAULTING out-of-bounds READ (buffer over/underread, "
                       "bad array index) that the crash search is BLIND to — angr's flat "
                       "memory never faults on an OOB read. It watches every memory read; "
                       "when a read's address is attacker-controlled it constrains that "
                       "address just OUTSIDE a buffer of buf_elems*elem_bytes and solves "
                       "the input. Give buf_elems / elem_bytes from the decompiled buffer "
                       "(an int[10] -> buf_elems=10, elem_bytes=4). On success call "
                       "submit_witness with claim {\"type\":\"oob_read\"}; the ASan oracle "
                       "confirms the READ direction (an oob_write witness cannot satisfy "
                       "it). Use this for CWE126/127 index sinks where nothing crashes. "
                       "On success, copy its exact witness_hex into submit_witness.",
        "input_schema": {
            "type": "object",
            "properties": {
                "buf_elems": {"type": "integer", "description": "element count of the target buffer (default 10)"},
                "elem_bytes": {"type": "integer", "description": "bytes per element (int=4, char=1; default 4)"},
                "steps": {"type": "integer", "description": "max steps to search (default 3000)"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "se_reset",
        "description": "Abandon the current frontier and rebuild the session (the CFG is "
                       "kept). Use it to leave a dead end and steer toward a different "
                       "target. Optionally pass start_function (address or symbol) to "
                       "re-enter at a different function, or the string 'entry' to go "
                       "back to the program entry state. After a memory_budget stop, "
                       "re-entering at your target function with start_function is "
                       "usually far cheaper than re-exploring from the ELF entry.",
        "input_schema": {"type": "object",
                         "properties": {
                             "start_function": {"type": "string", "description":
                                                "optional: function to re-enter at, or "
                                                "'entry' for the program entry state"},
                         },
                         "additionalProperties": False},
    },
    {
        "name": "run_input",
        "description": "Run a concrete candidate input against the PLAIN target "
                       "binary (no sanitizer, no symbolication) over the current "
                       "input channel and observe what the real program does: "
                       "exit status, fatal signal if it crashed, and the "
                       "program's own stderr excerpt. This is dynamic ground "
                       "truth — use it to check whether constructed bytes are "
                       "accepted at all, how the program reacts, or whether the "
                       "plain build crashes, before spending a submit_witness. "
                       "It is NOT the verification gate: a crash here "
                       "establishes nothing by itself, and a clean exit does "
                       "NOT refute a memory error (unsanitized builds often "
                       "survive subtle corruption that the gate's instrumented "
                       "build catches). Only submit_witness is judged.",
        "input_schema": {
            "type": "object",
            "properties": {
                "input_hex": {"type": "string", "description": "candidate input "
                              "bytes as a hex string (max 262144 bytes decoded)"},
                "input_source": {"type": "string", "enum": ["argv1", "stdin"],
                                 "description": "delivery channel; default is the "
                                 "live session's channel, else the spec's"},
                "timeout_s": {"type": "integer", "description": "execution timeout "
                              "in seconds (default 15, max 60)"},
            },
            "required": ["input_hex"], "additionalProperties": False,
        },
    },
    {
        "name": "submit_witness",
        "description": "Finish the turn by submitting a witness the engine REPLAYS against "
                       "the real binary — it independently decides whether the claim holds, "
                       "you can never declare success yourself. Default route (source "
                       "'session'): the EXACT witness_hex returned by the current se_eval, "
                       "se_find_oob_write or se_find_oob_read call — copy the bytes; never "
                       "omit them, describe a different payload, or reuse an older witness "
                       "after reset/setup. Explicit manual route (source 'manual'): bytes you "
                       "constructed directly from the program's input logic — requires a "
                       "concrete construction rationale in notes and the delivery channel "
                       "(input_source, or the session's detected one). Both routes need the "
                       "claim matching those exact bytes: crash, oob_write, oob_read, "
                       "int_overflow, reach_addr or pc_control; a wrong claim or dead bytes "
                       "come back as false_positive. Long payloads: pass witness as a "
                       "parts array (hex parts + repeat runs) instead of eliding "
                       "byte runs from a hex string — the replay executes exactly the "
                       "bytes you submit, and a truncated prefix cannot crash.",
        "input_schema": {
            "type": "object",
            "properties": {
                "witness": {"type": ["string", "array"], "description": "REQUIRED exact solver-produced witness bytes copied from the current se_eval / se_find_oob_write / se_find_oob_read result — either the hex string (\"1f8b...\") as returned or, for payloads with long uniform runs, a parts array: an ordered list of {\"hex\": \"1f8b...\"} and/or {\"repeat\": {\"byte\": \"00\", \"count\": 256}} parts the engine concatenates into the exact bytes. Never omit this field, never elide byte runs, never substitute hand-made bytes; the replay executes exactly these bytes.",
                            "items": {"type": "object"}},
                "claim": {"type": "object", "description": "machine-checkable claim, e.g. {\"type\":\"crash\"}"},
                "notes": {"type": "string", "description": "REQUIRED one line on what you demonstrated; on the manual route this is the concrete construction rationale (e.g. 'fgets parses a decimal index; 10 exceeds int data[10]')"},
                "source": {"type": "string", "enum": ["session", "manual"],
                           "description": "'session' (default): bytes bound to the current solver witness. 'manual': explicitly constructed bytes with rationale; same independent replay."},
                "input_source": {"type": "string", "enum": ["argv1", "stdin"],
                                 "description": "delivery channel for the bytes; manual route only (the session route uses the live session's channel)"},
            },
            "required": ["witness", "claim", "notes"],
            "additionalProperties": False,
        },
    },
]

# sealed_pure description overrides: identical tool behaviour, but the text
# names no claim types and no CWE classes — the model must name the failure
# class itself; the gate's normalizer maps it back evaluator-side.
_PURE_DESCRIPTIONS = {
    "se_find_oob_write": (
        "Find a NON-FAULTING out-of-bounds write (buffer under/overwrite, "
        "write-what-where) that the crash search is BLIND to — angr's flat "
        "memory never faults on an OOB write. It watches every memory write; "
        "when a write's address is attacker-controlled it constrains that "
        "address just OUTSIDE a buffer of buf_elems*elem_bytes and solves the "
        "input. Give buf_elems / elem_bytes from the decompiled buffer (an "
        "int[10] -> buf_elems=10, elem_bytes=4). On success submit the exact "
        "witness_hex with a claim naming what the evidence shows; the engine's "
        "sanitizer oracle confirms it independently. Solver-produced bytes are "
        "always COMPLETE — submit them in full; bytes not inside witness_hex "
        "cannot take effect. Use this for index/length sinks where nothing "
        "crashes."),
    "se_find_oob_read": (
        "Find a NON-FAULTING out-of-bounds READ (buffer over/underread, "
        "bad array index) that the crash search is BLIND to — angr's flat "
        "memory never faults on an OOB read. It watches every memory read; "
        "when a read's address is attacker-controlled it constrains that "
        "address just OUTSIDE a buffer of buf_elems*elem_bytes and solves the "
        "input. Give buf_elems / elem_bytes from the decompiled buffer (an "
        "int[10] -> buf_elems=10, elem_bytes=4). On success submit the exact "
        "witness_hex with a claim naming what the evidence shows; the engine's "
        "sanitizer oracle confirms the READ direction independently. "
        "Solver-produced bytes are always COMPLETE — submit them in full; "
        "bytes not inside witness_hex cannot take effect. Use this for index "
        "sinks where nothing crashes."),
    "submit_witness": (
        "Finish the turn by submitting a witness the engine REPLAYS against "
        "the real binary — it independently decides whether the claim holds, "
        "you can never declare success yourself. Default route (source "
        "'session'): the EXACT witness_hex returned by the current se_eval or "
        "se_find_oob_write call — copy the bytes; never omit them, describe a "
        "different payload, or reuse an older witness after reset/setup. "
        "Explicit manual route (source 'manual'): bytes you constructed "
        "directly from the program's input logic — requires a concrete "
        "construction rationale in notes and the delivery channel "
        "(input_source, or the session's detected one). Both routes need a "
        "claim {\"type\": \"<class>\"} naming the failure class those exact "
        "bytes demonstrate — in your own words, only what your evidence "
        "supports; the engine maps it to its checkers. A wrong claim or dead "
        "bytes come back as false_positive. Long payloads: pass witness as a "
        "parts array (hex parts + repeat runs) instead of eliding byte runs "
        "from a hex string — the replay executes exactly the bytes you "
        "submit, and a truncated prefix cannot crash."),
}


class ToolBox:
    def __init__(self, spec: Spec, repo_root: str,
                 recon: dict | None = None, analysis_mode: str = "directed",
                 binary_path: str | Path | None = None,
                 interactive: bool = False, se_session=None, repeat_guard=None,
                 telemetry=None):
        self.spec = spec
        self.repo_root = repo_root
        self.recon = recon or {}
        self.analysis_mode = analysis_mode
        self.binary_path = Path(binary_path).resolve() if binary_path else spec.binary_path
        # Interactive mode exposes the live-angr tools (se_*) and submit_witness.
        self.interactive = interactive
        # An SESession passed in persists across TURNS (the proposer caches it per
        # run); otherwise one is created lazily and lives for this turn only (#5).
        self._se = se_session
        self._repeat_guard = repeat_guard
        self._telemetry = telemetry

    def schemas(self):
        import os as _os
        base = (SCHEMAS + SE_SCHEMAS) if self.interactive else SCHEMAS
        if self.interactive and _os.environ.get("ANGRLLM_DISABLE_SE", "").strip().lower() in ("1", "true", "yes"):
            # Matched no-SE ablation: hide all live symbolic execution tools (se_*)
            # while keeping static inspection, run_input, submit_witness, and gate identical.
            base = [s for s in base if not s["name"].startswith("se_")]
        if self.analysis_mode == "sealed_pure":
            # Hint-free variant: the tool surface stays (it is capability, not
            # oracle knowledge), but descriptions name no claim vocabulary.
            return [{**schema,
                     "description": _PURE_DESCRIPTIONS.get(schema["name"],
                                                           schema["description"])}
                    for schema in base]
        return base

    # -- live angr session (interactive mode) -------------------------------
    def _se_session(self):
        if self._se is None:
            from .se_session import SESession
            self._se = SESession(self.binary_path)
        return self._se

    def last_se_witness_hex(self) -> str | None:
        if self._se is not None and self._se.last_witness is not None:
            return self._se.last_witness.hex()
        return None

    def last_se_input_source(self) -> str | None:
        """The input channel the live session chose (argv1 | stdin), if any.

        Lets the agent's correction of a wrong auto-detected channel reach the
        replay instead of being silently overridden by the spec's guess (#2).
        """
        return self._se.input_source if self._se is not None else None

    def _default_input_source(self) -> str:
        # Let the live session auto-detect the channel from the binary. Its chosen
        # channel then propagates to the gate (last_se_input_source), so detection
        # keeps the witness verifiable on the channel the program actually reads,
        # and corrects specs whose input_source label is wrong (#5).
        return "auto"

    def _execute_se(self, name: str, inp: dict) -> str:
        import json as _json, os as _os
        if _os.environ.get("ANGRLLM_DISABLE_SE", "").strip().lower() in ("1", "true", "yes"):
            return _json.dumps({"ok": False, "error": "symbolic execution is disabled in this no-SE ablation arm"})
        se = self._se_session()
        if name == "se_setup":
            src = inp.get("input_source") or self._default_input_source()
            res = se.setup(input_source=src, input_len=int(inp.get("input_len") or 200),
                           start_function=inp.get("start_function"),
                           prefix_hex=inp.get("prefix_hex"))
            return _json.dumps(res, default=str)
        # Robustness: agents sometimes jump straight to explore/inspect/eval without
        # opening the session. Auto-open it with the spec's channel so they don't
        # flail on "call se_setup first" (observed on some Juliet cases).
        note = None
        if se.simgr is None and name in ("se_explore", "se_inspect", "se_eval",
                                         "se_reset", "se_find_oob_write",
                                         "se_find_oob_read"):
            se.setup(input_source=self._default_input_source(), input_len=200)
            note = (f"auto-opened the session (detected input_source="
                    f"{se.input_source!r}); call se_setup to change it")
        if name == "se_explore":
            res = se.explore(find=inp.get("find"), avoid=inp.get("avoid"),
                             steps=int(inp.get("steps") or 300))
        elif name == "se_inspect":
            res = {"ok": True, **se.status()}
        elif name == "se_eval":
            res = se.eval_witness()
        elif name == "se_find_oob_write":
            res = se.find_oob_write(buf_elems=int(inp.get("buf_elems") or 10),
                                    elem_bytes=int(inp.get("elem_bytes") or 4),
                                    steps=int(inp.get("steps") or 3000))
        elif name == "se_find_oob_read":
            res = se.find_oob_read(buf_elems=int(inp.get("buf_elems") or 10),
                                   elem_bytes=int(inp.get("elem_bytes") or 4),
                                   steps=int(inp.get("steps") or 3000))
        elif name == "se_reset":
            res = se.reset(start_function=inp.get("start_function"))
        else:
            res = {"ok": False, "error": f"unknown se tool {name}"}
        if note and isinstance(res, dict):
            res["note"] = note
        return _json.dumps(res, default=str)

    def execute(self, name: str, inp: dict) -> str:
        started = self._telemetry.start() if self._telemetry is not None else None
        out = self._execute(name, inp)
        repeat = False
        if self._repeat_guard is not None:
            notice = self._repeat_guard.observe(name, inp, out)
            if notice is not None:
                from .loopguard import add_repeat_notice
                out = add_repeat_notice(out, notice)
                repeat = True
        if self._telemetry is not None:
            import json
            success = not out.startswith("error:")
            try:
                decoded = json.loads(out)
                if isinstance(decoded, dict):
                    success = decoded.get("ok") is not False and not decoded.get("error")
            except (ValueError, TypeError):
                pass
            self._telemetry.event(
                "tool", started, tool=name, success=success, repeat_guard=repeat,
                result_digest=hashlib.sha256(out.encode()).hexdigest())
        return out

    # -- dynamic ground truth (interactive mode) -----------------------------
    _RUN_INPUT_MAX_BYTES = 262144

    def _run_input_tool(self, inp: dict) -> str:
        """Execute a candidate input on the PLAIN binary and report behaviour.

        Deliberately reuses the gate's own replay transport
        (verifier._replay_with_input) with the default binary — never the
        sanitizer oracle build, whose diagnostics would hand the agent the
        gate's private evidence. The channel follows the live session's
        detected input source (else the spec's), mirroring how a submitted
        witness would be delivered.
        """
        import json as _json
        hexs = str(inp.get("input_hex") or "").strip()
        try:
            data = bytes.fromhex(hexs)
        except ValueError:
            return _json.dumps({"ok": False, "error": "input_hex is not valid hex"})
        if not data:
            return _json.dumps({"ok": False, "error": "input_hex decoded to zero bytes"})
        if len(data) > self._RUN_INPUT_MAX_BYTES:
            return _json.dumps({"ok": False,
                                "error": f"input too large ({len(data)} bytes > "
                                         f"{self._RUN_INPUT_MAX_BYTES})"})
        channel = (inp.get("input_source") or self.last_se_input_source()
                   or self.spec.exec.input_source)
        if channel not in ("argv1", "stdin"):
            return _json.dumps({"ok": False,
                                "error": f"channel {channel!r} is not executable "
                                         "(argv1|stdin only)"})
        timeout = max(1, min(int(inp.get("timeout_s") or 15), 60))
        from dataclasses import replace
        from . import verifier as _v
        spec = self.spec
        if channel != spec.exec.input_source:
            spec = replace(spec, exec=replace(spec.exec, input_source=channel))
        res = _v._replay_with_input(spec, self.repo_root, data, timeout)
        if res.returncode == _v.TIMEOUT_RC:
            return _json.dumps({"ok": False, "timeout": True,
                                "error": f"timed out after {timeout}s"})
        if res.returncode == _v.UNAVAILABLE_RC:
            return _json.dumps({"ok": False, "transport_error": True,
                                "error": res.stderr or "execution transport unavailable"})
        sig = _v._signal_name(res.returncode,
                              is_docker=self.spec.exec.is_docker)
        out = {"ok": True, "channel": channel, "input_len": len(data),
               "binary": Path(self.spec.binary_path).name, "sanitized": False,
               "returncode": res.returncode, "crashed": sig is not None,
               "signal": sig}
        err = (res.stderr or "").strip()
        if err:
            out["stderr_excerpt"] = err[:1500]
        return _json.dumps(out, default=str)

    def _execute(self, name: str, inp: dict) -> str:
        try:
            if self.interactive and name.startswith("se_"):
                return self._execute_se(name, inp)
            if self.interactive and name == "run_input":
                return self._run_input_tool(inp)
            if name == "get_recon":
                # Never recompute unrestricted recon here: that used to bypass
                # blind mode and leak the private sink/offset on demand.
                return _cap(str(self.recon) + "\n" +
                            str(self.spec.agent_summary(
                                self.analysis_mode, binary_path=self.binary_path)))
            if name == "find_candidates":
                return _cap(self._find_candidates(inp))
            if name == "list_functions":
                return self._list_functions(inp)
            if name == "get_function":
                return self._get_function(inp)
            if name == "read_file":
                rel = Path(inp["path"])
                if self.analysis_mode in {"blind", "sealed", "sealed_pure"}:
                    # Binary-derived artifacts are legitimate reverse
                    # engineering. Ground-truth source/spec/oracle files are not.
                    allowed = {"decompiled.c", "symbols.json"}
                    if rel.as_posix() not in allowed:
                        return ("error: blind policy denies this file; only "
                                "binary-derived decompiled.c and symbols.json are visible")
                root = self.spec.target_dir.resolve()
                p = (root / inp["path"]).resolve()
                if root not in p.parents and p != root:
                    return "error: path escapes the target directory"
                if not p.exists():
                    return f"error: {inp['path']} not found"
                text = p.read_text(errors="replace")
                if self.analysis_mode in {"blind", "sealed", "sealed_pure"}:
                    text = text.replace(str(self.spec.binary_path), str(self.binary_path))
                    text = text.replace(str(self.spec.target_dir), "<target>")
                # Paged so a large artifact is fully reachable instead of being
                # clipped at the first 12k chars forever.
                total = len(text)
                off = max(0, int(inp.get("offset") or 0))
                if off >= total and total:
                    return f"error: offset {off} past end (file is {total} chars)"
                lim = min(int(inp.get("limit") or MAX_PAGE_CHARS), MAX_CHARS)
                chunk = text[off:off + lim]
                end = off + len(chunk)
                head = (f"[{inp['path']} {off}-{end} of {total} chars]"
                        if off or end < total else "")
                tail = (f"\n[next offset={end} ({total - end} chars left)]"
                        if end < total else "")
                return (head + "\n" + chunk if head else chunk) + tail
            if name == "disassemble":
                return _cap(self._objdump(inp.get("function"),
                                          offset=int(inp.get("offset") or 0)))
            return f"error: unknown tool {name}"
        except Exception as e:
            return f"error: {type(e).__name__}: {e}"

    # ---- exploration: index first, read on demand -------------------------
    def _index(self) -> dict:
        """symbols.json as {name: {addr, size, frame, callees}} with a reverse map.

        Returns a plain structure or raises; callers turn the failure into a
        tool-level error string, never a crash of the whole analysis.
        """
        import json
        p = self.spec.target_dir / "symbols.json"
        if not p.exists():
            raise FileNotFoundError(
                "symbols.json missing — the run has no function index yet")
        raw = json.loads(p.read_text())
        callers: dict[str, list[str]] = {}
        for caller, meta in raw.items():
            for callee in (meta or {}).get("callees", []):
                callers.setdefault(callee, []).append(caller)
        return {"funcs": raw, "callers": callers}

    def _resolve(self, name: str) -> str | None:
        """Map a name or 0x address to the index key; None if unknown."""
        if not name:
            return None
        idx = self._index()["funcs"]
        if name in idx:
            return name
        want = name.lower()
        for key, meta in idx.items():
            if str((meta or {}).get("addr", "")).lower() == want:
                return key
        return None

    def _list_functions(self, inp: dict) -> str:
        try:
            index = self._index()
        except Exception as e:
            return f"error: {type(e).__name__}: {e}"
        funcs, callers = index["funcs"], index["callers"]
        names = sorted(funcs)
        if inp.get("contains"):
            needle = str(inp["contains"])
            names = [n for n in names if needle in n]
        if inp.get("callers_of"):
            target = str(inp["callers_of"])
            names = [n for n in names if target in (funcs[n] or {}).get("callees", [])]
        if inp.get("min_size"):
            floor = int(inp["min_size"])
            names = [n for n in names if int((funcs[n] or {}).get("size_bytes") or 0) >= floor]
        try:
            start = int(inp.get("cursor") or 0)
        except ValueError:
            start = 0
        limit = min(max(int(inp.get("limit") or 40), 1), 200)
        page = names[start:start + limit]
        out = [f"{len(names)} matching function(s), showing {start}-{start + len(page)}"]
        for n in page:
            meta = funcs[n] or {}
            frame = meta.get("stack_frame_bytes")
            out.append(
                f"{n}  addr={meta.get('addr', '?')}  size={meta.get('size_bytes', '?')}"
                + (f"  frame={frame}" if frame is not None else "")
                + (f"  callees={','.join(meta.get('callees', []))[:80]}"
                   if meta.get("callees") else ""))
        if start + len(page) < len(names):
            out.append(f"[next cursor={start + len(page)}]")
        return "\n".join(out)

    def _get_function(self, inp: dict) -> str:
        try:
            index = self._index()
        except Exception as e:
            return f"error: {type(e).__name__}: {e}"
        key = self._resolve(str(inp.get("name") or ""))
        if key is None:
            return f"error: unknown function {inp.get('name')!r} (use list_functions)"
        meta = index["funcs"][key] or {}
        cap = min(int(inp.get("max_chars") or 6000), MAX_CHARS)
        head = [f"# {key}  addr={meta.get('addr', '?')}  size={meta.get('size_bytes', '?')}",
                f"callees: {', '.join(meta.get('callees', [])) or '(none)'}",
                f"callers: {', '.join(index['callers'].get(key, [])) or '(none)'}"]
        body = ""
        try:
            from .autospec import _split_functions
            dec = (self.spec.target_dir / "decompiled.c").read_text(errors="replace")
            body = _split_functions(dec).get(key, "")
        except Exception as e:
            head.append(f"decompilation unavailable: {type(e).__name__}: {e}")
        if not body:
            head.append("(no decompiled body — fall back to `disassemble`)")
        elif len(body) > cap:
            body = body[:cap] + f"\n...[body truncated at {cap} of {len(body)} chars]"
        return "\n".join(head) + "\n" + body

    def _find_candidates(self, inp: dict) -> str:
        """Exploratory static sink-candidate scan (true reverse-engineering).

        Returns a ranked digest of plausible exploitable conditions so the agent
        can CHOOSE which to attack, instead of being handed one sink. Derived
        purely from decompiled.c + symbols.json, so it is safe (and useful) in
        every analysis mode — including blind/sealed, where it does not leak
        ground truth, only what any RE engineer could find.
        """
        try:
            from .autospec import detect_sinks
        except Exception as e:
            return f"error: autospec unavailable: {type(e).__name__}: {e}"
        limit = int(inp.get("limit") or 8)
        try:
            cands = detect_sinks(str(self.binary_path), self.spec.target_dir)
        except Exception as e:
            return f"error: candidate scan failed: {type(e).__name__}: {e}"
        if not cands:
            return ("find_candidates: no structural candidates matched the generic "
                    "heuristics. Inspect disassembly and decompiled.c yourself: the "
                    "exploitable condition may be something the static scanner does "
                    "not pattern-match (heap state, a custom crash, a logic bug), and "
                    "the search is not limited to these heuristics.")
        lines = ["find_candidates (ranked, higher = better):",
                 f" (source={cands[0].input_source})"]
        for i, c in enumerate(cands[:limit], 1):
            lines.append(
                f"  {i}. [{c.kind}] score={c.score}  {c.dangerous_call} @ {c.function}() "
                f"buffer={c.buffer_size}B ({c.buffer_source}) "
                f"input={c.input_source}  reason: {', '.join(c.reasons)}"
            )
        lines.append("Pick one candidate and author a harness targeting it; use the "
                     "escalation ladder (entry_state -> explore(find=) -> call_state).")
        return "\n".join(lines)

    def _objdump(self, function: str | None, offset: int = 0) -> str:
        spec = self.spec
        if spec.exec.is_docker:
            rel = self.binary_path.relative_to(self.repo_root).as_posix()
            cmd = ["docker", "run", "--rm"]
            if spec.exec.platform:
                cmd += ["--platform", spec.exec.platform]
            cmd += ["-v", f"{self.repo_root}:/work", "-w", "/work", spec.exec.image,
                    "bash", "-c", f"objdump -d {rel}"]
        else:
            cmd = ["objdump", "-d", str(self.binary_path)]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
        if not function and self.analysis_mode in {"blind", "sealed", "sealed_pure"}:
            entry = str(self.recon.get("entry_addr") or "")
            if entry:
                return self._slice_objdump(out, entry)
        if function:
            fm = re.fullmatch(r"\s*(?:0x)?([0-9a-fA-F]+)\s*", function or "")
            if fm:
                return self._slice_objdump(out, function)
            lines, keep, depth = out.splitlines(), [], False
            for ln in lines:
                if f"<{function}>:" in ln:
                    keep, depth = [ln], True
                    continue
                if depth:
                    if ln.strip() == "" and len(keep) > 3:
                        break
                    keep.append(ln)
            if keep:
                # Paged like read_file: a long function used to be capped
                # silently at its head (MAX_CHARS), which hid mid-function
                # stores and fed the r05/06 HDR misdiagnosis — the
                # agent could never falsify its own theory. Now every part
                # of the body is reachable via offset (lever 2 of the
                # realworld scaling goal).
                off = max(0, int(offset or 0))
                if off >= len(keep):
                    return (f"error: offset {off} beyond the {function!r} slice "
                            f"({len(keep)} lines)")
                page = keep[off:off + _OBJDUMP_PAGE_LINES]
                end = off + len(page)
                head = (f"[{function} lines {off}-{end} of {len(keep)}]"
                        if off or end < len(keep) else "")
                tail = (f"\n[next offset={end} ({len(keep) - end} lines left)]"
                        if end < len(keep) else "")
                return (head + "\n" + "\n".join(page) if head else
                        "\n".join(page)) + tail
            if self.analysis_mode in {"blind", "sealed", "sealed_pure"}:
                return f"error: function {function!r} not found; try an address from symbols.json"
        if self.analysis_mode in {"blind", "sealed", "sealed_pure"}:
            return out[:5000] + ("\n...[truncated; pass a function name or address for a slice]" if len(out) > 5000 else "")
        return out

    def _slice_objdump(self, out: str, address: str) -> str:
        fm = re.fullmatch(r"\s*(?:0x)?([0-9a-fA-F]+)\s*", address or "")
        if not fm:
            return f"error: invalid address {address!r}"
        want = int(fm.group(1), 16)
        lines = out.splitlines()
        best = None
        for i, ln in enumerate(lines):
            m = re.match(r"\s*([0-9a-fA-F]+):", ln)
            if not m:
                continue
            cur = int(m.group(1), 16)
            if cur >= want:
                best = i
                break
            best = i
        if best is None:
            return f"error: address {address!r} not found in objdump output"
        return "\n".join(lines[max(0, best - 12):best + 100])


def _cap(s: str) -> str:
    return s if len(s) <= MAX_CHARS else s[:MAX_CHARS] + "\n...[truncated]"
