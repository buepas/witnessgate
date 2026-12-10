"""CWE-agnostic auto-sink detection + spec generation for arbitrary binaries.

Given a binary with no hand-written ``spec.json``, this module discovers
candidate exploitable conditions and generates a verifiable goal + property so a
target can be analysed without a human writing the spec by hand. It is
template-free: every candidate is derived from the binary's own decompiled
output, spanning several condition classes:

  * ``copy_overflow`` — calls to dangerous libc copy functions (``strcpy``,
    ``sprintf``, ``gets``, ``memcpy``, …) overflowing a local buffer
    (the CWE-120/121/122/787 family).
  * ``indexed_access`` — array indexing with an input-derived, non-constant
    index (the OOB read/write class, e.g. ``buf[argv_derived]``).
  * ``deep_reachable`` — non-trivial functions reachable from ``main`` that are
    plausible reach-sinks even without a named dangerous call.

It reuses the existing decompiler output (``scripts/decompile.py`` ->
``symbols.json`` + ``decompiled.c``):

  * ``symbols.json[func]["callees"]`` gives the call-graph edges.
  * ``decompiled.c`` carries the buffer declarations (``char v0[16];``) and the
    indexing expressions, parsed here with small regexes.

The naive "any function that calls strcpy" set is full of false positives
(PLT thunks like ``sub_40102c: return strcpy(v1, v2)`` with no local buffer).
Each class filters those out and scores the survivors: a real sink has a
declared local buffer (or at least a non-null stack frame) and is reachable
from ``main``.

    python -m angrllm.autospec targets/gen/gen_argv1_b64_d1/bin/prog
    python -m angrllm.autospec ./upload.elf --write
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

REPO = Path(__file__).resolve().parent.parent
DECOMPILE = REPO / "scripts" / "decompile.py"

# Dangerous library-call families — ONE generic, CWE-agnostic set.
#
# This is NOT keyed by vulnerability class: the same unchecked copy can overflow
# a stack or heap buffer, and the same OOB index can read or write past any
# region. A single structural set is what keeps detection open-ended — a real
# sink is identified by its local buffer + reachability, not by which named
# CWE it is labelled with. The agent (planner) decides WHICH condition to
# attack and WHAT to claim, never a pre-chosen class.
DANGEROUS_CALLS = {
    # unchecked-copy family (stack *and* heap destinations)
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "sscanf",
    "memcpy", "memmove", "strncpy", "strncat", "stpcpy", "wcscpy", "strdup",
    # bulk input readers
    "read", "fread", "recv", "getline",
}

# libc routines that read external input from stdin (vs. taking it from argv).
# Matched against resolved callee names in the call graph (NOT substring text,
# which spuriously matches names like "deregister" -> "gets"). sscanf/sprintf
# read a string, not stdin, so they are deliberately absent.
STDIN_READERS = {"fgets", "gets", "scanf", "fscanf", "getchar", "fread",
                 "read", "getline"}


@dataclass
class SinkCandidate:
    function: str
    dangerous_call: str
    buffer_size: Optional[int]      # bytes; from a `char v0[N]` decl or stack frame
    buffer_source: str              # "declared" | "stack_frame" | "unknown"
    stack_frame_bytes: Optional[int]
    addr: str
    input_source: str               # "argv1" | "stdin"
    score: float
    reasons: list = field(default_factory=list)
    kind: str = "copy_overflow"     # copy_overflow | indexed_access | deep_reachable | errored_deref

    def to_dict(self) -> dict:
        return asdict(self)


def _normalize(name: str) -> str:
    """Match callee names robustly across ELF/Mach-O (strip one leading '_')."""
    return name[1:] if name.startswith("_") else name


def ensure_artifacts(binary_path: Path, target_dir: Path) -> None:
    """Generate symbols.json + decompiled.c via scripts/decompile.py if absent.

    Mirrors angrllm.explore._ensure_artifacts so autospec works standalone.
    """
    sym = target_dir / "symbols.json"
    dec = target_dir / "decompiled.c"
    if sym.exists() and dec.exists():
        return
    target_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [sys.executable, str(DECOMPILE), str(binary_path), str(target_dir)],
        check=True, capture_output=True,
    )


def _split_functions(decompiled_c: str) -> dict[str, str]:
    """Map function name -> its decompiled body text.

    decompiled.c lays each function out as::

        // ====...====
        // function:  NAME
        // ... header ...
        // ====...====
        <body>

    Splitting on the separator line yields: preamble, header1, body1,
    header2, body2, ...  (headers at odd chunk indices, bodies at even).
    """
    parts = re.split(r"^// ={5,}\s*$", decompiled_c, flags=re.M)
    bodies: dict[str, str] = {}
    i = 1
    while i < len(parts):
        header = parts[i]
        body = parts[i + 1] if i + 1 < len(parts) else ""
        m = re.search(r"//\s*function:\s+(\S+)", header)
        if m:
            bodies[m.group(1)] = body
        i += 2
    return bodies


def _buffers_in(body: str) -> dict[str, int]:
    """All `char NAME[N]` stack-buffer declarations in a function body."""
    return {name: int(sz) for name, sz in re.findall(r"char\s+(\w+)\s*\[(\d+)\]", body)}


def _dest_buffer(body: str, call: str) -> Optional[str]:
    """The destination operand of a dangerous `call(&dst, ...)` — the var name."""
    m = re.search(re.escape(call) + r"\s*\(\s*&?\s*(\w+)", body)
    return m.group(1) if m else None


def detect_sinks(binary_path: str | Path, target_dir: str | Path | None = None
                 ) -> list[SinkCandidate]:
    """Enumerate scored vulnerable-sink candidates for a binary.

    CWE-agnostic: sinks are found purely from the binary's own structure
    (dangerous copy calls, input-derived indexes, reachable frames) — never from
    a pre-chosen vulnerability class."""
    binary_path = Path(binary_path).resolve()
    target_dir = Path(target_dir).resolve() if target_dir else binary_path.parent.parent
    ensure_artifacts(binary_path, target_dir)

    symbols = json.loads((target_dir / "symbols.json").read_text())
    decompiled = (target_dir / "decompiled.c").read_text()
    bodies = _split_functions(decompiled)

    dangerous = {d.lower() for d in DANGEROUS_CALLS}
    input_source = _guess_input_source(symbols)
    main_callees = {_normalize(c) for c in symbols.get("main", {}).get("callees", [])}

    candidates: list[SinkCandidate] = []
    candidates += _copy_sink_candidates(symbols, bodies, dangerous, input_source,
                                        main_callees)
    candidates += _indexed_access_candidates(bodies, symbols, input_source,
                                             main_callees)
    # Only add deep-reachable functions not already flagged by a stronger
    # (copy/indexed) candidate — avoids near-duplicate entries for the same fn.
    covered = {c.function for c in candidates}
    candidates += _deep_reachable_candidates(symbols, bodies, input_source,
                                             main_callees, covered)

    candidates.sort(key=lambda c: c.score, reverse=True)
    return candidates


def _copy_sink_candidates(symbols: dict, bodies: dict, dangerous: set,
                          input_source: str, main_callees: set) -> list:
    """Dangerous-copy call sinks (strcpy / sprintf / … overflowing a buffer)."""
    candidates = []
    for func, info in symbols.items():
        hit = next((c for c in info.get("callees", [])
                    if _normalize(c).lower() in dangerous), None)
        if not hit:
            continue

        body = bodies.get(func, "")
        buffers = _buffers_in(body)
        frame = info.get("stack_frame_bytes")

        # Resolve the overflowed buffer's size.
        buf_size: Optional[int] = None
        buf_source = "unknown"
        dest = _dest_buffer(body, _normalize(hit))
        if dest and dest in buffers:
            buf_size, buf_source = buffers[dest], "declared"
        elif len(buffers) == 1:
            buf_size, buf_source = next(iter(buffers.values())), "declared"
        elif frame:
            buf_size, buf_source = frame, "stack_frame"

        # Filter out PLT thunks / trampolines: they call strcpy but have no
        # local buffer and no real frame (e.g. sub_40102c: return strcpy(v1,v2)).
        if buf_source == "unknown":
            continue

        reasons = [f"calls {_normalize(hit)}"]
        score = 0.0
        if buf_source == "declared":
            score += 3.0
            reasons.append(f"declared buffer char[{buf_size}]")
        else:
            score += 1.0
            reasons.append(f"stack frame {frame}B (no explicit buffer decl)")
        if frame:
            score += 1.0
        if func in main_callees or func == "main":
            score += 2.0
            reasons.append("reachable from main")
        if func.startswith("sub_"):
            score -= 1.0
            reasons.append("unnamed function (lower confidence)")

        candidates.append(SinkCandidate(
            function=func,
            dangerous_call=_normalize(hit),
            buffer_size=buf_size,
            buffer_source=buf_source,
            stack_frame_bytes=frame,
            addr=info.get("addr", ""),
            input_source=input_source,
            score=round(score, 1),
            reasons=reasons,
            kind="copy_overflow",
        ))
    return candidates


# Index expressions with an operator that depends on input tend to be attacker
# controllable: a bare identifier, a + / - of identifiers, or a function call.
_INDEX_RE = re.compile(
    r"(?P<buf>buf\w*|v\d+|s\d+|dst\w*|dest\w*|destAddr|local\w+)"
    r"\s*\[\s*(?P<idx>[a-zA-Z_]\w*(?:\s*[+\-]\s*[^\]]+)?)\s*\]"
)

# Heuristic: an index that is NOT a small literal constant is suspicious.
def _looks_symbolic_index(idx: str) -> bool:
    if re.fullmatch(r"\d+|0x[0-9a-fA-F]+", idx.strip()):
        return False
    return True


def _indexed_access_candidates(bodies: dict, symbols: dict, input_source: str,
                               main_callees: set) -> list:
    """Array indexing with an input-derived index — the OOB read/write class."""
    candidates = []
    for func, body in bodies.items():
        info = symbols.get(func, {})
        frame = info.get("stack_frame_bytes")
        for m in _INDEX_RE.finditer(body):
            idx = m.group("idx")
            if not _looks_symbolic_index(idx):
                continue
            # Only a small bounded buffer makes an OOB access likely.
            buffers = _buffers_in(body)
            buf = m.group("buf")
            size = buffers.get(buf)
            if size is None or size >= 4096:
                continue
            score = 3.0 if size is not None else 1.0
            reasons = [f"indexed access {buf}[{idx}] (input-derived index)"]
            if func in main_callees or func == "main":
                score += 2.0
                reasons.append("reachable from main")
            candidates.append(SinkCandidate(
                function=func,
                dangerous_call=f"{buf}[...] (indexed)",
                buffer_size=size,
                buffer_source="declared",
                stack_frame_bytes=frame,
                addr=info.get("addr", ""),
                input_source=input_source,
                score=round(score, 1),
                reasons=reasons,
                kind="indexed_access",
            ))
    # De-duplicate: one candidate per (function, kind).
    seen = set()
    out = []
    for c in candidates:
        key = (c.function, c.kind)
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def _deep_reachable_candidates(symbols: dict, bodies: dict, input_source: str,
                               main_callees: set, covered: set = None) -> list:
    """Non-trivial functions reachable from main with a real stack frame —
    plausible reach-sink targets even without a named dangerous call."""
    covered = covered or set()
    candidates = []
    for func, info in symbols.items():
        if func in covered:
            continue
        frame = info.get("stack_frame_bytes")
        if not frame or frame < 16:
            continue
        if func == "main" or func.startswith("sub_"):
            continue
        if func not in main_callees:
            continue
        body = bodies.get(func, "")
        if len(body) < 40:
            continue
        candidates.append(SinkCandidate(
            function=func,
            dangerous_call="(reachable code)",
            buffer_size=frame,
            buffer_source="stack_frame",
            stack_frame_bytes=frame,
            addr=info.get("addr", ""),
            input_source=input_source,
            score=1.5,
            reasons=["non-trivial frame reachable from main — potential sink",
                     f"stack frame {frame}B"],
            kind="deep_reachable",
        ))
    return candidates


def _guess_input_source(symbols: dict) -> str:
    """stdin if any function calls a stdin reader, else argv1 (the default).

    Uses the resolved call graph from symbols.json rather than scanning the
    decompiled text, so symbol-name substrings can't produce false matches.
    """
    all_callees = {_normalize(c) for info in symbols.values()
                   for c in info.get("callees", [])}
    return "stdin" if all_callees & STDIN_READERS else "argv1"


def binary_format(binary_path: str | Path) -> dict:
    """Detect ELF vs Mach-O from magic bytes -> execution mode + a safety note.

    ELF runs sandboxed in Docker (safe for untrusted uploads). Mach-O would run
    natively on the host during verification, which we refuse to do silently.
    """
    magic = Path(binary_path).read_bytes()[:4]
    if magic[:4] == b"\x7fELF":
        return {"format": "ELF", "mode": "docker", "platform": "linux/amd64",
                "image": "gcc:13", "warning": ""}
    if magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                 b"\xca\xfe\xba\xbe", b"\xce\xfa\xed\xfe"):
        return {"format": "Mach-O", "mode": "native", "platform": "", "image": "",
                "warning": ("Mach-O binary: verification would execute it natively "
                            "on this host (not sandboxed). angr also handles Mach-O "
                            "poorly — expect stuck:site_reached.")}
    return {"format": "unknown", "mode": "docker", "platform": "linux/amd64",
            "image": "gcc:13", "warning": "Unknown binary format; assuming ELF/Docker."}


# Copy sinks whose overflow can hijack control flow -> the strongest, most
# exploit-relevant claim (controllable PC). Others verify as a plain crash.
_PC_HIJACK_CALLS = {"strcpy", "strcat", "gets", "sprintf", "vsprintf"}


def task_for(candidate: SinkCandidate) -> tuple[str, dict]:
    """(goal, property) for a sink candidate — the verifiable objective.

    Generalizes across candidate kinds: copy overflows aim for PC control or a
    crash; indexed accesses aim to read/write out of the declared buffer; deep
    reachable functions aim for reachability. Every property maps to a claim
    type the verifier understands (crash / pc_control / reach_addr), so the
    engine can independently confirm whatever the agent chooses to emit.
    """
    kind = candidate.kind
    fn = candidate.function
    if kind == "copy_overflow":
        if candidate.dangerous_call in _PC_HIJACK_CALLS:
            prop = {"type": "pc_control"}
            effect = ("and hijacks control flow (sets the saved return / PC to "
                      "attacker bytes).")
        else:
            prop = {"type": "crash"}
            effect = "and crashes the binary (fatal signal)."
        goal = (f"Find an input that overflows the {candidate.buffer_size}-byte "
                f"buffer via {candidate.dangerous_call} in {fn}() {effect}")
    elif kind == "indexed_access":
        prop = {"type": "crash"}
        goal = (f"Find an input that drives the input-derived index into the "
                f"{candidate.buffer_size}-byte buffer {candidate.dangerous_call} "
                f"in {fn}() out of bounds, overflowing/reading past the buffer. "
                f"Prefer a pc_control claim if the access can overwrite a "
                f"return-address or pointer; otherwise a crash claim.")
    elif kind == "deep_reachable":
        prop = {"type": "reach_addr", "addr": candidate.addr}
        goal = (f"Find an input that makes execution reach the interesting "
                f"function {fn}() (a non-trivial, attacker-reachable sink). "
                f"Emit a reach_addr claim for its address {candidate.addr}.")
    else:
        prop = {"type": "crash"}
        goal = (f"Find an input that triggers a memory-safety failure via "
                f"attacker-controlled data in {fn}() ({candidate.dangerous_call}).")
    return goal, prop


def build_spec(binary_path: str | Path, candidate: SinkCandidate,
               target_dir: str | Path | None = None) -> dict:
    """Build a spec.json dict (Spec schema) from a chosen sink candidate."""
    binary_path = Path(binary_path).resolve()
    target_dir = Path(target_dir).resolve() if target_dir else binary_path.parent.parent
    fmt = binary_format(binary_path)
    rel_binary = os.path.relpath(binary_path, target_dir)
    goal, prop = task_for(candidate)
    return {
        "binary": rel_binary,
        "sink_function": candidate.function,
        "sink_description": (f"{candidate.dangerous_call} ({candidate.kind}) "
                             f"in {candidate.function}() size={candidate.buffer_size}B "
                             f"(auto-detected, source={candidate.input_source})"),
        "entry_function": "main",
        "goal": goal,
        "property": prop,
        "buffer_size_bytes": candidate.buffer_size,
        "pseudocode": "decompiled.c",
        "symbols": "symbols.json",
        "exec": {
            "mode": fmt["mode"],
            "platform": fmt["platform"],
            "image": fmt["image"],
            "input_source": candidate.input_source,
            "benign_input": "AAAA",
        },
        "expected_outcome": "verified",
        "source": "autospec",
    }


def triage(binary_path: str | Path, target_dir: str | Path | None = None
           ) -> list[dict]:
    """Enumerate ranked candidate analysis tasks for an unknown binary.

    Each entry = a self-contained task (a spec dict with goal + property + sink
    hints) ready to hand to the orchestrator. CWE-agnostic: candidates come
    from the binary's own structure, not a pre-chosen class. This feeds the
    deterministic planner fallback of the campaign loop.
    """
    binary_path = Path(binary_path).resolve()
    target_dir = Path(target_dir).resolve() if target_dir else binary_path.parent.parent
    tasks = []
    for c in detect_sinks(binary_path, target_dir):
        tasks.append({"score": c.score, "candidate": c.to_dict(),
                      "spec": build_spec(binary_path, c, target_dir)})
    return tasks


def write_spec(binary_path: str | Path, candidate: SinkCandidate,
               target_dir: str | Path | None = None) -> Path:
    """Write spec.json for the chosen candidate and return its path."""
    binary_path = Path(binary_path).resolve()
    target_dir = Path(target_dir).resolve() if target_dir else binary_path.parent.parent
    spec = build_spec(binary_path, candidate, target_dir)
    path = target_dir / "spec.json"
    path.write_text(json.dumps(spec, indent=2))
    return path


def main(argv=None):
    ap = argparse.ArgumentParser(prog="angrllm.autospec")
    ap.add_argument("binary", help="path to the binary to analyse")
    ap.add_argument("--target-dir", default="",
                    help="where symbols.json/decompiled.c/spec.json live "
                         "(default: <binary>/../..)")
    ap.add_argument("--write", action="store_true",
                    help="write spec.json for the top candidate")
    args = ap.parse_args(argv)

    target_dir = Path(args.target_dir).resolve() if args.target_dir else None
    fmt = binary_format(args.binary)
    cands = detect_sinks(args.binary, target_dir)

    out = {
        "binary": str(Path(args.binary).resolve()),
        "format": fmt,
        "candidates": [c.to_dict() for c in cands],
    }
    if args.write and cands:
        out["spec_written"] = str(write_spec(args.binary, cands[0], target_dir))
    print(json.dumps(out, indent=2))
    return 0 if cands else 1


if __name__ == "__main__":
    sys.exit(main())
