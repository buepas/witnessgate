"""Phase 1 — static recon. The deterministic, read-only groundwork that Sailor
shows is the highest-leverage activity (SYNTHESIS.md hard rules).

Produces, for a target:
  - decompiled.c / symbols.json (via scripts/decompile.py, if absent)
  - a recon dict: arch, PIE, stack canary, sink/entry addresses, ret addrs,
    and a best-effort overflow offset (buffer fill + saved-return word).
  - exploration.md, a one-screen human/agent summary.

No angr symbolic execution here — just loading + the CFG-derived symbols.
"""
from __future__ import annotations

import json
import logging
import subprocess
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional

from .spec import Spec

REPO_ROOT = Path(__file__).resolve().parent.parent
DECOMPILE = REPO_ROOT / "scripts" / "decompile.py"

for _n in ("angr", "cle", "pyvex", "claripy"):
    logging.getLogger(_n).setLevel(logging.ERROR)


@dataclass
class Recon:
    arch: str
    bits: int
    pie: bool
    has_canary: bool
    entry_addr: Optional[str]
    sink_addr: Optional[str]
    sink_ret_addrs: list
    sink_stack_frame_bytes: Optional[int]
    suggested_overflow_offset: Optional[int]
    suggested_input_len: int
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _ensure_artifacts(spec: Spec) -> None:
    sym = spec.target_dir / "symbols.json"
    dec = spec.target_dir / "decompiled.c"
    if sym.exists() and dec.exists():
        return
    subprocess.run(
        [sys.executable, str(DECOMPILE), str(spec.binary_path), str(spec.target_dir)],
        check=True, capture_output=True,
    )


def explore(spec: Spec, write_md: Optional[Path] = None,
            reveal_target_hints: bool = True) -> Recon:
    import angr

    _ensure_artifacts(spec)
    symbols = json.loads((spec.target_dir / "symbols.json").read_text())

    proj = angr.Project(str(spec.binary_path), auto_load_libs=False)
    arch = proj.arch.name
    bits = proj.arch.bits
    word = bits // 8
    main_obj = proj.loader.main_object
    pie = bool(getattr(main_obj, "pic", False))

    # Stack canary: a __stack_chk_fail symbol (import or defined) means -fstack-protector.
    has_canary = False
    try:
        for s in proj.loader.symbols:
            if s.name and "stack_chk_fail" in s.name:
                has_canary = True
                break
    except Exception:
        pass

    # In blind/sealed evaluation the deterministic frontend may still recover
    # the CFG/decompilation, but it must not hand the answer (sink + overflow
    # offset) to the LLM.  The model can discover those from the binary itself.
    sink = symbols.get(spec.sink_function, {}) if reveal_target_hints else {}
    entry = symbols.get(spec.entry_function, {})
    frame = sink.get("stack_frame_bytes")

    # Best-effort overflow offset: the saved return address sits just past the
    # frame's local area. For a leaf with buffer at the bottom of the frame, the
    # distance to the saved return is ~frame_bytes (then +word for the slot).
    # We expose it as a *starting hint*; the loop will grow length if needed.
    offset = None
    if frame and reveal_target_hints:
        offset = frame  # bytes of fill before the saved return slot begins
    suggested_len = (offset + 4 * word) if offset else (
        (spec.buffer_size_bytes + 48)
        if reveal_target_hints and spec.buffer_size_bytes else 96
    )

    recon = Recon(
        arch=arch, bits=bits, pie=pie, has_canary=has_canary,
        entry_addr=entry.get("addr"),
        sink_addr=sink.get("addr"),
        sink_ret_addrs=sink.get("ret_instructions", []),
        sink_stack_frame_bytes=frame,
        suggested_overflow_offset=offset,
        suggested_input_len=suggested_len,
        notes=(
            ("Stack canary present." if has_canary else "No stack canary.")
            + (" Target-specific sink and offset hints withheld by blind policy."
               if not reveal_target_hints else "")
        ),
    )

    if write_md:
        write_md.write_text(_render_md(spec, recon, reveal_target_hints))
    return recon


def _render_md(spec: Spec, r: Recon, reveal_target_hints: bool = True) -> str:
    if not reveal_target_hints:
        return f"""# Exploration — {spec.name} (blind)

## Binary
- arch: **{r.arch}** ({r.bits}-bit), PIE: **{r.pie}**, stack canary: **{r.has_canary}**
- entry `{spec.entry_function}` @ {r.entry_addr}
- input contract: **{spec.exec.input_source}**

## Blindness boundary
The engine withheld CWE, sink function/address, stack-frame size, overflow
offset, target-specific goal, source code, and private oracle data. Derived
binary artifacts may be inspected by the agent as part of reverse engineering.

## Notes
{r.notes}
"""
    return f"""# Exploration — {spec.name} ({spec.cwe})

## Binary
- arch: **{r.arch}** ({r.bits}-bit), PIE: **{r.pie}**, stack canary: **{r.has_canary}**
- entry `{spec.entry_function}` @ {r.entry_addr}
- sink  `{spec.sink_function}` @ {r.sink_addr}, ret(s): {r.sink_ret_addrs}

## Stack / overflow
- sink stack frame: {r.sink_stack_frame_bytes} bytes
- suggested overflow offset (fill before saved return): **{r.suggested_overflow_offset}**
- suggested symbolic input length: **{r.suggested_input_len}**

## Input flow
- source: **{spec.exec.input_source}** -> `{spec.sink_function}` ({spec.sink_description})

## Notes
{r.notes}
"""
