#!/usr/bin/env python3
"""Emit decompiled.c and symbols.json for an angr-loadable binary.

Usage:
    python3 scripts/decompile.py <binary_path> <target_dir>

Produces:
    <target_dir>/decompiled.c   — concatenated pseudocode for each non-PLT,
                                  non-simprocedure, non-syscall function in
                                  the main object, with a header comment.
    <target_dir>/symbols.json   — { name: { addr, ret_instructions, callees,
                                            size_bytes, stack_frame_bytes } }
"""

import json
import sys
from pathlib import Path

import angr


RET_MNEMONICS = {"ret", "retq", "retf", "retab", "retaa"}


def normalize_name(name: str, is_macho: bool) -> str:
    """Mach-O prepends `_` to C symbols. Strip one for canonical C names."""
    if is_macho and name and name.startswith("_"):
        return name[1:]
    return name


def guess_stack_frame_bytes(func, proj):
    """Best-effort: scan first block for a stack-allocating prologue insn."""
    try:
        first_block = proj.factory.block(func.addr)
    except Exception:
        return None

    for insn in first_block.capstone.insns:
        mnem = insn.mnemonic.lower()
        op_str = insn.op_str.lower().replace(" ", "")

        # x86_64: sub rsp, imm   |   x86: sub esp, imm
        if mnem == "sub" and (op_str.startswith("rsp,") or op_str.startswith("esp,")):
            imm = op_str.split(",", 1)[1]
            v = _parse_int(imm)
            if v is not None:
                return v

        # arm64: sub sp, sp, #imm
        if mnem == "sub" and op_str.startswith("sp,sp,"):
            imm = op_str.split(",")[-1].lstrip("#")
            v = _parse_int(imm)
            if v is not None:
                return v

        # arm64 frame setup: stp x29, x30, [sp, #-N]!
        if mnem == "stp" and "[sp,#-" in op_str and "]!" in op_str:
            inside = op_str.split("[", 1)[1].split("]", 1)[0]
            imm = inside.split(",")[-1].lstrip("#").lstrip("-")
            v = _parse_int(imm)
            if v is not None:
                return v

    return None


def _parse_int(s: str):
    s = s.strip().rstrip(",")
    try:
        if s.startswith("0x") or s.startswith("-0x"):
            return int(s, 16)
        return int(s)
    except ValueError:
        return None


def collect_ret_instructions(func, proj):
    """Return list of hex addrs whose last insn is a return."""
    rets = []
    for block_addr in func.block_addrs:
        try:
            block = proj.factory.block(block_addr)
        except Exception:
            continue
        insns = block.capstone.insns
        if not insns:
            continue
        last = insns[-1]
        if last.mnemonic.lower() in RET_MNEMONICS:
            rets.append(hex(last.address))
    return rets


def collect_callees(func, proj, is_macho=False):
    """Use the call graph + call-site lookup so external/PLT callees are included."""
    callees = []
    seen = set()

    # 1) Call graph successors (works for locally-resolved targets).
    try:
        callgraph = proj.kb.functions.callgraph
        for target_addr in callgraph.successors(func.addr):
            if target_addr == func.addr:
                continue
            tgt = proj.kb.functions.function(addr=target_addr)
            if tgt is not None and tgt.name:
                cname = normalize_name(tgt.name, is_macho)
                if cname not in seen:
                    seen.add(cname)
                    callees.append(cname)
    except Exception:
        pass

    # 2) Walk call sites; resolve through PLT stubs to their target name.
    try:
        for site in func.get_call_sites():
            try:
                target = func.get_call_target(site)
            except Exception:
                target = None
            if target is None:
                continue
            tgt = proj.kb.functions.function(addr=target)
            if tgt is None:
                continue
            name = tgt.name
            # If the target is a PLT/stub, hop one step to the real symbol.
            if tgt.is_plt:
                try:
                    sym = proj.loader.find_plt_stub_name(target)
                    if sym:
                        name = sym
                except Exception:
                    pass
            if name:
                cname = normalize_name(name, is_macho)
                if cname not in seen:
                    seen.add(cname)
                    callees.append(cname)
    except Exception:
        pass

    return callees


def function_signature(func):
    proto = getattr(func, "prototype", None)
    if proto is None:
        return f"{func.name}(...)"
    for attempt in (
        lambda: proto.c_repr(name=func.name, full=True),
        lambda: proto.c_repr(name=func.name),
        lambda: str(proto),
    ):
        try:
            s = attempt()
            if s:
                return s
        except Exception:
            continue
    return f"{func.name}(...)"


def main():
    if len(sys.argv) != 3:
        print("Usage: decompile.py <binary_path> <target_dir>", file=sys.stderr)
        sys.exit(2)

    binary_path = Path(sys.argv[1]).resolve()
    target_dir = Path(sys.argv[2]).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    proj = angr.Project(str(binary_path), auto_load_libs=False)
    cfg = proj.analyses.CFGFast(normalize=True)

    main_obj = proj.loader.main_object
    is_macho = type(main_obj).__name__.lower().startswith("macho")

    decompiled_chunks = [
        f"// Decompiled by angr {angr.__version__} from {binary_path}",
        f"// arch: {proj.arch.name}    main_object: {main_obj.binary_basename}",
        "",
    ]
    symbols = {}

    funcs = sorted(
        proj.kb.functions.values(),
        key=lambda f: f.addr,
    )

    for func in funcs:
        if func.is_simprocedure or func.is_plt or func.is_syscall:
            continue
        if not (main_obj.min_addr <= func.addr <= main_obj.max_addr):
            continue

        raw_name = func.name
        name = normalize_name(raw_name, is_macho)
        addr_hex = hex(func.addr)
        sig = function_signature(func).replace(raw_name, name) if raw_name != name else function_signature(func)
        ret_insns = collect_ret_instructions(func, proj)
        callees = collect_callees(func, proj, is_macho=is_macho)
        stack_frame = guess_stack_frame_bytes(func, proj)
        size_bytes = func.size if func.size else None

        symbols[name] = {
            "addr": addr_hex,
            "ret_instructions": ret_insns,
            "callees": callees,
            "size_bytes": size_bytes,
            "stack_frame_bytes": stack_frame,
        }

        header = [
            "// " + "=" * 70,
            f"// function:  {name}",
            f"// address:   {addr_hex}",
            f"// signature: {sig}",
            f"// size:      {size_bytes} bytes    stack_frame: {stack_frame}",
            f"// callees:   {', '.join(callees) if callees else '(none)'}",
            f"// returns:   {', '.join(ret_insns) if ret_insns else '(none found)'}",
            "// " + "=" * 70,
        ]
        decompiled_chunks.append("\n".join(header))

        try:
            if not func.normalized:
                func.normalize()
            dec = proj.analyses.Decompiler(func, cfg=cfg.model)
            text = dec.codegen.text if dec.codegen is not None else None
            if text:
                decompiled_chunks.append(text)
            else:
                decompiled_chunks.append(
                    f"// FAILED TO DECOMPILE {name}: decompiler returned empty codegen"
                )
        except Exception as e:
            decompiled_chunks.append(
                f"// FAILED TO DECOMPILE {name}: {type(e).__name__}: {e}"
            )

        decompiled_chunks.append("")

    (target_dir / "decompiled.c").write_text("\n".join(decompiled_chunks))
    (target_dir / "symbols.json").write_text(json.dumps(symbols, indent=2))


if __name__ == "__main__":
    main()
