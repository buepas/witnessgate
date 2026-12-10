"""Export one function's control-flow graph as positioned JSON for the widget.

Usage:
    python -m bench.export_function_graph <binary> <function> <out.json>

<function> is a symbol name or hex address. The graph is built with a scoped
CFGFast (only from this function, no full-binary sweep) so it stays fast even
on large real-world binaries. Layout is computed here (longest-path layering)
so the widget only draws boxes and edges.
"""
from __future__ import annotations

import json
import sys
from collections import deque
from pathlib import Path

BLOCK_W = 220
LINE_H = 15
PAD = 8
X_GAP = 40
Y_GAP = 50


def _resolve(proj, ref: str) -> int:
    try:
        return int(ref, 16)
    except ValueError:
        pass
    sym = proj.loader.find_symbol(ref)
    if sym is None:
        raise SystemExit(f"function {ref!r} not resolvable (no symbol, not hex)")
    return sym.rebased_addr


def _layout(func) -> dict[int, tuple[int, int]]:
    """BFS layering over the function graph (back edges keep their depth);
    x by address order within the layer."""
    graph = func.graph
    by_addr = {n.addr: n for n in graph.nodes}
    depth = {func.addr: 0}
    queue = deque([func.addr])
    while queue:
        a = queue.popleft()
        node = by_addr.get(a)
        if node is None:
            continue
        for succ in graph.successors(node):
            if succ.addr <= a:                    # back edge: keep target depth
                depth.setdefault(succ.addr, depth[a])
                continue
            if succ.addr not in depth:
                depth[succ.addr] = depth[a] + 1
                queue.append(succ.addr)
    layers: dict[int, list[int]] = {}
    for addr, node in by_addr.items():
        layers.setdefault(depth.get(addr, 0), []).append(addr)
    pos = {}
    for layer, addrs in sorted(layers.items()):
        for i, addr in enumerate(sorted(addrs)):
            pos[addr] = (i, layer)
    return pos


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3:
        print(__doc__)
        return 2
    binary, ref, out_path = args
    import angr
    proj = angr.Project(binary, auto_load_libs=False)
    addr = _resolve(proj, ref)
    cfg = proj.analyses.CFGFast(function_starts=[addr], start_at_entry=False,
                                force_complete_scan=False, normalize=True)
    func = cfg.kb.functions.get(addr, None)
    if func is None:
        raise SystemExit(f"no function at {hex(addr)}")
    pos = _layout(func)
    blocks = []
    for node in func.graph.nodes:
        blk = proj.factory.block(node.addr, size=node.size)
        insns = [[hex(i.address), i.mnemonic, i.op_str]
                 for i in blk.capstone.insns]
        col, row = pos.get(node.addr, (0, 0))
        h = PAD * 2 + LINE_H * (len(insns) + 1)
        blocks.append({
            "addr": hex(node.addr),
            "x": col * (BLOCK_W + X_GAP),
            "y": row * (160 + Y_GAP),
            "w": BLOCK_W,
            "h": h,
            "insns": insns,
        })
    edges = [{"src": hex(a.addr), "dst": hex(b.addr),
              "back": b.addr <= a.addr}
             for a, b in func.graph.edges()]
    name = func.name if func.name else hex(addr)
    payload = {
        "function": name,
        "addr": hex(addr),
        "binary": Path(binary).name,
        "blocks": blocks,
        "edges": edges,
        "width": (max((b["x"] for b in blocks), default=0) + BLOCK_W),
        "height": (max((b["y"] + b["h"] for b in blocks), default=0) + 40),
    }
    tmp = Path(out_path + ".tmp")
    tmp.write_text(json.dumps(payload))
    tmp.replace(out_path)
    print(f"exported {name}: {len(blocks)} blocks, {len(edges)} edges -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
