#!/usr/bin/env python3
"""Measure lever-1 effectiveness in an interactive run's transcripts.

Counts, per target:
  * walls       — se_explore stops with stop_reason memory_budget/state_explosion
                  (or the pre-check memory-budget error), i.e. the moments the
                  reentry_suggestion mechanism is designed for;
  * suggestions — tool results that actually carried a reentry_suggestion
                  (with the proposed function addr/name);
  * resets      — se_reset calls and their start_function argument;
  * setups      — se_setup calls with a start_function argument;
  * taken       — whether a reset/setup used an address the session had
                  proposed (exact addr match, or the symbol name).

Usage: python3 scripts/analyze_reentry_usage.py <run_dir_or_part_dir> [...]

A part dir (…_part01) scans its panel/*/runs/*/agent.turn*.jsonl; a parent run
dir scans all its *_part* children. Prints one JSON object per target.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

WALL_REASONS = ("memory_budget", "state_explosion")


def _walk(o):
    """Yield every dict in a nested structure."""
    if isinstance(o, dict):
        yield o
        for v in o.values():
            yield from _walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v)


def _tool_calls(ev):
    """(name, input) pairs of tool invocations in one transcript event."""
    for d in _walk(ev):
        name = d.get("name")
        if isinstance(name, str) and name.startswith("se_") and isinstance(d.get("input"), dict):
            yield name, d["input"]


def _tool_result_jsons(ev):
    """Parsed JSON dicts found in tool-result text blocks."""
    for d in _walk(ev):
        if d.get("type") == "tool_result":
            for c in _walk(d.get("content")):
                text = c.get("text") if isinstance(c, dict) else None
                if isinstance(text, str) and text.lstrip().startswith("{"):
                    try:
                        val = json.loads(text)
                    except ValueError:
                        continue
                    if isinstance(val, dict):
                        yield val


def analyze_run_dir(run_dir: Path) -> dict:
    stats = {"target": run_dir.name, "walls": 0, "suggestions": [],
             "resets": [], "setups": [], "taken": False}
    proposed: set[str] = set()
    for turn_file in sorted(run_dir.glob("agent.turn*.jsonl")):
        for line in turn_file.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            for name, inp in _tool_calls(ev):
                if name == "se_reset":
                    arg = str(inp.get("start_function") or "entry")
                    stats["resets"].append(arg)
                    if arg.lower() in proposed or arg in proposed:
                        stats["taken"] = True
                elif name == "se_setup" and inp.get("start_function"):
                    arg = str(inp["start_function"])
                    stats["setups"].append(arg)
                    if arg.lower() in proposed or arg in proposed:
                        stats["taken"] = True
            for res in _tool_result_jsons(ev):
                reason = res.get("stop_reason")
                if reason in WALL_REASONS or (
                        res.get("ok") is False
                        and "memory budget" in str(res.get("error", ""))):
                    stats["walls"] += 1
                sug = res.get("reentry_suggestion")
                if isinstance(sug, dict):
                    re_enter = sug.get("re_enter_at") or {}
                    entry = {"addr": re_enter.get("addr"),
                             "name": re_enter.get("name")}
                    stats["suggestions"].append(entry)
                    for v in (entry.get("addr"), entry.get("name")):
                        if v:
                            proposed.add(str(v).lower())
                            proposed.add(str(v))
    return stats


def _targets(root: Path) -> list[Path]:
    if (root / "panel").is_dir():
        return sorted(p for p in (root / "panel").glob("*/runs/*") if p.is_dir())
    out = []
    for part in sorted(root.parent.glob(root.name + "_part*")):
        out.extend(_targets(part))
    return out


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    for arg in sys.argv[1:]:
        targets = _targets(Path(arg))
        if not targets:
            print(json.dumps({"target": arg, "error": "no transcripts found"}))
            continue
        for t in targets:
            print(json.dumps(analyze_run_dir(t), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
