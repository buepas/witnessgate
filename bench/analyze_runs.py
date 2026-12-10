"""Read-only analysis of existing run artifacts (no LLM, no angr, no new runs).

Purpose: measure the deterministic parts of a run set — gate verdicts, outcome
labels, cost accounting, turn/step budget — instead of trusting the self-report
in SUMMARY.md / phase.log. The model side is only observed (tool mix, reasoning
presence, harness size), never re-invoked.

    python -m bench.analyze_runs --since 2026-10-23 --until 2026-10-23
    python -m bench.analyze_runs --since 2026-10-23 --replay      # + docker replay

Output: bench/results/analysis_<ts>/{runs.csv,summary.md,summary.json}

Replay semantics (same contract as the verifier gate):
  witness -> fatal signal (SIGSEGV/SIGBUS/SIGABRT/SIGILL/SIGFPE) = held
  benign  -> no signal                                           = clean
  held & clean = verified · held & not clean = over-trigger · !held = not replayed
A witness whose replay lands inside the run's recorded verify timeout is
``inconclusive``, not a refutation (mirrors verifier._verdict).
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results"

FATAL = {4, 6, 7, 8, 11}
TARGET_LEVEL_RUNS = REPS = ("bench", "exploits", "gen", "holdout", "lava", "scale", "blindtest")

# The system prompt says "there are NO recipe files"; the toolbox still has them.
RECIPE_TOOLS = {"list_recipes", "read_recipe"}
# Tools that narrow to a pre-selected list instead of free browsing.
PRESELECT_TOOLS = {"find_candidates"}
STUCK_LABELS = {"no_result", "site_reached", "unsat", "no_outcome_emitted",
                "target_unreached", "python_error"}

PRICING = {"input": 0.28, "output": 0.42}  # config.PRICING, deepseek-v4.1-flash-1017


def _ts(name: str) -> dt.datetime | None:
    m = re.match(r"^(\d{8})_(\d{6})", name)
    if not m:
        return None
    try:
        return dt.datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")
    except ValueError:
        return None


def _run_dirs(since: dt.date, until: dt.date, pattern: str) -> list[Path]:
    out = []
    for p in REPO.glob(pattern):
        t = _ts(p.name)
        if t is None:
            continue
        if since <= t.date() <= until:
            out.append(p)
    return sorted(out, key=lambda p: _ts(p.name))


def _read_json(p: Path) -> dict:
    try:
        return json.loads(p.read_text())
    except Exception:
        return {}


def _signal_of(rc: int) -> int | None:
    if rc is None:
        return None
    return -rc if rc < 0 else (rc - 128 if rc > 128 else None)


def _trace_stats(run: Path) -> dict:
    """Deterministic budget/quality counters from the agent trace."""
    stats = dict(api_iters=0, tool_calls=0, tool_mix=collections.Counter(),
                 reasoning=0, text_without_tool=0,
                 malformed_args=0, nudges=0, tool_choice_degrade=0, fallbacks=0,
                 submits=0, iter_budget=0, truncresult=0)
    for f in sorted(run.glob("agent.turn*.jsonl")):
        iters = set()
        last = None
        for line in f.read_text().splitlines():
            try:
                e = json.loads(line)
            except Exception:
                continue
            t = e.get("type")
            if t == "turn_start":
                stats["iter_budget"] += int(e.get("iter_budget") or 0)
            elif t == "tool_use":
                stats["tool_calls"] += 1
                stats["tool_mix"][e.get("name")] += 1
                iters.add(e.get("iter"))
                if e.get("name") == "submit_harness":
                    stats["submits"] += 1
            elif t == "tool_result":
                r = e.get("result") or ""
                if "[truncated" in r or "truncated" in r[-80:]:
                    stats["truncresult"] += 1
            elif t == "reasoning":
                stats["reasoning"] += 1
            elif t == "text":
                if last != "text":
                    stats["text_without_tool"] += 1
                last = "text"
            elif t == "malformed_tool_args":
                stats["malformed_args"] += 1
            elif t == "nudge":
                stats["nudges"] += 1
            elif t == "tool_choice_degrade":
                stats["tool_choice_degrade"] += 1
            elif t == "fallback":
                stats["fallbacks"] += 1
        stats["api_iters"] += len([i for i in iters if i is not None])
    return stats


def _cost(run: Path) -> dict:
    c = _read_json(run / "cost.json")
    tin = int(c.get("input_tokens") or 0)
    tout = int(c.get("output_tokens") or 0)
    expected = (tin / 1e6) * PRICING["input"] + (tout / 1e6) * PRICING["output"]
    recorded = float(c.get("usd") or 0.0)
    return dict(usd_recorded=round(recorded, 6), usd_expected=round(expected, 6),
                cost_delta=round(recorded - expected, 6),
                api_calls=int(c.get("api_calls") or 0),
                input_tokens=tin, output_tokens=tout)


def _log_final(run: Path) -> str:
    p = run / "phase.log"
    if not p.exists():
        return ""
    for line in reversed(p.read_text().splitlines()):
        m = re.search(r"final=(\S+)", line)
        if m:
            return m.group(1)
    return ""


def _collect(run: Path) -> dict:
    target = run.parent.parent.name
    out = _read_json(run / "outcome.json")
    rep = (out.get("verification") or {})
    ts = _ts(run.name)
    cfg = out.get("config") or {}
    ground = out.get("final_outcome", "")
    step5 = _log_final(run)
    st = _trace_stats(run)
    row = {
        "run_id": run.name, "target": target, "ts": ts.isoformat() if ts else "",
        "mode": (out.get("target") or {}).get("analysis_mode", ""),
        "r_max": cfg.get("r_max"), "turns_used": out.get("turns_used"),
        "success": bool(out.get("success")),
        # layer 1 (ground truth): the verifier verdict recorded during the run
        "verdict": ("verdict:" + ground) if ground else "",
        # layer 2: what phase.log says
        "phase_final": ("final:" + step5) if step5 else "",
        "final_mismatch": bool(step5 and ground and step5 != ground),
        # layer 3: the deterministic replay in this script (filled later)
        "replay_verdict": "", "replay_witness_sig": "", "replay_benign_sig": "",
        "witness_bytes": "", "witness_first_nul": "",
        # gate self-report
        "vr_reproduced": rep.get("reproduced"), "vr_benign_clean": rep.get("benign_clean"),
        "vr_pc_control": rep.get("pc_control"), "vr_signal": rep.get("witness_signal"),
        "harness_timeout_s": cfg.get("harness_timeout_s"),
        "verify_timeout_s": cfg.get("verify_timeout_s"),
        "witness_after_timeout_wall": "",
    }
    # the prompt is not traced; the submitted harness source is the only
    # artifact that can be re-inspected. Same solve condition twice in one
    # harness = capture-then-fall-back, not a single solve.
    hsrc = (run / "harness.py").read_text() if (run / "harness.py").exists() else ""
    row["captures"] = hsrc.count("solver.eval(")
    h = run / "harness.py"
    row["harness_bytes"] = h.stat().st_size if h.exists() else ""
    row.update(st)
    row["tool_mix_str"] = ";".join(f"{k}:{v}" for k, v in sorted(st["tool_mix"].items()))
    row["recipe_share"] = round((sum(st["tool_mix"][k] for k in RECIPE_TOOLS) / st["tool_calls"]), 3) if st["tool_calls"] else ""
    row["preselect_share"] = round((sum(st["tool_mix"][k] for k in PRESELECT_TOOLS) / st["tool_calls"]), 3) if st["tool_calls"] else ""
    row.update(_cost(run))
    return row


def _replay(binary: Path, data: bytes, timeout: int) -> int | None:
    rel = binary.relative_to(REPO).as_posix()
    argv = data.split(b"\x00", 1)[0]
    script = (
        "import subprocess,sys; "
        f"p=subprocess.run([b'./'+sys.argv[1].encode(),bytes.fromhex(sys.argv[2])],"
        "stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); print(p.returncode)"
    )
    try:
        proc = subprocess.run(
            ["docker", "run", "--rm", "--platform", "linux/amd64",
             "-v", f"{REPO}:/work", "-w", "/work", "gcc:13",
             "python3", "-c", script, rel, argv.hex()],
            capture_output=True, text=True, timeout=timeout + 15)
        return int(proc.stdout.strip().splitlines()[-1])
    except Exception:
        return None


def _argv_bytes(data: bytes) -> bytes:
    return data.split(b"\x00", 1)[0]


def _do_replay(rows: list[dict]) -> None:
    for r in rows:
        run = Path(r["_dir"])
        w = run / "witness.bin"
        binary = run.parent.parent / "bin" / "prog"
        if not w.exists() or not binary.exists():
            r["replay_verdict"] = "no_witness"
            continue
        data = w.read_bytes()
        r["witness_bytes"] = len(data)
        r["witness_first_nul"] = ("at " + str(data.index(b"\x00"))) if b"\x00" in data else "none"
        argv = _argv_bytes(data)
        if not argv:
            r["replay_verdict"] = "empty_argv"
            continue
        to = int(r.get("verify_timeout_s") or 30)
        wr = _replay(binary, argv, to)
        wsig = _signal_of(wr)
        r["replay_witness_sig"] = wsig or (f"rc{wr}" if wr is not None else "docker_fail")
        if wsig is None:
            r["replay_verdict"] = "not_held"
            continue
        benign = b"AAAA"
        br = _replay(binary, benign, to)
        bsig = _signal_of(br)
        r["replay_benign_sig"] = bsig or (f"rc{br}" if br is not None else "docker_fail")
        if br is None:
            r["replay_verdict"] = "inconclusive"
        elif bsig is None:
            r["replay_verdict"] = "verified"
        else:
            r["replay_verdict"] = "over_trigger"


def _bursts(rows: list[dict], gap_min: int = 10) -> list[list[dict]]:
    """Contiguous run bursts = the plausible separate loop passes."""
    rows = sorted(rows, key=lambda r: r["ts"])
    out, cur = [], []
    for r in rows:
        if cur and _delta(cur[-1]["ts"], r["ts"]) > gap_min:
            out.append(cur)
            cur = []
        cur.append(r)
    if cur:
        out.append(cur)
    return out


def _delta(a: str, b: str) -> float:
    return (dt.datetime.fromisoformat(b) - dt.datetime.fromisoformat(a)).total_seconds() / 60


def _pct(a: int, b: int) -> str:
    return f"{(100.0 * a / b):.1f}%" if b else "–"


def _med(xs: list[float]) -> str:
    xs = sorted(xs)
    if not xs:
        return "–"
    n = len(xs)
    return f"{(xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2):.2f}"


def _summary(rows: list[dict]) -> str:
    L: list[str] = []
    n = len(rows)
    ok = sum(1 for r in rows if r["success"])
    L.append(f"# Run-Analyse {dt.datetime.now():%Y-%m-%d %H:%M} — {n} Läufe\n")
    mode_c = collections.Counter(r["mode"] or "-" for r in rows)
    rmax_c = collections.Counter(str(r["r_max"]) for r in rows)
    L.append(f"- Modi: {dict(mode_c)} · r_max: {dict(rmax_c)}")
    L.append(f"- **Erfolg: {ok}/{n} ({_pct(ok, n)})**")

    # --- burst structure ---
    bs = _bursts(rows)
    L.append(f"\n## Zeitliche Bursts (>10 min Abstand) — {len(bs)} Stück")
    L.append("| # | von | bis | n | Ziele | Erfolg | r_max | Art |")
    L.append("|---|---|---|---|---|---|---|")
    for i, b in enumerate(bs, 1):
        distinct = len({r["target"] for r in b})
        scar = len(b) - distinct
        art = "Einzelläufe" if len(b) == 1 else ("Serie" if scar == 0 else f"Kette, {scar} Nachläufer")
        L.append(f"| {i} | {b[0]['ts'][11:19]} | {b[-1]['ts'][11:19]} | {len(b)} | "
                 f"{distinct} | {sum(1 for r in b if r['success'])}/{len(b)} | "
                 f"{','.join(sorted({str(r['r_max']) for r in b}))} | {art} |")
    multi = [b for b in bs if len(b) > 1 and len({r['target'] for r in b}) < 3]
    if multi:
        rmax_acc, rmax_max = 0, 0
        for b in multi:
            c = [r for r in b if not r["success"]]
            rmax_acc += sum(1 for r in c if r["r_max"] == b[0]["r_max"])
            rmax_max += len(c)
        L.append(f"\n- In Ketten mit <3 Zielen: {rmax_acc}/{rmax_max} Fehlläufe genau auf `r_max` "
                 f"(Budget ausgeschöpft, nicht angebrochen: {_pct(rmax_max - rmax_acc, rmax_max)} angebrochen)")

    # --- per target ---
    L.append("\n## Je Ziel")
    L.append("| Ziel | n | Erfolg | Läufe seither | `stuck:*`-Ende |")
    L.append("|---|---|---|---|---|")
    for tg in sorted({r["target"] for r in rows}):
        rs = [r for r in rows if r["target"] == tg]
        stuck = sum(1 for r in rs if (r["verdict"] or "").startswith("verdict:stuck:"))
        L.append(f"| {tg} | {len(rs)} | {sum(1 for r in rs if r['success'])} | "
                 f"{len(rs)} | {stuck} |")
    L.append("\n- `stuck:*` ist ein Abbruchgrund, dessen Text „no_result“ lautet — der Lauf "
             "brach nach der Stuck-Regel ab, nicht weil der Agent nichts gefunden hat.")

    # --- layer comparison ---
    if any(r["replay_verdict"] for r in rows):
        L.append("\n## Gate: Selbstbericht gegen unabhängiges Replay")
        L.append("| Lauf | Riss | Verdict (Lauf) | phase.log | Replay | eigener Benign-Test |")
        L.append("|---|---|---|---|---|---|")
        bad = 0
        for r in rows:
            if r["replay_verdict"] not in ("",):
                flag = ""
                if r["replay_verdict"] in ("not_held", "over_trigger", "empty_argv"):
                    bad += 1
                    flag = " ⚠"
                ben = r["replay_benign_sig"] or "kommt nicht vor"
                L.append(f"| {r['target']}/{r['run_id']} | {r['witness_bytes']} B (NUL {r['witness_first_nul']}) | "
                         f"{r['verdict']} | {r['phase_final']} | {r['replay_verdict']}{flag} | "
                         f"{ben} |")
        L.append(f"\n- Verdict `crash_verified` bei Replay nicht bestätigt: **{bad}**")
        tax = collections.Counter()
        for r in rows:
            kind = "Erfolg" if r["success"] else "Fehllauf"
            tax[(kind, r["replay_verdict"])] += 1
        L.append("- Replay-Taxonomie (Erfolg/Fehllauf × Replay-Ausgang):")
        for (kind, rv), c in sorted(tax.items()):
            L.append(f"  - {kind} × {rv}: {c}")
        for tg in sorted({r["target"] for r in rows}):
            rs = [r for r in rows if r["target"] == tg]
            fo = sum(1 for r in rs if r["replay_verdict"] == "over_trigger")
            if fo:
                L.append(f"- `{tg}`: {fo}/{len(rs)} Läufe sorgen dafür, dass AUCH der Benign-"
                         f"Kontrollwert abstürzt")
        same = sum(1 for r in rows if r["replay_verdict"] == "verified" and r["success"])
        tot_ok = sum(1 for r in rows if r["success"])
        L.append(f"- Übereinstimmung bei den Erfolgen: {same}/{tot_ok}")

    # --- accounting ---
    off = [r for r in rows if abs(r["cost_delta"]) > 0.0005]
    L.append("\n## Kostenabrechnung (deterministisch)")
    L.append(f"- Delta Aufzeichnung − Tabellenwert größer 0,0005 USD: **{len(off)}** von {n}")
    if off:
        diffs = [r["cost_delta"] for r in off]
        L.append(f"  Streuung Delta: min {min(diffs):+.4f} max {max(diffs):+.4f} USD")
    L.append(f"- Summe aufgezeichnet: {sum(r['usd_recorded'] for r in rows):.4f} USD "
             f"· Tabellenwert: {sum(r['usd_expected'] for r in rows):.4f} USD")
    neg = [r for r in rows if r["usd_recorded"] == 0 and r["api_calls"] > 0]
    L.append(f"- Läufe mit API-Calls aber 0 USD: {len(neg)}")

    # --- outcome vocabulary ---
    L.append("\n## Ergebnisvokabular")
    for v, c in collections.Counter(r["verdict"] or "(leer)" for r in rows).most_common():
        L.append(f"- `{v}`: {c}")
    mism = [r for r in rows if r["final_mismatch"]]
    fin = collections.Counter(r["phase_final"] for r in rows if r["phase_final"])
    L.append(f"- phase.log weicht vom Lauf-Verdict ab: {len(mism)} von {n}")
    if mism:
        L.append("  betroffen: " + ", ".join(f"{r['target']}/{r['run_id']} ({r['verdict']} → {r['phase_final']})"
                                             for r in mism))
    if fin:
        L.append("- Endlabel, wenn phase.log als Wahrheit genommen wird:")
        for v, c in fin.most_common():
            L.append(f"  - `{v}`: {c}")
        ok_fin = sum(1 for r in rows if r["phase_final"].startswith("final:crash_verified"))
        L.append(f"  - Erfolg nach diesem Labelling: {ok_fin}/{n} ({_pct(ok_fin, n)}) statt {ok}/{n}")

    # --- plausibility of the success claim ---
    ok_rows = [r for r in rows if r["success"]]
    if ok_rows:
        pc = collections.Counter(r["vr_pc_control"] for r in ok_rows)
        captures = sum(1 for r in ok_rows if int(r.get("captures") or 0) > 1)
        noeval = [r for r in ok_rows if not int(r.get("captures") or 0)]
        L.append("\n## Plausibilität der Fund-Meldung (nur Felder, keine Rückschau-Introspektion)")
        L.append(f"- `pc_control` bei den {len(ok_rows)} Erfolgen: {dict(pc)}")
        L.append(f"- Erfolge, deren Harness die Löse-Logik mehrfach enthält (Fang-Kette statt "
                 f"einer Konstraint): {captures} ({_pct(captures, len(ok_rows))})")
        L.append(f"- Erfolge ganz ohne `solver.eval(`: {len(noeval)}")
        if "harness_bytes" in rows[0]:
            common = [r for r in ok_rows
                      if isinstance(r.get("harness_bytes"), int) and r["harness_bytes"] < 1500]
            L.append(f"- Erfolge mit Harness unter 1500 Byte: {len(common)}/{len(ok_rows)}")

    # --- budget / harness quality ---
    L.append("\n## Agent-/Harness-Maße")
    L.append(f"- Iterationen im Budget: median {_med([r['api_iters'] for r in rows])} "
             f"(Budget gesamt {sum(r['iter_budget'] for r in rows)})")
    L.append(f"- Tool-Calls gesamt {sum(r['tool_calls'] for r in rows)}, davon "
             f"`find_candidates` {sum(r['tool_mix'].get('find_candidates', 0) for r in rows)}, "
             f"Rezept-Tools {sum(sum(r['tool_mix'].get(k, 0) for k in RECIPE_TOOLS) for r in rows)}")
    L.append(f"- Reasoning-Events {sum(r['reasoning'] for r in rows)}, "
             f"malformed_args {sum(r['malformed_args'] for r in rows)}, "
             f"nudges {sum(r['nudges'] for r in rows)}, "
             f"tool_choice_degrade {sum(r['tool_choice_degrade'] for r in rows)}")
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="bench.analyze_runs")
    ap.add_argument("--since", required=True, help="YYYY-MM-DD (incl.)")
    ap.add_argument("--until", required=True, help="YYYY-MM-DD (incl.)")
    ap.add_argument("--replay", action="store_true", help="replay every witness in docker")
    ap.add_argument("--pattern", default="targets/*/*/runs/*")
    ap.add_argument("--out", default="", help="output dir (relative to bench/results)")
    a = ap.parse_args(argv)
    since = dt.date.fromisoformat(a.since)
    until = dt.date.fromisoformat(a.until)
    runs = _run_dirs(since, until, a.pattern)
    if not runs:
        print("no runs matched")
        return 1
    rows = []
    for r in runs:
        row = _collect(r)
        row["_dir"] = str(r)
        rows.append(row)
    if a.replay:
        _do_replay(rows)
    out = (RESULTS / a.out) if a.out else (RESULTS / f"analysis_{dt.datetime.now():%Y%m%d_%H%M%S}")
    out.mkdir(parents=True, exist_ok=True)
    keys = [k for k in rows[0] if not k.startswith("_")]
    with (out / "runs.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in keys})
    md = _summary(rows)
    (out / "summary.md").write_text(md)
    (out / "summary.json").write_text(json.dumps(
        {"out": str(out.relative_to(REPO)), "n": len(rows),
         "success": sum(1 for r in rows if r["success"]),
         "bursts": [len(b) for b in _bursts(rows)]}, indent=2))
    print(md)
    print(f"-> {out.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
