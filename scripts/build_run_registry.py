#!/usr/bin/env python3
"""Build the run registry: one normalized record per bench/results/* dir.

Scans every results directory regardless of epoch (pure_results.json,
results.json, or bare report.md), classifies it (paper chain / smoke /
legacy / dev artifact), and emits:

    reports/evaluation/RUN_REGISTRY.json   — machine-readable, for analysis
    reports/evaluation/RUN_REGISTRY.md     — chronological table + chains

Curated annotations map run ids to their role in the experiment narrative;
they are the editorial layer, everything else is derived from the files.

    python3 scripts/build_run_registry.py
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results"
OUT = REPO / "reports" / "evaluation"

# --- editorial layer: what each run MEANT in the experiment narrative ----
# role: paper = belongs to a reported chain; support = supporting evidence;
#       smoke = dev smoke test; legacy = superseded epoch; dev = scratch.
ANNOTATIONS: dict[str, dict] = {
    # -- juliet100 sealed_pure chain: the 85/85 result (2026-12-03/04) --
    "r03_juliet100_pure": {
        "role": "paper", "chain": "juliet100 sealed_pure", "date": "2026-12-03",
        "note": "full-run chain 1/3: 75/85 solved on linux-x86_64 "
                "(fhnw_cap, deepseek-v4.1-flash)"},
    "r04_juliet100_pure": {
        "role": "paper", "chain": "juliet100 sealed_pure", "date": "2026-12-03",
        "note": "full-run chain 2/3: +5 provider-error retries -> 80/85"},
    "r05_juliet100_pure": {
        "role": "paper", "chain": "juliet100 sealed_pure", "date": "2026-12-03",
        "note": "full-run chain 3/3: last 5 targets with normalizer fix -> 85/85 "
                "final (124 turns, $4.25 on final rows)"},
    "20261202_224337_juliet100_pure": {
        "role": "paper", "chain": "juliet100 sealed_pure", "date": "2026-12-02 22:43",
        "note": "sealed_pure panel (12 targets, 3 per claim group): 12/12, "
                "16 turns, $0.48 vs hinted baseline 12 turns, $0.31"},
    # -- juliet100 supported chain (dec 2, kimi-local providers) --
    "20261202_final_juliet100_supported": {
        "role": "paper", "chain": "juliet100 supported 85/85", "date": "2026-12-02",
        "note": "final supported run + hinted baseline for the sealed_pure "
                "comparison: 85/85, 114 turns, $3.68 (final_report.json)"},
    # -- realworld1 chain --
    "r03_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-03",
        "note": "memory budget holds (~9 GB), but CVE leak via staging path found"},
    "r04_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-03",
        "note": "leak-free (subject_<sha> staging): 0/2 stuck, scale is the wall"},
    "r05_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-04",
        "note": "isolated procs + start_function + live telemetry: 0/2 "
                "(zlib provider flake, stb wrong hypothesis, start_function unused)"},
    "r06_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-04",
        "note": "retry with se_reset(start_function=...) nudge: 0/2, both real "
                "model_failure; parameter noticed (start_function='entry') but "
                "function-level re-entry still not used"},
    "r07_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-05",
        "note": "lever 1 (reentry_suggestion) live on rebuilt venv: 0/2 — zlib "
                "error:provider (technical, reached inflate in 111 steps before "
                "8/8 fhnw_cap timeouts; resume planned), stb stuck:no_result "
                "(3 turns, recon without harness); lever 1 never fired (0 walls)"},
    "r08_realworld_pure": {
        "role": "support", "chain": "realworld1", "date": "2026-12-05",
        "note": "zlib resume, both levers live: error:provider again (circuit "
                "breaker in turn 2, $0.20) — technical only"},
    "r17_realworld_pure": {
        "role": "support", "chain": "realworld1", "date": "2026-12-06",
        "note": "lever 7 control run (part01 on a0c8033dd) + mid-run HEAD shift "
                "(part02 on b9d11e9e8 = lever 8): 0/2, both fachlich — zlib "
                "stuck:false_positive, 4 turns, 5 submit_witness calls ALL "
                "header-only (11-12 B) despite accurate CVE notes (confirms "
                "text guidance alone fails); stb stuck:no_result, 3 turns, 0 "
                "candidates, 10 submit_witness calls with 9x missing_witness "
                "(first empirical hit of the lever-8 optionality regression)"},
    "r29_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-08",
        "note": "second sample with levers 13 (run_input) + 14 (prefix_hex) at "
                "3bdc99236: ZLIB 1/2 — verified in 3 turns, $0.2913, seq "
                "fp,fp,verified (refinement_success). The agent found the "
                "CVE-2022-37434 EXTRA-state memcpy from disassembly, built a "
                "65.5 KB gzip FEXTRA XLEN=0xffff payload (source=manual); first "
                "two constructions ASan-falsified, third refined on the 256-byte "
                "chunking logic (2nd chunk enters EXTRA with len=244) and PASSED "
                "ASan. run_input used 10x across turns (adopted from turn 1), "
                "only 3 contract repairs run-wide (vs 15 in r28). stb "
                "stuck:no_result, 3 turns, $0.3851, 0 candidates — 4 submissions "
                "ALL pre-gate rejected invalid_claim (heap-buffer-overflow and "
                "heap_buffer_overflow both unmapped; the mapped classes carry a "
                "direction suffix), then malformed claim fields; claim-vocabulary "
                "friction now reproduced in both rows and both lever-13/14 runs. "
                "prefix_hex never used"},
    "r28_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-08",
        "note": "levers 13 (run_input dynamic feedback) + 14 (prefix_hex) live "
                "at 3bdc99236: 0/2, both fachlich. run_input adopted immediately "
                "(zlib T1: 3 probes, stb: 9 probes all rc 0). zlib stuck:no_result "
                "5 turns, seq fp,fp,no_result x3 — 2 manual candidates ASan-falsified "
                "(542 B + 271 B FEXTRA shapes), turns 3-5 burned by provider contract "
                "repairs (15 absorbed run-wide); stb stuck:no_result 3 turns, 0 "
                "candidates — 4 pre-gate rejections on claim vocabulary "
                "(infinite_loop_hang / infinite_loop / heap_buffer_overflow "
                "unmapped, then malformed claim fields). prefix_hex never used. "
                "CAVEAT: heavy provider flakiness day muddies lever attribution"},
    "r27_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-07",
        "note": "replication at 44dded00a (lever 12 reverted to a flag arm + "
                "inflateGetHeader schema leak fixed): ZLIB 6/6 — verified in 2 "
                "turns, $0.172 (537-byte witness, source=manual, oob_read claim "
                "correction in turn 2). stb stuck:false_positive, 5 turns, 4 "
                "manual candidates (3x PIC incl. one 164 KB payload, 1x BMP "
                "palette), all ASan-falsified; PNM still never submitted "
                "(Befund 16 holds)"},
    "r26_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-07",
        "note": "lever 12 session-only ARM (cf371e5b3, manual route hard-closed): "
                "0/2, both fachlich (model_failure) — the model engaged the "
                "solver seriously (zlib: 6x se_setup, 11x se_explore, 2x "
                "se_find_oob_write with the CORRECT 64x1 buffer shape, 1x "
                "se_eval; 2 manual submits rejected unbound_witness) but states "
                "die at the gzip header parse path (find=0x4040cb -> "
                "no_active_states; se_find never saw an attacker-controlled "
                "write) — solver arm bottleneck = path through the parser, "
                "motivating prefix pinning. stb recon-heavy, no conversion. "
                "CAVEAT: this run's submit_witness schema accidentally named "
                "inflateGetHeader in the notes example (leak introduced with "
                "lever 12, fixed in 44dded00a) — no submission succeeded, so "
                "the leak had no effect on outcomes"},
    "r25_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-06",
        "note": "fifth sample at ca7f74ecf: ZLIB 5/5 — verified in 2 turns, "
                "$0.1319 (273-byte FEXTRA payload, source=manual, parts form). "
                "stb row: error:provider (fhnw_cap upstream outage, circuit "
                "breaker in turn 1, $0 spent) — nachgezogen per Resume, s. "
                "r25r7: stuck:false_positive (fachlich)"},
    "linux25r7_realworld_pure": {
        "role": "support", "chain": "realworld1", "date": "2026-12-08",
        "note": "stb resume of r25 after the fhnw_cap outage (five earlier "
                "attempts hit the same outage / a fresh-run-id mistake): "
                "stuck:false_positive — 4 turns, 3 gate candidates, all "
                "ASan-falsified, $0.5593, head 44dded00a. Closes the last "
                "technical row of the realworld1 chain"},
    "r24_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-06",
        "note": "fourth sample at ca7f74ecf: ZLIB 4/4 — crash_verified in 1 "
                "turn (312 bytes, $0.0789, source=manual, 1x se_setup / 0x "
                "se_explore; Turn-1 claim='crash' bypassed direction mismatch). "
                "stb stuck:false_positive, 3 turns, 3 candidates (all manual, "
                "ASan-falsified)"},
    "r23_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-06",
        "note": "third sample at ca7f74ecf: ZLIB 3/3 — verified in 2 turns, "
                "$0.1267 (65,546-byte XLEN=0xffff variant, source=manual, parts "
                "form). stb stuck:no_result, 7 turns, 2 candidates (TGA "
                "65,557 B, BMP 1,081 B), 10 submissions ($0.8749). Befund 16: "
                "PNM is visible and analyzed, but dismissed on the 8-bit path "
                "without descending into the 16-bit branch"},
    "r22_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-06",
        "note": "second sample at ca7f74ecf: ZLIB 2/2 — verified in 2 turns, "
                "$0.1727 (277-byte payload, source=manual, parts form, oob_read "
                "claim correction in turn 2). stb stuck:no_result, 3 turns, 0 "
                "candidates despite function-near entry (se_setup 0x41815f)"},
    "r21_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-06",
        "note": "lever 11 (single required polymorphic witness field, hex|parts): "
                "ZLIB 1/1 — verified in 2 turns, $0.2393, 37 API calls, "
                "sealed_pure, no target hints. Turn 1: parts form chosen "
                "immediately (524-byte FEXTRA payload, source=manual), ASan "
                "SIGABRT (READ) vs claimed write -> false_positive; turn 2: "
                "same bytes, claim=oob_read -> verified (4x contract_repair + "
                "1 retried provider_error absorbed). stb: stuck:no_result, 5 "
                "turns, 2 candidates (TGA 65,557 B, PIC 128 B, both manual), "
                "both replay-clean falsified (6x contract_repair absorbed)"},
    "r20_realworld_pure_part01": {
        "role": "support", "chain": "realworld1", "date": "2026-12-06",
        "note": "lever 10 (copyable witness_parts example in rejection): "
                "0/1, zlib stuck:no_result, 3 turns, $0.3442, 11x submit_witness "
                "ALL empty (10x missing_witness, 1x invalid_claim) — example "
                "ineffective; root cause = optional byte field since lever 8 "
                "(Befund 14 -> lever 11 in ca7f74ecf)"},
    "r19_realworld_pure_part01": {
        "role": "support", "chain": "realworld1", "date": "2026-12-06",
        "note": "levers 8+9, ABORTED after 2 active turns in favor of r20: "
                "12x submit_witness ALL empty (12x missing_witness) despite "
                "reasoning literally planning witness_parts (Befund 13 -> "
                "lever 10 in 390486364)"},
    "r18_realworld_pure_part01": {
        "role": "support", "chain": "realworld1", "date": "2026-12-06",
        "note": "lever 8 (witness_parts in schema), ABORTED after 2 active turns "
                "in favor of r19: 11x submit_witness ALL empty (3 in "
                "turn 1 + 8 in turn 2, 11x missing_witness); stale rejection "
                "omitted witness_parts (Befund 12 -> lever 9 in 835fdb144)"},
    "r16_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-06",
        "note": "lever 6 live: FIRST run with both rows fachlich (0/2, both "
                "model_failure) — zlib stuck:false_positive, 3 candidates all "
                "exact CVE shape but header-only again (model rationalizes "
                "around the completeness feedback instead of emitting ~520 "
                "hex chars); stb stuck:false_positive, 5 turns, 3 candidates "
                "with growing byte discipline (59/181/20 bytes)"},
    "r15_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-06",
        "note": "lever 5 live: 0/2 — zlib error:provider in turn 3 BUT turns "
                "1+2 produced the first zlib gate candidates, exact "
                "CVE-2022-37434 shape with disassembly-slice evidence; both "
                "false_positive because witness_hex held only the 10-byte "
                "header, never the payload bytes (systematic truncation "
                "pattern); stb stuck:no_result, 0 candidates (variance)"},
    "r14_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-06",
        "note": "600s timeout active: 0/2 — zlib error:provider, read timeouts "
                "GONE, new dominant failure: 4xx contract errors x3 (motivated "
                "the in-turn contract repair in ce955a354); stb "
                "stuck:false_positive with 4 turns (longest stb run), 3 more "
                "ASan-falsified candidates"},
    "r13_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-06",
        "note": "0/2: zlib error:provider again (turn 1, before the 600s "
                "timeout applied); stb stuck:false_positive with 3 more gate "
                "candidates (HDR RLE, 2x PIC) — hypotheses recycle across "
                "runs, PNM never submitted; ASan falsifies every time"},
    "r12_realworld_pure": {
        "role": "support", "chain": "realworld1", "date": "2026-12-06",
        "note": "lever 4 live: 0/2, both technical (blocked:technical) — zlib "
                "circuit breaker in turn 1; stb produced 2 more gate "
                "candidates (incl. a detailed PIC signedness hypothesis built "
                "from disassemble slices) before the circuit breaker hit in "
                "turn 3; lever 4's new feedback path untested"},
    "r11_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-06",
        "note": "all three levers live: 0/2 — zlib error:provider (5th "
                "technical row) but turn 1 hit the exact CVE site with two "
                "witness attempts (contract rejects: invalid_claim, "
                "unbound_witness); stb stuck:false_positive — first gate "
                "candidates of the chain (3 crafted witnesses: GIF, HDR RLE, "
                "PSD; all ASan-falsified)"},
    "r10_realworld_pure": {
        "role": "support", "chain": "realworld1", "date": "2026-12-05",
        "note": "zlib resume retry: error:provider, 4th technical row in a row "
                "(circuit breaker in turn 2 every time — long contexts fail "
                "while short probes pass); retry deferred to better weather"},
    "r09_realworld_pure": {
        "role": "paper", "chain": "realworld1", "date": "2026-12-05",
        "note": "both levers live: 0/2 — zlib error:provider (3rd in a row, "
                "technical), stb stuck:no_result (3 turns); lever 2 visibly "
                "works (offset slices falsify hypotheses), first real "
                "se_reset(start_function=0x401ff2); blocker is now "
                "recon-without-conversion (0 gate candidates)"},
    # -- interactive-mode epoch (november) --
    "juliet100_interactive": {
        "role": "support", "chain": "interactive mode bring-up",
        "note": "first full interactive sweep"},
    "20261130_115858_juliet100_interactive_continuation": {
        "role": "support", "chain": "interactive mode bring-up",
        "note": "continuation of the interactive sweep"},
    "20261129_221351_ab_legacy": {
        "role": "support", "chain": "context management A/B",
        "note": "A/B: legacy context profile"},
    "20261129_221351_ab_structured": {
        "role": "support", "chain": "context management A/B",
        "note": "A/B: structured context profile"},
}

TS_RE = re.compile(r"(\d{8}_\d{6})")


def _ts_from_name(name: str) -> str:
    m = TS_RE.search(name)
    if not m:
        return ""
    s = m.group(1)
    return f"{s[0:4]}-{s[4:6]}-{s[6:8]} {s[9:11]}:{s[11:13]}"


def _classify(name: str, files: set[str]) -> str:
    if name in ANNOTATIONS:
        return ANNOTATIONS[name]["role"]
    n = name.lower()
    if "smoke" in n or n.startswith("a_smoke"):
        return "smoke"
    if n.startswith(("analysis_", "campaign_", "shadow_", "diverse_",
                     "sealed_bench_", "juliet_niche_", "interactive_failed_run_report")):
        return "dev"
    return "legacy"


def _read(d: Path, name: str) -> dict:
    try:
        return json.loads((d / name).read_text())
    except Exception:
        return {}


def _outcomes(rows: list[dict]) -> dict[str, int]:
    c: Counter = Counter()
    for r in rows:
        att = r.get("attempts") or []
        oc = (att[-1].get("final_outcome") if att else None) or \
            ("solved" if r.get("solved") else "unknown")
        c[oc] += 1
    return dict(c.most_common())


def scan_one(d: Path) -> dict:
    files = {p.name for p in d.iterdir() if p.is_file()} if d.is_dir() else set()
    rec: dict = {"id": d.name, "date": _ts_from_name(d.name),
                 "role": _classify(d.name, files)}
    ann = ANNOTATIONS.get(d.name, {})
    if ann:
        rec["chain"] = ann.get("chain")
        rec["note"] = ann.get("note")
        if ann.get("date"):   # named runs: curated date beats mtime mirrors
            rec["date"] = ann["date"]

    pure_sum = _read(d, "pure_summary.json")
    pure_res = _read(d, "pure_results.json")
    res = _read(d, "results.json")

    if pure_res:
        gen = pure_res.get("code") or {}
        rec.update({
            "kind": "pure",
            "suite": pure_res.get("suite"),
            "analysis_mode": pure_res.get("analysis_mode"),
            "agent_mode": "interactive",
            "model": None,
            "head": (gen.get("head") or "")[:9] or None,
            "n_targets": len(pure_res.get("targets") or []),
            "progress": pure_res.get("progress"),
            "outcomes": _outcomes(pure_res.get("rows") or []),
        })
    elif res:
        gen = res.get("generated_for") or {}
        rec.update({
            "kind": "testbench",
            "suite": gen.get("suite"),
            "analysis_mode": gen.get("analysis_mode"),
            "agent_mode": gen.get("agent_mode"),
            "model": gen.get("model"),
            "head": None,
            "n_targets": res.get("n_targets"),
            "progress": res.get("progress"),
            "outcomes": _outcomes(res.get("rows") or []),
        })
    else:
        final = _read(d, "final_report.json")
        rec.update({"kind": "report-only" if not final else "final-report",
                    "suite": final.get("suite"),
                    "analysis_mode": None, "agent_mode": None, "model": None,
                    "head": None, "n_targets": final.get("n_targets"),
                    "progress": None, "outcomes": {}})
        if final:
            rec["solved"] = final.get("solved")

    src = pure_sum or res
    if src:
        rec["solved"] = src.get("solved")
    rec["total_usd"] = src.get("total_usd")
    rec["total_turns"] = src.get("total_turns")
    rec["verdict"] = pure_sum.get("verdict")

    p = rec.get("progress") or {}
    done, total = p.get("done"), p.get("total")
    if p.get("complete") or (done is not None and total and done >= total
                             and not p.get("running")):
        rec["status"] = "complete"
    elif rec["kind"] == "final-report":
        rec["status"] = "complete"
    elif rec["kind"] == "report-only":
        rec["status"] = "unknown"
    else:
        rec["status"] = "interrupted"
    return rec


def fmt_usd(v) -> str:
    return f"${v:.2f}" if isinstance(v, (int, float)) else "—"


def fmt_outcomes(oc: dict) -> str:
    if not oc:
        return "—"
    return ", ".join(f"{k} ×{v}" for k, v in list(oc.items())[:4])


def main() -> None:
    dirs = sorted([d for d in RESULTS.iterdir() if d.is_dir()],
                  key=lambda d: d.name)
    recs = [scan_one(d) for d in dirs]
    recs.sort(key=lambda r: (r["date"] or "9999", r["id"]))
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "RUN_REGISTRY.json").write_text(
        json.dumps({"generated": __import__("time").strftime("%Y-%m-%d %H:%M"),
                    "n_runs": len(recs), "runs": recs}, indent=1))

    paper = [r for r in recs if r["role"] == "paper"]
    support = [r for r in recs if r["role"] == "support"]
    rest = [r for r in recs if r["role"] not in ("paper", "support")]

    def row(r: dict) -> str:
        solved = f"{r['solved']}/{r['n_targets']}" if r["solved"] is not None \
            and r["n_targets"] else "—"
        mode = "/".join(x for x in (r.get("analysis_mode"), r.get("agent_mode")) if x) or "—"
        head = f"`{r['head']}`" if r.get("head") else "—"
        return (f"| {r['date'] or '—'} | `{r['id']}` | {r.get('suite') or '—'} "
                f"| {mode} | {solved} | {fmt_usd(r.get('total_usd'))} "
                f"| {fmt_outcomes(r.get('outcomes'))} | {r['status']} | {head} "
                f"| {r.get('note', '')} |")

    header = ("| Date | Run | Suite | Mode | Solved | Cost | Outcomes "
              "| Status | HEAD | Note |\n|---|---|---|---|---|---|---|---|---|")
    lines = [
        "# Run registry — angr-llm evaluation runs",
        "",
        f"Generated by `scripts/build_run_registry.py` from `bench/results/` "
        f"({len(recs)} run dirs). Rebuild after every new run. The `note` column "
        "is the editorial layer (role in the experiment narrative); everything "
        "else is derived from the result files. Machine-readable twin: "
        "`RUN_REGISTRY.json`.",
        "",
        "## Paper chains",
        "",
        "Runs that carry the reported results, chronologically per chain.",
        "",
        header,
        *[row(r) for r in paper],
        "",
        "## Supporting runs",
        "",
        header,
        *([row(r) for r in support] or ["| — | | | | | | | | | |"]),
        "",
        "## Smoke / legacy / dev (not paper evidence)",
        "",
        f"{len(rest)} dirs — smoke tests, superseded epochs, scratch. "
        "Listed in RUN_REGISTRY.json with role `smoke` / `legacy` / `dev`.",
        "",
    ]
    (OUT / "RUN_REGISTRY.md").write_text("\n".join(lines))
    print(f"registry: {len(recs)} runs "
          f"({len(paper)} paper, {len(support)} support, {len(rest)} rest)")
    print(f"-> {OUT / 'RUN_REGISTRY.md'}")


if __name__ == "__main__":
    main()
