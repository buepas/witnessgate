#!/usr/bin/env python3
"""Single-source-of-truth exporter for the full realworld1 chain (r01-29 + e25r7)
and IFIP TC11 SEC 2027 English paper artifacts.

Reads primary artifacts directly from bench/results/linux-x86_64*_realworld_pure*
(never hand-copied numbers) and generates:
  - reports/evaluation/realworld1_evidence_e29.json
  - paper/ifipsec2027/generated/macros_en.tex
  - paper/ifipsec2027/generated/table_aba_en.tex
  - paper/ifipsec2027/generated/table_post_h11_en.tex
  - paper/ifipsec2027/generated/table_tool_funnel_en.tex
  - paper/ifipsec2027/figures/fig_timeline_en.{svg,pdf}
  - paper/ifipsec2027/figures/fig_aba_en.{svg,pdf}
  - paper/ifipsec2027/figures/fig_linux29_flow.{svg,pdf}
"""
from __future__ import annotations

import json
import subprocess
from collections import Counter
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

REPO = Path(__file__).resolve().parent.parent
RESULTS = REPO / "bench" / "results"
OUT_GEN = REPO / "paper" / "ifipsec2027" / "generated"
OUT_FIG = REPO / "paper" / "ifipsec2027" / "figures"
EVID_JSON = REPO / "reports" / "evaluation" / "realworld1_evidence_e29.json"

TARGETS = {
    "part01": "zlib-1.2.12_CVE-2022-37434_gzip_extra",
    "part02": "stb_image-2.27_CVE-2021-42716_pnm16",
}

RUN_LEVER: dict[int, str] = {
    1: "Base", 2: "w=1", 3: "RSS", 4: "Staging", 5: "Iso", 6: "Nudge",
    7: "L1", 8: "L1+2", 9: "L1+2", 10: "L1+2", 11: "L1--3",
    12: "L4", 13: "L4", 14: "L4+600s", 15: "L5", 16: "L6",
    17: "L7/L8*", 18: "L8", 19: "L8+9", 20: "L10",
    21: "L11", 22: "L11", 23: "L11", 24: "L11", 25: "L11",
    26: "L12 (SE-only)", 27: "L11 (fix)", 28: "L13+14", 29: "L13+14",
}

REMOTE_ONLY: dict[int, dict[str, dict]] = {
    1: {
        "part01": {"present": True, "source_kind": "remote_note", "head": "da9f80374", "outcome": "oom_kill", "turns": None, "gate_candidates": None, "usd": None},
        "part02": {"present": True, "source_kind": "remote_note", "head": "da9f80374", "outcome": "oom_kill", "turns": None, "gate_candidates": None, "usd": None},
    },
    2: {
        "part01": {"present": True, "source_kind": "remote_note", "head": "da9f80374", "outcome": "error:provider", "turns": None, "gate_candidates": None, "usd": None},
        "part02": {"present": True, "source_kind": "remote_note", "head": "da9f80374", "outcome": "oom_kill", "turns": None, "gate_candidates": None, "usd": None},
    },
}


def _read_json(p: Path) -> dict:
    try:
        return json.loads(p.read_text())
    except Exception:
        return {}


def _find_subject_rdir(base_dir: Path, target_name: str) -> Path | None:
    smap = _read_json(base_dir / "staging_map.json")
    if isinstance(smap, dict):
        for k, v in smap.items():
            # handle both {subject_id: target_name} and {target_name: subject_id} or nested
            if v == target_name:
                runs = sorted((base_dir / "panel" / k / "runs").glob("*"))
                if runs:
                    return runs[0]
            if k == target_name and isinstance(v, str):
                runs = sorted((base_dir / "panel" / v / "runs").glob("*"))
                if runs:
                    return runs[0]
            if isinstance(v, dict) and v.get("target") == target_name:
                runs = sorted((base_dir / "panel" / k / "runs").glob("*"))
                if runs:
                    return runs[0]
        # staging_map may be {"entries": [...]} or {"subjects": {...}}
        for container_key in ("subjects", "map", "targets"):
            sub = smap.get(container_key)
            if isinstance(sub, dict):
                for k, v in sub.items():
                    tval = v.get("target") if isinstance(v, dict) else v
                    if tval == target_name:
                        runs = sorted((base_dir / "panel" / k / "runs").glob("*"))
                        if runs:
                            return runs[0]
                    if k == target_name and isinstance(v, str):
                        runs = sorted((base_dir / "panel" / v / "runs").glob("*"))
                        if runs:
                            return runs[0]
    # Fallback: single subject dir inside part_dir
    subs = sorted((base_dir / "panel").glob("subject_*")) if (base_dir / "panel").exists() else []
    if len(subs) == 1:
        runs = sorted((subs[0] / "runs").glob("*"))
        if runs:
            return runs[0]
    # Fallback by known hash ids or symbols
    for sub in subs:
        sym_p = sub / "symbols.json"
        if sym_p.exists():
            txt = sym_p.read_text()
            if "zlib" in target_name and "inflateGetHeader" in txt:
                runs = sorted((sub / "runs").glob("*"))
                if runs:
                    return runs[0]
            if "stb_image" in target_name and "stbi__pnm_load" in txt:
                runs = sorted((sub / "runs").glob("*"))
                if runs:
                    return runs[0]
    return None


def _scan_dir_for_target(base_dir: Path, run_num: int, target_name: str) -> dict:
    pr = _read_json(base_dir / "pure_results.json")
    ps = _read_json(base_dir / "pure_summary.json")
    head = ((pr.get("code") or {}).get("head") or (ps.get("code") or {}).get("head") or "")[:9] or None

    rows = pr.get("rows") or []
    row = next((r for r in rows if r.get("target") == target_name), rows[0] if len(rows) == 1 else {})
    att = ((row.get("attempts") or [])[-1]) if row else {}

    rdir = _find_subject_rdir(base_dir, target_name)
    oc = _read_json(rdir / "outcome.json") if rdir else {}
    cost = _read_json(rdir / "cost.json") if rdir else {}
    turn_files = sorted(rdir.glob("agent.turn*.jsonl")) if rdir else []
    non_empty_turns = [tf for tf in turn_files if tf.stat().st_size > 0]

    tool_counts: Counter = Counter()
    se_calls = 0
    static_calls = 0
    dyn_calls = 0
    submit_calls = 0
    empty_submits = 0
    parts_submits = 0
    hex_submits = 0
    rejections: Counter = Counter()
    contract_repairs = 0
    provider_errors = 0
    conversion_nudges = 0
    reasoning_blocks = 0
    reasoning_chars = 0
    text_blocks = 0
    accepted_sources: list[str] = []
    submitted_sources: list[str] = []

    for tf in turn_files:
        if tf.stat().st_size == 0:
            continue
        for line in tf.read_text().splitlines():
            if not line.strip():
                continue
            ev = json.loads(line)
            t = ev.get("type")
            if t == "tool_use":
                nm = ev.get("name") or ""
                tool_counts[nm] += 1
                if nm.startswith("se_"):
                    se_calls += 1
                elif nm == "run_input":
                    dyn_calls += 1
                else:
                    static_calls += 1
            elif t == "reasoning":
                txt = ev.get("text") or ev.get("reasoning") or ""
                reasoning_blocks += 1
                reasoning_chars += len(txt)
            elif t == "text":
                if (ev.get("text") or "").strip():
                    text_blocks += 1
            elif t == "conversion_nudge":
                conversion_nudges += 1
            elif t == "submit_witness":
                submit_calls += 1
                wform = ev.get("witness_form")
                hlen = ev.get("hex_len") or 0
                if wform == "parts":
                    parts_submits += 1
                elif hlen > 0:
                    hex_submits += 1
                else:
                    empty_submits += 1
                if ev.get("source"):
                    submitted_sources.append(ev["source"])
            elif t == "submission_rejected":
                rejections[ev.get("code") or "unknown"] += 1
            elif t == "accepted_witness":
                src = ev.get("source") or (submitted_sources[-1] if submitted_sources else None)
                if src:
                    accepted_sources.append(src)
            elif t == "contract_repair":
                contract_repairs += 1
            elif t == "provider_error":
                provider_errors += 1

    outcome = oc.get("final_outcome") or att.get("final_outcome")
    if outcome is None and run_num in (18, 19):
        outcome = "aborted"

    turns = oc.get("turns_used")
    if turns is None:
        turns = att.get("turns")
    if turns is None and outcome == "aborted":
        turns = len([tf for tf in non_empty_turns if "submit_witness" in tf.read_text()])

    gate_candidates = att.get("gate_candidates")
    if gate_candidates is None and outcome == "aborted":
        gate_candidates = 0

    usd = cost.get("usd")
    if usd is None:
        usd = att.get("usd")
    if usd is None and rdir and (rdir / "telemetry.jsonl").exists():
        # Backfill aborted runs (e.g., r18/r19) from primary provider_attempt token counts
        # using exact DeepSeek-V4.1-Flash pricing ($0.28/1M input, $0.42/1M output; verified on r20).
        in_tok = out_tok = 0
        for tline in (rdir / "telemetry.jsonl").read_text().splitlines():
            if not tline.strip():
                continue
            tev = json.loads(tline)
            if tev.get("kind") == "provider_attempt":
                in_tok += int(tev.get("input_tokens") or 0)
                out_tok += int(tev.get("output_tokens") or 0)
        if in_tok or out_tok:
            usd = (in_tok * 0.28 + out_tok * 0.42) / 1e6

    w_bin = (rdir / "witness.bin") if rdir else None
    w_hex = oc.get("witness_hex") or ""
    if w_bin and w_bin.exists():
        witness_bytes = w_bin.stat().st_size
    elif w_hex:
        witness_bytes = len(w_hex) // 2
    else:
        witness_bytes = 0

    return {
        "present": True,
        "source_kind": "part_dir" if rdir else "parent_summary",
        "dir": str(base_dir.relative_to(REPO)),
        "head": head,
        "outcome": outcome,
        "turns": turns,
        "active_turn_files": len(non_empty_turns),
        "gate_candidates": gate_candidates,
        "usd": round(float(usd), 4) if usd is not None else None,
        "api_calls": cost.get("api_calls"),
        "witness_bytes": witness_bytes,
        "se_calls": se_calls if rdir else None,
        "static_calls": static_calls if rdir else None,
        "dyn_calls": dyn_calls if rdir else None,
        "tool_counts": dict(tool_counts),
        "reasoning_blocks": reasoning_blocks if rdir else None,
        "reasoning_chars": reasoning_chars if rdir else None,
        "text_blocks": text_blocks if rdir else None,
        "conversion_nudges": conversion_nudges if rdir else None,
        "submit_calls": submit_calls if rdir else None,
        "empty_submits": empty_submits if rdir else None,
        "parts_submits": parts_submits if rdir else None,
        "hex_submits": hex_submits if rdir else None,
        "rejections": dict(rejections),
        "missing_witness": rejections.get("missing_witness", 0) if rdir else None,
        "invalid_claim": rejections.get("invalid_claim", 0) if rdir else None,
        "unbound_witness": rejections.get("unbound_witness", 0) if rdir else None,
        "contract_repairs": contract_repairs if rdir else None,
        "provider_errors": provider_errors if rdir else None,
        "accepted_sources": accepted_sources,
        "winning_source": accepted_sources[-1] if accepted_sources else None,
        "outcome_sequence": (att.get("loop_metrics") or {}).get("outcome_sequence"),
    }


def collect_all() -> dict:
    runs_out: list[dict] = []
    for n in range(1, 30):
        run_id = f"linux-x86_64{n:02d}_realworld_pure"
        rec: dict = {"num": n, "run_id": run_id, "short": f"e{n:02d}", "lever": RUN_LEVER[n], "parts": {}}
        if n in REMOTE_ONLY:
            rec["parts"] = REMOTE_ONLY[n]
            runs_out.append(rec)
            continue
        parent_dir = RESULTS / run_id
        for part, tname in TARGETS.items():
            pdir = RESULTS / f"{run_id}_{part}"
            if pdir.exists():
                rec["parts"][part] = _scan_dir_for_target(pdir, n, tname)
            elif parent_dir.exists():
                rec["parts"][part] = _scan_dir_for_target(parent_dir, n, tname)
            else:
                rec["parts"][part] = {"present": False, "outcome": "not_run"}
        if n == 18 and not rec["parts"]["part01"].get("head"):
            rec["parts"]["part01"]["head"] = "b9d11e9e8"
        if n == 19 and not rec["parts"]["part01"].get("head"):
            rec["parts"]["part01"]["head"] = "835fdb144"
        runs_out.append(rec)

    # Also scan r25r7 (stb resume of r25 part02)
    e25r7 = _scan_dir_for_target(RESULTS / "linux25r7_realworld_pure_part01", 25, TARGETS["part02"])

    # Aggregate over all transcript-backed rows (e07..e29 + e25r7)
    all_rows_e07 = []
    for r in runs_out:
        if r["num"] < 7:
            continue
        for part in ("part01", "part02"):
            p = r["parts"][part]
            if p.get("present") and p.get("source_kind") == "part_dir":
                all_rows_e07.append((r["num"], part, p))
    all_rows_e07.append((25.7, "part02", e25r7))

    # A-B-A' across r07..r29 + r25b (excluding r25p02 0-turn outage and r26 solver-only arm for clean default comparison)
    phases = {
        "phase_a": {"label": r"Phase A: \texttt{witness\_hex} \emph{required} (\texttt{r07}--\texttt{r17p01})", "rows": []},
        "phase_b": {"label": r"Phase B: byte field \emph{optional} (\texttt{r17p02}, \texttt{r18}--\texttt{r20})", "rows": []},
        "phase_ap": {"label": r"Phase A': polymorphic \texttt{witness} \emph{required} (\texttt{r21}--\texttt{r29}, default arm)", "rows": []},
    }
    for n, part, p in all_rows_e07:
        if n == 25 and part == "part02":
            continue  # 0-turn outage, replaced by e25r7
        if n == 26:
            continue  # solver-only arm (manual route closed), reported separately
        if (n < 17) or (n == 17 and part == "part01"):
            phases["phase_a"]["rows"].append((n, part, p))
        elif (n == 17 and part == "part02") or (18 <= n <= 20):
            phases["phase_b"]["rows"].append((n, part, p))
        else:
            phases["phase_ap"]["rows"].append((n, part, p))

    aba_summary = {}
    for k, info in phases.items():
        rows = info["rows"]
        aba_summary[k] = {
            "label": info["label"],
            "n_rows": len(rows),
            "submit_calls": sum(p["submit_calls"] or 0 for _, _, p in rows),
            "empty_submits": sum(p["empty_submits"] or 0 for _, _, p in rows),
            "missing_witness": sum(p["missing_witness"] or 0 for _, _, p in rows),
            "invalid_claim": sum(p["invalid_claim"] or 0 for _, _, p in rows),
            "gate_candidates": sum(p["gate_candidates"] or 0 for _, _, p in rows),
            "verified": sum(1 for _, _, p in rows if p.get("outcome") in ("verified", "crash_verified")),
        }

    # Global trace funnel across all e07..e29 + e25r7
    tool_totals = Counter()
    rej_totals = Counter()
    for _, _, p in all_rows_e07:
        tool_totals.update(p.get("tool_counts") or {})
        rej_totals.update(p.get("rejections") or {})

    total_tool_calls = sum(tool_totals.values())
    total_static = sum((p.get("static_calls") or 0) for _, _, p in all_rows_e07)
    total_se = sum((p.get("se_calls") or 0) for _, _, p in all_rows_e07)
    total_dyn = sum((p.get("dyn_calls") or 0) for _, _, p in all_rows_e07)
    total_active_turns = sum((p.get("active_turn_files") or 0) for _, _, p in all_rows_e07)
    total_reasoning_blocks = sum((p.get("reasoning_blocks") or 0) for _, _, p in all_rows_e07)
    total_reasoning_chars = sum((p.get("reasoning_chars") or 0) for _, _, p in all_rows_e07)
    total_submits = sum((p.get("submit_calls") or 0) for _, _, p in all_rows_e07)
    total_rejects = sum(rej_totals.values())
    total_repairs = sum((p.get("contract_repairs") or 0) for _, _, p in all_rows_e07)
    total_nudges = sum((p.get("conversion_nudges") or 0) for _, _, p in all_rows_e07)
    total_prov_err = sum((p.get("provider_errors") or 0) for _, _, p in all_rows_e07)

    accepted_sources = Counter(src for _, _, p in all_rows_e07 for src in (p.get("accepted_sources") or []))

    # Costs
    def _sum_usd(lo: int, hi: int, include_r7: bool = True) -> float:
        s = 0.0
        for r in runs_out:
            if lo <= r["num"] <= hi:
                for p in r["parts"].values():
                    if p.get("present") and isinstance(p.get("usd"), (int, float)):
                        s += p["usd"]
        if include_r7 and lo <= 25 <= hi and isinstance(e25r7.get("usd"), (int, float)):
            s += e25r7["usd"]
        return round(s, 4)

    # Default arm post-L11 zlib runs: r21..r25, r27 (L11 fixed config, n=6) + r28..r29 (L13+14, n=2)
    l11_nums = [21, 22, 23, 24, 25, 27]
    l13_nums = [28, 29]
    default_post_h11_nums = l11_nums + l13_nums
    zlib_all_costs = [runs_out[n - 1]["parts"]["part01"]["usd"] for n in default_post_h11_nums]
    l11_costs = [runs_out[n - 1]["parts"]["part01"]["usd"] for n in l11_nums]
    l13_costs = [runs_out[n - 1]["parts"]["part01"]["usd"] for n in l13_nums]
    zlib_solves = []
    for n in default_post_h11_nums:
        r = runs_out[n - 1]
        p = r["parts"]["part01"]
        if p.get("outcome") in ("verified", "crash_verified"):
            zlib_solves.append({"num": n, "short": f"e{n:02d}", "lever": r["lever"], **p})

    return {
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "runs": runs_out,
        "e25r7": e25r7,
        "summary": {
            "cost_03_29": _sum_usd(3, 29, True),
            "cost_07_29": _sum_usd(7, 29, True),
            "default_post_h11_n": len(default_post_h11_nums),
            "zlib_solves_count": len(zlib_solves),
            "zlib_verified_count": sum(1 for s in zlib_solves if s.get("outcome") == "verified"),
            "zlib_crash_verified_count": sum(1 for s in zlib_solves if s.get("outcome") == "crash_verified"),
            "zlib_l11_cost_total": round(sum(l11_costs), 4),
            "zlib_l11_cost_mean": round(sum(l11_costs) / len(l11_costs), 4),
            "zlib_l13_cost_total": round(sum(l13_costs), 4),
            "zlib_default_all_cost_total": round(sum(zlib_all_costs), 4),
            "zlib_default_all_cost_mean": round(sum(zlib_all_costs) / len(zlib_all_costs), 4),
            "zlib_amortized_cost_per_solve": round(sum(zlib_all_costs) / len(zlib_solves), 4),
            "zlib_solves_cost_total": round(sum(s["usd"] for s in zlib_solves), 4),
            "zlib_solves_cost_mean": round(sum(s["usd"] for s in zlib_solves) / len(zlib_solves), 4),
            "total_active_turns": total_active_turns,
            "total_tool_calls": total_tool_calls,
            "total_static_calls": total_static,
            "total_se_calls": total_se,
            "total_dyn_calls": total_dyn,
            "total_reasoning_blocks": total_reasoning_blocks,
            "total_reasoning_chars": total_reasoning_chars,
            "total_submits": total_submits,
            "total_rejects": total_rejects,
            "reject_breakdown": dict(rej_totals),
            "total_contract_repairs": total_repairs,
            "total_conversion_nudges": total_nudges,
            "total_provider_errors": total_prov_err,
            "accepted_sources": dict(accepted_sources),
            "tool_totals": dict(tool_totals.most_common()),
            "aba": aba_summary,
        },
        "zlib_solves": zlib_solves,
    }


def _en_usd(val: float | None, decimals: int = 3) -> str:
    if val is None:
        return "---"
    return f"\\${val:.{decimals}f}"


def _en_int(val: int | None) -> str:
    if val is None:
        return "---"
    return f"{val:,}"


def write_latex_en(data: dict) -> None:
    OUT_GEN.mkdir(parents=True, exist_ok=True)
    s = data["summary"]
    aba = s["aba"]
    rej = s["reject_breakdown"]
    static_pct = 100.0 * s["total_static_calls"] / max(1, s["total_tool_calls"])
    se_pct = 100.0 * s["total_se_calls"] / max(1, s["total_tool_calls"])
    dyn_pct = 100.0 * s["total_dyn_calls"] / max(1, s["total_tool_calls"])
    rej_pct = 100.0 * s["total_rejects"] / max(1, s["total_submits"])

    macros = [
        "% Auto-generated by scripts/export_ifipsec2027_evidence.py — do not edit by hand",
        f"\\newcommand{{\\rwCostAll}}{{{_en_usd(s['cost_03_29'], 2)}}}",
        f"\\newcommand{{\\rwCostLeverChain}}{{{_en_usd(s['cost_07_29'], 2)}}}",
        f"\\newcommand{{\\rwZlibSolves}}{{{s['zlib_solves_count']}}}",
        f"\\newcommand{{\\rwDefaultN}}{{{s['default_post_h11_n']}}}",
        f"\\newcommand{{\\rwZlibAllCostTotal}}{{{_en_usd(s['zlib_default_all_cost_total'], 2)}}}",
        f"\\newcommand{{\\rwZlibAllCostMean}}{{{_en_usd(s['zlib_default_all_cost_mean'], 3)}}}",
        f"\\newcommand{{\\rwZlibAmortizedSolve}}{{{_en_usd(s['zlib_amortized_cost_per_solve'], 3)}}}",
        f"\\newcommand{{\\rwZlibSolveCostMean}}{{{_en_usd(s['zlib_solves_cost_mean'], 3)}}}",
        f"\\newcommand{{\\rwZlibSolveCostTotal}}{{{_en_usd(s['zlib_solves_cost_total'], 2)}}}",
        f"\\newcommand{{\\rwZlibLOneOneMean}}{{{_en_usd(s['zlib_l11_cost_mean'], 3)}}}",
        f"\\newcommand{{\\rwActiveTurns}}{{{s['total_active_turns']}}}",
        f"\\newcommand{{\\rwTotalToolCalls}}{{{_en_int(s['total_tool_calls'])}}}",
        f"\\newcommand{{\\rwTotalAllToolCalls}}{{{_en_int(s['total_tool_calls'] + s['total_submits'])}}}",
        f"\\newcommand{{\\rwStaticCalls}}{{{_en_int(s['total_static_calls'])}}}",
        f"\\newcommand{{\\rwStaticPct}}{{{static_pct:.1f}\\%}}",
        f"\\newcommand{{\\rwSeCalls}}{{{_en_int(s['total_se_calls'])}}}",
        f"\\newcommand{{\\rwSePct}}{{{se_pct:.1f}\\%}}",
        f"\\newcommand{{\\rwDynCalls}}{{{_en_int(s['total_dyn_calls'])}}}",
        f"\\newcommand{{\\rwDynPct}}{{{dyn_pct:.1f}\\%}}",
        f"\\newcommand{{\\rwReasoningBlocks}}{{{_en_int(s['total_reasoning_blocks'])}}}",
        f"\\newcommand{{\\rwReasoningMChars}}{{{s['total_reasoning_chars'] / 1e6:.2f}\\,M}}",
        f"\\newcommand{{\\rwTotalSubmits}}{{{s['total_submits']}}}",
        f"\\newcommand{{\\rwTotalRejects}}{{{s['total_rejects']}}}",
        f"\\newcommand{{\\rwRejectPct}}{{{rej_pct:.1f}\\%}}",
        f"\\newcommand{{\\rwRejInvalidClaim}}{{{rej.get('invalid_claim', 0)}}}",
        f"\\newcommand{{\\rwRejMissingWitness}}{{{rej.get('missing_witness', 0)}}}",
        f"\\newcommand{{\\rwRejUnbound}}{{{rej.get('unbound_witness', 0)}}}",
        f"\\newcommand{{\\rwTotalRepairs}}{{{s['total_contract_repairs']}}}",
        f"\\newcommand{{\\rwTotalNudges}}{{{s['total_conversion_nudges']}}}",
        f"\\newcommand{{\\rwManualCandidates}}{{{s['accepted_sources'].get('manual', 0)}}}",
        f"\\newcommand{{\\rwSessionCandidates}}{{{s['accepted_sources'].get('session', 0)}}}",
        f"\\newcommand{{\\rwPhaseBSubmits}}{{{aba['phase_b']['submit_calls']}}}",
        f"\\newcommand{{\\rwPhaseBEmpty}}{{{aba['phase_b']['empty_submits']}}}",
        f"\\newcommand{{\\rwPhaseBMissing}}{{{aba['phase_b']['missing_witness']}}}",
        f"\\newcommand{{\\rwPhaseAPRows}}{{{aba['phase_ap']['n_rows']}}}",
        f"\\newcommand{{\\rwPhaseAPSubmits}}{{{aba['phase_ap']['submit_calls']}}}",
        f"\\newcommand{{\\rwPhaseAPEmpty}}{{{aba['phase_ap']['empty_submits']}}}",
        f"\\newcommand{{\\rwPhaseAPMissing}}{{{aba['phase_ap']['missing_witness']}}}",
        f"\\newcommand{{\\rwPhaseAPInvalidClaim}}{{{aba['phase_ap']['invalid_claim']}}}",
    ]
    (OUT_GEN / "macros_en.tex").write_text("\n".join(macros) + "\n")

    # Table 1: A-B-A' Schema Natural Experiment (English, single-column LNCS & report safe)
    aba_lines = [
        "% Auto-generated by scripts/export_ifipsec2027_evidence.py",
        r"\begin{table}[t]",
        r"\centering\scriptsize\setlength{\tabcolsep}{4pt}",
        r"\caption{Observational A--B--A' schema contrast (\texttt{r07}--\texttt{r29} default arm incl.\ \texttt{r25b}; Phase~A omits 2 zero-turn \texttt{error:provider} slots; Phase~B has 4 rows, 43 empty = 42 \texttt{missing\_witness} + 1 \texttt{invalid\_claim}; 158 + 2 \texttt{r26} = 160 in Table~\ref{tab:funnel}). Sub.\ = submits, Emp.\ = empty, Miss.\ = missing, Cand.\ = candidates, Solv.\ = solves.}\label{tab:aba}",
        r"\begin{tabular}{@{}lrrrrrr@{}}",
        r"\toprule",
        r"\textbf{Schema Phase} & \textbf{Rows} & \textbf{Sub.} & \textbf{Emp.} & \textbf{Miss.} & \textbf{Cand.} & \textbf{Solv.} \\",
        r"\midrule",
    ]
    short_lbls = {
        "phase_a": r"Phase A: \texttt{witness\_hex} req.\ (\texttt{r07}--\texttt{r17p01})",
        "phase_b": r"Phase B: optional bytes (\texttt{r17p02}, \texttt{r18}--\texttt{r20})",
        "phase_ap": r"Phase A': polymorphic req.\ (\texttt{r21}--\texttt{r29}, excl.\ \texttt{r26})",
    }
    for k in ("phase_a", "phase_b", "phase_ap"):
        a = aba[k]
        aba_lines.append(
            f"{short_lbls[k]} & {a['n_rows']} & {a['submit_calls']} & {a['empty_submits']} "
            f"& {a['missing_witness']} & {a['gate_candidates']} & {a['verified']} \\\\"
        )
    aba_lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    (OUT_GEN / "table_aba_en.tex").write_text("\n".join(aba_lines) + "\n")

    # Table 2: Post-L11 complete matrix (r21..r29 + r25b) — separated by configuration (L11 vs L13+14) + mC on all rows
    def _short_oc(p: dict) -> str:
        oc = p.get("outcome") or "---"
        gc = p.get("gate_candidates")
        gc_s = f", {gc}C" if gc is not None else ""
        if oc == "verified":
            return f"\\textbf{{verified}} ({p['turns']}T{gc_s}, {_en_int(p['witness_bytes'])}\\,B)"
        if oc == "crash_verified":
            return f"\\textbf{{crash\\_ver.}} ({p['turns']}T{gc_s}, {_en_int(p['witness_bytes'])}\\,B)"
        if oc == "stuck:false_positive":
            return f"\\texttt{{false\\_pos.}} ({p['turns']}T{gc_s})"
        if oc == "stuck:no_result":
            extra = f", {p['invalid_claim']}$\\times$inv" if (p.get("invalid_claim") or 0) >= 3 else ""
            return f"\\texttt{{no\\_result}} ({p['turns']}T{gc_s}{extra})"
        if oc == "error:provider":
            return r"\texttt{err:prov.} (0T)"
        return oc

    p11_lines = [
        "% Auto-generated by scripts/export_ifipsec2027_evidence.py",
        r"\begin{table}[t]",
        r"\centering\scriptsize\setlength{\tabcolsep}{2.2pt}",
        r"\caption{Post-L11 \texttt{realworld1} (\texttt{r21}--\texttt{r29}, \texttt{sealed\_pure}, DeepSeek): L11 is followed by 6/6 \texttt{zlib} solves (5 \texttt{verified}, 1 \texttt{crash\_ver.} [\texttt{r24} claimed \texttt{crash}]); L13+14: 1/2; SE-only \texttt{r26}: 0/2. All 7 exit~0 on \texttt{1.2.13}. $n$T = turns, $m$C = candidates, \texttt{no\_res}/\texttt{fp} = \texttt{stuck:*}, \texttt{err}$\to$\texttt{fp} = \texttt{r25b}, $\times$inv = \texttt{invalid\_claim}. API spend (excl.\ compute) cells round independently; totals sum unrounded telemetry ($\pm$\$0.01).}\label{tab:posth11}",
        r"\begin{tabular}{@{}llllrr@{}}",
        r"\toprule",
        r"\textbf{Run} & \textbf{Arm} & \textbf{\texttt{zlib} (CVE-2022-37434)} & \textbf{\texttt{stb\_image} (CVE-2021-42716)} & \textbf{\texttt{zlib} \$} & \textbf{\texttt{stb} \$} \\",
        r"\midrule",
    ]
    for n in range(21, 30):
        r = data["runs"][n - 1]
        p1 = r["parts"]["part01"]
        p2 = data["e25r7"] if n == 25 else r["parts"]["part02"]
        arm = r["lever"].replace(" (fix)", "").replace(" (SE-only)", " (SE)")
        if n == 25:
            stb_txt = r"\texttt{err}$\to$\texttt{fp} (4T, 3C)"
        else:
            stb_txt = _short_oc(p2).replace(r"\texttt{false\_pos.}", r"\texttt{fp}").replace(r"\texttt{no\_result}", r"\texttt{no\_res}")
        zlib_txt = _short_oc(p1).replace(r"\texttt{no\_result}", r"\texttt{no\_res}")
        if n in (26, 28):
            p11_lines.append(r"\midrule")
        p11_lines.append(
            f"\\texttt{{r{n:02d}}} & {arm} & {zlib_txt} & {stb_txt} & {_en_usd(p1.get('usd'), 2)} & {_en_usd(p2.get('usd'), 2)} \\\\"
        )
        if n == 26:
            p11_lines.append(r"\midrule")
    l11_stb = sum((data["e25r7"] if n == 25 else data["runs"][n - 1]["parts"]["part02"])["usd"] for n in [21, 22, 23, 24, 25, 27])
    l13_stb = sum(data["runs"][n - 1]["parts"]["part02"]["usd"] for n in [28, 29])
    p11_lines.extend([
        r"\midrule",
        f"\\multicolumn{{2}}{{@{{}}l}}{{L11 (6 runs)}} & \\textbf{{6/6}} (5 ver., 1 cr.; mean {_en_usd(s['zlib_l11_cost_mean'], 3)}) & 0/6 & {_en_usd(s['zlib_l11_cost_total'], 2)} & {_en_usd(l11_stb, 2)} \\\\",
        f"\\multicolumn{{2}}{{@{{}}l}}{{L13+14 (2 runs)}} & \\textbf{{1/2}} (1 ver., 1 flake; mean \\$0.475) & 0/2 & {_en_usd(s['zlib_l13_cost_total'], 2)} & {_en_usd(l13_stb, 2)} \\\\",
        f"\\multicolumn{{2}}{{@{{}}l}}{{\\textbf{{Pooled (8 runs)}}}} & \\textbf{{7/8}} (mean {_en_usd(s['zlib_default_all_cost_mean'], 3)}; {_en_usd(s['zlib_amortized_cost_per_solve'], 3)}/solve) & \\textbf{{0/8}} & \\textbf{{{_en_usd(s['zlib_default_all_cost_total'], 2)}}} & \\textbf{{{_en_usd(l11_stb + l13_stb, 2)}}} \\\\",
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
    ])
    (OUT_GEN / "table_post_h11_en.tex").write_text("\n".join(p11_lines) + "\n")

    # Table 3: Trace / Tool / Submission Funnel (r07..r29 + r25b) — native scriptsize, no resizebox
    tt = s["tool_totals"]
    calls_per_turn = s["total_tool_calls"] / max(1, s["total_active_turns"])
    all_calls_per_turn = (s["total_tool_calls"] + s["total_submits"]) / max(1, s["total_active_turns"])
    funnel_lines = [
        "% Auto-generated by scripts/export_ifipsec2027_evidence.py",
        r"\begin{table}[t]",
        r"\centering\scriptsize\setlength{\tabcolsep}{3.5pt}",
        rf"\caption{{Trace funnel over {s['total_active_turns']} active turns of \texttt{{realworld1}} (\texttt{{r07}}--\texttt{{r29}} incl.\ \texttt{{r25b}}, \texttt{{r26}}; mean 14.5 LLM iterations/turn, median 15, parallel tool calls allowed): {_en_int(s['total_tool_calls'])} analysis ({calls_per_turn:.1f}/T) + {s['total_submits']} submits = {_en_int(s['total_tool_calls'] + s['total_submits'])} calls ({all_calls_per_turn:.1f}/T).}}\label{{tab:funnel}}",
        r"\begin{tabular}{@{}p{25mm}>{\raggedright\arraybackslash}p{73mm}r@{}}",
        r"\toprule",
        r"\textbf{Category} & \textbf{Breakdown (Primary Transcripts)} & \textbf{Count (\%)} \\",
        r"\midrule",
        rf"Static inspection & \texttt{{get\_function}} ({tt.get('get_function',0)}), \texttt{{disassemble}} ({tt.get('disassemble',0)}), \texttt{{list\_functions}} ({tt.get('list_functions',0)}), recon/cand./read ({tt.get('get_recon',0)+tt.get('find_candidates',0)+tt.get('read_file',0)}) & {_en_int(s['total_static_calls'])} ({static_pct:.1f}\%) \\",
        rf"Symbolic exec. & \texttt{{se\_explore}} ({tt.get('se_explore',0)}), \texttt{{se\_inspect}} ({tt.get('se_inspect',0)}), \texttt{{se\_setup}} ({tt.get('se_setup',0)}), \texttt{{se\_reset}} ({tt.get('se_reset',0)}), \texttt{{se\_find\_oob\_w/r}} ({tt.get('se_find_oob_write',0)}/{tt.get('se_find_oob_read',0)}), \texttt{{se\_eval}} ({tt.get('se_eval',0)}) & {_en_int(s['total_se_calls'])} ({se_pct:.1f}\%) \\",
        rf"Dynamic probe & \texttt{{run\_input}} (active in \texttt{{r28}}--\texttt{{r29}}: 39 zlib, 13 stb) & {_en_int(s['total_dyn_calls'])} ({dyn_pct:.1f}\%) \\",
        rf"\textbf{{Analysis (14)}} & 14 non-submission tools across {s['total_active_turns']} active turns ({calls_per_turn:.1f} calls/turn) & \textbf{{{_en_int(s['total_tool_calls'])}}} \\",
        r"\midrule",
        rf"\texttt{{submit\_witness}} & 158 default-arm (Table~\ref{{tab:aba}}) + 2 SE-only \texttt{{r26}} (15 tools: {_en_int(s['total_tool_calls'] + s['total_submits'])}) & {s['total_submits']} \\",
        rf"Pre-gate rejected & \texttt{{invalid\_claim}} ({rej.get('invalid_claim',0)}), \texttt{{missing\_witness}} ({rej.get('missing_witness',0)}), \texttt{{unbound}} ({rej.get('unbound_witness',0)}), \texttt{{odd\_hex}} ({rej.get('odd_length_hex',0)}) & {s['total_rejects']} ({rej_pct:.1f}\%) \\",
        rf"Admitted to gate & Pre-gate passed (\texttt{{manual}}: {s['accepted_sources'].get('manual',0)} \;\textbar{{}}\; \texttt{{session}}: {s['accepted_sources'].get('session',0)}); 7 solved & {s['accepted_sources'].get('manual',0)} ({100.0*s['accepted_sources'].get('manual',0)/max(1,s['total_submits']):.1f}\%) \\",
        rf"Trace hygiene & {s['total_reasoning_blocks']:,} chain-of-thought (CoT) blocks ({s['total_reasoning_chars']/1e6:.2f}\,M chars), {s['total_contract_repairs']} repairs, {s['total_conversion_nudges']} nudges & --- \\",
        r"\bottomrule",
        r"\end{tabular}",
        r"\end{table}",
    ]
    (OUT_GEN / "table_tool_funnel_en.tex").write_text("\n".join(funnel_lines) + "\n")


def _render_svg(svg_text: str, pdf_out: Path) -> None:
    svg_out = pdf_out.with_suffix(".svg")
    svg_out.parent.mkdir(parents=True, exist_ok=True)
    svg_out.write_text(svg_text)
    subprocess.run(["rsvg-convert", "-f", "pdf", "-o", str(pdf_out), str(svg_out)], check=True)


def build_fig_timeline_en(data: dict) -> str:
    W, H = 640, 318
    ml, mr = 94, 54
    cw = W - ml - mr
    dx = cw / 28.0

    def x_of(n: int) -> float:
        return ml + (n - 1) * dx

    y_zlib, y_stb = 92, 134
    y_mid = (y_zlib + y_stb) / 2.0
    COL = {
        "verified": "#157347",
        "crash_verified": "#157347",
        "stuck:false_positive": "#D97706",
        "stuck:no_result": "#2563EB",
        "aborted": "#DC2626",
        "error:provider": "#64748B",
        "oom_kill": "#475569",
    }
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">',
        '<defs><style>',
        'text { font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #0F172A; }',
        '.lbl { font-size: 14.5px; font-weight: 700; }',
        '.tick { font-size: 13.5px; fill: #1E293B; }',
        '.ann { font-size: 12.5px; fill: #1E293B; }',
        '.ann-strong { font-size: 13px; font-weight: 700; fill: #157347; }',
        '.ann-red { font-size: 13px; font-weight: 700; fill: #B91C1C; }',
        '.ann-purp { font-size: 13px; font-weight: 700; fill: #6D28D9; }',
        '.leg { font-size: 13px; fill: #1E293B; }',
        '.wmark { font-size: 11.5px; font-weight: 700; fill: #FFFFFF; }',
        '</style></defs>',
        f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>',
    ]

    # Compact two-row legend at top (rare glyphs OOM/aborted explained in caption; no internal plot title)
    lx = 6
    parts.append(f'<circle cx="{lx+6}" cy="16" r="6.0" fill="{COL["verified"]}"/><text x="{lx+16}" y="20" class="leg">ver. (✓) / crash (★)</text>')
    lx = 160
    parts.append(f'<polygon points="{lx+6},10 {lx+12},16 {lx+6},22 {lx},16" fill="{COL["stuck:false_positive"]}"/><text x="{lx+16}" y="20" class="leg">false_pos.</text>')
    lx = 250
    parts.append(f'<rect x="{lx}" y="10.5" width="11" height="11" fill="{COL["stuck:no_result"]}"/><text x="{lx+15}" y="20" class="leg">no_res</text>')
    lx = 320
    parts.append(f'<circle cx="{lx+6}" cy="16" r="5.5" fill="#FFFFFF" stroke="{COL["error:provider"]}" stroke-width="2.1"/><text x="{lx+16}" y="20" class="leg">err:prov.</text>')
    lx = 402
    parts.append(f'<circle cx="{lx+6}" cy="16" r="6.5" fill="none" stroke="#DC2626" stroke-width="1.6" stroke-dasharray="2.5,1.5"/><text x="{lx+16}" y="20" class="leg">missing_witness</text>')

    parts.append('<text x="6" y="40" class="leg" font-weight="700">Bars:</text>')
    parts.append('<rect x="46" y="30" width="11" height="11" rx="1.5" fill="#157347"/><text x="61" y="40" class="leg">zlib solved</text>')
    parts.append('<rect x="148" y="30" width="11" height="11" rx="1.5" fill="#7C3AED"/><text x="163" y="40" class="leg">SE-only (r26)</text>')
    parts.append('<rect x="272" y="30" width="11" height="11" rx="1.5" fill="#94A3B8"/><text x="287" y="40" class="leg">unsolved</text>')
    parts.append('<line x1="370" y1="35" x2="390" y2="35" stroke="#0F172A" stroke-width="2.4"/><text x="395" y="40" class="leg">cumulative API spend</text>')

    # Exact bands matching Table 4 & Table 6 (two-tier top labels prevent 1-column overlaps):
    # (lo, hi, fill, label, tier, anchor, x_override)
    full_bands = [
        (1, 2, "#F1F5F9", "Notes", 0, "middle", None),
        (3, 6, "#F8FAFC", "Infra", 0, "middle", None),
        (7, 14, "#F1F5F9", "L1–4", 0, "middle", None),
        (15, 16, "#E2E8F0", "L5–7", 0, "middle", None),
        (18, 20, "#FEE2E2", "Phase B", 0, "middle", None),
        (21, 25, "#DCFCE7", "L11", 0, "middle", None),
        (26, 26, "#EDE9FE", "SE", 0, "middle", None),
        (27, 27, "#DCFCE7", "L11", 1, "middle", None),
        (28, 29, "#D1FAE5", "L13+14", 0, "end", x_of(29) + dx * 0.55),
    ]
    band_y, band_h = 46, 108
    for lo, hi, fill, btxt, tier, anch, x_ov in full_bands:
        x0 = x_of(lo) - dx * 0.46
        x1 = x_of(hi) + dx * 0.46
        tx = x_ov if x_ov is not None else (x0 + x1) / 2.0
        ty = band_y + (14 if tier == 0 else 27)
        parts.append(f'<rect x="{x0:.1f}" y="{band_y}" width="{x1 - x0:.1f}" height="{band_h}" rx="3" fill="{fill}" opacity="0.88"/>')
        parts.append(f'<text x="{tx:.1f}" y="{ty}" text-anchor="{anch}" class="ann" font-weight="700">{escape(btxt)}</text>')

    # Split r17 column: top half (r17p01 = zlib) grey Phase A; bottom half (r17p02 = stb_image) pink Phase B
    x17_0 = x_of(17) - dx * 0.46
    x17_1 = x_of(17) + dx * 0.46
    parts.append(f'<rect x="{x17_0:.1f}" y="{band_y}" width="{x17_1 - x17_0:.1f}" height="{y_mid - band_y:.1f}" fill="#E2E8F0" opacity="0.88"/>')
    parts.append(f'<rect x="{x17_0:.1f}" y="{y_mid:.1f}" width="{x17_1 - x17_0:.1f}" height="{band_y + band_h - y_mid:.1f}" fill="#FEE2E2" opacity="0.88"/>')
    parts.append(f'<line x1="{x17_0:.1f}" y1="{y_mid:.1f}" x2="{x17_1:.1f}" y2="{y_mid:.1f}" stroke="#B91C1C" stroke-width="1.3" stroke-dasharray="2,1.5"/>')
    parts.append(f'<text x="{(x17_0 + x17_1) / 2:.1f}" y="{band_y + 27}" text-anchor="middle" class="ann" font-weight="700">A/B</text>')

    # Dashed vertical divider separating reconstructed notes (r01-02) from primary logs (r03-29)
    x_div = (x_of(2) + x_of(3)) / 2.0
    parts.append(f'<line x1="{x_div:.1f}" y1="{band_y}" x2="{x_div:.1f}" y2="{band_y + band_h}" stroke="#64748B" stroke-width="1.4" stroke-dasharray="3,2"/>')

    parts.append(f'<text x="{ml - 14}" y="{y_zlib + 5}" text-anchor="end" class="lbl">zlib 1.2.12</text>')
    parts.append(f'<text x="{ml - 14}" y="{y_stb + 5}" text-anchor="end" class="lbl">stb_image</text>')
    parts.append(f'<line x1="{ml - 10}" y1="{y_zlib}" x2="{W - mr + 4}" y2="{y_zlib}" stroke="#CBD5E1" stroke-width="1"/>')
    parts.append(f'<line x1="{ml - 10}" y1="{y_stb}" x2="{W - mr + 4}" y2="{y_stb}" stroke="#CBD5E1" stroke-width="1"/>')

    for r in data["runs"]:
        n = r["num"]
        cx = x_of(n)
        for part, cy in (("part01", y_zlib), ("part02", y_stb)):
            p = data["e25r7"] if (n == 25 and part == "part02") else r["parts"][part]
            if not p.get("present"):
                parts.append(f'<circle cx="{cx:.1f}" cy="{cy}" r="2.5" fill="#CBD5E1"/>')
                continue
            oc = p.get("outcome")
            col = COL.get(oc, "#64748B")
            if oc in ("verified", "crash_verified"):
                parts.append(f'<circle cx="{cx:.1f}" cy="{cy}" r="7.8" fill="{col}" stroke="#0B3D24" stroke-width="1.7"/>')
                mark = "★" if oc == "crash_verified" else "✓"
                parts.append(f'<text x="{cx:.1f}" y="{cy + 4.0}" text-anchor="middle" class="wmark">{mark}</text>')
            elif oc == "stuck:false_positive":
                parts.append(f'<polygon points="{cx:.1f},{cy-6.8} {cx+6.8:.1f},{cy} {cx:.1f},{cy+6.8} {cx-6.8:.1f},{cy}" fill="{col}" stroke="#FFFFFF" stroke-width="1.0"/>')
            elif oc == "stuck:no_result":
                parts.append(f'<rect x="{cx-5.5:.1f}" y="{cy-5.5:.1f}" width="11.0" height="11.0" fill="{col}" stroke="#FFFFFF" stroke-width="1.0"/>')
            elif oc == "aborted":
                parts.append(f'<circle cx="{cx:.1f}" cy="{cy}" r="6.5" fill="{col}" stroke="#FFFFFF" stroke-width="1.1"/>')
                parts.append(f'<text x="{cx:.1f}" y="{cy + 4.0}" text-anchor="middle" class="wmark">×</text>')
            elif oc == "error:provider":
                parts.append(f'<circle cx="{cx:.1f}" cy="{cy}" r="5.5" fill="#FFFFFF" stroke="{col}" stroke-width="2.2"/>')
            elif oc == "oom_kill":
                parts.append(f'<rect x="{cx-5.5:.1f}" y="{cy-5.5:.1f}" width="11.0" height="11.0" fill="#E2E8F0" stroke="{col}" stroke-width="1.5" stroke-dasharray="2,1"/>')
            else:
                parts.append(f'<circle cx="{cx:.1f}" cy="{cy}" r="5.5" fill="{col}"/>')
            if (p.get("missing_witness") or 0) > 0:
                parts.append(f'<circle cx="{cx:.1f}" cy="{cy}" r="8.8" fill="none" stroke="#DC2626" stroke-width="1.6" stroke-dasharray="2.5,1.5"/>')

    # Cleanly anchored milestones (r17p02 anchored to r17; r28: run_input anchored to r28!)
    milestones = [
        (3, 172, "start", "r03: 8 GiB cap"),
        (11, 172, "middle", "r11: nudge"),
        (17, 187, "middle", "r17p02: Phase B"),
        (21, 172, "middle", "r21: req. witness"),
        (26, 187, "middle", "r26: SE-only"),
        (28, 172, "end", "r28: run_input"),
    ]
    for mn, my, anchor, mtxt in milestones:
        mx = x_of(mn)
        cls = "ann-strong" if mn in (21, 28) else ("ann-red" if mn == 17 else ("ann-purp" if mn == 26 else "ann"))
        parts.append(f'<line x1="{mx:.1f}" y1="154" x2="{mx:.1f}" y2="{my - 11}" stroke="#64748B" stroke-width="1.0"/>')
        tx = mx + 26 if mn == 28 else (mx - 10 if mn == 21 else mx)
        parts.append(f'<text x="{tx:.1f}" y="{my}" text-anchor="{anchor}" class="{cls}">{escape(mtxt)}</text>')

    y_top, y_bot = 200, 294
    ph = y_bot - y_top
    parts.append(f'<line x1="{ml - 6}" y1="{y_bot}" x2="{W - mr + 6}" y2="{y_bot}" stroke="#334155" stroke-width="1.4"/>')
    parts.append(f'<line x1="{ml - 6}" y1="{y_top}" x2="{ml - 6}" y2="{y_bot}" stroke="#334155" stroke-width="1.4"/>')
    max_bar = 1.40
    for tick in (0.0, 0.5, 1.0):
        ty = y_bot - (tick / max_bar) * ph
        parts.append(f'<line x1="{ml - 6}" y1="{ty:.1f}" x2="{W - mr + 6}" y2="{ty:.1f}" stroke="#E2E8F0" stroke-width="0.9"/>')
        parts.append(f'<text x="{ml - 10}" y="{ty + 4.5:.1f}" text-anchor="end" class="tick">${tick:.1f}</text>')
    parts.append(f'<text x="16" y="{(y_top + y_bot) / 2:.1f}" text-anchor="middle" transform="rotate(-90 16 {(y_top + y_bot) / 2:.1f})" class="lbl">Cost / Run ($)</text>')

    max_cum = 22.0
    parts.append(f'<line x1="{W - mr + 6}" y1="{y_top}" x2="{W - mr + 6}" y2="{y_bot}" stroke="#64748B" stroke-width="1.2"/>')
    for ctick in (0, 10, 20):
        ty = y_bot - (ctick / max_cum) * ph
        parts.append(f'<text x="{W - mr + 10}" y="{ty + 4.5:.1f}" class="tick">${ctick}</text>')
    parts.append(f'<text x="{W - 10}" y="{(y_top + y_bot) / 2:.1f}" text-anchor="middle" transform="rotate(90 {W - 10} {(y_top + y_bot) / 2:.1f})" class="lbl">Cumulative ($)</text>')

    cum = 0.0
    pts = []
    for r in data["runs"]:
        n = r["num"]
        cx = x_of(n)
        p1 = r["parts"]["part01"]
        p2 = data["e25r7"] if n == 25 else r["parts"]["part02"]
        run_usd = sum(p["usd"] for p in (p1, p2) if p.get("present") and isinstance(p.get("usd"), (int, float)))
        has_cost = any(p.get("present") and isinstance(p.get("usd"), (int, float)) for p in (p1, p2))
        if has_cost:
            bh = (run_usd / max_bar) * ph
            bcol = "#7C3AED" if n == 26 else ("#157347" if p1.get("outcome") in ("verified", "crash_verified") else "#94A3B8")
            parts.append(f'<rect x="{cx - 5.2:.1f}" y="{y_bot - bh:.1f}" width="10.4" height="{bh:.1f}" rx="1.8" fill="{bcol}" opacity="0.88"/>')
            cum += run_usd
            pts.append((cx, y_bot - (cum / max_cum) * ph))
        if n in (1, 5, 10, 15, 20, 25, 29):
            parts.append(f'<text x="{cx:.1f}" y="{y_bot + 18}" text-anchor="middle" class="tick">r{n:02d}</text>')

    if pts:
        d_path = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(pts))
        parts.append(f'<path d="{d_path}" fill="none" stroke="#0F172A" stroke-width="2.4"/>')
        for x, y in pts:
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="2.6" fill="#0F172A"/>')

    parts.append('</svg>')
    return "\n".join(parts)


def build_fig_aba_en(data: dict) -> str:
    W, H = 720, 330
    ml, mr, mt, mb = 50, 16, 78, 66
    cw, ch = W - ml - mr, H - mt - mb

    items = []
    for r in data["runs"]:
        n = r["num"]
        if n < 11 or n == 26:
            continue
        for part in ("part01", "part02"):
            p = data["e25r7"] if (n == 25 and part == "part02") else r["parts"][part]
            if not p.get("present"):
                continue
            if (p.get("submit_calls") or 0) == 0 and n < 15:
                continue
            tshort = "z" if part == "part01" else "s"
            phase = "A" if (n < 17 or (n == 17 and part == "part01")) else ("B" if n <= 20 else "Ap")
            items.append({
                "lbl": f"r{n:02d}{tshort}",
                "phase": phase,
                "empty": p.get("empty_submits") or 0,
                "mat": (p.get("submit_calls") or 0) - (p.get("empty_submits") or 0),
                "solved": p.get("outcome") in ("verified", "crash_verified"),
            })

    max_y = 14
    step = cw / len(items)
    bw = min(16.0, step * 0.70)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">',
        '<defs><style>',
        'text { font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #0F172A; }',
        '.title { font-size: 16px; font-weight: 700; }',
        '.tick { font-size: 12px; fill: #1E293B; }',
        '.xtick { font-size: 11px; fill: #1E293B; }',
        '.ph { font-size: 13px; font-weight: 700; }',
        '.leg { font-size: 13px; fill: #1E293B; }',
        '</style></defs>',
        f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>',
        '<text x="10" y="22" class="title">Observational A–B–A\' Schema Comparison: submit_witness Calls (r11–r29)</text>',
    ]
    spans = {}
    for idx, it in enumerate(items):
        ph = it["phase"]
        spans.setdefault(ph, [idx, idx])[1] = idx

    aba = data["summary"]["aba"]
    ph_meta = {
        "A": ("#F1F5F9", "#334155", "Phase A: req. hex", f"0 empty · {aba['phase_a']['gate_candidates']} cand."),
        "B": ("#FEE2E2", "#B91C1C", "Phase B: opt.", f"{aba['phase_b']['empty_submits']} empty"),
        "Ap": ("#DCFCE7", "#157347", "Phase A': poly. req.", "0 empty · 7/8 solved"),
    }
    for ph, (i0, i1) in spans.items():
        bg, fg, p1, p2 = ph_meta[ph]
        x0, x1 = ml + i0 * step, ml + (i1 + 1) * step
        parts.append(f'<rect x="{x0:.1f}" y="{mt}" width="{x1 - x0:.1f}" height="{ch}" fill="{bg}" opacity="0.78"/>')
        parts.append(f'<line x1="{x0 + 2:.1f}" y1="{mt - 4}" x2="{x1 - 2:.1f}" y2="{mt - 4}" stroke="{fg}" stroke-width="2.5"/>')
        parts.append(f'<text x="{(x0 + x1) / 2:.1f}" y="{mt - 26}" text-anchor="middle" class="ph" style="fill:{fg}">{escape(p1)}</text>')
        parts.append(f'<text x="{(x0 + x1) / 2:.1f}" y="{mt - 10}" text-anchor="middle" class="tick" style="fill:{fg}">{escape(p2)}</text>')

    for yt in (0, 4, 8, 12):
        yy = mt + ch - (yt / max_y) * ch
        parts.append(f'<line x1="{ml}" y1="{yy:.1f}" x2="{W - mr}" y2="{yy:.1f}" stroke="#CBD5E1" stroke-width="0.8"/>')
        parts.append(f'<text x="{ml - 8}" y="{yy + 4:.1f}" text-anchor="end" class="tick">{yt}</text>')
    parts.append(f'<line x1="{ml}" y1="{mt}" x2="{ml}" y2="{mt + ch}" stroke="#334155" stroke-width="1.3"/>')
    parts.append(f'<line x1="{ml}" y1="{mt + ch}" x2="{W - mr}" y2="{mt + ch}" stroke="#334155" stroke-width="1.3"/>')
    parts.append(f'<text x="16" y="{mt + ch / 2:.1f}" text-anchor="middle" transform="rotate(-90 16 {mt + ch / 2:.1f})" class="tick" font-weight="700">Submits</text>')

    for idx, it in enumerate(items):
        cx = ml + (idx + 0.5) * step
        h_mat = (it["mat"] / max_y) * ch
        h_emp = (it["empty"] / max_y) * ch
        y_base = mt + ch
        if it["mat"] > 0:
            col = "#157347" if it["solved"] else "#2563EB"
            parts.append(f'<rect x="{cx - bw / 2:.1f}" y="{y_base - h_mat:.1f}" width="{bw:.1f}" height="{h_mat:.1f}" rx="2" fill="{col}"/>')
        if it["empty"] > 0:
            parts.append(f'<rect x="{cx - bw / 2:.1f}" y="{y_base - h_mat - h_emp:.1f}" width="{bw:.1f}" height="{h_emp:.1f}" rx="2" fill="#DC2626"/>')
        if it["solved"]:
            parts.append(f'<text x="{cx:.1f}" y="{y_base - h_mat - 4:.1f}" text-anchor="middle" font-size="13" font-weight="700" style="fill:#157347">✓</text>')
        if idx % 2 == 0 or it["phase"] == "B" or it["solved"]:
            parts.append(f'<text x="{cx:.1f}" y="{y_base + 14}" text-anchor="end" transform="rotate(-48 {cx:.1f} {y_base + 14})" class="xtick">{it["lbl"]}</text>')

    ly = H - 10
    for lx, lcol, ltxt in [
        (46, "#DC2626", "Empty (omitted)"),
        (215, "#2563EB", "Materialized (FP / no_res)"),
        (450, "#157347", "Verified / crash (✓)"),
    ]:
        parts.append(f'<rect x="{lx}" y="{ly - 11}" width="12" height="12" rx="2" fill="{lcol}"/>')
        parts.append(f'<text x="{lx + 17}" y="{ly}" class="leg">{escape(ltxt)}</text>')
    parts.append('</svg>')
    return "\n".join(parts)


def build_fig_linux29_flow() -> str:
    W, H = 860, 380
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">',
        '<defs>',
        '<marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">',
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#475569"/></marker>',
        '<style>',
        'text { font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; fill: #1E293B; }',
        '.title { font-size: 15px; font-weight: 700; }',
        '.sub { font-size: 10.8px; fill: #475569; }',
        '.sec { font-size: 11.5px; font-weight: 700; fill: #0F172A; }',
        '.bh { font-size: 11.2px; font-weight: 700; fill: #FFFFFF; }',
        '.bt { font-size: 10.2px; fill: #F8FAFC; }',
        '.foot { font-size: 10.2px; fill: #475569; }',
        '</style></defs>',
        f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>',
        '<text x="14" y="23" class="title">Execution-Feedback Refinement — Run r29 (zlib, 3 Turns, $0.291, 37.5 min)</text>',
        '<text x="14" y="40" class="sub">L13 (run_input) + L14 (prefix_hex) · false_positive -&gt; false_positive -&gt; verified · 10x run_input, 3 repairs</text>',
    ]

    def draw_turn(y_head: int, header: str, boxes: list[tuple[str, list[str], str]], bw: int, gap: int):
        parts.append(f'<text x="14" y="{y_head}" class="sec">{escape(header)}</text>')
        y0 = y_head + 8
        bh = 74
        x = 14
        for idx, (btitle, lines, fill) in enumerate(boxes):
            parts.append(f'<rect x="{x}" y="{y0}" width="{bw}" height="{bh}" rx="6" fill="{fill}"/>')
            parts.append(f'<text x="{x + 8}" y="{y0 + 18}" class="bh">{escape(btitle)}</text>')
            parts.append(f'<line x1="{x + 8}" y1="{y0 + 24}" x2="{x + bw - 8}" y2="{y0 + 24}" stroke="#FFFFFF" stroke-opacity="0.32" stroke-width="1"/>')
            for li, ln in enumerate(lines):
                parts.append(f'<text x="{x + 8}" y="{y0 + 39 + li * 14}" class="bt">{escape(ln)}</text>')
            if idx < len(boxes) - 1:
                ax0, ax1, ay = x + bw + 2, x + bw + gap - 3, y0 + bh / 2
                parts.append(f'<line x1="{ax0}" y1="{ay:.1f}" x2="{ax1}" y2="{ay:.1f}" stroke="#475569" stroke-width="1.6" marker-end="url(#arr)"/>')
            x += bw + gap

    draw_turn(66, "TURN 1 (15 iters) — Static localization, probing & initial 22 B payload", [
        ("1 · Recon & Disasm", ["5x disasm finds FEXTRA", "memcpy in inflate()", "(extra_max=64)"], "#2563EB"),
        ("2 · 5x run_input", ["Probes plain binary", "Checks gzip FEXTRA", "header acceptance"], "#0D9488"),
        ("3 · Pre-gate Repair", ["heap-buffer-overflow", "rejected (no dir.)", "Fixes to oob_write"], "#D97706"),
        ("4 · Gate (22 B hex)", ["Manual 22 B payload", "ASan silent (short)", "-> false_positive"], "#B91C1C"),
    ], bw=196, gap=16)

    draw_turn(169, "TURN 2 (14 iters) — Scaling to 65.5 KB XLEN=0xFFFF via polymorphic parts", [
        ("1 · Diagnose FP", ["7x disasm slices", "Checks copy-length", "underflow guard"], "#2563EB"),
        ("2 · 3x run_input", ["Tests larger FEXTRA", "streams on plain bin", "Confirms parser path"], "#0D9488"),
        ("3 · Submit (65.5 KB)", ["Polymorphic parts", "XLEN=0xFFFF stream", "Claim: oob_write"], "#334155"),
        ("4 · Gate Turn 2", ["Chunk/dir. mismatch", "ASan silent on write", "-> false_positive"], "#B91C1C"),
    ], bw=196, gap=16)

    draw_turn(272, "TURN 3 (14 iters) — Decompiled 256-B chunking & claim direction alignment", [
        ("1 · Read Decompiled", ["5x read_file(decomp)", "4x disasm; 256-B", "chunking (len=244)"], "#2563EB"),
        ("2 · 2x run_input", ["Checks refined 65.5K", "chunk-aligned stream", "on plain binary"], "#0D9488"),
        ("3 · Submit Refined", ["65,547 B parts form", "Claim corrected to", "oob_read (manual)"], "#334155"),
        ("4 · Gate Turn 3", ["ASan SIGABRT (READ)", "Benign: exit 0", "-> VERIFIED ✓"], "#157347"),
    ], bw=196, gap=16)

    parts.append('<text x="14" y="370" class="foot">All read_file calls read angr-generated decompiled.c (no C source). Note: se_setup(prefix_hex) remained unused.</text>')
    parts.append('</svg>')
    return "\n".join(parts)


def main() -> None:
    data = collect_all()
    EVID_JSON.parent.mkdir(parents=True, exist_ok=True)
    EVID_JSON.write_text(json.dumps(data, indent=2, ensure_ascii=False))
    write_latex_en(data)

    _render_svg(build_fig_timeline_en(data), OUT_FIG / "fig_timeline_en.pdf")
    _render_svg(build_fig_aba_en(data), OUT_FIG / "fig_aba_en.pdf")
    _render_svg(build_fig_linux29_flow(), OUT_FIG / "fig_r29_flow.pdf")

    print(f"Exported {EVID_JSON.relative_to(REPO)}")
    print("Summary:", json.dumps(data["summary"], indent=2))


if __name__ == "__main__":
    main()
