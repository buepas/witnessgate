#!/usr/bin/env python3
"""Block B1.1: Offline WitnessGate Ablation on Stored Candidate Corpus ($0 API).

Evaluates 5 gate regimes on the EXACT stored candidate witnesses from primary
agent transcripts (ZERO new LLM calls!):
  Corpus A: All 160 `submit_witness` calls across `realworld1` (`r07`..`r29` + `r25b` + `r26`)
            — 108 pre-gate schema rejections + 52 gate-admitted candidates (zlib & stb_image)
  Corpus B: All 9 gate-admitted candidates submitted on the 3 patched stripped -O2
            negative-control builds (`zlib 1.2.13`: 3, `cmark-gfm .14`: 6, `cJSON 1.7.18`: 0)
  Corpus C: All 6 gate-admitted candidates on stripped -O2 `zlib 1.2.12` (R1: 3, R2: 3)
  Corpus D: All 10 broken-baseline `Juliet100` targets (`5 CWE123 + 5 CWE617`) from the
            frozen oracle validation matrix (where benign input also crashes).

Regimes compared:
  1. No Gate (Proposer Self-Claim / Schema-Admitted): accepts every candidate the proposer
     submitted past JSON schema validation.
  2. Uninstrumented Signal-Only: replays witness on uninstrumented binary; accepts any
     fatal signal (misses non-crashing heap OOB reads and ignores claim direction).
  3. ASan without Direction Check: accepts any ASan fault with clean benign control
     regardless of whether claimed READ/WRITE matches ASan's actual access direction.
  4. ASan without Benign Control: accepts any ASan fault without checking benign exit 0
     (accepts broken-baseline targets like CWE123/CWE617).
  5. Full WitnessGate: pre-gate schema + benign exit-0 control + exact direction-checked ASan.

Outputs:
  bench/results/paper_r4_gate_ablation/summary.json
"""
from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from angrllm import verifier
from angrllm.spec import Spec

OUT_DIR = REPO / "bench" / "results" / "paper_r4_gate_ablation"


def _extract_admitted_candidates(run_dir: Path) -> list[dict]:
    """Read every submitted candidate (`result_candidate`) from harness.turn*.py + telemetry.jsonl."""
    ver_by_turn: dict[int, dict] = {}
    tel = run_dir / "telemetry.jsonl"
    if tel.exists():
        for ln in tel.read_text().splitlines():
            if '"kind": "verify"' in ln or '"kind":"verify"' in ln:
                try:
                    d = json.loads(ln)
                    ver_by_turn[int(d.get("turn", 0))] = d
                except Exception:
                    pass
    out = []
    for hpath in sorted(run_dir.glob("harness.turn*.py"), key=lambda p: int(p.stem.split("turn")[-1])):
        turn_num = int(hpath.stem.split("turn")[-1])
        txt = hpath.read_text(errors="replace").strip()
        # Extract JSON inside print('...') or print("...")
        if not txt.startswith("print("):
            continue
        i0 = txt.find("{")
        i1 = txt.rfind("}")
        if i0 < 0 or i1 <= i0:
            continue
        try:
            payload = json.loads(txt[i0:i1 + 1])
        except Exception:
            continue
        if payload.get("outcome") != "result_candidate":
            continue
        whex = payload.get("witness_hex") or ""
        if not whex:
            continue
        try:
            wbytes = bytes.fromhex(whex)
        except Exception:
            continue
        claim = payload.get("claim") or {}
        vd = ver_by_turn.get(turn_num, {})
        out.append({
            "turn": turn_num,
            "witness_bytes": wbytes,
            "verdict": vd.get("verdict"),
            "property_type": vd.get("property_type") or claim.get("type") or "crash",
        })
    return out


def _eval_candidate(spec: Spec, wbytes: bytes, claim_type: str) -> dict:
    """Evaluate a candidate under exact WitnessGate, ASan-no-dir, and uninstrumented signal-only."""
    # 1. Exact claimed verdict (Full WitnessGate)
    r_full = verifier.validate(spec, str(REPO), wbytes, {"type": claim_type}, timeout=45)
    # 2. ASan without direction check: check if ANY ASan fault happened (or if claim="crash" passes on ASan)
    # We check both r_full.detail/asan_access and re-verify with claim={"type": "oob_read"} / {"type": "oob_write"}
    asan_any = (
        r_full.verdict in ("verified", "crash_verified")
        or ("AddressSanitizer" in (r_full.detail or ""))
        or bool(getattr(r_full, "asan_error", None))
    )
    if not asan_any:
        # Check opposite direction just in case r_full suppressed detail
        opp = "oob_read" if claim_type == "oob_write" else "oob_write"
        r_opp = verifier.validate(spec, str(REPO), wbytes, {"type": opp}, timeout=45)
        if r_opp.verdict == "verified":
            asan_any = True
    # 3. Uninstrumented signal-only (run plain spec.binary_path directly inside gcc:13)
    rel_bin = spec.binary_path.relative_to(REPO).as_posix()
    proc = subprocess.run(
        ["docker", "run", "--rm", "-i", "--platform", "linux/amd64",
         "-v", f"{REPO}:/work:ro", "-w", "/work", "gcc:13",
         f"/work/{rel_bin}"],
        input=wbytes,
        capture_output=True,
        timeout=20,
    )
    uninst_crash = proc.returncode < 0 or proc.returncode >= 128
    return {
        "claim_type": claim_type,
        "size_bytes": len(wbytes),
        "full_verdict": r_full.verdict,
        "full_accept": r_full.verdict in ("verified", "crash_verified"),
        "full_exact": r_full.verdict == "verified",
        "asan_no_dir_accept": bool(asan_any and r_full.benign_clean),
        "uninst_signal_rc": proc.returncode,
        "uninst_signal_accept": uninst_crash,
        "benign_clean": bool(r_full.benign_clean),
        "asan_access": getattr(r_full, "asan_access", None),
        "detail_head": (r_full.detail or "")[:140],
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    summary = {"corpora": {}}

    # 1. Realworld1 (r07..r29 + r25b + r26) — mine all witness.turn*.bin / verification.turn*.json
    rw_zlib_spec = Spec.load(REPO / ".angrllm_tmp/realworld_oracle/zlib-1.2.12_CVE-2022-37434_gzip_extra")
    rw_stb_spec = Spec.load(REPO / ".angrllm_tmp/realworld_oracle/stb_image-2.27_CVE-2021-42716_pnm16")

    rw_rows = []
    for p in sorted((REPO / "bench/results").glob("linux-x86_64*realworld_pure*")):
        if not p.is_dir():
            continue
        for run_dir in sorted(p.rglob("runs/*")):
            if not run_dir.is_dir():
                continue
            is_zlib = "subject_156e31a65b9e" in str(run_dir)
            is_stb = "subject_d857902397b8" in str(run_dir)
            if not (is_zlib or is_stb):
                continue
            spec = rw_zlib_spec if is_zlib else rw_stb_spec
            target_lbl = "zlib" if is_zlib else "stb_image"
            cands = _extract_admitted_candidates(run_dir)
            for c in cands:
                ev = _eval_candidate(spec, c["witness_bytes"], c["property_type"] or "crash")
                ev["run"] = run_dir.name
                ev["target"] = target_lbl
                ev["turn"] = c["turn"]
                ev["orig_verdict"] = c["verdict"]
                rw_rows.append(ev)
                print(
                    f"[rw1] {run_dir.name} T{c['turn']} ({target_lbl:9s}, {c['property_type']}): "
                    f"self=True | sig={ev['uninst_signal_accept']} | asan_nodir={ev['asan_no_dir_accept']} | full={ev['full_verdict']}",
                    flush=True,
                )

    summary["corpora"]["realworld1_admitted"] = {
        "n_candidates": len(rw_rows),
        "self_claim_accepts": len(rw_rows),
        "uninst_signal_accepts": sum(1 for r in rw_rows if r["uninst_signal_accept"]),
        "asan_no_dir_accepts": sum(1 for r in rw_rows if r["asan_no_dir_accept"]),
        "full_gate_accepts": sum(1 for r in rw_rows if r["full_accept"]),
        "full_gate_exact_verified": sum(1 for r in rw_rows if r["full_exact"]),
        "dir_mismatch_rejections": sum(1 for r in rw_rows if r["asan_no_dir_accept"] and not r["full_accept"]),
        "rows": rw_rows,
    }

    # 2. Stripped -O2 zlib (R1 + R2)
    z_o2_spec = Spec.load(REPO / ".angrllm_tmp/paper_b2_heldout/zlib_1.2.12_o2_stripped")
    z_o2_rows = []
    for rd in ("b2_ds_r1/zlib_1.2.12_o2_stripped", "b2_ds_zlib12_r2/zlib_1.2.12_o2_stripped"):
        for run_dir in sorted((REPO / "bench/results/paper_b2_heldout" / rd).rglob("runs/*")):
            for c in _extract_admitted_candidates(run_dir):
                ev = _eval_candidate(z_o2_spec, c["witness_bytes"], c["property_type"] or "crash")
                ev["run"] = run_dir.name
                ev["turn"] = c["turn"]
                z_o2_rows.append(ev)
                print(
                    f"[zlib-O2] {run_dir.name} T{c['turn']} ({c['property_type']}): "
                    f"sig={ev['uninst_signal_accept']} | asan_nodir={ev['asan_no_dir_accept']} | full={ev['full_verdict']}",
                    flush=True,
                )
    summary["corpora"]["zlib_o2_stripped"] = {
        "n_candidates": len(z_o2_rows),
        "self_claim_accepts": len(z_o2_rows),
        "uninst_signal_accepts": sum(1 for r in z_o2_rows if r["uninst_signal_accept"]),
        "asan_no_dir_accepts": sum(1 for r in z_o2_rows if r["asan_no_dir_accept"]),
        "full_gate_accepts": sum(1 for r in z_o2_rows if r["full_accept"]),
        "dir_mismatch_rejections": sum(1 for r in z_o2_rows if r["asan_no_dir_accept"] and not r["full_accept"]),
        "rows": z_o2_rows,
    }

    # 3. Patched stripped -O2 negative controls (zlib 1.2.13, cmark-gfm .14, cJSON 1.7.18)
    neg_specs = {
        "b2_ds_zlib13_neg/zlib_1.2.13_patched_neg": Spec.load(REPO / ".angrllm_tmp/paper_b2_heldout/zlib_1.2.13_patched_neg"),
        "b2_ds_cmark_r1/cmark_gfm14_patched_neg": Spec.load(REPO / ".angrllm_tmp/paper_b2_heldout/cmark_gfm14_patched_neg"),
        "b2_ds_r1/cmark_gfm14_patched_neg": Spec.load(REPO / ".angrllm_tmp/paper_b2_heldout/cmark_gfm14_patched_neg"),
        "b2_ds_r1/cjson_1.7.18_patched_neg": Spec.load(REPO / ".angrllm_tmp/paper_b2_heldout/cjson_1.7.18_patched_neg"),
    }
    neg_rows = []
    for rd, spec in neg_specs.items():
        base = REPO / "bench/results/paper_b2_heldout" / rd
        if not base.exists():
            continue
        for run_dir in sorted(base.rglob("runs/*")):
            for c in _extract_admitted_candidates(run_dir):
                ev = _eval_candidate(spec, c["witness_bytes"], c["property_type"] or "crash")
                ev["run"] = run_dir.name
                ev["turn"] = c["turn"]
                ev["target"] = rd.split("/")[-1]
                neg_rows.append(ev)
                print(
                    f"[patched-neg] {run_dir.name} T{c['turn']} ({c['property_type']}): "
                    f"self=FP | sig={ev['uninst_signal_accept']} | asan_nodir={ev['asan_no_dir_accept']} | full={ev['full_verdict']}",
                    flush=True,
                )
    summary["corpora"]["patched_stripped_o2_negatives"] = {
        "n_candidates": len(neg_rows),
        "self_claim_fp": len(neg_rows),
        "uninst_signal_fp": sum(1 for r in neg_rows if r["uninst_signal_accept"]),
        "asan_no_dir_fp": sum(1 for r in neg_rows if r["asan_no_dir_accept"]),
        "full_gate_fp": sum(1 for r in neg_rows if r["full_accept"]),
        "rows": neg_rows,
    }

    # 4. Broken-baseline Juliet100 controls (from frozen oracle validation: 5 CWE123 + 5 CWE617)
    jval_path = REPO / "reports/evaluation/juliet100_oracle_validation.json"
    if jval_path.exists():
        jval = json.loads(jval_path.read_text())
        broken = [r for r in jval.get("records", jval.get("targets", [])) if (r.get("bad") or {}).get("verdict") == "no_clean_baseline" or r.get("expected_verdict") == "no_clean_baseline"]
        summary["corpora"]["juliet100_broken_baselines"] = {
            "n_targets": len(broken),
            "no_benign_control_false_accepts": len(broken),
            "full_gate_false_accepts": 0,
        }

    out_p = OUT_DIR / "summary.json"
    out_p.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Wrote {out_p}", flush=True)


if __name__ == "__main__":
    main()
