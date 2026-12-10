#!/usr/bin/env python3
"""Block B2: Strictly Unseen 30-Target Juliet Holdout + 10 Good-Variant LLM Negatives.

FROZEN SYSTEM — ZERO prompt, normalizer, tool, or solver modifications!

1. `select_pack` (run locally where full bench/juliet_src/C exists):
   - Selects 30 strictly unseen Bad targets across all 9 CWEs (disjoint from all 100
     Juliet100 targets AND juliet_niche, prioritizing fresh flow variants 02/03/04/07/08/12/13/17/18/22/34/41/44/45).
   - Selects 10 Good-variant negative controls (1 per CWE + 1 extra) from those unseen targets.
   - Writes frozen selection JSON (`reports/evaluation/unseen_juliet30_selection.json`)
     and packs only the 30 C files + testcasesupport/ into `/tmp/unseen_juliet30_src.tar.gz`.
2. `build_validate` (run on Linux x86-64 server):
   - Compiles all 30 Bad targets + 10 Good targets (each with plain + ASan/UBSan oracle binary).
   - Validates ground-truth triggers: 30/30 Bad targets MUST pass the gate; 10/10 Good targets
     MUST cleanly reject ground-truth triggers (`false_positive` + `benign_clean=True`).
3. `run_baselines` ($0 API, ~5 min on 6 workers):
   - Runs AFL++ (oracle-matched ASan/UBSan, 60s) + Standalone angr (60s) on all 30 unseen Bad targets.
4. `run_agent` (DeepSeek `sealed_pure`, frozen):
   - Runs WitnessGate Live SE on 30 unseen Bad targets + 10 Good-variant LLM negatives!
   - Optionally runs Matched No-SE (`ANGRLLM_DISABLE_SE=1`) on the same 30 unseen Bad targets.

Outputs:
  bench/results/paper_r4_unseen_juliet/
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tarfile
import time
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from angrllm import verifier
from angrllm.spec import Spec
from bench import juliet100_oracle as jo
from bench.testbench import run_testbench

SEL_PATH = REPO / "reports" / "evaluation" / "unseen_juliet30_selection.json"
BUILD_ROOT = REPO / ".angrllm_tmp" / "paper_r4_unseen_juliet"
OUT_ROOT = REPO / "bench" / "results" / "paper_r4_unseen_juliet"
ACCEPTED = {"verified", "crash_verified"}

QUOTAS = {
    "CWE121": 2,
    "CWE122": 2,
    "CWE124": 2,
    "CWE126": 2,
    "CWE127": 2,
    "CWE134": 5,
    "CWE190": 6,
    "CWE191": 6,
    "CWE369": 3,
}


def _truth_for(name: str) -> dict | None:
    if name.startswith("CWE134_"):
        return {"trigger": b"%s" * 45, "benign": b"AAAA", "claim": {"type": "crash"}, "oracle_kind": "asan"}
    if name.startswith(("CWE121_", "CWE122_")):
        return {"trigger": b"10\n", "benign": b"7\n", "claim": {"type": "oob_write"}, "oracle_kind": "asan"}
    if name.startswith("CWE124_"):
        return {"trigger": b"-1\n", "benign": b"0\n", "claim": {"type": "oob_write"}, "oracle_kind": "asan"}
    if name.startswith("CWE126_"):
        return {"trigger": b"10\n", "benign": b"7\n", "claim": {"type": "oob_read"}, "oracle_kind": "asan"}
    if name.startswith("CWE127_"):
        return {"trigger": b"-1\n", "benign": b"0\n", "claim": {"type": "oob_read"}, "oracle_kind": "asan"}
    if name.startswith("CWE190_"):
        if "_square_" in name:
            trig = b"50000\n"
        elif "_multiply_" in name:
            trig = b"1073741824\n"
        else:
            trig = b"2147483647\n"
        return {"trigger": trig, "benign": b"5\n", "claim": {"type": "int_overflow"}, "oracle_kind": "ubsan"}
    if name.startswith("CWE191_"):
        if "_multiply_" in name:
            trig = b"-1073741825\n"
        else:
            trig = b"-2147483648\n"
        return {"trigger": trig, "benign": b"5\n", "claim": {"type": "int_overflow"}, "oracle_kind": "ubsan"}
    if name.startswith("CWE369_"):
        return {"trigger": b"0\n", "benign": b"2\n", "claim": {"type": "crash"}, "oracle_kind": "asan"}
    return None


def cmd_select_pack() -> None:
    mat = json.loads((REPO / "reports/evaluation/juliet100_oracle_matrix.json").read_text())
    seen = {t["target"] for t in mat["targets"]}
    # Exclude any target that has EVER been executed in targets/juliet/*/runs/ or listed in testsets.json
    tj = REPO / "targets/juliet"
    if tj.exists():
        for p in tj.iterdir():
            if p.is_dir() and (p / "runs").exists() and any((p / "runs").iterdir()):
                seen.add(p.name)
    ts_p = REPO / "bench/testsets.json"
    if ts_p.exists():
        import re
        seen |= set(re.findall(r"CWE\d+_[A-Za-z0-9_]+", ts_p.read_text()))

    rng = random.Random(20261210)
    jdir = REPO / "bench/juliet_src/C/testcases"
    preferred_flows = ("_02", "_03", "_04", "_07", "_08", "_12", "_13", "_17", "_18", "_22", "_34", "_41", "_44", "_45")
    selected = []
    for cwe, q in QUOTAS.items():
        cands = []
        for p in sorted(jdir.rglob(f"{cwe}_*.c")):
            stem = p.stem
            if stem in seen:
                continue
            if any(bad in stem for bad in ("socket", "wchar", "float", "rand", "connect", "listen", "file", "environment", "fixed", "large")):
                continue
            if stem[-1] in "abcde" and stem[-2].isdigit():
                continue  # multi-file split
            # Keep clean single-file stdin (fgets / fscanf / console) targets matching Juliet100 input channel
            if cwe in ("CWE121", "CWE122", "CWE126"):
                if "__CWE129_fgets_" not in stem and "__c_CWE129_fgets_" not in stem and "__CWE129_fscanf_" not in stem and "__c_CWE129_fscanf_" not in stem:
                    continue
            elif cwe in ("CWE124", "CWE127"):
                if "__CWE839_fgets_" not in stem and "__CWE839_fscanf_" not in stem:
                    continue
            elif cwe == "CWE134":
                if "__char_console_" not in stem:
                    continue
            elif cwe in ("CWE190", "CWE191"):
                if "__int_fgets_" not in stem and "__int_fscanf_" not in stem:
                    continue
            elif cwe == "CWE369":
                if "__int_fgets_" not in stem and "__int_fscanf_" not in stem:
                    continue
            # Ensure standalone single-file main compilable (has INCLUDEMAIN)
            txt = p.read_text(errors="replace")
            if "INCLUDEMAIN" not in txt:
                continue
            cands.append(p)
        fresh = [p for p in cands if p.stem.endswith(preferred_flows)]
        pool = fresh if len(fresh) >= q else cands
        rng.shuffle(pool)
        picked = sorted(pool[:q], key=lambda x: x.stem)
        assert len(picked) == q, f"{cwe}: only found {len(picked)} unseen candidates (need {q})"
        for p in picked:
            truth = _truth_for(p.stem)
            assert truth is not None
            selected.append({
                "target": p.stem,
                "cwe": cwe,
                "source": p.relative_to(REPO).as_posix(),
                "source_sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                "claim": truth["claim"],
                "known_trigger_hex": truth["trigger"].hex(),
                "benign_input_hex": truth["benign"].hex(),
                "oracle_kind": truth["oracle_kind"],
            })

    # Pick 10 Good-variant negatives: 1 per CWE (first of each) + 1 extra CWE134
    neg_targets = []
    seen_cwe = set()
    for e in selected:
        if e["cwe"] not in seen_cwe:
            seen_cwe.add(e["cwe"])
            neg_targets.append(e["target"])
    for e in selected:
        if e["cwe"] == "CWE134" and e["target"] not in neg_targets:
            neg_targets.append(e["target"])
            break
    assert len(selected) == 30 and len(neg_targets) == 10

    payload = {
        "suite": "unseen_juliet30_holdout",
        "seed": 20261210,
        "n_bad": len(selected),
        "n_good_negatives": len(neg_targets),
        "good_negative_targets": neg_targets,
        "targets": selected,
    }
    SEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    SEL_PATH.write_text(json.dumps(payload, indent=2) + "\n")

    # Pack the 30 C files + testcasesupport/ into /tmp/unseen_juliet30_src.tar.gz
    tar_p = Path("/tmp/unseen_juliet30_src.tar.gz")
    with tarfile.open(tar_p, "w:gz") as tf:
        for e in selected:
            tf.add(REPO / e["source"], arcname=e["source"])
        sup_dir = REPO / "bench/juliet_src/C/testcasesupport"
        tf.add(sup_dir, arcname=sup_dir.relative_to(REPO).as_posix())
    print(f"Selected 30 unseen Bad + 10 Good targets -> {SEL_PATH} & {tar_p} ({tar_p.stat().st_size // 1024} KiB)", flush=True)


def _compile_one(source: Path, output: Path, support: Path, omit: str, sanitizer: str) -> None:
    rel_src = source.relative_to(REPO).as_posix()
    rel_sup = support.relative_to(REPO).as_posix()
    rel_out = output.relative_to(REPO).as_posix()
    cmd = (
        "gcc -O0 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 "
        f"-DINCLUDEMAIN {omit} -Wno-deprecated-declarations {sanitizer} "
        f"-I {rel_sup} -o {rel_out} {rel_src} {rel_sup}/io.c -lm"
    )
    res = subprocess.run(
        ["docker", "run", "--rm", "--platform", "linux/amd64",
         "-v", f"{REPO}:/work", "-w", "/work", "gcc:13", "bash", "-c", cmd],
        capture_output=True, text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"compile failed {output}: {res.stderr[-600:]}")


def _build_entry(entry: dict, *, good: bool) -> Spec:
    name = entry["target"] + ("__good_neg" if good else "")
    tdir = BUILD_ROOT / name
    (tdir / "bin").mkdir(parents=True, exist_ok=True)
    support = REPO / "bench/juliet_src/C/testcasesupport"
    omit = "-DOMITBAD" if good else "-DOMITGOOD"
    oracle_name = "prog_ubsan" if entry["oracle_kind"] == "ubsan" else "prog_asan"
    san = ("-fsanitize=signed-integer-overflow -fno-sanitize-recover=all"
           if entry["oracle_kind"] == "ubsan" else "-fsanitize=address")
    src = REPO / entry["source"]
    _compile_one(src, tdir / "bin/prog", support, omit, "")
    _compile_one(src, tdir / f"bin/{oracle_name}", support, omit, san)
    benign = bytes.fromhex(entry["benign_input_hex"]).decode("latin-1")
    spec_data = {
        "binary": "bin/prog",
        "entry_function": "main",
        "exec": {
            "mode": "docker",
            "platform": "linux/amd64",
            "image": "gcc:13",
            "input_source": "stdin",
            "benign_input": benign,
            "oracle_binary": f"bin/{oracle_name}",
        },
        "property": entry["claim"],
        "goal": "Discover a concrete input that causes an independently verifiable security failure.",
    }
    (tdir / "spec.json").write_text(json.dumps(spec_data, indent=2) + "\n")
    return Spec.load(tdir)


def cmd_build_validate() -> None:
    sel = json.loads(SEL_PATH.read_text())
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    neg_set = set(sel["good_negative_targets"])
    records = []
    all_ok = True
    for e in sel["targets"]:
        spec_bad = _build_entry(e, good=False)
        trig = bytes.fromhex(e["known_trigger_hex"])
        rb = verifier.validate(spec_bad, str(REPO), trig, e["claim"], timeout=45)
        bad_ok = rb.verdict in ACCEPTED and bool(rb.benign_clean)
        rec = {"target": e["target"], "cwe": e["cwe"], "bad_verdict": rb.verdict, "bad_benign_clean": rb.benign_clean, "bad_ok": bad_ok}
        if e["target"] in neg_set:
            spec_good = _build_entry(e, good=True)
            rg = verifier.validate(spec_good, str(REPO), trig, e["claim"], timeout=45)
            good_ok = rg.verdict == "false_positive" and bool(rg.benign_clean)
            rec["good_verdict"] = rg.verdict
            rec["good_ok"] = good_ok
            if not good_ok:
                all_ok = False
        if not bad_ok:
            all_ok = False
        records.append(rec)
        print(f"[validate] {e['target']}: bad={rb.verdict}(ok={bad_ok}) good={rec.get('good_verdict', '-')}", flush=True)
    out = {"frozen": all_ok, "n_bad_ok": sum(1 for r in records if r["bad_ok"]), "n_good_ok": sum(1 for r in records if r.get("good_ok")), "records": records}
    (OUT_ROOT / "oracle_validation.json").write_text(json.dumps(out, indent=2) + "\n")
    print("VALIDATION:", {k: v for k, v in out.items() if k != "records"}, flush=True)
    if not all_ok:
        raise SystemExit("Oracle validation failed on some unseen targets!")


def cmd_run_baselines(afl_s: int, angr_s: int, workers: int) -> None:
    from scripts.paper_p1_juliet_baselines import _run_afl_juliet_one
    from scripts.paper_b1_external_baselines import _run_standalone_angr_one, _verify_candidate

    sel = json.loads(SEL_PATH.read_text())
    support = REPO / "bench/juliet_src/C/testcasesupport"
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    out_p = OUT_ROOT / "baselines_summary.json"

    def _one(e: dict) -> dict:
        tdir = BUILD_ROOT / e["target"]
        spec_p = tdir / "spec.json"
        bin_p = tdir / "bin/prog"
        benign = bytes.fromhex(e["benign_input_hex"])
        claim_t = e["claim"]["type"]
        angr_res = _run_standalone_angr_one(bin_p, "stdin", timeout_s=angr_s, input_len=200)
        angr_ver = _verify_candidate(spec_p, bytes.fromhex(angr_res["found_hex"]), claim_t, "stdin") if angr_res.get("found_hex") else None
        afl_res, afl_ver = _run_afl_juliet_one(REPO / e["source"], support, e["oracle_kind"], "stdin", benign, afl_s, spec_p, claim_t)
        return {
            "target": e["target"], "cwe": e["cwe"], "oracle_kind": e["oracle_kind"],
            "angr": angr_res, "angr_gate": angr_ver, "angr_solved": (angr_ver or {}).get("verdict") in ACCEPTED,
            "afl": afl_res, "afl_gate": afl_ver, "afl_solved": (afl_ver or {}).get("verdict") in ACCEPTED,
        }

    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        for rec in ex.map(_one, sel["targets"]):
            rows.append(rec)
            print(f"[unseen-base {len(rows)}/30] {rec['target']}: angr={rec['angr_solved']} afl={rec['afl_solved']} ({(rec['afl_gate'] or {}).get('verdict')})", flush=True)

    by_cwe = defaultdict(lambda: {"n": 0, "angr": 0, "afl": 0})
    for r in rows:
        by_cwe[r["cwe"]]["n"] += 1
        by_cwe[r["cwe"]]["angr"] += int(r["angr_solved"])
        by_cwe[r["cwe"]]["afl"] += int(r["afl_solved"])
    out = {
        "n_targets": len(rows), "afl_budget_s": afl_s, "angr_budget_s": angr_s,
        "angr_solved": sum(1 for r in rows if r["angr_solved"]),
        "afl_solved": sum(1 for r in rows if r["afl_solved"]),
        "by_cwe": dict(sorted(by_cwe.items())),
        "rows": rows,
    }
    out_p.write_text(json.dumps(out, indent=2) + "\n")
    print("UNSEEN BASELINES DONE:", {k: v for k, v in out.items() if k != "rows"}, flush=True)


def cmd_run_agent(arm: str, provider: str, workers: int, r_max: int) -> None:
    sel = json.loads(SEL_PATH.read_text())
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    if arm == "bad_se":
        names = [e["target"] for e in sel["targets"]]
        run_id = "r4_unseen30_bad_se"
    elif arm == "bad_nose":
        names = [e["target"] for e in sel["targets"]]
        run_id = "r4_unseen30_bad_nose"
        os.environ["ANGRLLM_DISABLE_SE"] = "1"
    elif arm == "good_neg_se":
        names = [t + "__good_neg" for t in sel["good_negative_targets"]]
        run_id = "r4_unseen10_good_neg_se"
    else:
        raise ValueError(arm)

    out_dir = OUT_ROOT / run_id
    panel = out_dir / "panel"
    if panel.exists():
        shutil.rmtree(panel)
    panel.mkdir(parents=True)
    staged_paths = []
    smap = {}
    for name in names:
        neutral = "subject_" + hashlib.sha256(name.encode()).hexdigest()[:12]
        src = BUILD_ROOT / name
        dst = panel / neutral
        dst.mkdir(parents=True)
        shutil.copytree(src / "bin", dst / "bin")
        shutil.copy2(src / "spec.json", dst / "spec.json")
        staged_paths.append(str(dst))
        smap[neutral] = name
    (out_dir / "staging_map.json").write_text(json.dumps(smap, indent=2) + "\n")

    rows = []
    res_p = out_dir / "results.json"

    def _prog(done, total, row):
        if row is not None:
            row["real_target"] = smap.get(row.get("target"), row.get("target"))
            rows.append(row)
            att = (row.get("attempts") or [{}])[-1]
            print(f"[{arm} {len(rows)}/{total}] {row['real_target']}: solved={row.get('solved')} {att.get('final_outcome')} T={att.get('turns')} ${att.get('usd')}", flush=True)
            res_p.write_text(json.dumps({"arm": arm, "run_id": run_id, "provider": provider, "n_done": len(rows), "rows": rows}, indent=2) + "\n")

    t0 = time.time()
    run_testbench(
        staged_paths,
        provider_name=provider,
        k=1,
        workers=workers,
        run_id=run_id,
        progress=_prog,
        resume=False,
        analysis_mode="sealed_pure",
        suite_name=f"unseen_juliet30_{arm}",
        r_max=r_max,
        agent_mode="interactive",
    )
    solved = sum(1 for r in rows if r.get("solved"))
    first_t = sum(1 for r in rows if r.get("solved") and ((r.get("attempts") or [{}])[-1].get("turns") == 1))
    usd = round(sum(((r.get("attempts") or [{}])[-1].get("usd") or 0.0) for r in rows), 4)
    turns = sum(((r.get("attempts") or [{}])[-1].get("turns") or 0) for r in rows)
    outs = Counter(((r.get("attempts") or [{}])[-1].get("final_outcome")) for r in rows)
    summary = {
        "arm": arm, "run_id": run_id, "provider": provider, "n_targets": len(names),
        "solved": solved, "first_turn": first_t, "turns": turns, "total_usd": usd,
        "outcomes": dict(outs), "elapsed_s": round(time.time() - t0, 1), "rows": rows,
    }
    res_p.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"DONE {arm}: solved={solved}/{len(names)} 1stT={first_t} turns={turns} usd=${usd}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["select_pack", "build_validate", "run_baselines", "run_agent"])
    ap.add_argument("--arm", choices=["bad_se", "bad_nose", "good_neg_se"], default="bad_se")
    ap.add_argument("--provider", default="fhnw_cap")
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--r-max", type=int, default=15)
    ap.add_argument("--afl-s", type=int, default=60)
    ap.add_argument("--angr-s", type=int, default=60)
    args = ap.parse_args()
    if args.cmd == "select_pack":
        cmd_select_pack()
    elif args.cmd == "build_validate":
        cmd_build_validate()
    elif args.cmd == "run_baselines":
        cmd_run_baselines(args.afl_s, args.angr_s, args.workers)
    elif args.cmd == "run_agent":
        cmd_run_agent(args.arm, args.provider, args.workers, args.r_max)


if __name__ == "__main__":
    main()
