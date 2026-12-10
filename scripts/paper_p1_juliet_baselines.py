#!/usr/bin/env python3
"""Packet 1.1: External Baselines (AFL++ Oracle-Matched ASan/UBSan + Standalone angr)
on the frozen 85-target Juliet100 supported cohort.

Uses the exact same frozen oracle matrix (`reports/evaluation/juliet100_oracle_matrix.json`),
exact same benign control seeds, and exact same `angrllm.verifier` gate as WitnessGate.
Zero LLM API calls.

Outputs:
  bench/results/paper_p1_juliet_baselines/summary.json
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from bench import juliet100_oracle as jo
from scripts.paper_b1_external_baselines import (
    _make_argv1_stdin_wrapper,
    _run_standalone_angr_one,
    _verify_candidate,
)

OUT_DIR = REPO / "bench" / "results" / "paper_p1_juliet_baselines"
ACCEPTED = {"verified", "crash_verified"}


def _run_afl_juliet_one(
    source_path: Path,
    support_dir: Path,
    oracle_kind: str,
    input_source: str,
    seed_bytes: bytes,
    budget_s: int,
    spec_path: Path,
    claim_type: str,
) -> tuple[dict, dict | None]:
    with tempfile.TemporaryDirectory(prefix="afl_j100_") as td:
        wd = Path(td)
        in_dir = wd / "in"
        out_dir = wd / "out"
        in_dir.mkdir(parents=True, exist_ok=True)
        (in_dir / "seed0").write_bytes(seed_bytes if seed_bytes else b"7\n")

        shutil.copytree(support_dir, wd / "support")
        src_txt = source_path.read_text(errors="replace")
        if input_source == "argv1":
            src_txt = _make_argv1_stdin_wrapper(src_txt)
        (wd / "target.c").write_text(src_txt)

        if oracle_kind == "ubsan":
            san_flag = "-fsanitize=signed-integer-overflow -fno-sanitize-recover=all"
            env_flags = ["-e", "AFL_USE_UBSAN=1"]
        else:
            san_flag = "-fsanitize=address"
            env_flags = ["-e", "AFL_USE_ASAN=1"]

        compile_cmd = (
            "afl-clang-fast -O0 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 "
            f"-DINCLUDEMAIN -DOMITGOOD -Wno-deprecated-declarations {san_flag} "
            "-I /work/support -o /work/bin_afl /work/target.c /work/support/io.c -lm"
        )
        build_proc = subprocess.run(
            [
                "docker", "run", "--rm", "--cpus=1", "--memory=2g",
                "-v", f"{wd}:/work", "-w", "/work",
                *env_flags,
                "aflplusplus/aflplusplus:latest",
                "bash", "-lc", compile_cmd,
            ],
            capture_output=True, text=True, timeout=180,
        )
        if build_proc.returncode != 0:
            return {"ok": False, "stage": "build", "stderr": build_proc.stderr[-500:]}, None

        fuzz_script = f"""
set -u
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
export AFL_SKIP_CPUFREQ=1
export AFL_NO_UI=1
export AFL_AUTORESUME=0
export ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0
export UBSAN_OPTIONS=abort_on_error=1:halt_on_error=1:print_stacktrace=0
timeout {budget_s} afl-fuzz -i /work/in -o /work/out -m none -t 1000+ -V {budget_s} -- /work/bin_afl >/work/afl.log 2>&1 || true
"""
        t0 = time.time()
        subprocess.run(
            [
                "docker", "run", "--rm", "--cpus=1", "--memory=2g",
                "-v", f"{wd}:/work", "-w", "/work",
                "aflplusplus/aflplusplus:latest",
                "bash", "-lc", fuzz_script,
            ],
            capture_output=True, text=True, timeout=budget_s + 60,
        )
        elapsed = round(time.time() - t0, 2)

        crashes_dir = out_dir / "default" / "crashes"
        crash_files = sorted(
            [p for p in crashes_dir.glob("id:*") if p.is_file()]
        ) if crashes_dir.exists() else []
        stats = {}
        stats_file = out_dir / "default" / "fuzzer_stats"
        if stats_file.exists():
            for ln in stats_file.read_text().splitlines():
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    stats[k.strip()] = v.strip()

        first_crash_time_s = None
        if crash_files and stats.get("start_time"):
            try:
                start_ts = int(stats["start_time"])
                first_mtime = min(p.stat().st_mtime for p in crash_files)
                first_crash_time_s = max(0.0, round(first_mtime - start_ts, 1))
            except Exception:
                pass

        afl_ver = None
        for cf in crash_files[:5]:
            raw = cf.read_bytes()
            if input_source == "argv1":
                raw = raw.split(b"\x00", 1)[0]
                if not raw:
                    continue
            v = _verify_candidate(spec_path, raw, claim_type, input_source)
            afl_ver = v
            if v["verdict"] in ACCEPTED:
                break

        afl_res = {
            "ok": True,
            "oracle_kind": oracle_kind,
            "elapsed_s": elapsed,
            "crash_count": len(crash_files),
            "first_crash_time_s": first_crash_time_s,
            "execs_done": int(stats["execs_done"]) if stats.get("execs_done", "").isdigit() else None,
            "execs_per_sec": float(stats["execs_per_sec"]) if stats.get("execs_per_sec") else None,
        }
        return afl_res, afl_ver


def _eval_one(entry: dict, support_dir: Path, afl_budget_s: int, angr_budget_s: int) -> dict:
    name = entry["target"]
    cwe = name.split("_", 1)[0]
    spec = jo.build_variant(entry, good=False)
    spec_path = spec.target_dir / "spec.json"
    bin_path = spec.binary_path
    input_source = spec.exec.input_source
    benign = bytes.fromhex(entry["benign_input_hex"])
    claim_type = entry["claim"]["type"]
    oracle_kind = entry["oracle_kind"]

    # 1. Standalone angr
    angr_res = _run_standalone_angr_one(bin_path, input_source, timeout_s=angr_budget_s, input_len=200)
    angr_ver = None
    if angr_res.get("found_hex"):
        raw = bytes.fromhex(angr_res["found_hex"])
        if input_source == "argv1":
            raw = raw.split(b"\x00", 1)[0]
        if raw:
            angr_ver = _verify_candidate(spec_path, raw, claim_type, input_source)

    # 2. AFL++ (oracle-matched ASan / UBSan)
    afl_res, afl_ver = _run_afl_juliet_one(
        REPO / entry["source"],
        support_dir,
        oracle_kind,
        input_source,
        benign,
        afl_budget_s,
        spec_path,
        claim_type,
    )

    return {
        "target": name,
        "cwe": cwe,
        "oracle_kind": oracle_kind,
        "input_source": input_source,
        "claim_type": claim_type,
        "angr": angr_res,
        "angr_gate": angr_ver,
        "angr_solved": (angr_ver or {}).get("verdict") in ACCEPTED,
        "afl": afl_res,
        "afl_gate": afl_ver,
        "afl_solved": (afl_ver or {}).get("verdict") in ACCEPTED,
    }


def _aggregate(rows: list[dict], afl_budget_s: int, angr_budget_s: int) -> dict:
    by_cwe = defaultdict(lambda: {"n": 0, "angr": 0, "afl": 0, "afl_verified": 0, "afl_crash": 0})
    by_oracle = defaultdict(lambda: {"n": 0, "angr": 0, "afl": 0})
    angr_reasons = Counter()
    for r in rows:
        c = by_cwe[r["cwe"]]
        c["n"] += 1
        if r["angr_solved"]:
            c["angr"] += 1
        if r["afl_solved"]:
            c["afl"] += 1
            if (r["afl_gate"] or {}).get("verdict") == "verified":
                c["afl_verified"] += 1
            else:
                c["afl_crash"] += 1
        o = by_oracle[r["oracle_kind"]]
        o["n"] += 1
        if r["angr_solved"]:
            o["angr"] += 1
        if r["afl_solved"]:
            o["afl"] += 1
        angr_reasons[r["angr"].get("reason")] += 1

    return {
        "suite": "juliet100_supported_85",
        "afl_budget_s": afl_budget_s,
        "angr_budget_s": angr_budget_s,
        "n_completed": len(rows),
        "angr_solved": sum(1 for r in rows if r["angr_solved"]),
        "afl_solved": sum(1 for r in rows if r["afl_solved"]),
        "afl_verified": sum(1 for r in rows if (r["afl_gate"] or {}).get("verdict") == "verified"),
        "afl_crash_verified": sum(1 for r in rows if (r["afl_gate"] or {}).get("verdict") == "crash_verified"),
        "afl_build_errors": sum(1 for r in rows if not r["afl"].get("ok")),
        "by_cwe": dict(sorted(by_cwe.items())),
        "by_oracle": dict(sorted(by_oracle.items())),
        "angr_reasons": dict(angr_reasons),
        "rows": sorted(rows, key=lambda x: x["target"]),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--afl-budget-s", type=int, default=60)
    ap.add_argument("--angr-budget-s", type=int, default=60)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--resume", action="store_true")
    args = ap.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    summary_path = OUT_DIR / "summary.json"
    matrix = jo.build_inventory()
    entries = [e for e in matrix["targets"] if e.get("supported") is True]
    assert len(entries) == 85, f"Expected 85 supported Juliet100 targets, got {len(entries)}"

    support_dirs = jo._support_dirs(jo.JULIET_DIR)
    assert len(support_dirs) == 1, f"Expected 1 support dir, got {support_dirs}"
    support_dir = support_dirs[0]

    done_map: dict[str, dict] = {}
    if args.resume and summary_path.exists():
        prev = json.loads(summary_path.read_text())
        for r in prev.get("rows", []):
            done_map[r["target"]] = r

    todo = [e for e in entries if e["target"] not in done_map]
    print(f"Juliet100 baselines: total={len(entries)} cached={len(done_map)} todo={len(todo)} workers={args.workers}", flush=True)

    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(_eval_one, e, support_dir, args.afl_budget_s, args.angr_budget_s): e["target"] for e in todo}
        for fut in concurrent.futures.as_completed(futs):
            tname = futs[fut]
            try:
                rec = fut.result()
            except Exception as exc:
                rec = {"target": tname, "cwe": tname.split("_", 1)[0], "oracle_kind": "err",
                       "angr": {"reason": f"exc:{exc}"}, "angr_gate": None, "angr_solved": False,
                       "afl": {"ok": False, "err": str(exc)}, "afl_gate": None, "afl_solved": False}
            done_map[tname] = rec
            rows = list(done_map.values())
            agg = _aggregate(rows, args.afl_budget_s, args.angr_budget_s)
            tmp = summary_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(agg, indent=2) + "\n")
            tmp.replace(summary_path)
            print(
                f"[{len(rows)}/85] {tname}: angr={rec['angr_solved']} ({rec['angr'].get('reason')}) | "
                f"afl={rec['afl_solved']} (cr={rec['afl'].get('crash_count')}, gate={(rec['afl_gate'] or {}).get('verdict')}) | "
                f"tot angr={agg['angr_solved']} afl={agg['afl_solved']}",
                flush=True,
            )

    print(f"DONE in {time.time()-t0:.1f}s -> {summary_path}", flush=True)


if __name__ == "__main__":
    main()
