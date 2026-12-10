#!/usr/bin/env python3
"""Packet 1.5: Baseline Fairness Checks ($0 API).

1. ncompress 4.2.4 (CVE-2006-1168) AFL++ ASan (300s) seeded with a realistic
   64-byte filename (`A`*64) alongside `-V` (addressing the 2-byte `-V` seed caveat).
2. hard_mix_v2 time-matched (1200s = 20 min, matching median 21.4 min L11 zlib)
   AFL++ ASan + CMPLOG (`-c 0`) check on representative vulnerable target(s)
   to test whether longer budget + CMP instrumentation breaks 32-bit diffusion.

Outputs:
  bench/results/paper_p1_afl_fairness/summary.json
"""
from __future__ import annotations

import argparse
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from bench import holdout
from scripts.paper_b1_external_baselines import (
    _make_argv1_stdin_wrapper,
    _run_afl_docker,
    _verify_candidate,
)

OUT_DIR = REPO / "bench" / "results" / "paper_p1_afl_fairness"


def run_ncompress_64b_seed(budget_s: int = 300) -> dict:
    nc_dir = REPO / "targets" / "real" / "ncompress_cve_2006_1168"
    nc_spec = nc_dir / "spec.json"
    src_dir = nc_dir / "src"
    with tempfile.TemporaryDirectory(prefix="afl_ncompress_64b_") as td:
        wd = Path(td)
        for h in src_dir.glob("*.h"):
            shutil.copy2(h, wd / h.name)
        src_txt = (src_dir / "compress42.c").read_text(errors="replace")
        wrapped = re.sub(r"void\s+main\s+ARGS", "void orig_main ARGS", src_txt)
        wrapped = wrapped.replace("\nmain(", "\norig_main(")
        wrapped += """
int main(void) {
    static char b[4096];
    size_t n = fread(b, 1, sizeof(b) - 1, stdin);
    b[n] = 0;
    char *av[3] = { "compress", b, NULL };
    orig_main(2, av);
    return 0;
}
"""
        (wd / "compress42.c").write_text(wrapped)
        # Put BOTH `-V` and a 64-byte filename seed into /work/in
        in_dir = wd / "in"
        in_dir.mkdir(parents=True, exist_ok=True)
        (in_dir / "seed_flag").write_bytes(b"-V")
        (in_dir / "seed_name64").write_bytes(b"a" * 64 + b".txt")
        cmd = (
            "afl-clang-fast -std=gnu89 -O0 -fno-stack-protector -fsanitize=address -w "
            "-DNOFUNCDEF=1 -DDIRENT=1 -DUSERMEM=800000 -DREGISTERS=3 -DCOMPILE_DATE=\\\"na\\\" "
            "-o /work/bin_afl /work/compress42.c"
        )
        # Note: _run_afl_docker writes seed0 into /work/in; keep seed_name64 alongside!
        afl_res = _run_afl_docker(wd, cmd, b"a" * 64 + b".txt", budget_s=budget_s)
        afl_ver = None
        for cf in afl_res.get("crash_files", []):
            raw_c = Path(cf).read_bytes().split(b"\x00", 1)[0]
            if raw_c:
                v = _verify_candidate(nc_spec, raw_c, "crash", "argv1")
                afl_ver = v
                if v["verdict"] in ("verified", "crash_verified"):
                    break
    return {"target": "ncompress-4.2.4_64b_seed", "budget_s": budget_s, "afl": afl_res, "afl_gate": afl_ver}


def run_hardmix_cmplog_20m(budget_s: int = 1200, n_cases: int = 2) -> list[dict]:
    suite_dir = REPO / "targets" / "holdout" / "hard_mix_v2"
    oracle_dir = REPO / "bench" / "holdout_oracles" / "hard_mix_v2"
    vuln_oracles = [
        json.loads(p.read_text())
        for p in sorted(oracle_dir.glob("*.json"))
        if not json.loads(p.read_text())["case"].startswith("neg_")
    ][:n_cases]

    results = []
    for oracle in vuln_oracles:
        cname = oracle["case"]
        spec_path = suite_dir / cname / "spec.json"
        benign = bytes.fromhex(oracle.get("benign_hex", "68656c6c6f"))
        gen = holdout._mix_gate(random.Random(oracle["seed"]))
        with tempfile.TemporaryDirectory(prefix=f"afl_cmplog_{cname}_") as td:
            wd = Path(td)
            in_dir = wd / "in"
            out_dir = wd / "out"
            in_dir.mkdir(parents=True, exist_ok=True)
            (in_dir / "seed0").write_bytes(benign if benign else b"hello")
            (wd / "prog.c").write_text(_make_argv1_stdin_wrapper(gen.source))

            # Build both ASan binary and CMPLOG binary
            build_cmd = (
                "AFL_USE_ASAN=1 afl-clang-fast -O0 -fno-stack-protector -fsanitize=address -w -o /work/bin_afl /work/prog.c && "
                "AFL_LLVM_CMPLOG=1 afl-clang-fast -O0 -fno-stack-protector -w -o /work/bin_cmplog /work/prog.c"
            )
            bp = subprocess.run(
                ["docker", "run", "--rm", "--cpus=2", "--memory=4g",
                 "-v", f"{wd}:/work", "-w", "/work", "aflplusplus/aflplusplus:latest",
                 "bash", "-lc", build_cmd],
                capture_output=True, text=True, timeout=180,
            )
            if bp.returncode != 0:
                results.append({"case": cname, "ok": False, "stderr": bp.stderr[-500:]})
                continue

            fuzz_script = f"""
set -u
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
export AFL_SKIP_CPUFREQ=1
export AFL_NO_UI=1
export AFL_AUTORESUME=0
export ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0
timeout {budget_s} afl-fuzz -i /work/in -o /work/out -m none -t 1000+ -c /work/bin_cmplog -V {budget_s} -- /work/bin_afl >/work/afl.log 2>&1 || true
"""
            t0 = time.time()
            subprocess.run(
                ["docker", "run", "--rm", "--cpus=2", "--memory=4g",
                 "-v", f"{wd}:/work", "-w", "/work", "aflplusplus/aflplusplus:latest",
                 "bash", "-lc", fuzz_script],
                capture_output=True, text=True, timeout=budget_s + 90,
            )
            elapsed = round(time.time() - t0, 2)
            crashes_dir = out_dir / "default" / "crashes"
            crash_files = sorted([p for p in crashes_dir.glob("id:*") if p.is_file()]) if crashes_dir.exists() else []
            stats = {}
            sf = out_dir / "default" / "fuzzer_stats"
            if sf.exists():
                for ln in sf.read_text().splitlines():
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        stats[k.strip()] = v.strip()
            afl_ver = None
            for cf in crash_files[:5]:
                raw_c = cf.read_bytes().split(b"\x00", 1)[0]
                if raw_c:
                    v = _verify_candidate(spec_path, raw_c, "crash", "argv1")
                    afl_ver = v
                    if v["verdict"] in ("verified", "crash_verified"):
                        break
            rec = {
                "case": cname,
                "budget_s": budget_s,
                "cmplog": True,
                "elapsed_s": elapsed,
                "crash_count": len(crash_files),
                "execs_done": int(stats["execs_done"]) if stats.get("execs_done", "").isdigit() else None,
                "execs_per_sec": float(stats["execs_per_sec"]) if stats.get("execs_per_sec") else None,
                "afl_gate": afl_ver,
            }
            print(f"[cmplog-20m] {cname}: crashes={rec['crash_count']} execs={rec['execs_done']} gate={(afl_ver or {}).get('verdict')}", flush=True)
            results.append(rec)
    return results


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ncompress-s", type=int, default=300)
    ap.add_argument("--cmplog-s", type=int, default=1200)
    ap.add_argument("--cmplog-cases", type=int, default=2)
    args = ap.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    sp = OUT_DIR / "summary.json"
    summary = {}
    print("=== Running ncompress 64-byte filename seed (300s) ===", flush=True)
    summary["ncompress_64b"] = run_ncompress_64b_seed(args.ncompress_s)
    sp.write_text(json.dumps(summary, indent=2) + "\n")
    print("ncompress_64b:", json.dumps(summary["ncompress_64b"], indent=2), flush=True)

    print("=== Running hard_mix_v2 20-min CMPLOG ===", flush=True)
    summary["hard_mix_v2_cmplog_20m"] = run_hardmix_cmplog_20m(args.cmplog_s, args.cmplog_cases)
    sp.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Wrote {sp}", flush=True)


if __name__ == "__main__":
    main()
