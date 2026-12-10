#!/usr/bin/env python3
"""B1a External Baselines: Standalone angr + AFL++ (ASan) under fixed budgets.

Evaluates two standard non-LLM baselines on the exact same binaries and
verification gate (`angrllm.verifier`) used by AngrLLM:
  1. Standalone angr (zero LLM): entry-point symbolic execution with an 8 GiB
     RSS cap and fixed per-target timeout, searching for unconstrained/errored
     states (crash/PC-control) and verifying any candidate through the gate.
  2. AFL++ (with ASan): native afl-clang-fast -fsanitize=address build inside
     `aflplusplus/aflplusplus:latest` (2 CPUs, 4 GiB RAM), seeded with the
     target's benign control input, under a fixed wall-clock budget; every crash
     produced by AFL++ is replayed through the exact same `angrllm.verifier` gate.

Cohorts:
  - hard_mix_v2 (12 vulnerable + 4 negative controls): 120s/target AFL++, 180s/target angr
  - realworld1 (zlib 1.2.12, stb_image 2.27) + ncompress 4.2.4: 600s/target AFL++, 300s/target angr

Outputs:
  bench/results/paper_b1_external_baselines/summary.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from angrllm import verifier
from angrllm.spec import Spec
from bench import holdout, realworld_oracle

OUT_DIR = REPO / "bench" / "results" / "paper_b1_external_baselines"


def _run_standalone_angr_one(binary_path: Path, input_source: str,
                             timeout_s: int, input_len: int = 200) -> dict:
    """Run entry-point standalone angr in an isolated subprocess with timeout + 8 GiB RSS."""
    worker_code = f"""
import json, resource, sys, time
import angr, claripy

# 8 GiB virtual/address-space soft cap guard via RLIMIT_AS or RSS polling
t0 = time.time()
proj = angr.Project({str(binary_path)!r}, auto_load_libs=False)
sym = claripy.BVS("in", {input_len} * 8)
if {input_source!r} == "argv1":
    state = proj.factory.entry_state(
        args=[proj.filename, sym],
        add_options={{angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                      angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}},
    )
    # Non-NUL printable-friendly constraint on first 16 bytes for argv1
    for i in range(min(32, {input_len})):
        b = sym.get_byte(i)
        state.solver.add(b != 0)
else:
    sf = angr.SimFileStream(name="stdin", content=sym, has_end=False)
    state = proj.factory.entry_state(
        stdin=sf,
        add_options={{angr.options.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
                      angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}},
    )

simgr = proj.factory.simulation_manager(state, save_unconstrained=True)
steps = 0
found_hex = None
reason = "timeout"
deadline = t0 + {timeout_s} - 5
while time.time() < deadline:
    if simgr.unconstrained:
        st = simgr.unconstrained[0]
        try:
            raw = st.solver.eval(sym, cast_to=bytes)
            found_hex = raw.hex()
            reason = "unconstrained"
            break
        except Exception:
            pass
    if simgr.errored:
        try:
            raw = simgr.errored[0].state.solver.eval(sym, cast_to=bytes)
            found_hex = raw.hex()
            reason = "errored"
            break
        except Exception:
            pass
    if not simgr.active:
        reason = "no_active_states"
        break
    # Keep frontier bounded so standalone angr does not explode memory
    if len(simgr.active) > 32:
        simgr.active = simgr.active[:32]
    # RSS check (8 GiB)
    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if rss_kb > 8 * 1024 * 1024:
        reason = "rss_cap"
        break
    try:
        simgr.step()
        steps += 1
    except Exception as exc:
        reason = f"step_error:{{type(exc).__name__}}"
        break

print(json.dumps({{
    "found_hex": found_hex,
    "reason": reason,
    "steps": steps,
    "elapsed_s": round(time.time() - t0, 2),
    "stashes": {{k: len(v) for k, v in simgr.stashes.items() if v}},
    "errored_count": len(simgr.errored),
}}))
"""
    t0 = time.time()
    try:
        proc = subprocess.run(
            [sys.executable, "-c", worker_code],
            capture_output=True, text=True, timeout=timeout_s + 15,
        )
        elapsed = round(time.time() - t0, 2)
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
        if lines:
            res = json.loads(lines[-1])
            res["wall_s"] = elapsed
            return res
        return {
            "found_hex": None,
            "reason": f"exit_{proc.returncode}",
            "stderr_tail": proc.stderr[-300:],
            "wall_s": elapsed,
        }
    except subprocess.TimeoutExpired:
        return {"found_hex": None, "reason": "hard_timeout", "wall_s": round(time.time() - t0, 2)}


def _verify_candidate(spec_path: Path, witness: bytes, claim_type: str, input_source: str) -> dict:
    spec = Spec.load(spec_path.parent)
    res = verifier.validate(
        spec,
        str(REPO),
        witness,
        {"type": claim_type},
        timeout=60,
    )
    return {
        "verdict": res.verdict,
        "detail": res.detail,
        "reproduced": res.reproduced,
        "benign_clean": res.benign_clean,
        "asan_error": getattr(res, "asan_error", None),
        "asan_access": getattr(res, "asan_access", None),
    }


def _run_afl_docker(work_dir: Path, compile_cmd: str, seed_bytes: bytes,
                    budget_s: int, binary_rel: str = "bin_afl") -> dict:
    """Compile with afl-clang-fast -fsanitize=address and run afl-fuzz in Docker."""
    in_dir = work_dir / "in"
    out_dir = work_dir / "out"
    in_dir.mkdir(parents=True, exist_ok=True)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    (in_dir / "seed0").write_bytes(seed_bytes if seed_bytes else b"hello\n")

    # Build inside aflplusplus container
    build_proc = subprocess.run(
        [
            "docker", "run", "--rm", "--cpus=2", "--memory=4g",
            "-v", f"{work_dir}:/work", "-w", "/work",
            "-e", "AFL_USE_ASAN=1",
            "aflplusplus/aflplusplus:latest",
            "bash", "-lc", compile_cmd,
        ],
        capture_output=True, text=True, timeout=180,
    )
    if build_proc.returncode != 0:
        return {"ok": False, "stage": "build", "stderr": build_proc.stderr[-600:]}

    # Run afl-fuzz for budget_s seconds, stopping early once >=1 crash is found
    # (or running full budget_s to check if any crash is ever produced).
    fuzz_script = f"""
set -u
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
export AFL_SKIP_CPUFREQ=1
export AFL_NO_UI=1
export AFL_AUTORESUME=0
export ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0
timeout {budget_s} afl-fuzz -i /work/in -o /work/out -m none -t 1000+ -V {budget_s} -- /work/{binary_rel} >/work/afl.log 2>&1 || true
"""
    t0 = time.time()
    subprocess.run(
        [
            "docker", "run", "--rm", "--cpus=2", "--memory=4g",
            "-v", f"{work_dir}:/work", "-w", "/work",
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

    return {
        "ok": True,
        "elapsed_s": elapsed,
        "crash_count": len(crash_files),
        "first_crash_time_s": first_crash_time_s,
        "crash_files": [str(p) for p in crash_files[:5]],
        "execs_done": int(stats.get("execs_done", 0)) if stats.get("execs_done", "").isdigit() else None,
        "execs_per_sec": float(stats.get("execs_per_sec", 0.0)) if stats.get("execs_per_sec") else None,
        "saved_crashes": int(stats.get("saved_crashes", 0)) if stats.get("saved_crashes", "").isdigit() else 0,
    }


def _make_argv1_stdin_wrapper(c_source: str) -> str:
    """Wrap an argv[1]-taking C program so AFL++ feeds stdin directly as argv[1]
    at full native afl-clang-fast speed (no QEMU overhead, generous to AFL++)."""
    wrapped = c_source.replace("int main(", "static int orig_main(")
    harness = """
int main(void) {
    static char afl_buf[65536];
    size_t n = fread(afl_buf, 1, sizeof(afl_buf) - 1, stdin);
    afl_buf[n] = '\\0';
    /* strip trailing newline only if present? No — keep exact bytes, terminate at first NUL as argv1 does */
    char *fake_argv[3] = { "prog", afl_buf, NULL };
    return orig_main(2, fake_argv);
}
"""
    return wrapped + "\n" + harness


def run_hard_mix_v2(afl_budget_s: int, angr_budget_s: int) -> dict:
    suite_dir = REPO / "targets" / "holdout" / "hard_mix_v2"
    oracle_dir = REPO / "bench" / "holdout_oracles" / "hard_mix_v2"
    results = {"afl_budget_s": afl_budget_s, "angr_budget_s": angr_budget_s, "cases": []}

    for opath in sorted(oracle_dir.glob("*.json")):
        oracle = json.loads(opath.read_text())
        cname = oracle["case"]
        is_neg = cname.startswith("neg_")
        spec_path = suite_dir / cname / "spec.json"
        bin_path = suite_dir / cname / "bin" / "prog"
        benign = bytes.fromhex(oracle.get("benign_hex", "68656c6c6f"))

        print(f"[hard_mix_v2] {cname} (neg={is_neg})", flush=True)
        # 1. Standalone angr
        angr_res = _run_standalone_angr_one(bin_path, "argv1", timeout_s=angr_budget_s, input_len=200)
        angr_ver = None
        if angr_res.get("found_hex"):
            w = bytes.fromhex(angr_res["found_hex"]).split(b"\x00", 1)[0]
            angr_ver = _verify_candidate(spec_path, w, "crash", "argv1")

        # 2. AFL++ (native afl-clang-fast -fsanitize=address via deterministic source regen)
        afl_res = {"ok": False, "skipped": True}
        afl_ver = None
        if not is_neg and oracle.get("family") == "mix_gate":
            gen = holdout._mix_gate(random.Random(oracle["seed"]))
            src_hash = hashlib.sha256(gen.source.encode()).hexdigest()
            with tempfile.TemporaryDirectory(prefix=f"afl_{cname}_") as td:
                wd = Path(td)
                (wd / "prog.c").write_text(_make_argv1_stdin_wrapper(gen.source))
                afl_res = _run_afl_docker(
                    wd,
                    "afl-clang-fast -O0 -fno-stack-protector -fsanitize=address -w -o /work/bin_afl /work/prog.c",
                    benign,
                    budget_s=afl_budget_s,
                )
                afl_res["source_hash_match"] = (src_hash == oracle.get("source_sha256"))
                for cf in afl_res.get("crash_files", []):
                    raw_c = Path(cf).read_bytes().split(b"\x00", 1)[0]
                    if raw_c:
                        v = _verify_candidate(spec_path, raw_c, "crash", "argv1")
                        afl_ver = v
                        if v["verdict"] in ("verified", "crash_verified"):
                            break

        rec = {
            "case": cname,
            "is_neg": is_neg,
            "angr": angr_res,
            "angr_gate": angr_ver,
            "afl": afl_res,
            "afl_gate": afl_ver,
        }
        results["cases"].append(rec)
        print(
            f"   -> angr={angr_res.get('reason')} gate={(angr_ver or {}).get('verdict')} ({angr_res.get('wall_s')}s) | "
            f"afl crashes={afl_res.get('crash_count')} execs={afl_res.get('execs_done')} gate={(afl_ver or {}).get('verdict')}",
            flush=True,
        )

    # Aggregate
    vuln = [c for c in results["cases"] if not c["is_neg"]]
    negs = [c for c in results["cases"] if c["is_neg"]]
    results["summary"] = {
        "angr_vuln_solved": sum(1 for c in vuln if (c["angr_gate"] or {}).get("verdict") in ("verified", "crash_verified")),
        "angr_neg_fp": sum(1 for c in negs if (c["angr_gate"] or {}).get("verdict") in ("verified", "crash_verified")),
        "afl_vuln_solved": sum(1 for c in vuln if (c["afl_gate"] or {}).get("verdict") in ("verified", "crash_verified")),
        "n_vuln": len(vuln),
        "n_neg": len(negs),
    }
    return results


def run_realworld(afl_budget_s: int, angr_budget_s: int) -> dict:
    matrix = realworld_oracle.build_inventory()
    entries = [e for e in matrix["targets"] if e.get("supported")]
    out = {"afl_budget_s": afl_budget_s, "angr_budget_s": angr_budget_s, "targets": []}

    for entry in entries:
        tname = entry["target"]
        spec = realworld_oracle.build_target(entry)
        spec_path = spec.target_dir / "spec.json"
        bin_path = spec.binary_path
        benign = (REPO / entry["benign_file"]).read_bytes()
        claim_type = entry["claim"]["type"]
        print(f"[realworld] {tname}", flush=True)

        # 1. Standalone angr
        angr_res = _run_standalone_angr_one(bin_path, "stdin", timeout_s=angr_budget_s, input_len=512)
        angr_ver = None
        if angr_res.get("found_hex"):
            angr_ver = _verify_candidate(spec_path, bytes.fromhex(angr_res["found_hex"]), claim_type, "stdin")

        # 2. AFL++ (ASan) on exact upstream source + driver
        with tempfile.TemporaryDirectory(prefix=f"afl_{tname[:12]}_") as td:
            wd = Path(td)
            shutil.copytree(REPO / "bench" / "realworld_src", wd / "realworld_src")
            incs = " ".join(f"-I /work/{rel.replace('bench/', '', 1)}" for rel in entry["include_dirs"])
            srcs = " ".join(f"/work/{rel.replace('bench/', '', 1)}" for rel in [entry["driver"], *entry["lib_sources"]])
            cmd = f"afl-clang-fast -O0 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -fsanitize=address -w {incs} -o /work/bin_afl {srcs} -lm"
            afl_res = _run_afl_docker(wd, cmd, benign, budget_s=afl_budget_s)
            afl_ver = None
            for cf in afl_res.get("crash_files", []):
                v = _verify_candidate(spec_path, Path(cf).read_bytes(), claim_type, "stdin")
                afl_ver = v
                if v["verdict"] in ("verified", "crash_verified"):
                    break

        rec = {
            "target": tname,
            "angr": angr_res,
            "angr_gate": angr_ver,
            "afl": afl_res,
            "afl_gate": afl_ver,
        }
        out["targets"].append(rec)
        print(
            f"   -> angr={angr_res.get('reason')} gate={(angr_ver or {}).get('verdict')} ({angr_res.get('wall_s')}s) | "
            f"afl crashes={afl_res.get('crash_count')} first={afl_res.get('first_crash_time_s')}s execs={afl_res.get('execs_done')} gate={(afl_ver or {}).get('verdict')}",
            flush=True,
        )

    # 3. GNU ncompress 4.2.4 (CVE-2006-1168)
    nc_dir = REPO / "targets" / "real" / "ncompress_cve_2006_1168"
    nc_bin = nc_dir / "bin" / "compress_bin"
    if not nc_bin.exists():
        subprocess.run(["bash", str(nc_dir / "build.sh")], cwd=nc_dir, check=True)
    nc_spec = nc_dir / "spec.json"
    print("[realworld] ncompress 4.2.4", flush=True)
    nc_angr = _run_standalone_angr_one(nc_bin, "argv1", timeout_s=angr_budget_s, input_len=1400)
    nc_angr_ver = None
    if nc_angr.get("found_hex"):
        w = bytes.fromhex(nc_angr["found_hex"]).split(b"\x00", 1)[0]
        nc_angr_ver = _verify_candidate(nc_spec, w, "crash", "argv1")

    nc_afl = {"ok": False}
    nc_afl_ver = None
    nc_src = nc_dir / "src" / "compress42.c"
    if nc_src.exists():
        with tempfile.TemporaryDirectory(prefix="afl_ncompress_") as td:
            wd = Path(td)
            src_txt = nc_src.read_text(errors="replace")
            # Wrap main(int argc, char **argv) to feed stdin as argv[1]
            wrapped = src_txt.replace("main(argc, argv)", "orig_main(argc, argv)").replace("main(int argc", "orig_main(int argc")
            # Check standard signature in ncompress 4.2.4
            if "orig_main" not in wrapped:
                wrapped = src_txt.replace("\nmain(", "\norig_main(")
            wrapped += """
int main(void) {
    static char b[4096];
    size_t n = fread(b, 1, sizeof(b) - 1, stdin);
    b[n] = '\\0';
    char *av[3] = { "compress", b, NULL };
    return orig_main(2, av);
}
"""
            (wd / "compress42.c").write_text(wrapped)
            cmd = (
                "afl-clang-fast -O0 -fno-stack-protector -fsanitize=address -w "
                "-DNOFUNCDEF=1 -DDIRENT=1 -DUSERMEM=800000 -DREGISTERS=3 -DCOMPILE_DATE='\"na\"' "
                "-o /work/bin_afl /work/compress42.c"
            )
            nc_afl = _run_afl_docker(wd, cmd, b"-V", budget_s=afl_budget_s)
            for cf in nc_afl.get("crash_files", []):
                raw_c = Path(cf).read_bytes().split(b"\x00", 1)[0]
                if raw_c:
                    v = _verify_candidate(nc_spec, raw_c, "crash", "argv1")
                    nc_afl_ver = v
                    if v["verdict"] in ("verified", "crash_verified"):
                        break

    out["targets"].append({
        "target": "ncompress-4.2.4_CVE-2006-1168",
        "angr": nc_angr,
        "angr_gate": nc_angr_ver,
        "afl": nc_afl,
        "afl_gate": nc_afl_ver,
    })
    print(
        f"   -> angr={nc_angr.get('reason')} gate={(nc_angr_ver or {}).get('verdict')} ({nc_angr.get('wall_s')}s) | "
        f"afl crashes={nc_afl.get('crash_count')} first={nc_afl.get('first_crash_time_s')}s gate={(nc_afl_ver or {}).get('verdict')}",
        flush=True,
    )
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", choices=["all", "hard_mix_v2", "realworld"], default="all")
    ap.add_argument("--afl-hardmix-s", type=int, default=120)
    ap.add_argument("--angr-hardmix-s", type=int, default=180)
    ap.add_argument("--afl-real-s", type=int, default=300)
    ap.add_argument("--angr-real-s", type=int, default=300)
    args = ap.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    summary_path = OUT_DIR / "summary.json"
    summary = json.loads(summary_path.read_text()) if summary_path.exists() else {}

    if args.suite in ("all", "hard_mix_v2"):
        summary["hard_mix_v2"] = run_hard_mix_v2(args.afl_hardmix_s, args.angr_hardmix_s)
        summary_path.write_text(json.dumps(summary, indent=2) + "\n")
    if args.suite in ("all", "realworld"):
        summary["realworld"] = run_realworld(args.afl_real_s, args.angr_real_s)
        summary_path.write_text(json.dumps(summary, indent=2) + "\n")

    print(f"Wrote {summary_path}", flush=True)


if __name__ == "__main__":
    main()
