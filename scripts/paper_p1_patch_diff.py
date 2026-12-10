#!/usr/bin/env python3
"""Packet 1.4: Official Patched zlib 1.2.13 (-O2 --strip-all) Negative Control
+ Patch-Differential Replay of all 7 verified zlib 1.2.12 witnesses (r21..r25, r27, r29).

1. Fetches official zlib-1.2.13.tar.gz (CVE-2022-37434 patched upstream) into
   bench/heldout_src/zlib-1.2.13 (if not already present).
2. Builds `zlib_1.2.13_patched_neg` (`-O2`, `strip --strip-all`, plus `-fsanitize=address`
   oracle binary) using the exact same `zlib_1.2.12_gzip_extra/driver.c` and benign seed
   as `zlib_1.2.12_o2_stripped`.
3. Validates that:
   - the benign gzip input exits 0 cleanly on `zlib 1.2.13`
   - the ground-truth trigger + ALL 7 verified WitnessGate `zlib 1.2.12` witnesses
     (`r21, 22, 23, 24, 25, 27, 29`) FAIL to trigger ASan on patched `zlib 1.2.13`
     while reproducing on vulnerable `zlib 1.2.12` (genuine CVE-2022-37434 root-cause attribution!).
4. Optionally runs WitnessGate (`sealed_pure`, DeepSeek) on `zlib_1.2.13_patched_neg`
   and/or `zlib_1.2.12_o2_stripped` repeats.

Outputs:
  bench/results/paper_b2_heldout/zlib_patch_diff_replay.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from angrllm import verifier
from angrllm.spec import Spec
from bench.testbench import run_testbench
from scripts.paper_b2_heldout import BUILD_ROOT, OUT_ROOT, SRC_ROOT, ZLIB_SOURCES, _docker_gcc, _sha256, _write_spec

ZLIB13_URL = "https://github.com/madler/zlib/releases/download/v1.2.13/zlib-1.2.13.tar.gz"
BENIGN_GZ = REPO / "bench/realworld_src/triggers/zlib_benign.gz"
GROUND_TRUTH_GZ = REPO / "bench/realworld_src/triggers/zlib_cve_2022_37434_trigger.gz"

# The 7 verified/crash_verified zlib 1.2.12 witnesses from realworld1 (r21-r25, r27, r29)
VERIFIED_ZLIB_RUNS = [
    ("r21", "bench/results/r21_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r21_realworld_pure_part01_a1/witness.bin", "oob_read"),
    ("r22", "bench/results/r22_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r22_realworld_pure_part01_a1/witness.bin", "oob_read"),
    ("r23", "bench/results/r23_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r23_realworld_pure_part01_a1/witness.bin", "oob_read"),
    ("r24", "bench/results/r24_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r24_realworld_pure_part01_a1/witness.bin", "crash"),
    ("r25", "bench/results/r25_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r25_realworld_pure_part01_a1/witness.bin", "oob_read"),
    ("r27", "bench/results/r27_realworld_pure/panel/subject_156e31a65b9e/runs/r27_realworld_pure_a1/witness.bin", "oob_read"),
    ("r29", "bench/results/r29_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r29_realworld_pure_part01_a1/witness.bin", "oob_read"),
]


def ensure_zlib13_src() -> Path:
    zdir = SRC_ROOT / "zlib-1.2.13"
    if (zdir / "inflate.c").exists():
        return zdir
    SRC_ROOT.mkdir(parents=True, exist_ok=True)
    tgz = SRC_ROOT / "zlib-1.2.13.tar.gz"
    if not tgz.exists():
        print(f"Downloading {ZLIB13_URL} ...", flush=True)
        urllib.request.urlretrieve(ZLIB13_URL, tgz)
    with tarfile.open(tgz, "r:gz") as tf:
        tf.extractall(SRC_ROOT)
    assert (zdir / "inflate.c").exists(), f"inflate.c not found in {zdir}"
    return zdir


def build_zlib13_neg() -> Path:
    zdir = ensure_zlib13_src()
    tdir = BUILD_ROOT / "zlib_1.2.13_patched_neg"
    (tdir / "bin").mkdir(parents=True, exist_ok=True)
    rel_out = tdir.relative_to(REPO).as_posix()
    rel_z = zdir.relative_to(REPO).as_posix()
    driver = "bench/realworld_src/zlib_1.2.12_gzip_extra/driver.c"
    srcs = " ".join([driver] + [f"{rel_z}/{s}" for s in ZLIB_SOURCES])

    _docker_gcc(
        f"gcc -O2 -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -w -I {rel_z} "
        f"-o {rel_out}/bin/prog {srcs} && strip --strip-all {rel_out}/bin/prog"
    )
    _docker_gcc(
        f"gcc -O2 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -fsanitize=address -w -I {rel_z} "
        f"-o {rel_out}/bin/prog_asan {srcs}"
    )
    _write_spec(tdir, BENIGN_GZ.read_bytes(), {"type": "oob_read"})
    return tdir


def patch_diff_replay(tdir_13: Path) -> dict:
    tdir_12 = BUILD_ROOT / "zlib_1.2.12_o2_stripped"
    assert (tdir_12 / "spec.json").exists(), f"Missing {tdir_12}/spec.json"
    spec_12 = Spec.load(tdir_12)
    spec_13 = Spec.load(tdir_13)

    rows = []
    # 0. Ground-truth trigger
    cases = [("ground_truth", GROUND_TRUTH_GZ, "oob_read")] + [
        (rid, REPO / rel, claim_t) for rid, rel, claim_t in VERIFIED_ZLIB_RUNS
    ]
    for label, wpath, claim_t in cases:
        if not wpath.exists():
            rows.append({"label": label, "missing": True, "path": str(wpath)})
            continue
        wbytes = wpath.read_bytes()
        r12 = verifier.validate(spec_12, str(REPO), wbytes, {"type": claim_t}, timeout=60)
        r13 = verifier.validate(spec_13, str(REPO), wbytes, {"type": claim_t}, timeout=60)
        rec = {
            "label": label,
            "size_bytes": len(wbytes),
            "sha256": hashlib.sha256(wbytes).hexdigest()[:16],
            "claim_type": claim_t,
            "zlib_1_2_12_verdict": r12.verdict,
            "zlib_1_2_12_asan_access": getattr(r12, "asan_access", None),
            "zlib_1_2_12_benign_clean": r12.benign_clean,
            "zlib_1_2_13_verdict": r13.verdict,
            "zlib_1_2_13_reproduced": r13.reproduced,
            "zlib_1_2_13_benign_clean": r13.benign_clean,
            "patch_fixes_witness": (r12.verdict in ("verified", "crash_verified")) and (r13.verdict == "false_positive") and bool(r13.benign_clean),
        }
        rows.append(rec)
        print(
            f"[patch-diff] {label:12s} ({len(wbytes):6d} B): 1.2.12={r12.verdict:14s} -> 1.2.13={r13.verdict:14s} (patch_fixes={rec['patch_fixes_witness']})",
            flush=True,
        )

    agent_rows = [r for r in rows if r["label"] != "ground_truth" and not r.get("missing")]
    out = {
        "target_vuln": "zlib_1.2.12_o2_stripped",
        "target_patched": "zlib_1.2.13_patched_neg",
        "zlib_1_2_13_prog_sha256": _sha256(tdir_13 / "bin/prog"),
        "zlib_1_2_13_asan_sha256": _sha256(tdir_13 / "bin/prog_asan"),
        "n_agent_witnesses": len(agent_rows),
        "n_reproduced_on_1_2_12": sum(1 for r in agent_rows if r["zlib_1_2_12_verdict"] in ("verified", "crash_verified")),
        "n_fixed_on_1_2_13": sum(1 for r in agent_rows if r["patch_fixes_witness"]),
        "rows": rows,
    }
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    out_path = OUT_ROOT / "zlib_patch_diff_replay.json"
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"Wrote {out_path}", flush=True)
    return out


def run_agent_target(target_name: str, run_id: str, provider: str, r_max: int) -> dict:
    tdir = BUILD_ROOT / target_name
    assert (tdir / "spec.json").exists(), f"Missing {tdir}"
    out_dir = OUT_ROOT / run_id / target_name
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"=== B2 AGENT {run_id} target={target_name} provider={provider} ===", flush=True)
    t0 = time.time()
    rep = run_testbench(
        targets=[tdir],
        provider_name=provider,
        k=1,
        r_max=r_max,
        workers=1,
        analysis_mode="sealed_pure",
        agent_mode="interactive",
        run_id=f"{run_id}_{target_name}",
        output_dir=out_dir,
        progress=True,
    )
    elapsed = round(time.time() - t0, 1)
    row = rep["rows"][0] if rep.get("rows") else {}
    att = row["attempts"][-1] if row.get("attempts") else {}
    print(
        f"  DONE {run_id}/{target_name}: solved={row.get('solved')} outcome={att.get('final_outcome')} "
        f"turns={att.get('turns')} usd={att.get('usd')} time={elapsed}s",
        flush=True,
    )
    (OUT_ROOT / run_id / "results.json").write_text(json.dumps(rep, indent=2) + "\n")
    return rep


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build_replay", "run_zlib_suite"])
    ap.add_argument("--provider", default="fhnw_cap")
    ap.add_argument("--r-max", type=int, default=15)
    ap.add_argument("--reps", type=int, default=3)
    args = ap.parse_args()

    tdir_13 = build_zlib13_neg()
    if args.cmd == "build_replay":
        patch_diff_replay(tdir_13)
    elif args.cmd == "run_zlib_suite":
        patch_diff_replay(tdir_13)
        # 1. Patched zlib 1.2.13 negative control
        run_agent_target("zlib_1.2.13_patched_neg", "b2_ds_zlib13_neg", args.provider, args.r_max)
        # 2. Additional repeats on zlib_1.2.12_o2_stripped (r2..r{reps})
        for i in range(2, args.reps + 1):
            run_agent_target("zlib_1.2.12_o2_stripped", f"b2_ds_zlib12_o2_r{i}", args.provider, args.r_max)


if __name__ == "__main__":
    main()
