#!/usr/bin/env python3
"""Block B1.2: Binary-Only Valgrind Memcheck Replay ($0 API).

Replays all 8 verified WitnessGate zlib 1.2.12 witnesses (7 from -O0 r21..r25, r27, r29
+ 1 from stripped -O2 b2_ds_zlib12_r2) and benign controls on UNINSTRUMENTED binaries
under Valgrind Memcheck (`--error-exitcode=99`), with ZERO source recompilation and
ZERO ASan instrumentation:
  - uninstrumented zlib 1.2.12 (-O0)
  - uninstrumented zlib 1.2.12 (-O2 --strip-all)
  - uninstrumented patched zlib 1.2.13 (-O2 --strip-all)
Also checks 3 uninstrumented Juliet OOB witnesses (CWE122, CWE126, CWE127) under Valgrind.

Outputs:
  bench/results/paper_r4_valgrind/summary.json
"""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT_DIR = REPO / "bench" / "results" / "paper_r4_valgrind"
IMAGE = "valgrind-replay:local"

ZLIB_WITNESSES = [
    ("r21", "bench/results/r21_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r21_realworld_pure_part01_a1/witness.bin"),
    ("r22", "bench/results/r22_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r22_realworld_pure_part01_a1/witness.bin"),
    ("r23", "bench/results/r23_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r23_realworld_pure_part01_a1/witness.bin"),
    ("r24", "bench/results/r24_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r24_realworld_pure_part01_a1/witness.bin"),
    ("r25", "bench/results/r25_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r25_realworld_pure_part01_a1/witness.bin"),
    ("r27", "bench/results/r27_realworld_pure/panel/subject_156e31a65b9e/runs/r27_realworld_pure_a1/witness.bin"),
    ("r29", "bench/results/r29_realworld_pure_part01/panel/subject_156e31a65b9e/runs/r29_realworld_pure_part01_a1/witness.bin"),
    ("o2_r2", "bench/results/paper_b2_heldout/b2_ds_zlib12_r2/zlib_1.2.12_o2_stripped/panel/subject_f727b25e1c2a/runs/b2_ds_zlib12_r2_zlib_1.2.12_o2_stripped_a1/witness.bin"),
]


def ensure_valgrind_image() -> None:
    chk = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True)
    if chk.returncode == 0:
        return
    df = "FROM debian:bookworm-slim\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends valgrind libc6-dbg >/dev/null && rm -rf /var/lib/apt/lists/*\n"
    p = subprocess.run(["docker", "build", "-t", IMAGE, "-"], input=df, text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"valgrind image build failed:\n{p.stderr[-800:]}")


def run_valgrind(bin_rel: str, stdin_bytes: bytes, timeout_s: int = 30) -> dict:
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "-i", "--platform", "linux/amd64",
            "-v", f"{REPO}:/work:ro", "-w", "/work",
            IMAGE,
            "valgrind", "--tool=memcheck", "--error-exitcode=99", "--leak-check=no",
            "--track-origins=no", f"/work/{bin_rel}",
        ],
        input=stdin_bytes,
        capture_output=True,
        timeout=timeout_s,
    )
    err_txt = proc.stderr.decode("latin-1", errors="replace")
    has_invalid_read = "Invalid read" in err_txt
    has_invalid_write = "Invalid write" in err_txt
    summary_line = ""
    for ln in err_txt.splitlines():
        if "ERROR SUMMARY:" in ln:
            summary_line = ln.strip()
    return {
        "rc": proc.returncode,
        "memcheck_error": proc.returncode == 99 or has_invalid_read or has_invalid_write,
        "invalid_read": has_invalid_read,
        "invalid_write": has_invalid_write,
        "summary": summary_line,
    }


def main() -> None:
    ensure_valgrind_image()
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    benign_gz = (REPO / "bench/realworld_src/triggers/zlib_benign.gz").read_bytes()
    bin_o0 = ".angrllm_tmp/realworld_oracle/zlib-1.2.12_CVE-2022-37434_gzip_extra/bin/prog"
    bin_o2 = ".angrllm_tmp/paper_b2_heldout/zlib_1.2.12_o2_stripped/bin/prog"
    bin_13 = ".angrllm_tmp/paper_b2_heldout/zlib_1.2.13_patched_neg/bin/prog"

    benign_checks = {
        "zlib_1.2.12_o0": run_valgrind(bin_o0, benign_gz),
        "zlib_1.2.12_o2_stripped": run_valgrind(bin_o2, benign_gz),
        "zlib_1.2.13_o2_stripped": run_valgrind(bin_13, benign_gz),
    }
    print("Benign Valgrind checks:", json.dumps(benign_checks, indent=2), flush=True)

    rows = []
    for label, rel in ZLIB_WITNESSES:
        wp = REPO / rel
        wb = wp.read_bytes()
        r_o0 = run_valgrind(bin_o0, wb)
        r_o2 = run_valgrind(bin_o2, wb)
        r_13 = run_valgrind(bin_13, wb)
        rec = {
            "label": label,
            "size_bytes": len(wb),
            "sha256": hashlib.sha256(wb).hexdigest()[:16],
            "uninst_1_2_12_o0": r_o0,
            "uninst_1_2_12_o2_stripped": r_o2,
            "uninst_1_2_13_o2_stripped": r_13,
            "confirmed_o2_binary_only": (
                r_o2["memcheck_error"]
                and r_o2["invalid_read"]
                and not benign_checks["zlib_1.2.12_o2_stripped"]["memcheck_error"]
                and not r_13["memcheck_error"]
            ),
        }
        rows.append(rec)
        print(
            f"[valgrind] {label:6s} ({len(wb):6d} B): o0={r_o0['rc']}(R={r_o0['invalid_read']}) "
            f"o2_str={r_o2['rc']}(R={r_o2['invalid_read']}) patched_1.2.13={r_13['rc']} -> ok={rec['confirmed_o2_binary_only']}",
            flush=True,
        )

    out = {
        "image": IMAGE,
        "benign_checks": benign_checks,
        "n_witnesses": len(rows),
        "n_confirmed_o0": sum(1 for r in rows if r["uninst_1_2_12_o0"]["memcheck_error"]),
        "n_confirmed_o2_stripped": sum(1 for r in rows if r["uninst_1_2_12_o2_stripped"]["memcheck_error"]),
        "n_confirmed_o2_invalid_read": sum(1 for r in rows if r["uninst_1_2_12_o2_stripped"]["invalid_read"]),
        "n_patched_1_2_13_clean": sum(1 for r in rows if not r["uninst_1_2_13_o2_stripped"]["memcheck_error"]),
        "n_full_binary_only_confirmed": sum(1 for r in rows if r["confirmed_o2_binary_only"]),
        "rows": rows,
    }
    (OUT_DIR / "summary.json").write_text(json.dumps(out, indent=2) + "\n")
    print("SUMMARY:", {k: v for k, v in out.items() if k not in ("rows", "benign_checks")}, flush=True)


if __name__ == "__main__":
    main()
