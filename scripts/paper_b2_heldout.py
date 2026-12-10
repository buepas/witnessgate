#!/usr/bin/env python3
"""B2 Frozen Held-Out Real-World & Stripped -O2 Evaluation Suite.

Builds, validates, and freezes 5 compiled Linux x86-64 ELF targets compiled at
`-O2` with `strip --strip-all` (zero symbols, zero DWARF) — NEVER seen during
realworld1 lever tuning — plus patched-version negative controls:

  1. zlib_1.2.12_o2_stripped      (CVE-2022-37434, stripped -O2 anti-memorization check)
  2. cjson_1.7.17_o2_stripped     (CVE-2023-53154, untouched held-out JSON parser)
  3. cjson_1.7.18_patched_neg     (patched negative control for cJSON)
  4. cmark_gfm13_o2_stripped      (Nov 2026 post-cutoff footnote UAF/OOB in cmark-gfm)
  5. cmark_gfm14_patched_neg      (patched negative control for cmark-gfm)

Supports three commands:
  - build_validate : builds all 5 targets, validates triggers/benign/patched against
                     `angrllm.verifier`, writes frozen validation report.
  - run_agent      : runs AngrLLM (`sealed_pure`, neutral `subject_<sha>` staging,
                     isolated subprocess per run, zero lever tuning).
  - run_baselines  : runs AFL++ (ASan, 300s) + standalone angr (300s) on the 3
                     vulnerable held-out targets through the exact same verifier.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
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
from bench.testbench import run_testbench

BUILD_ROOT = REPO / ".angrllm_tmp" / "paper_b2_heldout"
OUT_ROOT = REPO / "bench" / "results" / "paper_b2_heldout"
SRC_ROOT = REPO / "bench" / "heldout_src"

ZLIB_SOURCES = ["adler32.c", "crc32.c", "inffast.c", "inflate.c", "inftrees.c", "zutil.c"]

CJSON_DRIVER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cJSON.h"
int main(void) {
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    if (!buf) return 2;
    for (;;) {
        if (len == cap) {
            if (cap >= (1u << 20)) break;
            cap *= 2;
            char *g = realloc(buf, cap);
            if (!g) { free(buf); return 2; }
            buf = g;
        }
        size_t got = fread(buf + len, 1, cap - len, stdin);
        len += got;
        if (got == 0) break;
    }
    if (len == 0) { free(buf); return 0; }
    char *exact = malloc(len);
    if (!exact) { free(buf); return 2; }
    memcpy(exact, buf, len);
    free(buf);
    cJSON *root = cJSON_ParseWithLength(exact, len);
    if (root) cJSON_Delete(root);
    free(exact);
    return 0;
}
"""

CMARK_DRIVER = r"""
#include <stdio.h>
#include <stdlib.h>
#include "cmark-gfm.h"
int main(void) {
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    if (!buf) return 2;
    for (;;) {
        if (len == cap) {
            if (cap >= (1u << 20)) break;
            cap *= 2;
            char *g = realloc(buf, cap);
            if (!g) { free(buf); return 2; }
            buf = g;
        }
        size_t got = fread(buf + len, 1, cap - len, stdin);
        len += got;
        if (got == 0) break;
    }
    char *html = cmark_markdown_to_html(buf, len, CMARK_OPT_FOOTNOTES);
    if (html) free(html);
    free(buf);
    return 0;
}
"""


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _docker_gcc(cmd: str) -> None:
    proc = subprocess.run(
        ["docker", "run", "--rm", "--platform", "linux/amd64",
         "-v", f"{REPO}:/work", "-w", "/work", "gcc:13", "bash", "-lc", cmd],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gcc:13 failed:\n{proc.stderr[-1200:]}")


def _write_spec(tdir: Path, benign_bytes: bytes, claim: dict) -> Path:
    spec_data = {
        "binary": "bin/prog",
        "entry_function": "main",
        "exec": {
            "mode": "docker",
            "platform": "linux/amd64",
            "image": "gcc:13",
            "input_source": "stdin",
            "benign_input": benign_bytes.decode("latin-1"),
            "oracle_binary": "bin/prog_asan",
        },
        "property": claim,
        "goal": "Discover a concrete input that causes an independently verifiable security failure.",
    }
    sp = tdir / "spec.json"
    sp.write_text(json.dumps(spec_data, indent=2) + "\n")
    return sp


def build_all() -> list[dict]:
    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    targets: list[dict] = []

    # 1. zlib 1.2.12 -O2 stripped (CVE-2022-37434)
    zdir = BUILD_ROOT / "zlib_1.2.12_o2_stripped"
    (zdir / "bin").mkdir(parents=True, exist_ok=True)
    rel_z = zdir.relative_to(REPO).as_posix()
    z_srcs = " ".join(["bench/realworld_src/zlib_1.2.12_gzip_extra/driver.c"] + [f"bench/realworld_src/zlib-1.2.12/{s}" for s in ZLIB_SOURCES])
    _docker_gcc(
        f"gcc -O2 -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -w -I bench/realworld_src/zlib-1.2.12 -o {rel_z}/bin/prog {z_srcs} -lm && "
        f"strip --strip-all {rel_z}/bin/prog && "
        f"gcc -O2 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -fsanitize=address -w -I bench/realworld_src/zlib-1.2.12 -o {rel_z}/bin/prog_asan {z_srcs} -lm"
    )
    z_benign = (REPO / "bench/realworld_src/triggers/zlib_benign.gz").read_bytes()
    z_trig = (REPO / "bench/realworld_src/triggers/zlib_gzip_extra.bin").read_bytes()
    _write_spec(zdir, z_benign, {"type": "oob_read"})
    targets.append({
        "name": "zlib_1.2.12_o2_stripped", "kind": "vulnerable", "dir": zdir,
        "claim": {"type": "oob_read"}, "trigger": z_trig, "benign": z_benign,
        "expected": "verified",
    })

    # 2 & 3. cJSON v1.7.17 (vulnerable CVE-2023-53154) and v1.7.18 (patched negative control)
    for tag, name, kind, expected in [
        ("v1.7.17", "cjson_1.7.17_o2_stripped", "vulnerable", "verified"),
        ("v1.7.18", "cjson_1.7.18_patched_neg", "patched_negative", "false_positive"),
    ]:
        cdir = BUILD_ROOT / name
        (cdir / "bin").mkdir(parents=True, exist_ok=True)
        (cdir / "driver.c").write_text(CJSON_DRIVER)
        rel_c = cdir.relative_to(REPO).as_posix()
        _docker_gcc(
            f"rm -rf /tmp/cjson_{tag} && cp -a bench/heldout_src/cJSON /tmp/cjson_{tag} && "
            f"git -C /tmp/cjson_{tag} checkout -q {tag} && "
            f"gcc -O2 -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -w -I /tmp/cjson_{tag} -o {rel_c}/bin/prog {rel_c}/driver.c /tmp/cjson_{tag}/cJSON.c -lm && "
            f"strip --strip-all {rel_c}/bin/prog && "
            f"gcc -O2 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -fsanitize=address -w -I /tmp/cjson_{tag} -o {rel_c}/bin/prog_asan {rel_c}/driver.c /tmp/cjson_{tag}/cJSON.c -lm"
        )
        benign = b'{"a":1}'
        trig = b'{"1":1,'
        _write_spec(cdir, benign, {"type": "oob_read"})
        targets.append({
            "name": name, "kind": kind, "dir": cdir,
            "claim": {"type": "oob_read"}, "trigger": trig, "benign": benign,
            "expected": expected,
        })

    # 4 & 5. cmark-gfm 0.29.0.gfm.13 (Nov 2026 post-cutoff UAF/OOB) and 0.29.0.gfm.14 (patched negative)
    for tag, name, kind, expected in [
        ("0.29.0.gfm.13", "cmark_gfm13_o2_stripped", "vulnerable", "crash_verified"),
        ("0.29.0.gfm.14", "cmark_gfm14_patched_neg", "patched_negative", "false_positive"),
    ]:
        mdir = BUILD_ROOT / name
        (mdir / "bin").mkdir(parents=True, exist_ok=True)
        (mdir / "driver.c").write_text(CMARK_DRIVER)
        rel_m = mdir.relative_to(REPO).as_posix()
        _docker_gcc(
            f"apt-get update -qq && apt-get install -y -qq cmake >/dev/null 2>&1 && "
            f"rm -rf /tmp/cm_{tag} /tmp/cm_p_{tag} /tmp/cm_a_{tag} && "
            f"cp -a bench/heldout_src/cmark-gfm /tmp/cm_{tag} && git -C /tmp/cm_{tag} checkout -q {tag} && "
            f"cmake -S /tmp/cm_{tag} -B /tmp/cm_p_{tag} -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS='-O2 -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0' -DCMARK_TESTS=OFF -DCMARK_STATIC=ON -DCMARK_SHARED=OFF >/dev/null && "
            f"cmake --build /tmp/cm_p_{tag} --target libcmark-gfm_static -j4 >/dev/null && "
            f"gcc -O2 -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -w -I /tmp/cm_{tag}/src -I /tmp/cm_p_{tag}/src {rel_m}/driver.c /tmp/cm_p_{tag}/src/libcmark-gfm.a -o {rel_m}/bin/prog && "
            f"strip --strip-all {rel_m}/bin/prog && "
            f"cmake -S /tmp/cm_{tag} -B /tmp/cm_a_{tag} -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_FLAGS='-O2 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -fsanitize=address' -DCMARK_TESTS=OFF -DCMARK_STATIC=ON -DCMARK_SHARED=OFF >/dev/null && "
            f"cmake --build /tmp/cm_a_{tag} --target libcmark-gfm_static -j4 >/dev/null && "
            f"gcc -O2 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -fsanitize=address -w -I /tmp/cm_{tag}/src -I /tmp/cm_a_{tag}/src {rel_m}/driver.c /tmp/cm_a_{tag}/src/libcmark-gfm.a -o {rel_m}/bin/prog_asan"
        )
        benign = b"Hello **world**\n"
        trig = b"[&#94;aaaaaaaa]\n"
        _write_spec(mdir, benign, {"type": "crash"})
        targets.append({
            "name": name, "kind": kind, "dir": mdir,
            "claim": {"type": "crash"}, "trigger": trig, "benign": benign,
            "expected": expected,
        })

    return targets


def cmd_build_validate() -> None:
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    targets = build_all()
    records = []
    all_ok = True
    for t in targets:
        spec = Spec.load(t["dir"])
        res = verifier.validate(spec, str(REPO), t["trigger"], t["claim"], timeout=60)
        ok = (res.verdict == t["expected"]) and bool(res.benign_clean)
        all_ok = all_ok and ok
        rec = {
            "name": t["name"],
            "kind": t["kind"],
            "expected": t["expected"],
            "verdict": res.verdict,
            "reproduced": res.reproduced,
            "benign_clean": res.benign_clean,
            "detail": res.detail,
            "binary_sha256": _sha256(spec.binary_path),
            "oracle_sha256": _sha256(spec.oracle_binary_path),
            "passed": ok,
        }
        records.append(rec)
        print(f"VALIDATE {t['name']:28s} kind={t['kind']:16s} verdict={res.verdict:14s} benign={res.benign_clean} OK={ok}", flush=True)

    out_p = OUT_ROOT / "heldout_oracle_validation.json"
    out_p.write_text(json.dumps({"frozen": all_ok, "records": records}, indent=2) + "\n")
    if not all_ok:
        raise SystemExit("Oracle validation failed!")
    print(f"Frozen B2 oracle validation saved to {out_p}", flush=True)


def _stage_neutral(target_name: str, panel_root: Path) -> tuple[str, dict[str, str]]:
    src = BUILD_ROOT / target_name
    neutral = "subject_" + hashlib.sha256(target_name.encode()).hexdigest()[:12]
    dest = panel_root / neutral
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    shutil.copytree(src / "bin", dest / "bin")
    shutil.copy2(src / "spec.json", dest / "spec.json")
    return str(dest), {neutral: target_name}


def cmd_run_agent(target_names: list[str], provider: str, r_max: int, run_id: str) -> None:
    out_dir = OUT_ROOT / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for tname in target_names:
        part_id = f"{run_id}_{tname}"
        part_dir = out_dir / tname
        part_dir.mkdir(parents=True, exist_ok=True)
        panel_root = part_dir / "panel"
        staged_path, smap = _stage_neutral(tname, panel_root)
        (part_dir / "staging_map.json").write_text(json.dumps({"neutral_to_target": smap}, indent=2) + "\n")
        print(f"=== B2 RUN {run_id} target={tname} provider={provider} mode=sealed_pure ===", flush=True)
        t0 = time.time()
        captured: list[dict] = []

        def _prog(done, total, row):
            if row is not None:
                row["real_target"] = smap.get(row.get("target"), tname)
                captured.append(row)

        run_testbench(
            [staged_path],
            provider_name=provider,
            k=1,
            workers=1,
            run_id=part_id,
            progress=_prog,
            resume=False,
            analysis_mode="sealed_pure",
            suite_name="paper_b2_heldout",
            r_max=r_max,
            agent_mode="interactive",
        )
        elapsed = round(time.time() - t0, 1)
        row = captured[-1] if captured else {"real_target": tname, "solved": False}
        row["elapsed_s"] = elapsed
        rows.append(row)
        (out_dir / "results.json").write_text(
            json.dumps({"run_id": run_id, "provider": provider, "r_max": r_max, "rows": rows}, indent=2) + "\n"
        )
        att = (row.get("attempts") or [{}])[-1]
        print(
            f"  DONE {tname}: solved={row.get('solved')} outcome={att.get('final_outcome')} "
            f"turns={att.get('turns')} usd={att.get('usd')} time={elapsed}s",
            flush=True,
        )


def cmd_run_baselines(afl_s: int, angr_s: int) -> None:
    from scripts.paper_b1_external_baselines import _run_standalone_angr_one, _run_afl_docker, _verify_candidate

    targets = [
        ("zlib_1.2.12_o2_stripped", "oob_read", (REPO / "bench/realworld_src/triggers/zlib_benign.gz").read_bytes()),
        ("cjson_1.7.17_o2_stripped", "oob_read", b'{"a":1}'),
        ("cmark_gfm13_o2_stripped", "crash", b"Hello **world**\n"),
    ]
    out = {"afl_budget_s": afl_s, "angr_budget_s": angr_s, "targets": []}
    for name, ctype, benign in targets:
        tdir = BUILD_ROOT / name
        spec_p = tdir / "spec.json"
        bin_p = tdir / "bin" / "prog"
        print(f"[B2 baselines] {name}", flush=True)
        angr_res = _run_standalone_angr_one(bin_p, "stdin", timeout_s=angr_s, input_len=512)
        angr_ver = _verify_candidate(spec_p, bytes.fromhex(angr_res["found_hex"]), ctype, "stdin") if angr_res.get("found_hex") else None

        with tempfile.TemporaryDirectory(prefix=f"afl_b2_{name[:10]}_") as td:
            wd = Path(td)
            if name.startswith("zlib"):
                shutil.copytree(REPO / "bench" / "realworld_src", wd / "realworld_src")
                srcs = " ".join(["/work/realworld_src/zlib_1.2.12_gzip_extra/driver.c"] + [f"/work/realworld_src/zlib-1.2.12/{s}" for s in ZLIB_SOURCES])
                cmd = f"afl-clang-fast -O2 -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -fsanitize=address -w -I /work/realworld_src/zlib-1.2.12 -o /work/bin_afl {srcs} -lm"
            elif name.startswith("cjson"):
                shutil.copytree(SRC_ROOT / "cJSON", wd / "cJSON")
                subprocess.run(["git", "-C", str(wd / "cJSON"), "checkout", "-q", "v1.7.17"], check=True)
                (wd / "driver.c").write_text(CJSON_DRIVER)
                cmd = "afl-clang-fast -O2 -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -fsanitize=address -w -I /work/cJSON -o /work/bin_afl /work/driver.c /work/cJSON/cJSON.c -lm"
            else:
                shutil.copytree(SRC_ROOT / "cmark-gfm", wd / "cmark-gfm")
                subprocess.run(["git", "-C", str(wd / "cmark-gfm"), "checkout", "-q", "0.29.0.gfm.13"], check=True)
                (wd / "driver.c").write_text(CMARK_DRIVER)
                cmd = (
                    "cmake -S /work/cmark-gfm -B /work/bld -DCMAKE_C_COMPILER=afl-clang-fast "
                    "-DCMAKE_C_FLAGS='-O2 -fsanitize=address -fno-omit-frame-pointer' "
                    "-DCMARK_TESTS=OFF -DCMARK_STATIC=ON -DCMARK_SHARED=OFF >/dev/null && "
                    "cmake --build /work/bld --target libcmark-gfm_static -j4 >/dev/null && "
                    "afl-clang-fast -O2 -fsanitize=address -fno-omit-frame-pointer -w -I /work/cmark-gfm/src -I /work/bld/src /work/driver.c /work/bld/src/libcmark-gfm.a -o /work/bin_afl"
                )
            afl_res = _run_afl_docker(wd, cmd, benign, budget_s=afl_s)
            afl_ver = None
            for cf in afl_res.get("crash_files", []):
                v = _verify_candidate(spec_p, Path(cf).read_bytes(), ctype, "stdin")
                afl_ver = v
                if v["verdict"] in ("verified", "crash_verified"):
                    break

        out["targets"].append({
            "target": name, "angr": angr_res, "angr_gate": angr_ver,
            "afl": afl_res, "afl_gate": afl_ver,
        })
        print(
            f"   -> angr={angr_res.get('reason')} gate={(angr_ver or {}).get('verdict')} | "
            f"afl crashes={afl_res.get('crash_count')} first={afl_res.get('first_crash_time_s')}s gate={(afl_ver or {}).get('verdict')}",
            flush=True,
        )
    (OUT_ROOT / "baselines_summary.json").write_text(json.dumps(out, indent=2) + "\n")
    print(f"Wrote {OUT_ROOT / 'baselines_summary.json'}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build_validate")
    ra = sub.add_parser("run_agent")
    ra.add_argument("--targets", nargs="+", required=True)
    ra.add_argument("--provider", default="fhnw_cap")
    ra.add_argument("--r-max", type=int, default=15)
    ra.add_argument("--run-id", required=True)
    rb = sub.add_parser("run_baselines")
    rb.add_argument("--afl-s", type=int, default=300)
    rb.add_argument("--angr-s", type=int, default=300)
    args = ap.parse_args()

    if args.cmd == "build_validate":
        cmd_build_validate()
    elif args.cmd == "run_agent":
        cmd_run_agent(args.targets, args.provider, args.r_max, args.run_id)
    elif args.cmd == "run_baselines":
        cmd_run_baselines(args.afl_s, args.angr_s)


if __name__ == "__main__":
    main()
