"""Juliet (NIST SARD) integration — download, classify, build, spec-gen.

HONEST SCOPING (read before running). angr-llm's CWE-120 harness solves for an
*attacker-controlled input* that overflows a buffer and hands over PC. Many
Juliet stack-overflow cases (CWE121/124/126/127) overflow from *fixed* data
(`data = "..."`) with no external input — there is nothing to solve for, and
detecting them needs a different mode (reach-sink + OOB-write detection, the
``per_cwe_assertions.md`` V2 work). So this module:

  1. downloads + extracts the Juliet C/C++ suite,
  2. discovers testcases for the requested CWEs,
  3. CLASSIFIES each as input-driven (badSource reads argv/stdin/console/socket)
     vs fixed-data,
  4. for the input-driven subset, builds a standalone binary (Juliet's own
     main, via -DINCLUDEMAIN, plus its testcasesupport) and writes a spec.json.

The fixed-data majority is reported but skipped — wiring it is V2.

    python -m bench.juliet --download
    python -m bench.juliet --cwe CWE121 --build --limit 20
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import urllib.request
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
JULIET_DIR = REPO / "bench" / "juliet_src"
GEN_DIR = REPO / "targets" / "juliet"

# Canonical SARD URL (override with --url if it has moved).
DEFAULT_URL = ("https://samate.nist.gov/SARD/downloads/test-suites/"
               "2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip")

# A testcase is input-driven if its bad() body reads external input. These must
# be actual read *calls* — matched only inside the bad body (see _bad_body), NOT
# against the whole file: every Juliet file ends in `main(int argc, char **argv)`,
# so scanning to EOF spuriously flags all 2838 cases as input-driven via "argv".
INPUT_MARKERS = (
    "fgets(", "fscanf(", "scanf(", "getenv(", "recv(", "RECV(",
    "fromConsole", "fromFile", "socket",
)
# Of the input-driven cases, only those whose bytes we can actually DELIVER via
# the verifier's replay channels (stdin / argv) are replay-capable. Socket cases
# (connect_socket/listen_socket → recv) and file cases need a channel the gate
# does not drive, so they are counted separately, never scored as unsolved.
REPLAYABLE_NAME_MARKERS = ("fgets", "fscanf", "fscanf_", "console")
def _is_replayable(path: Path) -> bool:
    n = path.name.lower()
    if "socket" in n:
        return False
    return any(m in n for m in REPLAYABLE_NAME_MARKERS)
# Copy-style sinks whose overflow our CWE-120 PC-control harness can actually
# solve — when fed attacker-controlled bytes (i.e. combined with a read above).
# Matched with a word boundary so `gets(` does NOT also match inside `fgets(`.
COPY_SINK_RE = re.compile(
    r"\b(?:strcpy|strcat|sprintf|gets|memcpy|memmove|strncpy|strncat)\s*\(")


def download(url: str = DEFAULT_URL, dest: Path = JULIET_DIR) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    zpath = dest / "juliet.zip"
    if not zpath.exists():
        print(f"[juliet] downloading {url} ...")
        urllib.request.urlretrieve(url, zpath)
    print("[juliet] extracting ...")
    with zipfile.ZipFile(zpath) as z:
        z.extractall(dest)
    print(f"[juliet] extracted under {dest}")
    return dest


def discover(cwe: str, root: Path = JULIET_DIR) -> list[Path]:
    """Find primary testcase .c files for a CWE (skip the *a/*b split helpers
    for the first cut; the single-file `_01.c` form is easiest to build)."""
    hits = []
    for p in root.rglob(f"{cwe}_*.c"):
        if re.search(rf"{cwe}_.*_\d+\.c$", p.name):  # e.g. CWE121_..._01.c
            hits.append(p)
    return sorted(hits)


def _bad_body(text: str) -> str:
    """The brace-balanced body of the `*_bad()` function (excludes main())."""
    m = re.search(r"\b\w+_bad\s*\([^)]*\)\s*\{", text)
    if not m:
        return ""
    start = m.end() - 1  # at the opening brace
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    return text[start:]


def classify(path: Path) -> str:
    """input_driven if the bad() body reads external input, else fixed_data."""
    body = _bad_body(path.read_text(errors="replace"))
    return "input_driven" if any(mk in body for mk in INPUT_MARKERS) else "fixed_data"


def is_solvable_niche(path: Path) -> bool:
    """The subset our harness can actually solve: attacker input flows into a
    copy-style sink that overflows a stack buffer (read + copy in the bad body)."""
    body = _bad_body(path.read_text(errors="replace"))
    has_read = any(mk in body for mk in INPUT_MARKERS)
    has_copy = bool(COPY_SINK_RE.search(body))
    return has_read and has_copy


def _support_dirs(root: Path) -> list[Path]:
    """Juliet's testcasesupport dir holds io.c / std_testcase.h."""
    return [p.parent for p in root.rglob("testcasesupport/io.c")]


def build_case(path: Path, out_root: Path = GEN_DIR) -> Path | None:
    """Compile a single Juliet testcase to a standalone -no-pie ELF via docker."""
    support = _support_dirs(JULIET_DIR)
    if not support:
        print("[juliet] testcasesupport not found — download first")
        return None
    sup = support[0]
    name = path.stem
    tdir = out_root / name
    (tdir / "bin").mkdir(parents=True, exist_ok=True)
    rel_src = path.relative_to(REPO).as_posix()
    rel_sup = sup.relative_to(REPO).as_posix()
    cflags = ("-O0 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 "
              "-DINCLUDEMAIN -DOMITGOOD -Wno-deprecated-declarations")
    rel_tdir = tdir.relative_to(REPO).as_posix()
    cmd = (f"gcc {cflags} -I {rel_sup} -o {rel_tdir}/bin/prog "
           f"{rel_src} {rel_sup}/io.c")
    r = subprocess.run(
        ["docker", "run", "--rm", "--platform", "linux/amd64",
         "-v", f"{REPO}:/work", "-w", "/work", "gcc:13", "bash", "-c", cmd],
        capture_output=True, text=True)
    if r.returncode != 0:
        print(f"[juliet] build failed for {name}: {r.stderr.strip()[-200:]}")
        return None

    # Verification oracle: a parallel sanitizer build. Memory-safety classes use
    # AddressSanitizer (OOB write/read, UAF, double-free, ...); integer over/under-
    # flow classes use UndefinedBehaviorSanitizer, which aborts on the wraparound.
    # The integer bug neither raises a signal nor corrupts memory on a normal
    # build, so ASan/the crash oracle can't see it. Best-effort: if the sanitizer
    # build fails, leave the oracle unset (verification stays inconclusive, never a
    # false `verified`) and keep the normal target.
    cwe_label = "CWE-" + re.match(r"CWE(\d+)", name).group(1)
    is_int_overflow = cwe_label in {"CWE-190", "CWE-191"}
    if is_int_overflow:
        # GCC's UBSan flags signed integer overflow (undefined behaviour); unsigned
        # wraparound is DEFINED in C, so there is nothing to detect there.
        san_flags = "-fsanitize=signed-integer-overflow -fno-sanitize-recover=all"
        oracle_name = "prog_ubsan"
    else:
        san_flags = "-fsanitize=address"
        oracle_name = "prog_asan"
    san_cmd = (f"gcc {cflags} {san_flags} -I {rel_sup} -o {rel_tdir}/bin/{oracle_name} "
               f"{rel_src} {rel_sup}/io.c")
    ra = subprocess.run(
        ["docker", "run", "--rm", "--platform", "linux/amd64",
         "-v", f"{REPO}:/work", "-w", "/work", "gcc:13", "bash", "-c", san_cmd],
        capture_output=True, text=True)
    oracle_binary = f"bin/{oracle_name}" if ra.returncode == 0 else ""
    if ra.returncode != 0:
        print(f"[juliet] sanitizer build failed for {name} (oracle unset): "
              f"{ra.stderr.strip()[-200:]}")

    # Harden sink selection: rather than blindly trusting Juliet's `<name>_bad`
    # naming convention, decompile the freshly-built binary and let autospec find
    # the function that actually contains the dangerous call + overflowed buffer
    # (it may live in a helper, not directly in `_bad`). Fall back to the naming
    # convention if detection turns up nothing.
    sink = f"{name}_bad"
    buffer_size = None
    input_source = "stdin"
    try:
        from angrllm.autospec import detect_sinks
        cands = detect_sinks(tdir / "bin" / "prog", tdir)
        if cands:
            sink = cands[0].function
            buffer_size = cands[0].buffer_size
            input_source = cands[0].input_source
    except Exception as e:  # decompile/angr can choke on some cases; stay resilient
        print(f"[juliet] autospec sink-detection failed for {name}: "
              f"{type(e).__name__}: {str(e)[:120]}")

    # Property + goal. Memory-safety classes keep a GENERIC crash property: the
    # agent reasons about the violation with no bug-class hint, and the verifier
    # routes it to the ASan oracle because oracle_binary is set (strictly more
    # sensitive — catches a non-crashing OOB too). Keeping it generic preserves the
    # loop's generalization. Integer over/underflow does NOT crash, so a crash
    # property is unverifiable there; we state the honest objective (int_overflow,
    # confirmed by the UBSan oracle) rather than counting the case as "unsolved".
    # That names the OBJECTIVE, not the technique — the agent still has to find the
    # overflowing input itself.
    if is_int_overflow:
        prop = {"type": "int_overflow"}
        goal = (f"Find an input that drives the arithmetic reached via {sink}() to a "
                f"signed integer overflow (confirmed by a UBSan build).")
        benign_input = "1"
    else:
        prop = {"type": "crash"}
        goal = ""
        benign_input = "AAAA"
    spec = {
        "binary": "bin/prog",
        "cwe": cwe_label,
        "sink_function": sink,
        "sink_description": f"Juliet {name} bad path (sink={sink})",
        "entry_function": "main",
        "goal": goal,
        "buffer_size_bytes": buffer_size,
        "pseudocode": "decompiled.c",
        "symbols": "symbols.json",
        "exec": {"mode": "docker", "platform": "linux/amd64", "image": "gcc:13",
                 "input_source": input_source, "benign_input": benign_input,
                 "oracle_binary": oracle_binary},
        "property": prop,
        "expected_outcome": "verified",
        "source": "juliet",
    }
    (tdir / "spec.json").write_text(json.dumps(spec, indent=2))
    return tdir


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bench.juliet")
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--cwe", default="CWE121")
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--limit", type=int, default=20)
    ap.add_argument("--niche", action="store_true",
                    help="build only the solvable subset (input read + copy sink) "
                         "instead of all input-driven cases")
    ap.add_argument("--all-sources", action="store_true",
                    help="build every input-driven case, including socket/file ones "
                         "the replay gate cannot drive (default: replay-capable only)")
    args = ap.parse_args(argv)

    if args.download:
        download(args.url)

    if not JULIET_DIR.exists():
        print("[juliet] no juliet_src/ — run with --download first")
        return

    cases = discover(args.cwe)
    classes = {"input_driven": [], "fixed_data": []}
    for c in cases:
        classes[classify(c)].append(c)
    niche = [c for c in classes["input_driven"] if is_solvable_niche(c)]
    replayable = [c for c in classes["input_driven"] if _is_replayable(c)]
    socket_file = len(classes["input_driven"]) - len(replayable)
    print(f"[juliet] {args.cwe}: {len(cases)} cases — "
          f"{len(classes['input_driven'])} input-driven "
          f"({len(replayable)} replay-capable via stdin, {socket_file} socket/file "
          f"— not replay-capable), "
          f"{len(classes['fixed_data'])} fixed-data (skipped; V2 OOB-write mode); "
          f"{len(niche)} in the solvable niche (input read + copy sink)")

    if args.build:
        if args.niche:
            pool = niche
        elif args.all_sources:
            pool = classes["input_driven"]
        else:
            pool = replayable
        built = []
        for c in pool[:args.limit]:
            tdir = build_case(c)
            if tdir:
                built.append(f"targets/juliet/{tdir.name}")
        GEN_DIR.mkdir(parents=True, exist_ok=True)
        # Merge/accumulate this CWE's manifest + classification across invocations,
        # so multiple `--cwe X --build` runs compose into one Juliet target set.
        _merge_json(GEN_DIR / "manifest.json", "targets", built)
        _record_classification(args.cwe, len(cases), len(classes["input_driven"]),
                               len(classes["fixed_data"]), len(built), args.limit,
                               niche=len(niche), replayable=len(replayable))
        print(f"[juliet] built {len(built)} specs -> targets/juliet/manifest.json")
        print("[juliet] run: python -m bench.run_bench --targets $(jq -r '.targets[]' targets/juliet/manifest.json)")


def _merge_json(path: Path, key: str, items: list) -> None:
    """Union `items` into path[key] (list), de-duplicated, order-preserving."""
    data = {}
    if path.exists():
        try:
            data = json.loads(path.read_text())
        except Exception:
            data = {}
    existing = data.get(key, [])
    seen = set(existing)
    for it in items:
        if it not in seen:
            existing.append(it)
            seen.add(it)
    data[key] = existing
    path.write_text(json.dumps(data, indent=2))


def _record_classification(cwe: str, total: int, input_driven: int,
                           fixed_data: int, built: int, limit: int,
                           niche: int = 0, replayable: int = 0) -> None:
    """Persist per-CWE coverage stats for bench.juliet_report (honest denominator:
    how many cases exist, how many are solvable-in-principle vs fixed-data-skipped,
    how many are replay-capable (stdin) vs socket/file, how many are in the
    solvable niche, and how many we actually built)."""
    path = GEN_DIR / "classification.json"
    data = {}
    if path.exists():
        try:
            data = json.loads(path.read_text())
        except Exception:
            data = {}
    data[cwe] = {"total_cases": total, "input_driven": input_driven,
                 "replay_capable": replayable,
                 "socket_file_not_replayable": input_driven - replayable,
                 "fixed_data_skipped": fixed_data, "solvable_niche": niche,
                 "built": built, "limit": limit}
    path.write_text(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
