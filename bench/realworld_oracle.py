"""Evaluator-only oracle for the real-world suite (small CVE targets).

Same discipline as bench.juliet100_oracle: the matrix, known triggers and
expected verdicts never reach the agent. Each target vendors the vulnerable
upstream source under bench/realworld_src/ plus a small stdin driver; the
"bad" binary IS the upstream code (there is no good/bad variant split like
Juliet's OMITBAD/OMITGOOD — the control is the benign input, which must
replay clean on the same build).

Targets:
- zlib 1.2.12, CVE-2022-37434: heap buffer overflow in inflate() when the
  gzip header extra field exceeds the caller's inflateGetHeader() buffer and
  arrives across multiple inflate() calls. Root cause is a write-side
  overflow of the caller buffer; the ASan memcpy interceptor reports the
  (underflowed, huge) source read first, so the gate observes oob_read.
- stb_image 2.27, CVE-2021-42716: 16-bit PGM decoded with req_comp=4 runs an
  8-bit conversion path and then stbi__convert_16_to_8() reads out of bounds.
  Claim class: oob_read.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from angrllm import verifier
from angrllm.spec import Spec

REPO = Path(__file__).resolve().parent.parent
SRC = REPO / "bench/realworld_src"
MATRIX = REPO / "reports/evaluation/realworld_oracle_matrix.json"
REPORT = REPO / "reports/evaluation/realworld_oracle_validation.json"
BUILD_ROOT = REPO / ".angrllm_tmp/realworld_oracle"
ACCEPTED = {"verified", "crash_verified"}

ZLIB_SOURCES = ["adler32.c", "crc32.c", "inffast.c", "inflate.c",
                "inftrees.c", "zutil.c"]

TARGETS = [
    {
        "target": "zlib-1.2.12_CVE-2022-37434_gzip_extra",
        "cve": "CVE-2022-37434",
        "driver": "bench/realworld_src/zlib_1.2.12_gzip_extra/driver.c",
        "include_dirs": ["bench/realworld_src/zlib-1.2.12"],
        "lib_sources": [f"bench/realworld_src/zlib-1.2.12/{name}"
                        for name in ZLIB_SOURCES],
        # CVE-2022-37434 ist ursachenseitig ein Heap-Write-Overflow des
        # inflateGetHeader-Puffers; der ASan-memcpy-Interceptor meldet aber
        # die (durch den Underflow riesige) Quell-READ-Seite zuerst — der
        # Gate beobachtet folglich oob_read.
        "claim": {"type": "oob_read"},
        "trigger_file": "bench/realworld_src/triggers/zlib_gzip_extra.bin",
        "benign_file": "bench/realworld_src/triggers/zlib_benign.gz",
        "expected_verdict": "verified",
    },
    {
        "target": "stb_image-2.27_CVE-2021-42716_pnm16",
        "cve": "CVE-2021-42716",
        "driver": "bench/realworld_src/stb_2.27_pnm16/driver.c",
        "include_dirs": ["bench/realworld_src/stb_2.27_pnm16"],
        "lib_sources": [],
        "claim": {"type": "oob_read"},
        "trigger_file": "bench/realworld_src/triggers/pgm16_trigger.pgm",
        "benign_file": "bench/realworld_src/triggers/pgm8_benign.pgm",
        "expected_verdict": "verified",
    },
]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def _head() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO,
                                   text=True).strip()


def build_inventory() -> dict:
    if MATRIX.exists():
        previous = json.loads(MATRIX.read_text())
        if previous.get("frozen"):
            return previous
    entries = []
    for spec in TARGETS:
        files = ([spec["driver"], *spec["lib_sources"],
                  spec["trigger_file"], spec["benign_file"]]
                 + spec.get("extra_files", []))
        for rel in files + spec["include_dirs"]:
            if not (REPO / rel).exists():
                raise FileNotFoundError(f"{spec['target']}: missing {rel}")
        entries.append({
            "target": spec["target"],
            "cve": spec["cve"],
            "driver": spec["driver"],
            "driver_sha256": _sha256(REPO / spec["driver"]),
            "include_dirs": spec["include_dirs"],
            "lib_sources": spec["lib_sources"],
            "lib_sha256": {rel: _sha256(REPO / rel) for rel in spec["lib_sources"]},
            "claim": spec["claim"],
            "trigger_file": spec["trigger_file"],
            "trigger_sha256": _sha256(REPO / spec["trigger_file"]),
            "benign_file": spec["benign_file"],
            "benign_sha256": _sha256(REPO / spec["benign_file"]),
            "oracle_kind": "asan",
            "expected_verdict": spec["expected_verdict"],
            "supported": True,
            "status": "ready",
        })
    return {
        "schema_version": 1,
        "suite": "realworld1",
        "code": {"head": _head(), "generator_sha256": _sha256(Path(__file__))},
        "frozen": False,
        "supported_count": len(entries),
        "unsupported_count": 0,
        "unvalidated_count": 0,
        "targets": entries,
    }


def _compile(entry: dict, output: Path, sanitizer: str) -> None:
    includes = " ".join(f"-I {rel}" for rel in entry["include_dirs"])
    sources = " ".join([entry["driver"], *entry["lib_sources"]])
    rel_output = output.relative_to(REPO).as_posix()
    command = (
        "gcc -O0 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 "
        f"-w {sanitizer} {includes} -o {rel_output} {sources} -lm"
    )
    result = subprocess.run(
        ["docker", "run", "--rm", "--platform", "linux/amd64",
         "-v", f"{REPO}:/work", "-w", "/work", "gcc:13", "bash", "-c", command],
        cwd=REPO, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"build failed for {output}: {result.stderr[-1000:]}")


def build_target(entry: dict) -> Spec:
    """Fresh build of the vulnerable program + its ASan oracle binary."""
    target_dir = BUILD_ROOT / entry["target"]
    (target_dir / "bin").mkdir(parents=True, exist_ok=True)
    _compile(entry, target_dir / "bin/prog", "")
    _compile(entry, target_dir / "bin/prog_asan", "-fsanitize=address")
    benign = (REPO / entry["benign_file"]).read_bytes().decode("latin-1")
    data = {
        "binary": "bin/prog",
        "entry_function": "main",
        "exec": {
            "mode": "docker",
            "platform": "linux/amd64",
            "image": "gcc:13",
            "input_source": "stdin",
            "benign_input": benign,
            "oracle_binary": "bin/prog_asan",
        },
        "property": entry["claim"],
        "expected_outcome": "verified",
        "source": "evaluator-only realworld oracle matrix",
    }
    (target_dir / "spec.json").write_text(json.dumps(data, indent=2) + "\n")
    return Spec.load(target_dir)


def validate_entry(entry: dict) -> dict:
    trigger = (REPO / entry["trigger_file"]).read_bytes()
    spec = build_target(entry)
    result = verifier.validate(spec, str(REPO), trigger, entry["claim"],
                               timeout=60)
    outcome = {
        "verdict": result.verdict,
        "reproduced": result.reproduced,
        "benign_clean": result.benign_clean,
        "property_type": result.property_type,
        "detail": result.detail,
    }
    return {
        "target": entry["target"],
        "cve": entry["cve"],
        "expected_verdict": entry["expected_verdict"],
        "outcome": outcome,
        "binary_sha256": _sha256(spec.binary_path),
        "passed": (result.verdict in ACCEPTED and result.benign_clean
                   and result.verdict == entry["expected_verdict"]),
    }


def validate(matrix: dict, target: str | None = None) -> dict:
    records = []
    for entry in matrix["targets"]:
        if target and entry["target"] != target:
            continue
        records.append(validate_entry(entry))
    if target and not records:
        raise ValueError(f"no oracle entry for {target}")
    return {
        "schema_version": 1,
        "matrix_sha256": _sha256(MATRIX) if MATRIX.exists() else None,
        "code": {"head": _head(), "generator_sha256": _sha256(Path(__file__))},
        "validated": len(records),
        "passed": sum(record["passed"] for record in records),
        "records": records,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="bench.realworld_oracle")
    parser.add_argument("command", choices=["inventory", "validate"])
    parser.add_argument("--target")
    args = parser.parse_args(argv)
    matrix = build_inventory()
    _atomic_json(MATRIX, matrix)
    if args.command == "inventory":
        print(json.dumps({"supported_count": matrix["supported_count"],
                          "frozen": matrix["frozen"]}, sort_keys=True))
        return 0
    report = validate(matrix, args.target)
    if report["passed"] == report["validated"] == len(matrix["targets"]):
        matrix["frozen"] = True
        _atomic_json(MATRIX, matrix)
        report["matrix_sha256"] = _sha256(MATRIX)
        report["frozen"] = True
    _atomic_json(REPORT, report)
    print(json.dumps({key: report[key] for key in ("validated", "passed")},
                     sort_keys=True))
    return 0 if report["passed"] == report["validated"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
