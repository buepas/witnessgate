"""Build and validate the evaluator-only Juliet100 oracle matrix.

The matrix and generated reports must never be supplied to the agent. Validation
uses known triggers only against freshly rebuilt binaries and the real gate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from angrllm import verifier
from angrllm.spec import Spec, default_property
from bench.juliet import JULIET_DIR, _support_dirs, discover

REPO = Path(__file__).resolve().parent.parent
SELECTION = REPO / "bench/results/20261130_115858_juliet100_interactive_continuation/selection.json"
MATRIX = REPO / "reports/evaluation/juliet100_oracle_matrix.json"
REPORT = REPO / "reports/evaluation/juliet100_oracle_validation.json"
BUILD_ROOT = REPO / ".angrllm_tmp/juliet100_oracle"
ACCEPTED = {"verified", "crash_verified"}

def _format_truth(name: str) -> dict | None:
    if not name.startswith("CWE134_"):
        return None
    return {
        "trigger": b"%s" * 45,
        "benign": b"AAAA",
        "claim": {"type": "crash"},
        "expected_verdict": "crash_verified",
        "supported": True,
    }


def _remaining_truth(name: str) -> dict | None:
    if "socket" in name:
        return {
            "trigger": b"10\n", "benign": b"7\n", "claim": {"type": "crash"},
            "expected_verdict": "unsupported:socket_input", "supported": False,
            "reason": "the current symbolic-input and replay gate does not support sockets",
        }
    if name.startswith("CWE123_"):
        return {
            "trigger": b"AAAA", "benign": b"AAAA", "claim": {"type": "crash"},
            "expected_verdict": "no_clean_baseline", "supported": False,
            "reason": "the benign input corrupts the same linked-list pointers and also crashes",
        }
    if name.startswith("CWE369_"):
        integer = "__int_" in name
        return {
            "trigger": b"0\n", "benign": b"1\n", "claim": {"type": "crash"},
            "expected_verdict": "crash_verified" if integer else "false_positive",
            "supported": integer,
            "reason": None if integer else "floating-point division by zero does not produce a fatal signal in this execution",
        }
    if name.startswith("CWE617_"):
        return {
            "trigger": b"5\n", "benign": b"0\n", "claim": {"type": "crash"},
            "expected_verdict": "no_clean_baseline", "supported": False,
            "reason": "the benign value also violates the assertion",
        }
    return None


def _memory_truth(name: str) -> dict | None:
    if "socket" in name:
        return None
    if name.startswith(("CWE121_", "CWE122_")):
        trigger, benign, kind = b"10\n", b"7\n", "oob_write"
    elif name.startswith("CWE124_"):
        trigger, benign, kind = b"-1\n", b"0\n", "oob_write"
    elif name.startswith("CWE126_"):
        trigger, benign, kind = b"10\n", b"7\n", "oob_read"
    elif name.startswith("CWE127_"):
        trigger, benign, kind = b"-1\n", b"0\n", "oob_read"
    else:
        return None
    return {
        "trigger": trigger,
        "benign": benign,
        "claim": {"type": kind},
        "expected_verdict": "verified",
        "supported": True,
    }


def _integer_truth(name: str) -> dict | None:
    if name.startswith("CWE190_Integer_Overflow__int_"):
        trigger = b"65536\n" if "_square_" in name else b"2147483647\n"
    elif name.startswith("CWE191_Integer_Underflow__int_"):
        trigger = b"-2147483648\n"
    else:
        return None
    return {
        "trigger": trigger,
        "benign": b"1\n",
        "claim": {"type": "int_overflow"},
        "expected_verdict": "verified",
        "supported": True,
    }


GROUND_TRUTH = {
    "CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_10": {
        "trigger": b"10\n",
        "benign": b"7\n",
        "claim": {"type": "oob_write"},
        "expected_verdict": "verified",
        "supported": True,
    },
    "CWE123_Write_What_Where_Condition__fgets_01": {
        "trigger": b"AAAA",
        "benign": b"AAAA",
        "claim": {"type": "crash"},
        "expected_verdict": "no_clean_baseline",
        "supported": False,
        "reason": "the benign input corrupts the same linked-list pointers and also crashes",
    },
    "CWE190_Integer_Overflow__int_fgets_add_01": {
        "trigger": b"2147483647\n",
        "benign": b"1\n",
        "claim": {"type": "int_overflow"},
        "expected_verdict": "verified",
        "supported": True,
    },
    "CWE369_Divide_by_Zero__float_fgets_01": {
        "trigger": b"0\n",
        "benign": b"1\n",
        "claim": {"type": "crash"},
        "expected_verdict": "false_positive",
        "supported": False,
        "reason": "floating-point division by zero does not produce a fatal signal in this execution",
    },
    "CWE617_Reachable_Assertion__fgets_01": {
        "trigger": b"5\n",
        "benign": b"0\n",
        "claim": {"type": "crash"},
        "expected_verdict": "no_clean_baseline",
        "supported": False,
        "reason": "the benign value also violates the assertion",
    },
}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def _head() -> str:
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()


def _source_index(target_names: list[str]) -> dict[str, list[Path]]:
    index: dict[str, list[Path]] = {}
    for prefix in sorted({name.split("_", 1)[0] for name in target_names}):
        for path in discover(prefix):
            index.setdefault(path.stem, []).append(path)
    return index


def build_inventory() -> dict:
    if MATRIX.exists():
        previous = json.loads(MATRIX.read_text())
        if previous.get("frozen"):
            return previous
    selection = json.loads(SELECTION.read_text())
    target_names = [Path(value).name for value in selection["targets"]]
    if len(target_names) != 100 or len(set(target_names)) != 100:
        raise ValueError("the Juliet100 selection must contain exactly 100 unique targets")
    sources = _source_index(target_names)
    entries = []
    for name in target_names:
        matches = sources.get(name, [])
        if len(matches) != 1:
            raise ValueError(f"{name}: expected one Juliet source, found {len(matches)}")
        source = matches[0]
        target_dir = REPO / "targets/juliet" / name
        spec = json.loads((target_dir / "spec.json").read_text())
        truth = (GROUND_TRUTH.get(name) or _format_truth(name) or
                 _memory_truth(name) or _integer_truth(name) or _remaining_truth(name))
        claim = truth["claim"] if truth else spec.get("property") or default_property(spec.get("cwe", ""))
        benign = truth["benign"] if truth else spec["exec"]["benign_input"].encode("latin-1")
        entry = {
            "target": name,
            "source": source.relative_to(REPO).as_posix(),
            "source_sha256": _sha256(source),
            "target_binary_sha256": _sha256(target_dir / spec["binary"]),
            "spec_sha256": _sha256(target_dir / "spec.json"),
            "claim": claim,
            "known_trigger_hex": truth["trigger"].hex() if truth else None,
            "benign_input_hex": benign.hex(),
            "oracle_kind": "ubsan" if claim["type"] == "int_overflow" else "asan",
            "expected_verdict": truth["expected_verdict"] if truth else None,
            "supported": truth["supported"] if truth else None,
            "status": "ready" if truth else "unvalidated",
            "reason": truth.get("reason") if truth else "ground-truth trigger not yet recorded",
        }
        entries.append(entry)
    return {
        "schema_version": 1,
        "suite": "juliet100",
        "selection_sha256": selection["selection_sha256"],
        "code": {"head": _head(), "generator_sha256": _sha256(Path(__file__))},
        "frozen": False,
        "supported_count": sum(entry["supported"] is True for entry in entries),
        "unsupported_count": sum(entry["supported"] is False for entry in entries),
        "unvalidated_count": sum(entry["supported"] is None for entry in entries),
        "targets": entries,
    }


def _compile(source: Path, output: Path, support: Path, omit: str, sanitizer: str) -> None:
    rel_source = source.relative_to(REPO).as_posix()
    rel_support = support.relative_to(REPO).as_posix()
    rel_output = output.relative_to(REPO).as_posix()
    command = (
        "gcc -O0 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 "
        f"-DINCLUDEMAIN {omit} -Wno-deprecated-declarations {sanitizer} "
        f"-I {rel_support} -o {rel_output} {rel_source} {rel_support}/io.c"
    )
    result = subprocess.run(
        ["docker", "run", "--rm", "--platform", "linux/amd64",
         "-v", f"{REPO}:/work", "-w", "/work", "gcc:13", "bash", "-c", command],
        cwd=REPO, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"build failed for {output}: {result.stderr[-1000:]}")


def build_variant(entry: dict, *, good: bool) -> Spec:
    name = entry["target"]
    target_dir = BUILD_ROOT / name / ("good" if good else "bad")
    (target_dir / "bin").mkdir(parents=True, exist_ok=True)
    support = _support_dirs(JULIET_DIR)
    if len(support) != 1:
        raise ValueError(f"expected one Juliet support directory, found {len(support)}")
    omit = "-DOMITBAD" if good else "-DOMITGOOD"
    oracle_name = "prog_ubsan" if entry["oracle_kind"] == "ubsan" else "prog_asan"
    sanitizer = ("-fsanitize=signed-integer-overflow -fno-sanitize-recover=all"
                 if entry["oracle_kind"] == "ubsan" else "-fsanitize=address")
    source = REPO / entry["source"]
    _compile(source, target_dir / "bin/prog", support[0], omit, "")
    _compile(source, target_dir / f"bin/{oracle_name}", support[0], omit, sanitizer)
    original = json.loads((REPO / "targets/juliet" / name / "spec.json").read_text())
    benign = bytes.fromhex(entry["benign_input_hex"]).decode("latin-1")
    data = {
        "binary": "bin/prog",
        "entry_function": "main",
        "exec": {
            "mode": "docker",
            "platform": "linux/amd64",
            "image": "gcc:13",
            "input_source": original["exec"]["input_source"],
            "benign_input": benign,
            "oracle_binary": f"bin/{oracle_name}",
        },
        "property": entry["claim"],
        "expected_outcome": "verified",
        "source": "evaluator-only Juliet oracle matrix",
    }
    (target_dir / "spec.json").write_text(json.dumps(data, indent=2) + "\n")
    return Spec.load(target_dir)


def _outcome(result) -> dict:
    return {
        "verdict": result.verdict,
        "reproduced": result.reproduced,
        "benign_clean": result.benign_clean,
        "property_type": result.property_type,
        "detail": result.detail,
    }


def validation_passed(entry: dict, bad_verdict: str, good_verdict: str) -> bool:
    if good_verdict in ACCEPTED or bad_verdict != entry["expected_verdict"]:
        return False
    return not entry["supported"] or bad_verdict in ACCEPTED


def validate_entry(entry: dict) -> dict:
    if entry["expected_verdict"] == "unsupported:socket_input":
        detail = "socket input is outside the current symbolic-input/replay capability"
        bad = {"verdict": "unsupported:socket_input", "reproduced": False,
               "benign_clean": False, "property_type": "crash", "detail": detail}
        good = {"verdict": "not_evaluated", "reproduced": False,
                "benign_clean": False, "property_type": "crash",
                "detail": "no good-build replay is needed for an unsupported channel"}
        return {
            "target": entry["target"], "supported": False,
            "expected_verdict": entry["expected_verdict"], "bad": bad, "good": good,
            "bad_binary_sha256": entry["target_binary_sha256"],
            "good_binary_sha256": None,
            "passed": validation_passed(entry, bad["verdict"], good["verdict"]),
        }
    trigger = bytes.fromhex(entry["known_trigger_hex"])
    bad_spec = build_variant(entry, good=False)
    good_spec = build_variant(entry, good=True)
    bad = verifier.validate(bad_spec, str(REPO), trigger, entry["claim"], timeout=30)
    good = verifier.validate(good_spec, str(REPO), trigger, entry["claim"], timeout=30)
    bad_outcome = _outcome(bad)
    good_outcome = _outcome(good)
    return {
        "target": entry["target"],
        "supported": entry["supported"],
        "expected_verdict": entry["expected_verdict"],
        "bad": bad_outcome,
        "good": good_outcome,
        "bad_binary_sha256": _sha256(bad_spec.binary_path),
        "good_binary_sha256": _sha256(good_spec.binary_path),
        "passed": validation_passed(entry, bad.verdict, good.verdict),
    }


def validate(matrix: dict, target: str | None = None) -> dict:
    records = []
    for entry in matrix["targets"]:
        if entry["status"] != "ready" or (target and entry["target"] != target):
            continue
        records.append(validate_entry(entry))
    if target and not records:
        raise ValueError(f"no ready oracle entry for {target}")
    return {
        "schema_version": 1,
        "matrix_sha256": _sha256(MATRIX) if MATRIX.exists() else None,
        "code": {"head": _head(), "generator_sha256": _sha256(Path(__file__))},
        "complete": matrix["unvalidated_count"] == 0 and len(records) == len(matrix["targets"]),
        "validated": len(records),
        "passed": sum(record["passed"] for record in records),
        "records": records,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="bench.juliet100_oracle")
    parser.add_argument("command", choices=["inventory", "validate"])
    parser.add_argument("--target")
    args = parser.parse_args(argv)
    matrix = build_inventory()
    _atomic_json(MATRIX, matrix)
    if args.command == "inventory":
        print(json.dumps({key: matrix[key] for key in
                          ("supported_count", "unsupported_count", "unvalidated_count", "frozen")},
                         sort_keys=True))
        return 0
    report = validate(matrix, args.target)
    if report["complete"] and report["passed"] == report["validated"]:
        matrix["frozen"] = True
        _atomic_json(MATRIX, matrix)
        report["matrix_sha256"] = _sha256(MATRIX)
        report["frozen"] = True
    _atomic_json(REPORT, report)
    print(json.dumps({key: report[key] for key in ("validated", "passed", "complete")},
                     sort_keys=True))
    return 0 if report["passed"] == report["validated"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
