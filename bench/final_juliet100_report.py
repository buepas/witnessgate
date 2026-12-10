"""Final assembly for the Juliet100 supported-set goal.

Combines the final per-target rows across a run chain (later --rows dirs
override earlier ones per target) into ONE 85-target evaluation, checks
witness provenance for every row (harness record vs witness.bin vs
verification.json), and — with --execute-replay — replays every witness
through the unchanged gate against its staged build variant.

Paths inside the report are relative to the results root, so a fresh checkout
reproduces the report byte-identically given the same results tree.

    PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m bench.final_juliet100_report \
      --results-root bench/results \
      --rows 20261202_113956_juliet100_supported_continuation \
      --rows 20261202_135559_juliet100_supported \
      --execute-replay --out 20261202_final_juliet100_supported
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

from bench import juliet100_oracle
from bench.run_juliet100_smoke import classify_row
from bench.run_juliet100_supported import supported_entries

REPO = Path(__file__).resolve().parent.parent

_HARNESS_RE = re.compile(
    r'\{"outcome": "result_candidate", "witness_hex": "([0-9a-f]+)", '
    r'"claim": (\{.*?\}), "description":.*?"input_source": "(\w+)", '
    r'"witness_sha256": "([0-9a-f]+)"\}')


def combine_rows(results_root: Path, run_ids: list[str]) -> dict[str, dict]:
    """Final row per target; later runs override. Only full rows with a target."""
    combined: dict[str, dict] = {}
    for run_id in run_ids:
        source = results_root / run_id / "supported_results.json"
        if not source.exists():
            raise FileNotFoundError(f"no supported_results.json in {run_id}")
        data = json.loads(source.read_text())
        for row in data.get("rows", []):
            name = row.get("target")
            if name:
                combined[name] = row
    return combined


def _harness_record(run_dir: Path) -> tuple[bytes, dict, str, str]:
    """(witness, claim, input_source, recorded_sha256) from a run's harness."""
    harness = (run_dir / "harness.py").read_text()
    match = _HARNESS_RE.search(harness)
    if not match:
        raise ValueError(f"no witness record in {run_dir}/harness.py")
    witness_hex, claim_json, input_source, recorded_sha = match.groups()
    return bytes.fromhex(witness_hex), json.loads(claim_json), input_source, recorded_sha


def witness_provenance(row: dict, repo_root: Path = REPO) -> dict:
    """Cross-check harness record, witness.bin and verification.json of a run."""
    run_dir = repo_root / row["run"]
    witness, claim, input_source, harness_sha = _harness_record(run_dir)
    digest = hashlib.sha256(witness).hexdigest()
    if digest != harness_sha:
        raise ValueError(f"{row['target']}: harness sha does not match its bytes")
    witness_file = (run_dir / "witness.bin").read_bytes()
    if hashlib.sha256(witness_file).hexdigest() != digest:
        raise ValueError(f"{row['target']}: witness.bin does not match the harness record")
    verification = json.loads((run_dir / "verification.json").read_text())
    if verification.get("verdict") not in ("verified", "crash_verified"):
        raise ValueError(f"{row['target']}: verification verdict "
                         f"{verification.get('verdict')!r} is not an acceptance")
    if not verification.get("reproduced") or not verification.get("benign_clean"):
        raise ValueError(f"{row['target']}: gate did not confirm reproduction "
                         "with a clean benign control")
    return {
        "witness_sha256": digest,
        "witness_len": len(witness),
        "claim": claim,
        "input_source": input_source,
        "verdict": verification["verdict"],
        "gate_detail": verification.get("detail", ""),
    }


def replay_witness(row: dict, provenance: dict, *, repo_root: Path = REPO,
                     timeout: int = 60) -> str:
    """Re-run the unchanged gate on the exact witness against its staged build."""
    from angrllm.spec import Spec
    from angrllm import verifier
    run_dir = repo_root / row["run"]
    witness, claim, _src, _sha = _harness_record(run_dir)
    target_dir = run_dir.parent.parent  # runs/<id>/ -> staged target dir
    spec = Spec.load(target_dir)
    result = verifier.validate(spec, str(repo_root), witness, provenance["claim"],
                               timeout=timeout)
    if result.verdict != provenance["verdict"]:
        raise ValueError(f"{row['target']}: replay verdict {result.verdict!r} "
                         f"!= recorded {provenance['verdict']!r}")
    return result.verdict


def build_report(results_root: Path, run_ids: list[str], *, replay: bool,
                   repo_root: Path = REPO) -> dict:
    matrix = juliet100_oracle.build_inventory()
    entries = supported_entries(matrix)
    names = [entry["target"] for entry in entries]
    combined = combine_rows(results_root, run_ids)
    missing = [name for name in names if name not in combined]
    if missing:
        raise ValueError(f"no final row for: {missing}")
    rows = []
    for name in names:
        row = combined[name]
        cls = classify_row(row)
        if cls != "solved":
            raise ValueError(f"{name}: final class {cls!r} is not solved")
        provenance = witness_provenance(row, repo_root)
        entry = {
            "target": name,
            "class": cls,
            "run": row["run"],
            "attempts": row.get("attempts", []),
            **provenance,
        }
        if replay:
            entry["replay_verdict"] = replay_witness(row, provenance, repo_root=repo_root)
        rows.append(entry)
    per_run = {}
    for run_id in run_ids:
        summary_path = results_root / run_id / "supported_summary.json"
        if summary_path.exists():
            summary = json.loads(summary_path.read_text())
            per_run[run_id] = {"code": summary.get("code"), "verdict": summary.get("verdict")}
    return {
        "suite": "juliet100_supported_final",
        "matrix_sha256": juliet100_oracle._sha256(juliet100_oracle.MATRIX),
        "source_runs": run_ids,
        "source_run_code": per_run,
        "solved": len(rows),
        "n_targets": len(names),
        "replay": replay,
        "rows": rows,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="bench.final_juliet100_report")
    parser.add_argument("--results-root", type=Path, default=REPO / "bench" / "results")
    parser.add_argument("--rows", action="append", required=True, metavar="RUN_ID",
                        help="run id under the results root, in override order")
    parser.add_argument("--execute-replay", action="store_true",
                        help="re-run the gate on every witness (docker)")
    parser.add_argument("--repo-root", type=Path, default=REPO,
                        help="checkout the run/witness paths are resolved against; "
                        "point at the original tree for fresh-checkout reproduction")
    parser.add_argument("--out", default=None,
                        help="output run id under the results root")
    args = parser.parse_args(argv)

    report = build_report(args.results_root, args.rows, replay=args.execute_replay,
                          repo_root=args.repo_root)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    digest = hashlib.sha256(text.encode()).hexdigest()
    print(f"REPORT_SHA256={digest}")
    print(f"SOLVED={report['solved']}/{report['n_targets']} REPLAY={report['replay']}")
    print(f"MATRIX_SHA256={report['matrix_sha256']}")
    for row in report["rows"]:
        line = (f"ROW={row['target']} claim={row['claim']['type']} "
                f"verdict={row['verdict']} witness={row['witness_sha256'][:12]}")
        if args.execute_replay:
            line += f" replay={row['replay_verdict']}"
        print(line)
    if args.out:
        out = args.results_root / args.out
        if out.exists() and any(out.iterdir()):
            raise FileExistsError("out id must name a fresh output directory")
        out.mkdir(parents=True)
        (out / "final_report.json").write_text(text)
        print(f"WRITTEN={out}/final_report.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
