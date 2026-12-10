"""Sandboxed executor for a harness.py — runs it as a subprocess with a
wall-clock timeout and parses the final JSON outcome line from stdout.

The harness imports ``from angrllm.outcome import emit``; we put the repo root
on PYTHONPATH so that resolves. We deliberately run the harness with the same
interpreter that launched us (the .venv that has angr installed).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = str(Path(__file__).resolve().parent.parent)


def run_harness(harness_path: str, timeout: int = 120) -> dict:
    harness_path = str(Path(harness_path).resolve())
    env = os.environ.copy()
    env["PYTHONPATH"] = REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")

    try:
        proc = subprocess.run(
            [sys.executable, harness_path],
            capture_output=True, text=True, timeout=timeout, env=env,
        )
    except subprocess.TimeoutExpired as e:
        return {
            "outcome": "timeout",
            "description": f"Subprocess exceeded {timeout}s",
            "_stdout_tail": (e.stdout or "")[-2000:],
            "_stderr_tail": (e.stderr or "")[-2000:],
        }

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""

    last_json = None
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                cand = json.loads(line)
                if "outcome" in cand:
                    last_json = cand
                    break
            except json.JSONDecodeError:
                continue

    if proc.returncode != 0 and last_json is None:
        return {
            "outcome": "python_error",
            "description": "Harness exited non-zero with no outcome line.",
            "exit_code": proc.returncode,
            "_stderr_tail": stderr[-2000:],
            "_stdout_tail": stdout[-2000:],
        }
    if last_json is None:
        return {
            "outcome": "no_outcome_emitted",
            "description": "Harness ran but printed no JSON outcome line.",
            "_stdout_tail": stdout[-2000:],
            "_stderr_tail": stderr[-2000:],
        }

    last_json["_stdout_tail"] = stdout[-2000:]
    last_json["_stderr_tail"] = stderr[-2000:]
    return last_json


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("harness")
    ap.add_argument("--timeout", type=int, default=120)
    args = ap.parse_args()
    print(json.dumps(run_harness(args.harness, args.timeout), indent=2))


if __name__ == "__main__":
    main()
