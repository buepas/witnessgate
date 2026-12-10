"""Reproduce a saved agent witness, without a model account or angr.

Requires Python 3.10+ and a C compiler with AddressSanitizer. The source is
included to rebuild a native demonstration binary, not supplied to an agent.
"""
import json
import shutil
import subprocess
from pathlib import Path

from angrllm.spec import ExecConfig, Spec
from angrllm.verifier import validate

ROOT = Path(__file__).resolve().parents[1]


def main():
    fixture = ROOT / "examples" / "strcpy_replay"
    build = ROOT / ".angrllm_tmp" / "replay_demo"
    build.mkdir(parents=True, exist_ok=True)
    compiler = shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        raise SystemExit("A C compiler with AddressSanitizer is required.")
    subprocess.run([compiler, "-O0", "-g", "-fsanitize=address", "-fno-stack-protector",
                    str(fixture / "prog.c"), "-o", str(build / "prog_asan")], check=True)
    witness = bytes.fromhex((fixture / "witness.hex").read_text())
    spec = Spec("strcpy-replay", build, "prog_asan",
                ExecConfig(benign_input="AAAA", oracle_binary="prog_asan"),
                prop={"type": "oob_write"})
    (build / "spec.json").write_text(json.dumps({"binary": "prog_asan",
        "exec": {"mode": "native", "input_source": "argv1", "benign_input": "AAAA", "oracle_binary": "prog_asan"},
        "property": {"type": "oob_write"}}, indent=2) + "\n")
    (build / "witness.bin").write_bytes(witness)
    accepted = validate(spec, str(ROOT), witness)
    rejected = validate(spec, str(ROOT), b"\x00" * 80)
    (build / "verification.json").write_text(json.dumps(accepted.to_dict(), indent=2) + "\n")
    print("Saved agent witness: strcpy_argv/20261023_084825")
    print("Replay: native ASan build; no model call")
    print(f"Witness: {accepted.asan_error}; {accepted.asan_access}")
    print(f"Benign: {'exit 0' if accepted.benign_clean else 'failed'}")
    print(f"Verdict: {accepted.verdict} ({accepted.property_type})")
    print(f"80 zero bytes: {rejected.verdict}")
    if accepted.verdict != "verified" or rejected.verdict != "false_positive":
        raise SystemExit("Replay demo failed; inspect .angrllm_tmp/replay_demo/verification.json")


if __name__ == "__main__":
    main()
