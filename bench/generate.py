"""Generate a parametrized corpus of input-driven CWE-120 overflows.

This is the runnable, non-contaminated benchmark (SYNTHESIS.md E.3: avoid
Juliet memorization). It synthesizes many small targets varying the buffer
size, the input source (argv/stdin), and the call depth to the sink, then
compiles them to -no-pie -fno-stack-protector x86-64 ELFs via Docker and emits
a spec.json each. Run bench.run_bench over the generated manifest.

    python -m bench.generate            # write sources + specs
    python -m bench.generate --build    # also compile via docker
"""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GEN_ROOT = REPO / "targets" / "gen"

BUF_SIZES = [16, 32, 64]
SOURCES = ["argv1", "stdin"]
DEPTHS = [1, 2]


def _c_source(bufsize: int, source: str, depth: int) -> str:
    # The sink (strcpy) lives in `leaf`; depth controls how many frames above it.
    chain = ""
    if depth >= 2:
        chain = "void mid(const char*s){ if(s[0]) leaf(s); }\n"
        call_from_main = "mid"
    else:
        call_from_main = "leaf"

    if source == "argv1":
        reader = (
            "int main(int argc,char**argv){\n"
            "  if(argc<2){fprintf(stderr,\"usage\\n\");return 1;}\n"
            f"  {call_from_main}(argv[1]);\n"
            "  return 0;\n}\n"
        )
    else:  # stdin
        reader = (
            "int main(void){\n"
            "  char line[256];\n"
            "  if(!fgets(line,sizeof(line),stdin)) return 1;\n"
            "  line[strcspn(line,\"\\n\")]=0;\n"
            f"  {call_from_main}(line);\n"
            "  return 0;\n}\n"
        )

    return (
        "#include <stdio.h>\n#include <string.h>\n"
        f"void leaf(const char*s){{ char buf[{bufsize}]; strcpy(buf,s); printf(\"%s\",buf); }}\n"
        + chain + reader
    )


def _spec(bufsize: int, source: str) -> dict:
    return {
        "binary": "bin/prog",
        "cwe": "CWE-120",
        "sink_function": "leaf",
        "sink_description": f"strcpy into a {bufsize}-byte stack buffer (source={source})",
        "entry_function": "main",
        "buffer_size_bytes": bufsize,
        "pseudocode": "decompiled.c",
        "symbols": "symbols.json",
        "exec": {"mode": "docker", "platform": "linux/amd64", "image": "gcc:13",
                 "input_source": source, "benign_input": "AAAA"},
        "expected_outcome": "crash_verified",
    }


def generate() -> list[str]:
    names = []
    for bufsize in BUF_SIZES:
        for source in SOURCES:
            for depth in DEPTHS:
                name = f"gen_{source}_b{bufsize}_d{depth}"
                tdir = GEN_ROOT / name
                (tdir / "src").mkdir(parents=True, exist_ok=True)
                (tdir / "bin").mkdir(parents=True, exist_ok=True)
                (tdir / "src" / "prog.c").write_text(_c_source(bufsize, source, depth))
                (tdir / "spec.json").write_text(json.dumps(_spec(bufsize, source), indent=2))
                names.append(f"targets/gen/{name}")
    (GEN_ROOT / "manifest.json").write_text(json.dumps({"targets": names}, indent=2))
    return names


def build(names: list[str]) -> None:
    script = "set -e\nCFLAGS='-O0 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 -Wno-deprecated-declarations'\n"
    for t in names:
        script += f"gcc $CFLAGS -o {t}/bin/prog {t}/src/prog.c\n"
    script += "echo built ${#}\n"
    subprocess.run(
        ["docker", "run", "--rm", "--platform", "linux/amd64",
         "-v", f"{REPO}:/work", "-w", "/work", "gcc:13", "bash", "-c", script],
        check=True)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bench.generate")
    ap.add_argument("--build", action="store_true")
    args = ap.parse_args(argv)
    names = generate()
    print(f"generated {len(names)} targets under targets/gen/")
    if args.build:
        build(names)
        print("built all via docker")
    print("manifest: targets/gen/manifest.json")


if __name__ == "__main__":
    main()
