#!/usr/bin/env python3
"""Build latexdiff PDFs (main_diff.pdf) for IFIP SEC 2027 paper and P8 report.

Usage:
    python3 scripts/build_diff_pdfs.py --base c8b281b1e
"""
from __future__ import annotations

import argparse
import re
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

TARGETS = [
    ("ifipsec2027", REPO / "paper" / "ifipsec2027" / "main.tex"),
    ("p8", REPO / "paper" / "p8" / "main.tex"),
]


def _sanitize_booktabs(src: str) -> str:
    """Prevent latexdiff DIFaddbegin/DIFdelbegin before booktabs rules from causing Misplaced \\noalign."""
    # Unwrap \DIFadd{\midrule} / \DIFdel{\midrule} etc.
    src = re.sub(r"\\DIF(?:add|del)\{(\\(?:top|mid|bottom)rule)\}", r"\1", src)
    # Remove DIF*begin / DIF*end immediately preceding a booktabs rule
    src = re.sub(r"(\\DIF(?:add|del)(?:begin|end)(?:FL)?\s*)+(\\(?:top|mid|bottom)rule)", r"\2", src)
    # Restore row break if latexdiff commented out trailing \\ of a deleted row right before a booktabs rule
    src = re.sub(
        r"(%DIFDELCMD < [^\n]*\\\\\n(?:%DIFDELCMD < %%%\n)*)(\\(?:mid|bottom)rule)",
        r"\1\\\\\n\2",
        src,
    )
    # Use clean straight underline instead of wavy uwave for readability
    src = src.replace(
        r"\providecommand{\DIFadd}[1]{{\protect\color{blue}\uwave{#1}}}",
        r"\providecommand{\DIFadd}[1]{{\protect\color{blue}\underline{#1}}}",
    )
    return src


def build_one(name: str, tex_path: Path, base_ref: str) -> Path:
    rel = tex_path.relative_to(REPO).as_posix()
    old_tex = subprocess.check_output(
        ["git", "-C", str(REPO), "show", f"{base_ref}:{rel}"],
        text=True,
    )
    diff_tex = tex_path.parent / "main_diff.tex"
    diff_pdf = tex_path.parent / "main_diff.pdf"
    with tempfile.NamedTemporaryFile("w", suffix=".tex", delete=False) as tf:
        tf.write(old_tex)
        old_path = Path(tf.name)
    try:
        cmd = [
            "latexdiff",
            "--encoding=utf8",
            "--type=UNDERLINE",
            "--math-markup=0",
            "--disable-citation-markup",
            "--graphics-markup=none",
            "--config=PICTUREENV=(?:picture|DIFnomarkup|tikzpicture)[\\w\\d*@]*",
            "--append-context2cmd=abstract,parbox",
            "--exclude-textcmd=section,subsection,subsubsection,paragraph,caption,tool,run,sys",
            "--exclude-safecmd=tool,run,sys,toprule,midrule,bottomrule,resizebox",
            str(old_path),
            str(tex_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        diff_src = _sanitize_booktabs(proc.stdout)
        diff_tex.write_text(diff_src)
        res = subprocess.run(
            ["tectonic", str(diff_tex)],
            cwd=str(tex_path.parent),
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            # Fallback: COLOR-only markup (avoids ulem fragility on nested commands)
            print(f"[{name}] UNDERLINE compile failed; retrying with --type=CFONT (color-only)...", flush=True)
            cmd_color = [c if not c.startswith("--type=") else "--type=CFONT" for c in cmd]
            proc2 = subprocess.run(cmd_color, capture_output=True, text=True, check=True)
            diff_tex.write_text(_sanitize_booktabs(proc2.stdout))
            res2 = subprocess.run(
                ["tectonic", str(diff_tex)],
                cwd=str(tex_path.parent),
                capture_output=True,
                text=True,
            )
            if res2.returncode != 0:
                print(res2.stdout[-1500:])
                print(res2.stderr[-1500:])
                raise RuntimeError(f"tectonic failed for {name}")
        print(f"[{name}] Built {diff_pdf} ({diff_pdf.stat().st_size // 1024} KiB)", flush=True)
    finally:
        old_path.unlink(missing_ok=True)
        diff_tex.unlink(missing_ok=True)
    return diff_pdf


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="HEAD~1", help="Git ref to diff against (default: HEAD~1)")
    args = ap.parse_args()
    for name, path in TARGETS:
        build_one(name, path, args.base)


if __name__ == "__main__":
    main()
