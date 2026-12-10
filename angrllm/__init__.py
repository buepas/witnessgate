"""angrllm — a standalone agentic harness that drives angr to find and
*verify* memory-safety vulnerabilities in C/C++ binaries.

This is the Path B realization of the project described in
``angr_harness_v1.md`` and ``notes/SYNTHESIS.md``: instead of a Claude Code
skill, it is its own Python program that runs the Sailor-style
explore -> author -> refine loop, calling the Claude API directly (or a
deterministic scripted proposer for offline testing).

The load-bearing contribution over V1 is the **verification gate**: a
``crash_detected`` is never trusted on angr's word alone. Every candidate
witness is replayed against the real binary and must produce an actual fatal
signal (and, when run natively, a captured faulting RIP), while a benign
control input must NOT crash. This is what kills the V1 false positive (an
all-zero "witness" that never reproduced).
"""

__version__ = "0.1.0"


def _load_dotenv() -> None:
    """Load KEY=VALUE lines from a gitignored <repo>/.env on import, so
    ANTHROPIC_API_KEY reaches the anthropic proposer for every entry point
    (CLI, orchestrator, hunt) — not just the web server. Values are never logged
    and existing environment variables win (setdefault)."""
    import os
    from pathlib import Path
    envf = Path(__file__).resolve().parent.parent / ".env"
    if not envf.exists():
        return
    for line in envf.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()
