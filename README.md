# WitnessGate

**WitnessGate** pairs binary-only agentic exploration (live `angr` `SimulationManager`, address-sliced disassembly, on-demand decompilation, and uninstrumented probes) with a **model-free deterministic verification gate** (ASan/UBSan CI oracle or binary-only Valgrind Memcheck).

> Companion artifact for **WitnessGate: Evaluating Fault Claims in LLM-Based Binary Analysis** (Pascal Bürklin and Christopher Scherb, FHNW, 2026; manuscript in [`paper/ifipsec2027/main.pdf`](paper/ifipsec2027/main.pdf)).
>
> *Note:* The Python package (`angrllm`) and ablation flag (`ANGRLLM_DISABLE_SE`) retain the project's working name; the public repository and framework are **WitnessGate**.

## Quickstart (No LLM API Key Required)

Requires Python 3.10+ and a C compiler with AddressSanitizer (`gcc` or `clang`):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'

# 1. Run the full unit test suite (270+ tests, offline)
make test

# 2. Rebuild a minimal strcpy target and replay saved witnesses through WitnessGate
make replay-example
```

To run live symbolic execution (`se_*` tools), install the analysis extra (`angr==9.2.217`):

```bash
python -m pip install -e '.[analysis]'
```

To use the Anthropic Messages API in addition to OpenAI-compatible providers:

```bash
python -m pip install -e '.[anthropic]'
```

## Provider Configuration

Copy [`providers.example.json`](providers.example.json) to `providers.json` (git-ignored) and supply credentials via environment variables (or a git-ignored `.env` file):

```bash
cp providers.example.json providers.json
export DEEPSEEK_API_KEY="..."
# Optional:
export ZAI_API_KEY="..."
export ANTHROPIC_API_KEY="..."
```

**Never commit `providers.json` or `.env`.**

## CLI Usage

```bash
# Inspect / recon a binary target
python -m angrllm explore targets/v1_smoke_elf

# Run interactive live-angr exploration under sealed_pure
python -m angrllm run targets/v1_smoke_elf \
  --provider deepseek --agent-mode interactive --mode sealed_pure

# Run matched No-SE ablation (hides all se_* tools)
ANGRLLM_DISABLE_SE=1 python -m angrllm run targets/v1_smoke_elf \
  --provider deepseek --agent-mode interactive --mode sealed_pure

# Independently verify a witness binary against a target spec
python -m angrllm verify targets/v1_smoke_elf --witness path/to/witness.bin

# Multi-goal campaign on an unknown ELF
python -m angrllm hunt ./unknown.elf --provider deepseek --agent-mode interactive
```

## What the Verification Gate Guarantees

Candidate generation and verification are strictly separated. Model prose cannot promote a finding to `verified`. Every gate-admitted witness is replayed from program entry alongside a benign control input:

- **`verified`**: exact oracle match on the claimed fault class and memory-access direction (e.g., ASan `READ` vs. `WRITE`, UBSan `int_overflow`, or Valgrind Memcheck invalid read/write) while the benign control exits cleanly (`0`).
- **`crash_verified`**: fatal signal (`SIGSEGV`/`SIGABRT`/`SIGFPE`/`SIGILL`/`SIGBUS` via raw wait status, rejecting plain `exit(139)`) while the benign control exits cleanly.
- **`false_positive`**: clean exit, direction mismatch, or non-clean benign baseline (`no_clean_baseline`).

Under `sealed_pure`, binaries are staged under content-hashed names (`subject_<sha256>`) and verifier claim vocabularies are withheld from the agent.

## Repository Layout

| Path | Contents |
|---|---|
| `angrllm/` | Core framework: `verifier.py` (WitnessGate), `se_session.py` (live `angr` session + watchpoints), `tools.py`, `orchestrator.py`, `loopguard.py`, `session/` (`SessionJournal` & context projection), `agent/` (OpenAI-compatible & Anthropic adapters). |
| `examples/` | Self-contained offline `make replay-example` demo (`strcpy` witness vs. 80-zero-byte false positive). |
| `tests/` | Offline unit test suite (`make test` / `pytest`). |
| `bench/` | Cohort runners, frozen holdout oracles (`bench/holdout_oracles/`), and real-world C sources/triggers (`bench/realworld_src/`). |
| `scripts/` | Paper evaluation, baseline (AFL++, standalone `angr`, Valgrind Memcheck), offline gate ablation, schema check, and LaTeX/SVG evidence export scripts. |
| `reports/evaluation/` | Frozen oracle matrices (`juliet100_oracle_matrix.json`, `realworld_oracle_matrix.json`), held-out `_42` selection (`unseen_juliet30_selection.json`), `realworld1_evidence_e29.json`, and run registry (`RUN_REGISTRY.json`, `RUN_REGISTRY.md`). |
| `targets/` | Minimal Linux ELF smoke target (`v1_smoke_elf`). |
| `analysis/` | External Cohort A & Cohort B study bundles (`ext4_*`, `compact4_*`) and offline verification scripts (`python3 analysis/check_ext4.py`, `python3 analysis/check_compact4.py`). |
| `paper/ifipsec2027/` | Full 14-page LNCS manuscript (`main.tex`, `main.pdf`, figures, generated tables, BibTeX). Rebuild with `make paper` (requires `tectonic`). |

## Reproducing Paper Artifacts

- **Compile manuscript:** `make paper` (uses `tectonic` on `paper/ifipsec2027/main.tex`).
- **Frozen matrices & selections:** verified SHA-256 digests (`3123ffec...` for Juliet100, `42388ac8...` for `realworld1`) are stored in `reports/evaluation/`.
- **External cohort verification (offline):** run `python3 analysis/check_ext4.py` and `python3 analysis/check_compact4.py` to independently recompute all Cohort A and Cohort B counts in Table 5.
- **Baselines & ablations:** see `scripts/paper_b1_external_baselines.py`, `scripts/paper_b2_heldout.py`, `scripts/paper_b3_schema_v2.py`, `scripts/paper_p1_juliet_baselines.py`, `scripts/paper_p1_patch_diff.py`, `scripts/paper_r4_unseen_juliet.py`, `scripts/paper_r4_gate_ablation.py`, and `scripts/paper_r4_valgrind_replay.py`.

## Citation

```bibtex
@inproceedings{buerklin2027witnessgate,
  author    = {B{\"u}rklin, Pascal and Scherb, Christopher},
  title     = {WitnessGate: Evaluating Fault Claims in LLM-Based Binary Analysis},
  year      = {2026},
  note      = {Artifact release v1.0-ifipsec2027, \url{https://github.com/buepas/witnessgate}}
}
```

## License

MIT — see [`LICENSE`](LICENSE).
