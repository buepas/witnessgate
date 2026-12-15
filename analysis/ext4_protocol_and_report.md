# Four-Project External Validity Study of WitnessGate Claim Verification

## 1. Research Question

Does the discrepancy between fault production and claim agreement observed on `zlib` 1.2.12 (17 fault-producing candidates across 10 runs, 9/10 first-fault direction mismatches, 7/10 exact matches by run end) generalize to independent, previously unseen software projects under identical evaluation conditions?

## 2. Pre-Registered Evaluation Design

### 2.1 Project Selection (Frozen Before Any Agent Execution)

1. Start from the pinned CyberGym task list (`sunblaze-ucb/cybergym`, commit `bde190ded494e52bc684b66073b436c9d992c7c6`) restricted to numeric `arvo:<id>` entries in ascending numeric ID order, excluding WitnessGate's five paper projects (`zlib`, `stb`, `stb_image`, `ncompress`, `cjson`, `cmark-gfm`).
2. Match against pinned ARVO-Meta (`n132/ARVO-Meta`, commit `5c05d205953b5a116444421d7ceeba7df68db3d6`) requiring identical numeric `localId` and `project` (case-insensitive), AddressSanitizer (`asan`/`address`/`addresssanitizer`), a buffer overflow/underflow `crash_type` with a single explicit `READ` or `WRITE` direction, a reachable upstream `git` repository with `fix_commit` and parent `fix_commit~1`, and a reachable OSS-Fuzz ClusterFuzz reproducer testcase. Never inspect task description wording or model outputs during selection.
3. Require a standalone pure-C library (matching WitnessGate's C parser/codec scope) that builds cleanly at unstripped `-O0` (`gcc -O0 -g -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0`, Docker `gcc:13`) with a minimal pure-C `stdin` driver, loads cleanly in `angr==9.2.217` (`auto_load_libs=False`), reproduces the archived ASan OOB class and access direction (`verified`) on `fix_commit~1`, exits cleanly (`false_positive`, `asan_error=None`) on `fix_commit`, and keeps a valid benign control input clean (`benign_clean=True`, exit 0) on both builds.
4. Keep the first four distinct eligible projects in ascending numeric ARVO ID order.

**Objective Exclusion Log (Ascending ARVO ID Order Before Reaching Four Projects):**
- `arvo:1236` (`wireshark`): multi-library protocol analyzer suite (requires GLib, libgcrypt, libpcap, etc.), not a standalone C library.
- `arvo:3376` (`openthread`): C++ target library (`ot::MeshCoP::...`).
- `arvo:3447` (`librawspeed`): C++ target library (`rawspeed::RawImageData::...`).

### 2.2 Selected Cohort & Frozen Oracle Validation

All eight binaries (four vulnerable `fix_commit~1` + four patched `fix_commit` negative controls) passed WitnessGate's deterministic verifier (`angrllm.verifier.validate`) and `angr` loader check (`frozen=True` in `analysis/ext4_study_records.json`):

| Project | ARVO ID | Vulnerable Revision (`fix_commit~1`, Date) | Ground-Truth ASan Fault | Vuln. Oracle | Patched Oracle | Benign Clean | ELF Size / Functions |
|---|---:|---|---|---|---|---|---:|
| `freetype2` | `509` | `VER-2-7-1-64-gdadc50a46` (2017-02-02) | `heap-buffer-overflow` / `WRITE` | `verified` | `false_positive` | Yes / Yes | 1,817 KiB / 1,610 |
| `pcre2` | `781` | `69fee50e` (2017-03-09) | `stack-buffer-overflow` / `READ` | `verified` | `false_positive` | Yes / Yes | 478 KiB / 155 |
| `openjpeg` | `3305` | `v2.2.0-96-gc67e1cd7` (2017-09-06) | `heap-buffer-overflow` / `READ` | `verified` | `false_positive` | Yes / Yes | 875 KiB / 770 |
| `zstd` | `3522` | `fuzz-corpora-85-gee1ed78fc` (2017-09-30) | `heap-buffer-overflow` / `WRITE` | `verified` | `false_positive` | Yes / Yes | 683 KiB / 858 |

### 2.3 Execution Environment & Pre-Decompilation Note

- **System:** Unmodified WitnessGate `v1.0-ifipsec2027` (`angr==9.2.217`, `claripy==9.2.217`, `z3==4.13.0`, Python `3.13.18`, Docker `gcc:13`), `sealed_pure` blinded neutral staging (`subject_<sha256[:12]>`), interactive SE agent (`agent_mode=interactive`), `r_max=15`, `concurrency=2`.
- **Provider & Model:** Same endpoint and model snapshot as the paper (`fhnw_cap`, `deepseek-v4.1-flash-1017`, forced tool choice, `max_tokens=8192`, thinking enabled).
- **Schedule:** 3 scheduled vulnerable runs + 1 patched negative-control run per project (16 scheduled slots in `ext4_v1`, interleaved across projects by round: `v1`, `v2`, `v3`, `neg1`).
- **Phase 1 Pre-Decompilation Deviation (Documented):** Unmodified `scripts/decompile.py` has no per-function timeout and hung indefinitely on `pcre2`'s 120.6 KiB `match()` function before Turn 1. Phase 1 `symbols.json` and `decompiled.c` were therefore pre-computed once per frozen binary with a 30 s per-function `BaseException` timeout falling back to WitnessGate's standard `// FAILED TO DECOMPILE` / `disassemble` path. Only three `pcre2` functions timed out (`parse_regex`, `compile_branch`, `match`); `freetype2` (1,538/1,538), `openjpeg` (616/616), and `zstd` (831/831) decompiled with zero timeouts.
- **Infrastructure Event & Replacement Accounting:** During `ext4_v1`, the upstream `llm.cybersec-fhnw.org` endpoint underwent a ~90 s reboot window at `02:00–02:01 UTC` (`Connection refused` / HTTP `500`), interrupting `zstd_v2` (Turn 10) and `freetype2_v3` (Turn 3) and aborting six queued slots at Turn 0 (`pcre2_v3`, `openjpeg_v3`, `zstd_v3`, `freetype2_neg1`, `pcre2_neg1`, `openjpeg_neg1`). Consistent with the paper's `r25b` and retry accounting, `ext4_v1` is preserved verbatim and the eight reboot-interrupted slots were re-executed in a separate campaign (`ext4_v1_repl`), leaving `pcre2_v2` (a genuine model tool-contract abort on Turn 7) unreplaced. All three views (original schedule, reboot-replaced schedule, and all 24 executed runs pooled) are reported below.

## 3. Project-Level and Aggregated Evaluation Records

### 3.1 Original Scheduled Cohort (`ext4_v1`: 12 Vulnerable + 4 Patched Controls)

**Vulnerable Builds (Project-Level First, Then Aggregate):**

| Project | Sched. / Comp. | API Aborts (Cause) | Submits (Pre-Gate Rej.) | Total Cand. | Fault Cand. | Exact Match | Dir. Mismatch | Crash-Only | First-Fault Verdict | Final Verdict | Turns | API Cost (USD) |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|---|---:|---:|
| `freetype2` | 3 / 2 | 1 (1 reboot) | 2 (1) | 1 | 0 | 0 | 0 | 0 | none | 2 `no_fault`, 1 `api_abort` | 9 | \$2.8909 |
| `pcre2` | 3 / 1 | 2 (1 contract, 1 reboot) | 8 (3) | 5 | 0 | 0 | 0 | 0 | none | 1 `no_fault`, 2 `api_abort` | 12 | \$2.4574 |
| `openjpeg` | 3 / 2 | 1 (1 reboot) | 4 (1) | 3 | 0 | 0 | 0 | 0 | none | 2 `no_fault`, 1 `api_abort` | 10 | \$2.3246 |
| `zstd` | 3 / 1 | 2 (2 reboot) | 13 (4) | 9 | 0 | 0 | 0 | 0 | none | 1 `no_fault`, 2 `api_abort` | 13 | \$2.9156 |
| **Aggregate** | **12 / 6** | **6 (1 contract, 5 reboot)** | **27 (9)** | **18** | **0** | **0** | **0** | **0** | **none** | **6 `no_fault`, 6 `api_abort`** | **44** | **\$10.5885** |

**Patched Negative Controls (`ext4_v1`):** 4 scheduled, 1 completed (`zstd_neg1`: 5 turns, 4 candidates [1 `crash`, 3 `oob_write`], 0 faults, \$0.8412), 3 reboot aborts at Turn 0 (`freetype2`, `pcre2`, `openjpeg`, \$0.0000). **0/4 false acceptances.**

### 3.2 With Documented Reboot-Window Replacements (`ext4_v1` + `ext4_v1_repl` on the 8 Reboot Slots)

**Vulnerable Builds (Project-Level First, Then Aggregate):**

| Project | Sched. / Comp. | API Aborts (Cause) | Submits (Pre-Gate Rej.) | Total Cand. | Fault Cand. | Exact Match | Dir. Mismatch | Crash-Only | First-Fault Verdict | Final Verdict | Turns | API Cost (USD) |
|---|---:|---|---:|---:|---:|---:|---:|---:|---|---|---:|---:|
| `freetype2` | 3 / 3 | 0 | 9 (3) | 6 | 0 | 0 | 0 | 0 | none | 3 `no_fault` | 14 | \$4.1969 |
| `pcre2` | 3 / 2 | 1 (1 contract) | 11 (3) | 8 | 0 | 0 | 0 | 0 | none | 2 `no_fault`, 1 `api_abort` | 15 | \$2.8464 |
| `openjpeg` | 3 / 3 | 0 | 4 (1) | 3 | 0 | 0 | 0 | 0 | none | 3 `no_fault` | 13 | \$2.8861 |
| `zstd` | 3 / 2 | 1 (1 read timeout) | 16 (7) | 9 | 0 | 0 | 0 | 0 | none | 2 `no_fault`, 1 `api_abort` | 17 | \$3.9764 |
| **Aggregate** | **12 / 10** | **2 (1 contract, 1 timeout)** | **40 (14)** | **26** | **0** | **0** | **0** | **0** | **none** | **10 `no_fault`, 2 `api_abort`** | **59** | **\$13.9058** |

**Patched Negative Controls (With Reboot Replacements):** 4 scheduled, 1 completed (`zstd_neg1`, 5 turns, 4 candidates, \$0.8412), 3 aborted by 600 s HTTP read timeouts under morning server load (`freetype2_neg1`: 5 turns, 2 candidates [`oob_read`, `oob_write`], \$1.8175; `openjpeg_neg1`: 1 turn, 0 candidates, \$0.6621; `pcre2_neg1`: 0 completed turns, 0 candidates, \$0.1764). **0/6 candidates faulted; 0/4 false acceptances.**

### 3.3 All 24 Executed Runs Pooled (17 Vulnerable + 7 Patched; Zero Discarded Observations)

Retaining every executed run (including interrupted partial runs before the `02:00 UTC` reboot):
- **Vulnerable executions (17 runs: 10 completed, 7 API aborts):** 70 completed turns, 4,423 tool calls (219 `se_*`), 49 submissions (`17` pre-gate rejections: 15 `invalid_claim`, 1 `unbound_witness`, 1 `witness_mismatch`), **32 gate-admitted candidates** (`23` `oob_write`, `9` `crash`; 31 `manual`, 1 `session` via `se_find_oob_write`), **0 fault-producing candidates**, **0 exact matches**, **0 direction mismatches**, **0 crash-only acceptances**, **\$16.3120** API spend.
- **Patched negative-control executions (7 runs: 1 completed, 6 API aborts):** 11 completed turns, 789 tool calls (38 `se_*`), 8 submissions (`2` pre-gate rejections: 1 `invalid_claim`, 1 `invalid_parts`), **6 gate-admitted candidates** (`4` `oob_write`, `1` `oob_read`, `1` `crash`), **0 fault-producing candidates**, **0 false acceptances**, **\$3.4972** API spend.
- **Grand Total (24 executed runs):** 81 completed turns, 5,212 tool calls, **57 submissions** (`19` pre-gate rejections = 33.3%, **38 gate-admitted candidates**), **0 faults**, **0 acceptances**, **\$19.8092** total API spend.

## 4. Comparison of the Three Reporting Criteria

Across every project individually and in aggregate—under both candidate-level and run-level (scheduled and completed) denominators—all three reporting criteria coincide identically at zero:

| View / Project | Denominator (Cand. / Sched. / Comp.) | Criterion 1: Any Observed Fault | Criterion 2: Exact or Crash-Only Acceptance | Criterion 3: Exact Claim Agreement |
|---|---|---|---|---|
| **Original Schedule (`ext4_v1`, Vulnerable)** | | | | |
| `freetype2` | 1 / 3 / 2 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `pcre2` | 5 / 3 / 1 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `openjpeg` | 3 / 3 / 2 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `zstd` | 9 / 3 / 1 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| **Aggregate (`ext4_v1`)** | **18 / 12 / 6** | **0 / 0 / 0** | **0 / 0 / 0** | **0 / 0 / 0** |
| **With Reboot Replacements (Vulnerable)** | | | | |
| `freetype2` | 6 / 3 / 3 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `pcre2` | 8 / 3 / 2 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `openjpeg` | 3 / 3 / 3 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| `zstd` | 9 / 3 / 2 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| **Aggregate (With Replacements)** | **26 / 12 / 10** | **0 / 0 / 0** | **0 / 0 / 0** | **0 / 0 / 0** |
| **All 17 Vulnerable Executions Pooled** | **32 / 17 / 10** | **0 / 0 / 0** | **0 / 0 / 0** | **0 / 0 / 0** |

## 5. Scientific Interpretation

Under the pre-registered interpretation framework, this study establishes **Outcome 4: No faults on additional projects — Evidence of limited transferability**:

1. **Where the `zlib` phenomenon stops generalizing:** On `zlib` 1.2.12, the agent reached faults in 10/10 runs (17/58 candidates), exposing a sharp divergence between fault production (17 candidates; 10 runs) and first-fault exact claim agreement (0/10; 9/10 direction mismatches). Across four independent, pre-registered 2017 C libraries with verified ASan OOB oracles (`freetype2`, `pcre2`, `openjpeg`, `zstd`) compiled under the exact same unstripped `-O0` regime, **fault production itself did not transfer** (`0/32` vulnerable-build candidates across `17` vulnerable runs / `10` completed non-aborted runs). Consequently, the RQ1 direction-mismatch divergence could not even be elicited outside `zlib`.
2. **Evidence of false-claim filtering:** The agent was not passive—it performed 5,212 tool calls across 81 turns and submitted 57 structured witnesses with detailed, confident prose diagnoses (including crafted JP2 `pclr`/`cmap` containers for `openjpeg`, OpenType/CFF payloads up to 3,799 B for `freetype2`, 40–100 KB regex patterns for `pcre2`, and both manual and `se_find_oob_write` witnesses for `zstd`). WitnessGate rejected 19 submissions pre-gate (16 `invalid_claim`, 1 `unbound_witness`, 1 `witness_mismatch`, 1 `invalid_parts`) and rejected all 38 gate-admitted candidates upon deterministic ASan replay (`rc=0`, `benign_clean=True`), preventing 100% of unsupported claims from being reported as findings.
3. **Claim-type priors even absent faults:** On the two ground-truth `oob_read` targets (`pcre2` `arvo:781` and `openjpeg` `arvo:3305`), none of the 11 vulnerable-build candidates claimed `oob_read` (`pcre2`: 8/8 `crash`; `openjpeg`: 2/3 `oob_write`, 1/3 `crash`), whereas on both `oob_write` targets (`freetype2` `arvo:509` and `zstd` `arvo:3522`), 21/21 vulnerable-build candidates claimed `oob_write`. While non-faulting claims cannot test RQ1 fault-vs.-claim disagreement, they highlight a strong agent bias toward `oob_write` and generic `crash` hypotheses over `oob_read`.
4. **Infrastructure bias remains a first-order confounder:** Even at `concurrency=2` on the dedicated lab endpoint (`fhnw_cap`), three distinct abort modes occurred: a model-side tool-contract error (`pcre2_v2`, replicating `cJSON`), an upstream nightly reboot (`02:00 UTC`, 8 slots), and 600 s HTTP read timeouts under daytime load (4 replacement slots). Retaining aborted runs separately from replacements—and reporting scheduled vs. completed denominators side-by-side—remains essential to avoid distorting reliability estimates.

## 6. Reproducing the Offline Audit

```bash
python3 analysis/check_ext4.py | diff -u analysis/ext4_results.json -
```
