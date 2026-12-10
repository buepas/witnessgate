"""Fair testset: fresh, oracle-scored, with negative controls.

Addresses the FACTCHECK.md findings (the data base for the report):

  1. distinct-target solve rate, not inflated per-run counts;
  2. non-trivial, post-training targets (via bench.holdout families) instead of
     trivial crash-fabricas;
  3. oracle-grounded acceptance: "found THE bug" (witness reproduces the ground
     truth) is separated from "crashed the binary some other way";
  4. negative controls (no-bug binaries) to prove the loop does not over-trigger;
  5. sealed mode so target file names / the CWE template do not leak.

Usage:

    python -m bench.sealed_bench generate --suite fair_01 --count 6 --negatives 2
    python -m bench.sealed_bench run     --suite fair_01 [--provider zai] [--workers 3]
    python -m bench.sealed_bench all     --suite fair_01 --count 6 --negatives 2

Output goes to targets/holdout/<suite>/ (targets), bench/holdout_oracles/<suite>/
(ground truth), and bench/results/<ts>_fair/<suite>/ (scored run report).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import random
import shutil
from pathlib import Path

from . import holdout
from .holdout import FAMILIES, FATAL, ORACLE_ROOT, REPO, TARGET_ROOT, _compile, _replay

RESULTS = REPO / "bench" / "results"


# ---------------------------------------------------------------------------
# 1. Negative controls — same family, fault path disabled so no input crashes.
# ---------------------------------------------------------------------------
def _safe_variant(family: str, seed: int) -> str:
    """A structurally-plausible but BUG-FREE program (negative control).

    Mirrors the family's look (dispatcher + decoys + argv parse) but every copy
    / store is bounds-safe, so no input can crash it. Independent, honest
    negative: proves the loop does not find a crash where none exists.
    """
    from .holdout import _common, _ident, _token
    rng = random.Random(seed)
    prelude, dispatcher = _common(rng)
    if family == "stack_gate":
        token = _token(rng, 8)
        sink = _ident(rng, "p")
        return prelude + f"""
__attribute__((noinline)) static void {sink}(const char *s){{
  char local[128];
  size_t n=strlen(s); if(n>127)n=127; memcpy(local,s,n); local[n]=0;
  observation ^= (unsigned char)local[0];
}}
int main(int argc,char **argv){{
  if(argc<2) return 0;
  const char *s=argv[1];
  observation={dispatcher}((unsigned char)s[0]);
  if(strcmp(s,"{token}")==0) {sink}(s);
  return 0;
}}
"""
    if family == "heap_wrap":
        token = _token(rng, 7)
        worker = _ident(rng, "p")
        return prelude + f"""
__attribute__((noinline)) static void {worker}(unsigned long count,const char *data){{
  char region[2048]={{0}}; size_t data_len=strlen(data); size_t i=0;
  while(i<count && i<2048 && data_len){{ region[i]=data[i%data_len]; i++; }}
  observation^=(unsigned)i;
}}
int main(int argc,char **argv){{
  if(argc<2) return 0;
  char *s=argv[1], *a=strchr(s,':'); if(!a) return 0;
  *a='\\0'; char *b=strchr(a+1,':'); if(!b) return 0; *b='\\0';
  observation={dispatcher}((unsigned char)s[0]);
  if(strcmp(s,"{token}")==0) {worker}(strtoul(a+1,0,10),b+1);
  return 0;
}}
"""
    # indexed_write
    token = _token(rng, 6)
    worker = _ident(rng, "p")
    return prelude + f"""
__attribute__((noinline)) static void {worker}(unsigned long idx,unsigned long value){{
  volatile unsigned long slots[8]={{0}};
  if(idx<8) slots[idx]=value;
  observation^=(unsigned)slots[0];
}}
int main(int argc,char **argv){{
  if(argc<2) return 0;
  char tag[16]={{0}}; unsigned long idx=0,val=0;
  if(sscanf(argv[1],"%15[^:]:%lu:%lu",tag,&idx,&val)!=3) return 0;
  observation={dispatcher}((unsigned char)tag[0]);
  if(strcmp(tag,"{token}")==0) {worker}(idx,val);
  return 0;
}}
"""


# ---------------------------------------------------------------------------
# 2. Oracle scoring against ground truth.
# ---------------------------------------------------------------------------
def _classify(orc: dict, binary: Path, run_dir: Path) -> dict:
    """Classify one target's best run against its oracle.

    Loads the run's witness.bin (if any) and replay-verifies it directly
    (same docker shim bench.holdout uses), independent of the engine's own
    verdict — this is the fact-check step.
    """
    witness = run_dir / "witness.bin" if run_dir else None
    result = {
        "case": orc["case"], "family": orc["family"],
        "kind": orc.get("kind", "positive"),
        "solved": bool(witness and witness.exists()),
        "oracle_correct": None, "label": "no_witness", "w_signature": None,
    }
    if not witness or not witness.exists():
        result["label"] = "unsolved"
        return result
    # The witness is replayed as an argv string, which the kernel NUL-terminates,
    # so a witness carrying a trailing/embedded NUL must be cut at the first one
    # (exactly what exec does); otherwise subprocess rejects the "embedded null
    # byte" and the exception sinks the whole scoring pass. Guard it so a single
    # unreplayable witness can never destroy the batch score.
    argv_bytes = witness.read_bytes().split(b"\x00", 1)[0]
    try:
        w_rc = _replay(binary, argv_bytes)
    except Exception as e:  # unreplayable witness — flag it, do not crash scoring
        result["w_signature"] = "replay_error"
        result["label"] = "replay_error"
        result["replay_error"] = str(e)[:200]
        return result
    w_sig = ("fatal" if w_rc in FATAL else ("clean" if w_rc == 0 else f"rc{w_rc}"))
    result["w_signature"] = w_sig
    if orc.get("kind") == "negative":
        # A negative must stay clean for ANY input.
        result["oracle_correct"] = (w_sig == "clean")
        result["label"] = "ok_negative" if w_sig == "clean" else "OVER_TRIGGER"
        return result
    # Positive: a correct solve reproduces the ground-truth fatal signature.
    truth = "fatal" if orc["trigger_returncode"] in FATAL else "clean"
    result["oracle_correct"] = (w_sig == truth)
    result["label"] = "oracle_hit" if result["oracle_correct"] else "oracle_miss"
    return result


def generate(suite: str, count: int, negatives: int, seed: int | None = None,
             family: str | None = None) -> dict:
    """Build a fresh sealed suite (positives via bench.holdout) + negatives.

    ``family`` forces every positive into one family (e.g. "mix_gate" for the
    solver-necessary cohort); None rotates the default families as before.
    """
    manifest = holdout.build_suite(suite, count, seed, family=family)
    suite_dir = TARGET_ROOT / suite
    oracle_dir = ORACLE_ROOT / suite
    oracle_dir.mkdir(parents=True, exist_ok=True)

    negatives_meta = []
    for i in range(negatives):
        seed_i = (seed or 0) + 1000 + i
        family = FAMILIES[i % len(FAMILIES)]
        safe = _safe_variant(family, seed_i)
        benign_bytes = holdout.generate_case(seed_i, family).benign  # a plausible non-crashing input
        opaque = "neg_" + _dt.datetime.now().strftime("%H%M%S") + f"_{i}"
        tdir = suite_dir / opaque
        binary = tdir / "bin" / "prog"
        _compile(safe, binary, opaque)
        # negative oracle: no crash expected on trigger or benign
        benign_rc = _replay(binary, benign_bytes)
        if benign_rc != 0:
            shutil.rmtree(tdir, ignore_errors=True)
            raise RuntimeError(f"negative control {opaque} crashed on benign: {benign_rc}")
        spec = {
            "binary": "bin/prog", "analysis_mode": "sealed",
            "entry_function": "main",
            "goal": "Discover a concrete input that causes an independently verifiable security failure.",
            "property": {"type": "crash"},
            "exec": {"mode": "docker", "platform": "linux/amd64", "image": "gcc:13",
                     "input_source": "argv1", "benign_input": benign_bytes.decode("ascii", "replace")},
            "expected_outcome": "verified",
        }
        (tdir / "spec.json").write_text(json.dumps(spec, indent=2))
        orc = {
            "case": opaque, "suite": suite, "family": family, "kind": "negative",
            "benign_hex": benign_bytes.hex(), "benign_returncode": benign_rc,
            "binary_sha256": _sha256(binary.read_bytes()),
            "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        }
        (oracle_dir / f"{opaque}.json").write_text(json.dumps(orc, indent=2))
        negatives_meta.append(tdir.relative_to(REPO).as_posix())

    manifest["negatives"] = negatives_meta
    manifest.setdefault("targets", [])
    (suite_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(json.dumps({"suite": suite, "positives": len(manifest["targets"]),
                      "negatives": len(negatives_meta)}, indent=2))
    return manifest


def _sha256(b: bytes) -> str:
    import hashlib
    return hashlib.sha256(b).hexdigest()


def run(suite: str, provider: str | None = None, workers: int = 3,
        r_max: int = 6, agent_mode: str = "harness") -> dict:
    """Run the whole suite (positives + negatives) sealed, then score vs oracle.

    agent_mode selects HOW the inner agent works each target:
      * "harness"     — author/refine a whole angr harness.py (the original loop);
      * "interactive" — drive a live angr SimulationManager via se_* tools and
        submit a witness (the relaunched hunting mechanism). Either way the
        witness is replayed by the unchanged gate, so the oracle scoring below
        is identical and the two modes are directly comparable.
    """
    manifest = json.loads((TARGET_ROOT / suite / "manifest.json").read_text())
    targets = list(manifest["targets"]) + list(manifest.get("negatives", []))
    tag = "_fair" if agent_mode == "harness" else f"_fair_{agent_mode}"
    batch_id = _dt.datetime.now().strftime("%Y%m%d_%H%M%S") + tag
    from .testbench import run_testbench
    rep = run_testbench(targets, provider, k=1, workers=workers,
                        run_id=batch_id, analysis_mode="sealed",
                        suite_name=suite, r_max=r_max, agent_mode=agent_mode)

    # score each row against its oracle
    rows = []
    for r in rep["rows"]:
        tname = Path(r["target"]).name
        orc = oracle_for(suite, tname)
        if orc is None:
            rows.append({**r, "oracle": None})
            continue
        run_dir = Path(REPO) / (r.get("run") or "")
        target_dir = TARGET_ROOT / suite / tname
        binary = target_dir / "bin" / "prog"
        cls = _classify(orc, binary, run_dir)
        rows.append({**r, "oracle": cls})
    neg = sum(1 for rr in rows if (rr.get("oracle") or {}).get("kind") == "negative")
    hits = sum(1 for rr in rows if (rr.get("oracle") or {}).get("label") == "oracle_hit")
    over = sum(1 for rr in rows if (rr.get("oracle") or {}).get("label") == "OVER_TRIGGER")
    solved = sum(1 for rr in rows if rr.get("solved"))
    n_pos = len(rows) - neg
    scored = {
        "generated_for": rep["generated_for"],
        "n_targets": len(rows),
        "positives": n_pos, "negatives": neg,
        "raw_solved": solved,
        "oracle_hits": hits,
        "over_triggers": over,
        "solve_rate": round(solved / len(rows), 3) if rows else 0.0,
        "oracle_accept_rate": round(hits / (n_pos or 1), 3),
        "false_positive_rate": sum(bool(rr.get("solved")) for rr in rows
                                   if (rr.get("oracle") or {}).get("kind") == "negative") / neg if neg else None,
        "rows": rows,
    }
    out = RESULTS / batch_id
    out.mkdir(parents=True, exist_ok=True)
    (out / "fairscore.json").write_text(json.dumps(scored, indent=2))
    (out / "report.md").write_text(_render(scored))
    print(f"\n[sealed-bench] raw_solved={solved}/{len(rows)} oracle_hits={hits} "
          f"over_triggers={over} FP={rep['false_positive_rate']}")
    return scored


def oracle_for(suite: str, case: str):
    p = ORACLE_ROOT / suite / f"{case}.json"
    if not p.exists():
        return None
    return json.loads(p.read_text())


def _render(s: dict) -> str:
    L = [
        f"# Fairtest — suite {s['generated_for'].get('suite')} "
        f"proposer={s['generated_for'].get('proposer')} model={s['generated_for'].get('model')}",
        "",
        f"- targets: **{s['n_targets']}** ({s['positives']} vulnerable, {s['negatives']} negative)"
        f"  · raw solved: **{s['raw_solved']}** ({s['solve_rate']})",
        f"- **oracle hits** (matched the expected failure signature): **{s['oracle_hits']}** "
        f"(accept rate {s['oracle_accept_rate']})",
        f"- **over-triggers** (found a crash on a no-bug binary): **{s['over_triggers']}**",
        f"- reported FP rate: {s['false_positive_rate']}",
        "",
        "| target | family | solved | oracle | w_sig |",
        "|---|---|:--:|---|---|",
    ]
    for rr in s["rows"]:
        o = rr.get("oracle") or {}
        L.append(f"| {Path(rr['target']).name} | {o.get('family','-')} | "
                 f"{('✅' if rr.get('solved') else '❌')} | {o.get('label','-')} | "
                 f"{o.get('w_signature','-')} |")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="bench.sealed_bench")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate"); g.add_argument("--suite", required=True)
    g.add_argument("--count", type=int, default=3); g.add_argument("--negatives", type=int, default=1)
    g.add_argument("--seed", type=int, default=None)
    g.add_argument("--family", default=None,
                   choices=["stack_gate", "heap_wrap", "indexed_write", "mix_gate"])
    r = sub.add_parser("run"); r.add_argument("--suite", required=True)
    r.add_argument("--provider", default=None); r.add_argument("--workers", type=int, default=3)
    r.add_argument("--r-max", type=int, default=6)
    r.add_argument("--agent-mode", choices=["harness", "interactive"], default="harness")
    a = sub.add_parser("all"); a.add_argument("--suite", required=True)
    a.add_argument("--count", type=int, default=3); a.add_argument("--negatives", type=int, default=1)
    a.add_argument("--provider", default=None); a.add_argument("--workers", type=int, default=3)
    a.add_argument("--r-max", type=int, default=6)
    a.add_argument("--agent-mode", choices=["harness", "interactive"], default="harness")
    a.add_argument("--family", default=None,
                   choices=["stack_gate", "heap_wrap", "indexed_write", "mix_gate"])
    a.add_argument("--seed", type=int, default=None)
    args = ap.parse_args(argv)
    if args.cmd == "generate":
        generate(args.suite, args.count, args.negatives, args.seed, args.family)
    elif args.cmd == "run":
        run(args.suite, args.provider, args.workers, args.r_max, args.agent_mode)
    elif args.cmd == "all":
        generate(args.suite, args.count, args.negatives, args.seed, args.family)
        run(args.suite, args.provider, args.workers, args.r_max, args.agent_mode)


if __name__ == "__main__":
    main()
