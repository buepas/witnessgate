"""The agentic loop: explore -> author -> (run -> verify) -> refine.

This is the standalone Path-B realization of Sailor's Algorithm 1, with the
verification gate spliced in between "harness ran" and "we believe it". The
proposer authors harness source; the ENGINE runs it and independently verifies
any candidate witness against the real binary. The proposer is never trusted to
declare success.

Writes a full audit trail under runs/<run_id>/: per-turn harness snapshots,
transcript.jsonl, phase.log, witness.bin, verification.json, cost.json,
outcome.json, and SUMMARY.md — the data SYNTHESIS.md §5 wants for evaluation.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from . import runner, verifier
from .config import Config, CostMeter
from .explore import explore
from .outcome import EXHAUSTED, is_candidate, is_exhausted, is_success, next_action
from .spec import Spec
from .telemetry import RunTelemetry
from .agent.base import AuthorContext, AuthorResult, Proposer, ProviderError

def _ts() -> str:
    return _dt.datetime.now().strftime("%Y%m%d_%H%M%S")


def _log(path: Path, msg: str) -> None:
    with path.open("a") as f:
        f.write(msg.rstrip() + "\n")


# Technique words used to fingerprint an attempt's APPROACH (not its outcome), so
# the stuck-detector can tell "genuinely exploring" from "repeating itself".
_TECH_WORDS = (
    "call_state", "entry_state", "explore", "directed", "find=", "concrete",
    "pin", "memcpy", "strcpy", "stdin", "argv", "reach", "cfg", "prune",
    "constrain", "avoid", "hook", "symbolic", "errored", "unconstrained",
    "call_argument", "scaffold", "lift", "template", "gate",
)


def _approach_sig(notes: str) -> frozenset:
    n = (notes or "").lower()
    return frozenset(w for w in _TECH_WORDS if w in n)


def _decode_witness(raw_hex) -> bytes:
    """Tolerantly decode a model-emitted ``witness_hex`` into bytes.

    Returns ``b""`` for missing, empty, or malformed input (the model sometimes
    emits odd-length or non-hex strings) so a bad witness is scored as "nothing
    to replay" instead of crashing the run via ``bytes.fromhex``."""
    s = (raw_hex or "").strip()
    if not s:
        return b""
    try:
        return bytes.fromhex(s)
    except (ValueError, TypeError):
        return b""


def _loop_metrics(history: list, final_outcome: str) -> dict:
    """Metrics that distinguish a genuine first-shot solve from adaptation."""
    success = is_success(final_outcome)
    strategies = [str(h.get("strategy") or "").strip() for h in history]
    strategies = [s for s in strategies if s]
    changes = sum(1 for a, b in zip(strategies, strategies[1:]) if a != b)
    return {
        "first_shot_success": bool(success and len(history) == 1),
        "refinement_success": bool(success and len(history) > 1),
        "refinement_turns": max(0, len(history) - 1),
        "strategy_changes": changes,
        "distinct_strategies": len(set(strategies)),
        "outcome_sequence": [h.get("final_outcome", "") for h in history],
    }


def _exhaustive_verdict(spec: Spec, config: Config, history: list,
                       final_outcome: str) -> str:
    """Upgrade a bare budget stop into a JUSTIFIED negative (exhausted) when the
    run genuinely ran out of explorable ground.

    Condition (all must hold):
      * the run did not succeed,
      * no result_candidate was EVER produced (no witness path was found),
      * the static candidate scan found at least one plausible sink, but every
        discovered candidate corresponds to a function the loop already
        ATTACKED (from the plan's history), or the candidate set is empty
        (nothing even looked exploitable).
    Otherwise the plain budget outcome stands.
    """
    if is_success(final_outcome) or is_candidate(final_outcome):
        return final_outcome
    budget_stops = {
        "inconclusive", "inconclusive:none", "inconclusive:no_result",
        "inconclusive:target_unreached", "no_result", "target_unreached",
    }
    if final_outcome not in budget_stops:
        return final_outcome
    if any(h.get("verification") is not None or is_candidate(h.get("harness_outcome", ""))
           for h in history):
        return final_outcome

    # which sink functions the loop already targeted (from proposer notes per turn)
    attacked = set()
    for h in history:
        n = (h.get("proposer_notes") or "").lower()
        m = re.search(r"(?:for )?(sink|in|at)\s+([_a-z0-9]+)\s*\(", n)
        if m:
            attacked.add(m.group(2))
    try:
        from .autospec import detect_sinks
        cands = detect_sinks(str(spec.binary_path), spec.target_dir)
    except Exception:
        return final_outcome  # can't even scan -> keep the budget verdict
    funcs = {c.function for c in cands}
    if not funcs:
        # nothing looked exploitable by static scan -> justified negative
        return EXHAUSTED + ":no_candidate_sink"
    tried_all = funcs.issubset(attacked)
    return (EXHAUSTED + ":all_candidates_attacked") if tried_all else final_outcome


def _collect_reasoning(run_dir, turn: int) -> str:
    """Surface the model's visible reasoning (thinking + narration) for one turn.

    The proposer logs ``reasoning``/``text`` events to ``agent.turn{N}.jsonl``;
    we fold them into the transcript so the analysis trace is inspectable in the
    record (and the UI), instead of staying buried in the raw agent log.
    """
    try:
        p = run_dir / f"agent.turn{turn}.jsonl"
        if not p.exists():
            return ""
        parts = []
        for line in p.read_text().splitlines():
            try:
                e = json.loads(line)
            except Exception:
                continue
            if e.get("type") in ("reasoning", "text") and e.get("text"):
                parts.append(str(e["text"]).strip())
        return "\n\n".join(parts)
    except Exception:
        return ""


# Input keys worth surfacing in a compact action line, in display order. These
# are the args that say WHAT was tried (which sink, which channel, how long),
# not implementation noise.
_ACTION_ARG_KEYS = ("input_source", "input_len", "find", "addr", "name", "func",
                    "length", "n", "steps", "avoid")
_ACTION_HEX_KEYS = {"find", "addr"}


def _fmt_action_args(inp) -> str:
    if not isinstance(inp, dict):
        return ""
    picks = []
    for k in _ACTION_ARG_KEYS:
        v = inp.get(k)
        if v in (None, "", [], {}):
            continue
        if isinstance(v, int) and k in _ACTION_HEX_KEYS:
            v = hex(v)
        picks.append(f"{k}={v}")
    return ",".join(picks)


def _fmt_action_result(res) -> str:
    """One short signal string from a tool_result, or "" to show just the call.

    Interactive se_* results are JSON with the live-state signals the next turn
    cares about (did it crash, reach the sink, get a witness, how many states
    survived). Read-only recon results are raw text (disassembly, file bodies) —
    those we skip, the call + args already say what was inspected."""
    if not res:
        return ""
    try:
        d = json.loads(res) if isinstance(res, str) else res
    except Exception:
        return ""
    if not isinstance(d, dict):
        return ""
    if d.get("ok") is False or d.get("error"):
        return f"err:{str(d.get('error') or d.get('message') or 'failed')[:50]}"
    sig = []
    if d.get("crash_available"):
        sig.append(f"crash:{d.get('crash_kind') or '?'}")
    if d.get("target_reached"):
        sig.append("sink-reached")
    if d.get("witness_ready"):
        sig.append("witness-ready")
    st = d.get("stashes") or {}
    if isinstance(st, dict) and "active" in st:
        sig.append(f"active={st.get('active')}")
    if sig:
        return ",".join(sig)
    return (str(d.get("message"))[:50] if d.get("message") else "ok")


def _collect_actions(run_dir, turn: int) -> list:
    """Compact per-action trace (tool_use + its result's key signals) for a turn.

    So the NEXT turn's compacted context shows what was concretely TRIED — which
    sinks were steered to, what se_inspect returned — not only the final outcome.
    Read from the same agent.turn{N}.jsonl _collect_reasoning uses; pairs each
    tool_use with its tool_result by `iter`."""
    try:
        p = run_dir / f"agent.turn{turn}.jsonl"
        if not p.exists():
            return []
        # Walk in file order, pairing each tool_use with the NEXT tool_result of
        # the same name. Robust to repeated `iter` values (scripted replays reuse
        # them); preserves order and genuine duplicate calls.
        out, pending = [], []
        for line in p.read_text().splitlines():
            try:
                e = json.loads(line)
            except Exception:
                continue
            t = e.get("type")
            if t == "tool_use":
                pending.append({"name": e.get("name"), "input": e.get("input") or {},
                                "result": None})
            elif t == "tool_result":
                nm = e.get("name")
                for u in pending:
                    if u["result"] is None and u["name"] == nm:
                        u["result"] = e.get("result")
                        break
        for u in pending:
            arg = _fmt_action_args(u["input"])
            res = _fmt_action_result(u["result"])
            out.append(f"{u['name']}({arg})" + (f" → {res}" if res else ""))
        return out
    except Exception:
        return []


def _detect_interactive_input_source(binary_path: Path) -> str | None:
    """Probe imports without creating the agent's mutable exploration session."""
    try:
        from .se_session import SESession
        se = SESession(str(binary_path))
        angr, _ = se._angr()
        se.proj = angr.Project(str(binary_path), auto_load_libs=False)
        return se._detect_input_source()
    except Exception:
        return None


def _structured_context_for_turn(spec: Spec, run_dir: Path, run_id: str,
                                 config: Config, analysis_mode: str,
                                 history: list, turn: int) -> dict:
    """Build a provider-safe projection from completed raw turn artifacts."""
    from .session import provider_payload
    from .session.replay import replay_run

    target = (spec.summary() if analysis_mode == "directed" else
              spec.agent_summary(analysis_mode, reveal_identity=True))
    target["binary"] = str(spec.binary_path)
    target["analysis_mode"] = analysis_mode
    outcome_record = {
        "run_id": run_id,
        "target": target,
        "config": config.to_dict(),
        "turns_used": len(history),
        "final_outcome": history[-1]["final_outcome"],
        "success": is_success(history[-1]["final_outcome"]),
        "verification": history[-1].get("verification"),
        "loop": {},
    }
    opaque_run = "run-" + hashlib.sha256(str(run_id).encode()).hexdigest()[:16]
    replay = replay_run(run_dir, goal_id="goal-current",
                        outcome_record=outcome_record)
    payload = provider_payload(replay.journal.state, recent_operation_limit=8)
    (run_dir / f"context.structured.turn{turn}.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n")
    return payload


def run_target(target_dir: str | Path, proposer: Proposer,
               config: Optional[Config] = None,
               run_id: Optional[str] = None,
               verbose: bool = True,
               should_cancel=None) -> dict:
    config = config or Config()
    spec = Spec.load(target_dir)
    analysis_mode = spec.resolve_analysis_mode(config.analysis_mode)
    run_id = run_id or _ts()
    run_dir = spec.target_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    telemetry = RunTelemetry(run_dir)
    run_started = RunTelemetry.start()
    agent_binary_path = spec.binary_path
    if analysis_mode in {"blind", "sealed", "sealed_pure"}:
        # Do not leak semantic target directory/file names through the absolute
        # BINARY_PATH embedded in the prompt/harness. The verifier still uses
        # the original private spec; the agent sees an opaque staged subject.
        agent_binary_path = run_dir / "subject.bin"
        shutil.copy2(spec.binary_path, agent_binary_path)
        agent_binary_path.chmod(0o755)
    phase_log = run_dir / "phase.log"
    transcript = run_dir / "transcript.jsonl"
    cost = CostMeter(model=config.model)

    def say(m: str):
        _log(phase_log, m)
        if verbose:
            print(m)

    say(f"[run] target={spec.name} proposer={proposer.name} model={config.model} "
        f"mode={analysis_mode} run_id={run_id}")

    # ---- Phase 1: deterministic static recon --------------------------------
    say("[phase1] static recon (explore)")
    reveal_hints = analysis_mode == "directed"
    recon_started = RunTelemetry.start()
    recon = explore(spec, write_md=run_dir / "exploration.md",
                    reveal_target_hints=reveal_hints)
    telemetry.event("recon", recon_started, success=True)
    (run_dir / "recon.json").write_text(json.dumps(recon.to_dict(), indent=2))
    if reveal_hints:
        say(f"[phase1] arch={recon.arch} canary={recon.has_canary} "
            f"sink={recon.sink_addr} offset~{recon.suggested_overflow_offset}")
    else:
        say(f"[phase1] arch={recon.arch} canary={recon.has_canary} "
            "target hints withheld (blind policy)")

    history: list = []
    final_outcome = "inconclusive"
    verification = None
    witness_hex = None
    interactive = getattr(config, "agent_mode", "harness") == "interactive"
    if config.context_profile not in {"legacy", "structured-shadow"}:
        raise ValueError(f"unknown context_profile {config.context_profile!r}")
    if config.context_profile != "legacy" and not interactive:
        raise ValueError("structured-shadow context requires agent_mode=interactive")
    structured_context = None
    structured_context_error = None
    unsupported = None
    if interactive:
        detected_source = (spec.exec.input_source if spec.exec.input_source == "socket"
                           else _detect_interactive_input_source(agent_binary_path))
        if detected_source == "socket":
            unsupported = "unsupported:socket_input"

    # ---- Phases 2/3: author -> run -> verify -> refine ----------------------
    # Technical provider/transport failures (ProviderError) are NOT fachliche
    # turns: they are retried as the SAME turn, never enter `history` (so the
    # stuck detector, r_max and the loop metrics only see real analysis
    # results), and are bounded by the documented circuit breaker in Config.
    turn = 0
    technical_errors = 0
    technical_streak = 0
    provider_error_detail = None
    while turn < config.r_max:
        turn += 1
        if unsupported is not None:
            final_outcome = unsupported
            say("[preflight] socket input is not supported by the symbolic-input/replay gate")
            break
        if should_cancel is not None and should_cancel():
            final_outcome = "cancelled"
            say(f"[turn {turn}] CANCELLED by user — stopping")
            break
        ctx = AuthorContext(spec=spec, recon=recon.to_dict(),
                            run_dir=run_dir,
                            history=history, meter=cost,
                            analysis_mode=analysis_mode,
                            agent_binary_path=agent_binary_path,
                            interactive=interactive,
                            context_profile=config.context_profile,
                            structured_context=structured_context,
                            structured_context_error=structured_context_error,
                            repeat_guard=config.repeat_guard)
        # The proposer makes an external LLM call here. A ProviderError
        # (billing, rate limit, network, provider 5xx) is a TECHNICAL failure:
        # it is retried as the same turn under the circuit breaker and never
        # booked as a fachliches no_result. Any other exception must FINALIZE
        # the run with a visible error outcome — not crash out of run_target
        # and vanish from the UI.
        author_started = RunTelemetry.start()
        try:
            result: AuthorResult = proposer.author(ctx)
        except ProviderError as e:
            technical_errors += 1
            technical_streak += 1
            provider_error_detail = str(e)
            telemetry.event("author", author_started, turn=turn, success=False,
                            error_type="ProviderError", technical=True)
            say(f"[turn {turn}] PROVIDER ERROR (technical, streak "
                f"{technical_streak}/{config.provider_error_max_consecutive}, total "
                f"{technical_errors}/{config.provider_error_max_total}) — {str(e)[:140]}")
            turn -= 1  # retry the same fachliche turn; r_max is not consumed
            if (technical_streak >= config.provider_error_max_consecutive
                    or technical_errors >= config.provider_error_max_total):
                final_outcome = "error:provider"
                (run_dir / "error.txt").write_text(
                    "provider circuit breaker: technical failures exceeded the "
                    "configured bounds\n"
                    f"streak={technical_streak} total={technical_errors}\n"
                    f"last: {provider_error_detail}\n")
                say(f"[turn {turn + 1}] PROVIDER CIRCUIT BREAKER — stopping; "
                    "a technical failure, not a fachliches Ergebnis")
                break
            time.sleep(min(2.0 ** technical_streak, 30.0))
            continue
        except Exception as e:
            import traceback
            telemetry.event("author", author_started, turn=turn, success=False,
                            error_type=type(e).__name__)
            msg = f"{type(e).__name__}: {e}"
            (run_dir / "error.txt").write_text(traceback.format_exc())
            final_outcome = f"error:{type(e).__name__}"
            entry = {"turn": turn,
                     "proposer_notes": "(proposer raised before authoring a harness)",
                     "reasoning": _collect_reasoning(run_dir, turn),
                     "actions": _collect_actions(run_dir, turn),
                     "harness_outcome": "proposer_error",
                     "final_outcome": final_outcome, "error": msg}
            _log(transcript, json.dumps(entry, default=str))
            history.append(entry)
            say(f"[turn {turn}] PROPOSER ERROR — {msg}")
            break
        technical_streak = 0
        telemetry.event("author", author_started, turn=turn, success=True)
        if getattr(result, "cost_usage", None) is not None:
            cost.add_usage(result.cost_usage)

        harness_path = run_dir / "harness.py"
        harness_path.write_text(result.harness_src)
        shutil.copy(harness_path, run_dir / f"harness.turn{turn}.py")
        say(f"[turn {turn}] authored ({proposer.name}): {result.notes}")

        harness_started = RunTelemetry.start()
        run_res = runner.run_harness(str(harness_path), timeout=config.harness_timeout_s)
        outcome = run_res.get("outcome", "no_outcome_emitted")
        telemetry.event("harness", harness_started, turn=turn, outcome=outcome,
                        success=outcome not in {"timeout", "python_error", "no_outcome_emitted"})
        entry = {
            "turn": turn,
            "proposer_notes": result.notes,
            "hypothesis": result.metadata.get("hypothesis", ""),
            "strategy": result.metadata.get("strategy", ""),
            "expected_evidence": result.metadata.get("expected_evidence", ""),
            "delta": result.metadata.get("delta", ""),
            "reasoning": _collect_reasoning(run_dir, turn),
            "actions": _collect_actions(run_dir, turn),
            "harness_outcome": outcome,
            # Keep the real stderr/stdout tails: python_error turns otherwise hand
            # the author NO reason for the failure, so it cannot self-correct and
            # just re-emits the same broken harness. Truncate, never drop.
            "harness_detail": {
                **{k: v for k, v in run_res.items()
                   if not k.startswith("_") and k != "outcome"},
                "_stderr_tail": (run_res.get("_stderr_tail") or "")[-1500:],
                "_stdout_tail": (run_res.get("_stdout_tail") or "")[-500:],
            },
        }

        # Make every round visible (not just successes): log the harness outcome
        # so the round-by-round story is legible in phase.log, not only the trace.
        if not is_candidate(outcome):
            say(f"[turn {turn}] harness -> {outcome}: {run_res.get('description', '')[:90]}")

        # ---- verification gate (property-agnostic) ----
        # A harness may itself emit `verified` (the specs advertise it as
        # expected_outcome). That self-declaration must NOT end the turn: every
        # verified outcome is re-confirmed against the real binary here, so the
        # agent can never promote its own claim.
        if is_candidate(outcome) or is_success(outcome):
            # A candidate must carry a USABLE witness. Missing, empty, or
            # malformed hex (the model sometimes emits "0x.." or odd-length
            # strings) all mean "nothing to replay" — never let a bad hex string
            # crash the run via bytes.fromhex.
            raw_hex = (run_res.get("witness_hex") or "").strip()
            witness = _decode_witness(raw_hex)
            if not witness:
                self_declared = is_success(outcome)
                outcome = "no_witness"
                say(f"[turn {turn}] {outcome} — "
                    f"{'self-declared verified' if self_declared else 'candidate'} "
                    "carried no usable witness_hex; nothing to replay")
                entry["final_outcome"] = outcome
                entry["next_action"] = next_action(outcome)
                _log(transcript, json.dumps(entry, default=str))
                history.append(entry)
                continue
            witness_hex = raw_hex
            (run_dir / "witness.bin").write_bytes(witness)
            # Claim from the script; legacy CWE-120 harnesses emit a `sentinel`
            # instead of a `claim` -> synthesize a pc_control claim from it. A
            # malformed claim (model emits a string, list, etc.) is coerced to
            # None so it falls back to spec.prop instead of crashing on .get().
            claim = run_res.get("claim")
            if not isinstance(claim, dict):
                claim = None
            if claim is None and run_res.get("sentinel") is not None:
                claim = {"type": "pc_control", "sentinel": run_res["sentinel"]}
            ctype = (claim or spec.prop).get("type")
            # Honor the input channel the agent actually used (#2): the interactive
            # session may have corrected a wrong auto-detected channel. Replay via a
            # SHALLOW SPEC COPY with that channel so the gate code stays untouched —
            # the gate still replays the REAL binary, so a wrong channel just yields
            # false_positive. The agent can never widen what counts as verified.
            replay_spec = spec
            agent_src = run_res.get("input_source")
            if agent_src in ("argv1", "stdin") and agent_src != spec.exec.input_source:
                import copy
                replay_spec = copy.copy(spec)
                replay_spec.exec = copy.copy(spec.exec)
                replay_spec.exec.input_source = agent_src
                say(f"[turn {turn}] agent input_source={agent_src!r} overrides "
                    f"spec guess {spec.exec.input_source!r} for replay")
            say(f"[turn {turn}] {outcome} -> validating witness ({len(witness)} bytes) claim={ctype}")
            # The gate shells out to docker / gcc / ptrace; an infra failure
            # (daemon down, ASan build error, tracer crash) must FINALIZE the run
            # with a visible error — not propagate and take down a whole campaign
            # mid-sweep. A per-turn verify crash is treated like a proposer error.
            verify_started = RunTelemetry.start()
            try:
                vr = verifier.validate(replay_spec, config.repo_root, witness, claim,
                                       timeout=config.verify_timeout_s)
            except Exception as e:
                import traceback
                telemetry.event("verify", verify_started, turn=turn, success=False,
                                error_type=type(e).__name__)
                (run_dir / "verify_error.txt").write_text(traceback.format_exc())
                final_outcome = f"error:verify:{type(e).__name__}"
                entry["final_outcome"] = final_outcome
                entry["error"] = f"{type(e).__name__}: {e}"
                _log(transcript, json.dumps(entry, default=str))
                history.append(entry)
                say(f"[turn {turn}] VERIFY ERROR — {type(e).__name__}: {e}")
                break
            telemetry.event("verify", verify_started, turn=turn, success=True,
                            verdict=vr.verdict, property_type=vr.property_type)
            verification = vr.to_dict()
            outcome = vr.verdict  # verified | crash_verified | false_positive
            entry["verification"] = verification
            say(f"[turn {turn}] verify: {vr.detail} -> {outcome} (pc_control={vr.pc_control})")

        entry["final_outcome"] = outcome
        entry["next_action"] = next_action(outcome)
        _log(transcript, json.dumps(entry, default=str))
        history.append(entry)

        if config.context_profile == "structured-shadow":
            projection_started = RunTelemetry.start()
            try:
                structured_context = _structured_context_for_turn(
                    spec, run_dir, run_id, config, analysis_mode, history, turn)
                structured_context_error = None
                telemetry.event("context_projection", projection_started,
                                turn=turn, success=True)
            except Exception as exc:
                structured_context = None
                structured_context_error = type(exc).__name__
                telemetry.event("context_projection", projection_started,
                                turn=turn, success=False, error_type=type(exc).__name__)
                (run_dir / f"context.structured.turn{turn}.error.json").write_text(
                    json.dumps({"error_type": type(exc).__name__, "detail": str(exc)},
                               indent=2) + "\n")

        if is_success(outcome):
            final_outcome = outcome
            say(f"[turn {turn}] SUCCESS — {outcome}")
            break
        if outcome == "no_clean_baseline":
            final_outcome = outcome
            say(f"[turn {turn}] NO CLEAN BASELINE — replay policy cannot be repaired "
                "by deriving another witness; stopping this target")
            break

        # Stuck detector: stop only when the loop is genuinely REPEATING itself —
        # same outcome AND the same approach 3 turns running. A loop that keeps
        # trying structurally different techniques (even if they yield the same
        # outcome label) is exploring, not stuck, and is allowed to continue.
        recent = history[-3:]
        if len(recent) == 3 and len({h["final_outcome"] for h in recent}) == 1:
            sigs = {
                ("strategy", h["strategy"].strip().lower())
                if h.get("strategy") else
                ("inferred", _approach_sig(h.get("proposer_notes", "")))
                for h in recent
            }
            if len(sigs) == 1:
                final_outcome = f"stuck:{recent[-1]['final_outcome']}"
                say(f"[turn {turn}] STUCK — same approach & outcome x3 "
                    f"({recent[-1]['final_outcome']}); stopping")
                break
            say(f"[turn {turn}] same outcome x3 but approach still changing — "
                "continuing to explore")
    else:
        final_outcome = f"inconclusive:{history[-1]['final_outcome'] if history else 'none'}"
        say(f"[done] exhausted {config.r_max} turns -> {final_outcome}")

    # Exhaustive conclusion: upgrade a bare budget stop into a JUSTIFIED
    # "nothing to find" when every discoverable candidate was attacked (or none
    # exists) and no witness path was ever found.
    if not is_success(final_outcome):
        verdict = _exhaustive_verdict(spec, config, history, final_outcome)
        if verdict != final_outcome:
            say(f"[done] EXHAUSTED conclusion -> {verdict}")
            final_outcome = verdict

    # ---- finalize -----------------------------------------------------------
    run_config = config.to_dict()
    run_config["analysis_mode"] = analysis_mode
    public_target = (spec.summary() if analysis_mode == "directed"
                     else spec.agent_summary(analysis_mode,
                                             reveal_identity=True))
    summary = {
        "run_id": run_id,
        "target": public_target,
        "proposer": proposer.name,
        "config": run_config,
        "turns_used": len(history),
        "technical_errors": technical_errors,
        "final_outcome": final_outcome,
        "success": is_success(final_outcome),
        "verification": verification,
        "witness_hex": witness_hex,
        "cost": cost.summary(),
        "loop": _loop_metrics(history, final_outcome),
        "error": (provider_error_detail if final_outcome == "error:provider"
                  else next((h.get("error") for h in reversed(history) if h.get("error")), None)),
    }
    (run_dir / "outcome.json").write_text(json.dumps(summary, indent=2))
    (run_dir / "cost.json").write_text(json.dumps(cost.summary(), indent=2))
    if verification:
        (run_dir / "verification.json").write_text(json.dumps(verification, indent=2))
    (run_dir / "SUMMARY.md").write_text(_render_summary(summary))
    say(f"[done] final={final_outcome} turns={len(history)} cost=${cost.usd():.4f}")
    telemetry.event("run", run_started, final_outcome=final_outcome,
                    success=is_success(final_outcome), turns=len(history),
                    context_profile=config.context_profile, repeat_guard=config.repeat_guard)
    return summary


def _render_summary(s: dict) -> str:
    v = s.get("verification") or {}
    loop = s.get("loop") or {}
    cwe = s["target"].get("cwe") or "withheld"
    if s.get("success") and v:
        witness_conclusion = ("The gate independently confirmed the bound witness against "
                              "the configured binary and benign control.")
    elif v:
        witness_conclusion = (f"The last candidate was NOT accepted: `{s['final_outcome']}`. "
                              "The recorded verification is evidence about that candidate, "
                              "not an independent success confirmation.")
    else:
        witness_conclusion = "No candidate reached an accepted verification result."
    return f"""# Run summary — {s['target']['name']} ({cwe})

- **Proposer**: {s['proposer']}  |  **Model**: {s['config']['model']}
- **Analysis mode**: {s['config'].get('analysis_mode', 'directed')}
- **Turns used**: {s['turns_used']} / {s['config']['r_max']}
- **Loop result**: first-shot={loop.get('first_shot_success')} · refinement-success={loop.get('refinement_success')} · strategy-changes={loop.get('strategy_changes')}
- **Final outcome**: `{s['final_outcome']}`  |  **Success**: {s['success']}
- **Cost**: ${s['cost']['usd']} ({s['cost']['api_calls']} API calls, {s['cost']['output_tokens']} output tokens)

## Verification (the gate that makes the result trustworthy)
- reproduced: **{v.get('reproduced')}** (witness signal: {v.get('witness_signal')})
- benign control clean: **{v.get('benign_clean')}** (benign signal: {v.get('benign_signal')})
- PC control: **{v.get('pc_control')}**{f", faulting RIP {v.get('fault_rip')}" if v.get('fault_rip') else ''}
- {v.get('detail','')}

## Witness
`{(s.get('witness_hex') or '')[:96]}{'...' if s.get('witness_hex') and len(s['witness_hex'])>96 else ''}`

{witness_conclusion}
"""
