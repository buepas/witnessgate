"""Anthropic-API proposer — the real LLM brain.

Runs a tool-use loop (manual agentic loop per the claude-api skill): the model
inspects the target with read-only tools and then calls `submit_harness` with
the complete harness source. We pin the model snapshot and steer with `effort`
(Opus 4.8 removes temperature/top_p), record token usage into the run's
CostMeter, and fall back to the template fill if the model never submits.

Every step of the inner loop is written to ``runs/<id>/agent.turn<N>.jsonl`` —
the model's thinking, each tool call + result, and the final submit — so the
agentic behaviour is observable in the artifacts and can be streamed live,
instead of collapsing to a single one-line note.
"""
from __future__ import annotations

import json

from .base import Proposer, AuthorContext, AuthorResult, ProviderError, no_result_harness
from ..config import Config
from ..prompts import SYSTEM, INTERACTIVE_SYSTEM, build_user_message, system_prompt
from ..telemetry import RunTelemetry, usage_fields
from ..tools import ToolBox

from .openai_agent import (inner_iter_budget,
                           _trace_submit_witness_meta,
                           _validate_interactive_witness)  # shared by both proposers

MAX_INNER_ITERS = 14  # floor; see inner_iter_budget() for the size-scaled cap
_TRUNC = 2000         # cap per traced text/result so the trace stays readable


def _clip(s: str, n: int = _TRUNC) -> str:
    s = s if isinstance(s, str) else str(s)
    return s if len(s) <= n else s[:n] + f"\n…[+{len(s) - n} chars]"


class AnthropicProposer:
    name = "anthropic"

    def __init__(self, config: Config):
        import anthropic  # imported lazily so scripted runs need no SDK
        self.config = config
        self.client = anthropic.Anthropic()
        # Interactive parity with the OpenAI adapter (#6): drive a live angr
        # session via se_* and persist it across turns of one run.
        self.interactive = (getattr(config, "agent_mode", "harness") == "interactive")
        self._se_sessions = {}
        self._repeat_guards = {}

    def _session_for(self, ctx: AuthorContext):
        from ..se_session import SESession
        key = str(getattr(ctx, "run_dir", "") or "") or str(ctx.agent_binary_path or ctx.spec.binary_path)
        se = self._se_sessions.get(key)
        if se is None:
            se = SESession(ctx.agent_binary_path or ctx.spec.binary_path)
            self._se_sessions[key] = se
        return se

    def _guard_for(self, ctx: AuthorContext):
        if not getattr(ctx, "repeat_guard", False):
            return None
        from ..loopguard import OperationRepeatGuard
        key = str(getattr(ctx, "run_dir", "") or "") or str(ctx.agent_binary_path or ctx.spec.binary_path)
        guard = self._repeat_guards.get(key)
        if guard is None:
            guard = OperationRepeatGuard()
            self._repeat_guards[key] = guard
        return guard

    def author(self, ctx: AuthorContext) -> AuthorResult:
        se_session = self._session_for(ctx) if self.interactive else None
        telemetry = RunTelemetry(ctx.run_dir)
        toolbox = ToolBox(ctx.spec, self.config.repo_root,
                          recon=ctx.recon, analysis_mode=ctx.analysis_mode,
                          binary_path=ctx.agent_binary_path,
                          interactive=self.interactive, se_session=se_session,
                          repeat_guard=self._guard_for(ctx), telemetry=telemetry)
        messages = [{"role": "user", "content": build_user_message(ctx)}]
        effort = self.config.author_effort

        turn = len(ctx.history) + 1
        trace_path = ctx.run_dir / f"agent.turn{turn}.jsonl" if ctx.run_dir else None

        def trace(**event):
            if trace_path is None:
                return
            with trace_path.open("a") as f:
                f.write(json.dumps(event) + "\n")

        trace(type="turn_start", turn=turn, model=self.config.model, effort=effort)

        budget = inner_iter_budget(ctx.agent_binary_path)
        for it in range(budget):
            started = RunTelemetry.start()
            try:
                resp = self.client.messages.create(
                    model=self.config.model,
                    max_tokens=12000,
                    system=system_prompt(self.interactive, ctx.analysis_mode),
                    tools=toolbox.schemas(),
                    thinking={"type": "adaptive"},
                    output_config={"effort": effort},
                    messages=messages,
                )
            except Exception as exc:
                telemetry.event("provider_attempt", started, attempt=1, max_attempts=1,
                                success=False, error=f"{type(exc).__name__}: {exc}"[:300])
                # Technical SDK/transport failure (rate limit, connection,
                # billing, 5xx): escalate so the orchestrator retries the SAME
                # turn under its circuit breaker instead of booking a fachlichen
                # no_result turn.
                raise ProviderError(
                    f"anthropic API error: {type(exc).__name__}: {exc}") from exc
            telemetry.event("provider_attempt", started, attempt=1, max_attempts=1,
                            success=True, **usage_fields(resp.usage))
            if ctx.meter is not None:
                ctx.meter.add_usage(resp.usage)

            # Trace the model's reasoning + narration for this iteration.
            for b in resp.content:
                bt = getattr(b, "type", None)
                if bt == "thinking" and getattr(b, "thinking", ""):
                    trace(type="thinking", iter=it, text=_clip(b.thinking))
                elif bt == "text" and getattr(b, "text", ""):
                    trace(type="text", iter=it, text=_clip(b.text))

            tool_uses = [b for b in resp.content if getattr(b, "type", None) == "tool_use"]
            if not tool_uses:
                trace(type="nudge", iter=it)
                messages.append({"role": "assistant", "content": resp.content})
                messages.append({"role": "user", "content":
                                 ("Continue the live investigation: call se_inspect / se_explore / "
                                  "se_eval, then submit_witness." if self.interactive else
                                  "Call submit_harness with the complete harness.py source now.")})
                continue

            messages.append({"role": "assistant", "content": resp.content})
            tool_results = []
            submitted = None
            submitted_witness_result = None
            for tu in tool_uses:
                if tu.name == "submit_harness":
                    submitted = tu.input
                    src = (tu.input or {}).get("source", "")
                    trace(type="submit", iter=it, notes=(tu.input or {}).get("notes", ""),
                          source_len=len(src))
                    tool_results.append({"type": "tool_result", "tool_use_id": tu.id,
                                         "content": "received"})
                elif tu.name == "submit_witness":
                    witness_args = tu.input if isinstance(tu.input, dict) else {}
                    _hex_len, _w_form = _trace_submit_witness_meta(witness_args)
                    trace(type="submit_witness", iter=it,
                          hex_len=_hex_len,
                          witness_form=_w_form,
                          notes=witness_args.get("notes", ""),
                          source=witness_args.get("source", "session"),
                          claim=witness_args.get("claim"))
                    rejection, witness_result = _validate_interactive_witness(
                        witness_args, toolbox, "anthropic",
                        lambda **event: trace(iter=it, **event))
                    if rejection is not None:
                        # Contract violations go back as the tool result so the
                        # model can repair and resubmit WITHIN this turn instead
                        # of burning a whole turn per rejection.
                        tool_results.append({"type": "tool_result", "tool_use_id": tu.id,
                                             "content": json.dumps({"ok": False, **rejection})})
                        continue
                    tool_results.append({"type": "tool_result", "tool_use_id": tu.id,
                                         "content": "received"})
                    submitted_witness_result = witness_result
                else:
                    trace(type="tool_use", iter=it, name=tu.name, input=tu.input or {})
                    out = toolbox.execute(tu.name, tu.input or {})
                    trace(type="tool_result", iter=it, name=tu.name, result=_clip(out))
                    tool_results.append({"type": "tool_result", "tool_use_id": tu.id,
                                         "content": out})
            if submitted_witness_result is not None:
                return submitted_witness_result
            if submitted is not None:
                src = submitted.get("source", "")
                notes = submitted.get("notes", "")
                if "emit(" in src and "angr" in src:
                    trace(type="accepted", iter=it, notes=notes)
                    meta = {k: submitted.get(k, "") for k in
                            ("hypothesis", "strategy", "expected_evidence", "delta")}
                    return AuthorResult(harness_src=src, notes=f"anthropic: {notes}",
                                        metadata=meta)
                trace(type="rejected", iter=it, reason="missing emit()/angr in source")
                break  # malformed — fall through to template fallback
            messages.append({"role": "user", "content": tool_results})

        # Fallback: the model didn't produce a usable harness this turn -> emit a
        # no_result so the loop can refine (there is no scripted proposer anymore).
        trace(type="fallback", reason="no usable harness produced")
        return AuthorResult(harness_src=no_result_harness("anthropic: produced no usable harness"),
                            notes="anthropic: no usable harness")
