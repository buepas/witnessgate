"""OpenAI-compatible proposer — LM Studio / Ollama / vLLM / OpenAI / ….

Same agentic tool-use loop as the Anthropic proposer, but over the OpenAI
``/chat/completions`` API, spoken with stdlib ``urllib`` (no SDK dependency) so
any OpenAI-compatible server works. Every step is written to the same
``agent.turn<N>.jsonl`` trace so local models are just as observable.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request

from .base import AuthorContext, AuthorResult, ProviderError, no_result_harness
from ..config import Config
from ..prompts import SYSTEM, INTERACTIVE_SYSTEM, build_user_message, system_prompt as _system_prompt_for
from ..session.state import Claim, SubmissionError, decode_witness_hex
from ..telemetry import RunTelemetry, usage_fields
from ..tls import default_context
from ..tools import ToolBox

MAX_INNER_ITERS = 14          # floor: read tools + a submit, never fewer
MAX_INNER_ITERS_LARGE = 40    # ceiling for a big binary
_TRUNC = 2000


def inner_iter_budget(binary_path=None) -> int:
    """Allowed inner tool iterations for one turn, scaled by target size.

    A 17 KB toy needs three round-trips; a 1.15 MB binary needs a function
    inventory and several reads before an author can pick a sink, and on those
    the flat cap of 14 ends the turn before the submit is even offered. Scaling
    costs nothing on small targets and unblocks the large ones. The ceiling
    keeps one turn from running away on the model side.
    """
    try:
        size = binary_path.stat().st_size if binary_path else 0
    except OSError:
        size = 0
    extra = min(MAX_INNER_ITERS_LARGE - MAX_INNER_ITERS,
                max(0, size // 100_000) * 2)
    return MAX_INNER_ITERS + extra


def _compact_old_tool_messages(messages: list, keep_tail: int = 6,
                               max_total_chars: int = 72_000,
                               stub_chars: int = 400) -> int:
    """Generic infrastructure cap: compact stale verbose tool outputs when
    in-turn message history grows large, preserving system/user prefix and tail."""
    total = sum(len(str(m.get("content") or "")) for m in messages)
    if total <= max_total_chars or len(messages) <= 2 + keep_tail:
        return 0
    compacted = 0
    for m in messages[2:-keep_tail]:
        if m.get("role") == "tool":
            c = m.get("content")
            if isinstance(c, str) and len(c) > stub_chars:
                m["content"] = c[:stub_chars] + f"\n... [compacted {len(c)} chars]"
                compacted += 1
    return compacted


def _clip(s, n=_TRUNC):
    s = s if isinstance(s, str) else str(s)
    return s if len(s) <= n else s[:n] + f"\n…[+{len(s) - n} chars]"


def _reasoning(msg: dict) -> list[str]:
    """Every chain-of-thought string a provider put on this message.

    Servers disagree on the key: vLLM puts plain text in ``reasoning``, most
    OpenAI-compatible Chinese providers use ``reasoning_content``, and
    OpenRouter-style servers send ``reasoning_details[].text``. All three are
    collected so the trace does not depend on one dialect. Identical strings
    under two keys are deduped — some gateways mirror the field.
    """
    found: list[str] = []
    for key in ("reasoning", "reasoning_content"):
        val = msg.get(key)
        if isinstance(val, str) and val.strip():
            found.append(val)
    details = msg.get("reasoning_details")
    if isinstance(details, list):
        for d in details:
            txt = d.get("text") if isinstance(d, dict) else None
            if isinstance(txt, str) and txt.strip():
                found.append(txt)
    out, seen = [], set()
    for txt in found:
        if txt not in seen:
            seen.add(txt)
            out.append(txt)
    return out


def _append_assistant(messages: list, choice: dict) -> None:
    """Replay the assistant turn, keeping only the fields a compatible server
    expects back.

    ``reasoning`` / ``reasoning_content`` are dropped on purpose: vLLM rejects
    or re-bills foreign signed blocks, and the CoT of this turn is already in the
    trace and in that turn's own message history. Tool calls and content stay.
    """
    keep = {k: v for k, v in choice.items()
            if k in ("role", "content", "tool_calls") and v not in (None, "")}
    keep.setdefault("role", "assistant")
    messages.append(keep)


def _outcome_harness(outcome: str, reason: str) -> str:
    import json
    payload = json.dumps({"outcome": outcome, "description": reason[:300]})
    return "import sys\nprint(%r)\n" % payload


def _witness_harness(witness_hex: str, claim: dict, input_source: str | None = None,
                     witness_sha256: str | None = None) -> str:
    """A trivial harness that re-emits a witness the agent found interactively.

    The interactive session (se_*) is the SEARCH; this packages its concrete
    witness as an ordinary ``result_candidate`` so the UNCHANGED runner → gate
    path replays it against the real binary. The emitter never claims success —
    only the engine's validator may, after the replay. ``input_source`` carries
    the channel the agent actually used so the replay honors it (#2).
    """
    import json
    payload = {
        "outcome": "result_candidate",
        "witness_hex": witness_hex,
        "claim": claim,
        "description": "witness found via interactive angr session (se_*)",
    }
    if input_source in ("argv1", "stdin"):
        payload["input_source"] = input_source
    if witness_sha256 is not None:
        payload["witness_sha256"] = witness_sha256
    return "print(%r)\n" % json.dumps(payload)


def _trace_submit_witness_meta(args: dict) -> tuple[int, str]:
    """Return ``(hex_len, witness_form)`` for trace logs without raising.

    Parts arrays previously logged ``hex_len=0`` even when they expanded to
    hundreds or tens of thousands of bytes; compute their expanded hex length
    (2 hex chars per byte) directly so transcripts accurately reflect payload
    materialization.
    """
    if not isinstance(args, dict):
        return 0, "missing"
    w = args.get("witness")
    if isinstance(w, str):
        return len(w), "hex"
    if isinstance(w, list):
        parts = w
        form = "parts"
    elif args.get("witness_parts") is not None:
        parts = args.get("witness_parts")
        form = "parts"
    elif args.get("witness_hex") is not None:
        return len(str(args.get("witness_hex") or "")), "hex"
    else:
        return 0, "missing"

    if not isinstance(parts, list):
        return 0, form
    total_hex = 0
    for part in parts:
        if not isinstance(part, dict):
            continue
        if isinstance(part.get("hex"), str):
            total_hex += len("".join(part["hex"].split()))
        elif isinstance(part.get("repeat"), dict):
            rep = part["repeat"]
            cnt = rep.get("count")
            if isinstance(cnt, int) and not isinstance(cnt, bool) and cnt > 0:
                total_hex += min(cnt, 1_000_000) * 2
    return total_hex, form


def _session_only() -> bool:
    """Experiment-Arm (Hebel 12): manuelle Witness-Route schließen.

    Default ist offen — das Gate replayt beide Routen unabhängig, ein sauber
    konstruierter Witness ist ein gleichwertiger Beweis. Der Arm misst, ob die
    Solver-Route allein trägt (r26: nein, States sterben am Parser-Pfad).
    """
    return os.environ.get("ANGRLLM_SESSION_ONLY_WITNESS", "").lower() in ("1", "true", "yes")


def _validate_interactive_witness(submitted, toolbox: ToolBox, provider_name: str,
                                  trace) -> tuple[dict | None, AuthorResult | None]:
    """Validate one submit_witness call against the two explicit routes.

    Returns ``(rejection, None)`` with ``{"code", "message"}`` when the call
    violates the contract — the adapters feed that back as the tool result, so
    the model can repair and resubmit WITHIN the same turn instead of burning a
    whole turn per rejection (observed failure mode: stuck:invalid_submission
    loops). Returns ``(None, AuthorResult)`` once the witness is bound for the
    unchanged runner -> gate replay.
    """
    notes = str(submitted.get("notes") or "") if isinstance(submitted, dict) else ""

    def rejected(code: str, message: str):
        trace(type="submission_rejected", code=code, reason=message)
        return {"code": code, "message": message}, None

    if not isinstance(submitted, dict):
        return rejected("invalid_submission", "submit_witness arguments must be an object")
    # witness: one REQUIRED field, two forms — a hex string, or a parts array
    # for payloads with long uniform runs (observed in r15/16: models
    # correctly derived the full payload but elided it down to the header when
    # hex-encoding by hand). Parts concatenate:
    # {"hex": "1f8b"} + {"repeat": {"byte": "00", "count": 256}}.
    # Legacy keys witness_hex / witness_parts are still accepted.
    witness = submitted.get("witness")
    witness_hex = submitted.get("witness_hex")
    parts = submitted.get("witness_parts")
    if isinstance(witness, str):
        if witness_hex or parts:
            return rejected("invalid_submission",
                            "give the witness in ONE field only (witness, or the "
                            "legacy witness_hex / witness_parts)")
        witness_hex = witness
    elif witness is not None:
        if witness_hex or parts:
            return rejected("invalid_submission",
                            "give the witness in ONE field only (witness, or the "
                            "legacy witness_hex / witness_parts)")
        parts = witness
    if witness_hex and parts:
        return rejected("invalid_submission",
                        "give witness_hex OR witness_parts, not both")
    if parts is not None:
        expanded = []
        try:
            if not isinstance(parts, list) or not parts:
                raise SubmissionError("invalid_parts",
                                      "witness_parts must be a nonempty list")
            for part in parts:
                if not isinstance(part, dict) or len(part) != 1:
                    raise SubmissionError(
                        "invalid_parts",
                        "each part is exactly one of {\"hex\": ...} or "
                        "{\"repeat\": {\"byte\": \"00\", \"count\": N}}")
                if "hex" in part:
                    expanded.append(decode_witness_hex(part["hex"]))
                elif "repeat" in part:
                    rep = part["repeat"] or {}
                    byte, count = rep.get("byte"), rep.get("count")
                    if (not isinstance(byte, str) or len(byte) != 2
                            or not isinstance(count, int) or isinstance(count, bool)
                            or count < 1 or count > 1_000_000):
                        raise SubmissionError(
                            "invalid_parts",
                            "repeat needs byte (2 hex chars) and count (1..1000000)")
                    expanded.append(bytes.fromhex(byte) * count)
                else:
                    raise SubmissionError(
                        "invalid_parts",
                        "unknown part kind; use {\"hex\": ...} or {\"repeat\": ...}")
            raw = b"".join(expanded)
            if not raw:
                raise SubmissionError("empty_witness", "witness_parts expand to zero bytes")
            witness_hex = raw.hex()
        except SubmissionError as exc:
            return rejected(exc.code, str(exc))
        except ValueError:
            return rejected("non_hex", "witness_parts contain non-hex characters")
    else:
        try:
            raw = decode_witness_hex(witness_hex)
        except SubmissionError as exc:
            return rejected(exc.code, str(exc))

    # Two explicit routes, BOTH replayed for real by the gate:
    #   session (default): the bytes must be the current solver-produced witness
    #     of the live se_* session — no reuse of older epochs, no narration bytes.
    #   manual: explicitly constructed bytes (e.g. derived from the decompiled
    #     input parsing) — allowed only with a concrete construction rationale
    #     and an explicit or session-detected channel. No fallback anywhere:
    #     missing/dead bytes simply come back from the gate as false_positive.
    # Hebel 12 (Befund r21–25: alle Solves waren manuell; r26 maß
    # den solver-only-Arm): ANGRLLM_SESSION_ONLY_WITNESS=1 schließt die manuelle
    # Route als Experiment-Arm. Default bleibt offen — das Gate replayt beide
    # Routen unabhängig, ein konstruierter Witness ist ein gleichwertiger Beweis.
    source = submitted.get("source", "session")
    if source not in ("session", "manual"):
        return rejected("invalid_submission",
                        f"unknown witness source {source!r}; use 'session' or 'manual'")
    manual = source == "manual"
    if manual and _session_only():
        return rejected("invalid_submission",
                        "manually constructed witnesses are disabled in this run "
                        "(session-only arm): the witness must be solver-produced in "
                        "the CURRENT session. Run se_eval, se_find_oob_write or "
                        "se_find_oob_read NOW and copy its exact witness_hex into "
                        "the SAME submit_witness call.")

    if manual:
        src_channel = submitted.get("input_source") or toolbox.last_se_input_source()
        if src_channel not in ("argv1", "stdin"):
            return rejected("unsupported_channel",
                            f"manual witness channel {src_channel!r} is not replayable; "
                            "give input_source explicitly (argv1 or stdin)")
        if not notes.strip():
            return rejected("missing_rationale",
                            "a manual witness requires notes explaining how the bytes were "
                            "constructed — e.g. notes='fgets parses a decimal index; 10 "
                            "exceeds int data[10]'. Resubmit the SAME bytes with a concrete "
                            "notes value.")
    else:
        src_channel = toolbox.last_se_input_source()
        # An explicit input_source that merely RESTATES the session channel is
        # harmless redundancy — accept it. A CONTRADICTING one is a real
        # conflict: the replay channel decides whether the witness counts.
        explicit_channel = submitted.get("input_source")
        if explicit_channel is not None and explicit_channel != src_channel:
            return rejected("channel_conflict",
                            f"the live session channel is {src_channel!r}, not "
                            f"{explicit_channel!r}; switch it via se_setup(input_source=...) "
                            "or use source='manual' with a construction rationale")
        if src_channel not in ("argv1", "stdin"):
            return rejected("unsupported_channel",
                            f"interactive witness channel {src_channel!r} is not replayable")
        current_hex = toolbox.last_se_witness_hex()
        if current_hex is None:
            return rejected("unbound_witness",
                            "no current se_eval/se_find_oob_write/se_find_oob_read "
                            "witness exists (reset/setup invalidates old bytes). Two ways "
                            "forward: run se_eval/se_find_oob_write/se_find_oob_read NOW "
                            "and copy its exact witness_hex, or resubmit the SAME "
                            "constructed bytes with source='manual' and a construction "
                            "rationale in notes")
        try:
            current = bytes.fromhex(current_hex)
        except ValueError:
            return rejected("unbound_witness", "the current session witness is malformed")
        if raw != current:
            return rejected("witness_mismatch",
                            "submitted bytes differ from the current solver-produced session "
                            "witness. Either copy the EXACT witness_hex from the last "
                            "se_eval/se_find_oob_write/se_find_oob_read result, or resubmit "
                            "your constructed bytes with source='manual' and a notes "
                            "rationale.")

    raw_claim = submitted.get("claim")
    try:
        if isinstance(raw_claim, dict) and raw_claim.get("type") == "int_overflow":
            if set(raw_claim) != {"type"}:
                raise SubmissionError("invalid_claim", "int_overflow takes no address/sentinel")
            claim = {"type": "int_overflow"}
        else:
            claim = Claim.from_dict(raw_claim).to_dict()
    except SubmissionError as exc:
        return rejected(exc.code, str(exc))

    witness_hex = raw.hex()
    digest = hashlib.sha256(raw).hexdigest()
    trace(type="accepted_witness", notes=notes, hex_len=len(witness_hex),
          input_source=src_channel, witness_sha256=digest, source=source)
    return None, AuthorResult(
        harness_src=_witness_harness(witness_hex, claim, src_channel, digest),
        notes=f"{provider_name}: {'manual' if manual else 'interactive-SE'} witness — {notes}",
        metadata={
            "strategy": "interactive-se-manual" if manual else "interactive-se",
            "hypothesis": notes,
            "expected_evidence": "gate replays the exact bound witness vs the real binary",
            "delta": ("explicitly constructed bytes with rationale, same independent replay"
                      if manual else
                      "driven via live se_* session, not a hand-authored harness"),
            "witness_sha256": digest,
        },
    )


def _looks_like_harness(src: str) -> bool:
    return bool(src and "emit(" in src and "angr" in src)


def _extract_text_harness(text: str) -> str | None:
    """Recover a harness when an OpenAI-compatible provider returns code as text.

    Some providers support function calling but do not support forced tool calls.
    When nudged to submit, they may answer with a fenced Python file instead of a
    ``tool_calls`` block. We accept only complete-looking angr harnesses; the
    verifier still executes and independently validates the witness.
    """
    if not text:
        return None
    blocks = re.findall(r"```(?:python|py)?\s*\n(.*?)```", text, flags=re.I | re.S)
    for block in blocks:
        src = block.strip()
        if _looks_like_harness(src):
            return src
    stripped = text.strip()
    if _looks_like_harness(stripped) and ("import angr" in stripped or "angr.Project" in stripped):
        return stripped
    return None


def _openai_tools(toolbox: ToolBox):
    return [{"type": "function",
             "function": {"name": s["name"], "description": s["description"],
                          "parameters": s["input_schema"]}}
            for s in toolbox.schemas()]


def _post(base_url: str, api_key: str, payload: dict, timeout: int = 180) -> dict:
    url = base_url.rstrip("/") + "/chat/completions"
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {api_key or 'not-needed'}"},
        method="POST")
    with urllib.request.urlopen(req, timeout=timeout, context=default_context()) as r:
        return json.load(r)


def _post_retry(base_url, api_key, payload, timeout=180, retries=2, telemetry=None):
    """Post with one+ retries on transient failures (connection reset, brief 5xx
    from a local server warming up). Returns (resp, None) or (None, error_detail)."""
    last = ""
    for attempt in range(retries + 1):
        started = RunTelemetry.start()
        try:
            response = _post(base_url, api_key, payload, timeout)
            if telemetry is not None:
                telemetry.event("provider_attempt", started, attempt=attempt + 1,
                                max_attempts=retries + 1, timeout_s=timeout,
                                success=True, **usage_fields(response.get("usage")))
            return response, None
        except urllib.error.HTTPError as e:
            last = e.read().decode(errors="replace")[:300]
            if telemetry is not None:
                telemetry.event("provider_attempt", started, attempt=attempt + 1,
                                max_attempts=retries + 1, timeout_s=timeout,
                                success=False, error=f"HTTP {e.code}: {last}")
            if e.code < 500:
                return None, f"HTTP {e.code}: {last}"
        except Exception as e:
            last = f"{type(e).__name__}: {e}"
            if telemetry is not None:
                telemetry.event("provider_attempt", started, attempt=attempt + 1,
                                max_attempts=retries + 1, timeout_s=timeout,
                                success=False, error=last)
        if attempt < retries:
            time.sleep(1.5 * (attempt + 1))
    return None, last


class OpenAIProposer:
    def __init__(self, config: Config, base_url: str, model: str, api_key: str = "",
                 provider_name: str = "openai", max_tokens: int = 2048,
                 max_tool_chars: int = 12000, request_timeout: int = 180,
                 request_retries: int = 2, tool_choice_mode: str = "forced",
                 text_harness_fallback: bool = True,
                 max_auto_submit_nudges: int = 3,
                 extra_body: dict | None = None):
        self.config = config
        self.base_url = base_url
        self.model = model
        self.api_key = api_key
        self.name = provider_name
        # The real overflow culprit was max_tokens reserving too much output space
        # for a small context window — keep it modest (tunable per provider in the
        # settings tab). Tool results are already capped at 12k in tools.py, so the
        # default here just matches that (no extra truncation); lower it only if
        # your local context window is genuinely tiny (<8k).
        self.max_tokens = int(max_tokens or 2048)
        self.max_tool_chars = int(max_tool_chars or 12000)
        self.request_timeout = int(request_timeout or 180)
        self.request_retries = int(request_retries or 0)
        # OpenAI accepts forcing a specific function via an object-shaped
        # tool_choice. Z.ai documents only tool_choice="auto"; keep this
        # provider-specific so the run artifacts remain honest.
        self.tool_choice_mode = (tool_choice_mode or "forced").strip().lower()
        self.text_harness_fallback = bool(text_harness_fallback)
        self.max_auto_submit_nudges = int(max_auto_submit_nudges or 3)
        self.extra_body = extra_body or {}
        # Interactive mode exposes the live-angr tools (se_*) + submit_witness.
        self.interactive = (getattr(config, "agent_mode", "harness") == "interactive")
        # Live angr sessions persist across TURNS of one run (keyed by run_dir), so
        # a rejected replay does not throw away the CFG/frontier/compute budget (#5).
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
        tools = _openai_tools(toolbox)
        system_prompt = _system_prompt_for(self.interactive, ctx.analysis_mode)
        messages = [{"role": "system", "content": system_prompt},
                    {"role": "user", "content": build_user_message(ctx)}]
        # The forced-submit fallback must match the mode (#6): in interactive mode
        # it nudges the se_* workflow and forces submit_witness, never a harness.
        submit_tool = "submit_witness" if self.interactive else "submit_harness"
        nudge_text = (
            "You have not called a tool. Continue the LIVE investigation: se_inspect to see "
            "the current state, se_explore to advance, se_eval once a crash or target is "
            "reached, then submit_witness. Call one of these tools now."
            if self.interactive else
            "You must now call the submit_harness tool with the complete harness.py source. "
            "If your API cannot emit that tool call, output ONLY one fenced ```python code "
            "block containing the complete harness.py source. No prose.")

        turn = len(ctx.history) + 1
        budget = inner_iter_budget(ctx.agent_binary_path)
        trace_path = ctx.run_dir / f"agent.turn{turn}.jsonl" if ctx.run_dir else None

        def trace(**e):
            if trace_path is not None:
                with trace_path.open("a") as f:
                    f.write(json.dumps(e) + "\n")

        trace(type="turn_start", turn=turn, provider=self.name, model=self.model,
              max_tokens=self.max_tokens, tool_choice_mode=self.tool_choice_mode,
              text_harness_fallback=self.text_harness_fallback,
              extra_body_keys=sorted(self.extra_body), iter_budget=budget)

        force_submit = False
        auto_submit_nudges = 0
        attempted_submit = False
        conversion_nudged = False
        contract_repairs = 0
        for it in range(budget):
            can_force_tool = self.tool_choice_mode not in {"auto", "auto_only", "auto-only"}
            # Conversion tail (#recon-without-conversion): turns used to burn the
            # whole iteration budget on recon and fall back to "no usable harness"
            # with zero gate candidates. Reserve the tail for conversion — nudge
            # once at remaining<=4, force the submit tool for the last two
            # iterations. A weak candidate with concrete gate feedback beats
            # another unread function.
            remaining = budget - it
            if not attempted_submit and not conversion_nudged and remaining <= 4:
                conversion_nudged = True
                trace(type="conversion_nudge", iter=it, remaining=remaining)
                messages.append({"role": "user", "content": (
                    f"Only {remaining} tool iterations remain in this turn. Stop recon "
                    f"now: pick your single best hypothesis, advance it once more if "
                    f"needed, then call {submit_tool} with your best current result — "
                    f"a weak gate candidate with concrete feedback beats another "
                    f"unread function.")})
            conversion_force = (not attempted_submit) and remaining <= 2
            tool_choice = {"type": "function", "function": {"name": submit_tool}} if (
                (force_submit or conversion_force) and can_force_tool
            ) else "auto"
            n_comp = _compact_old_tool_messages(messages)
            if n_comp:
                trace(type="context_compact", iter=it, compacted=n_comp)
            payload = {"model": self.model, "messages": messages, "tools": tools,
                       "tool_choice": tool_choice, "temperature": 0.2,
                       "max_tokens": self.max_tokens}
            payload.update(self.extra_body)
            resp, err = _post_retry(self.base_url, self.api_key, payload,
                                    timeout=self.request_timeout,
                                    retries=self.request_retries,
                                    telemetry=telemetry)
            if resp is None:
                # Provider-side structured-output strictness (observed on
                # fhnw_cap at large contexts: HTTP 4xx/502 "did not produce a
                # response conforming to the supplied tool or JSON contract").
                # Compact stale tool outputs first so the retry sees a leaner
                # context instead of repeating the overflowing payload.
                if ("did not produce a response conforming" in str(err)
                        and contract_repairs < 2):
                    contract_repairs += 1
                    _compact_old_tool_messages(messages, keep_tail=4, max_total_chars=0)
                    trace(type="contract_repair", iter=it, count=contract_repairs,
                          reason=_clip(err))
                    messages.append({"role": "user", "content": (
                        "The API rejected your last response as malformed (it did "
                        "not conform to the tool/JSON contract). Reply again: emit "
                        "only valid tool calls, or plain analysis text without any "
                        "markup. Do not repeat the malformed response.")})
                    continue
                if force_submit and can_force_tool and "tool_choice" in str(err).lower():
                    trace(type="tool_choice_degrade", iter=it, reason=_clip(err))
                    self.tool_choice_mode = "auto_only"
                    continue
                # Technical provider/transport failure: escalate as ProviderError
                # so the orchestrator retries the SAME turn under its circuit
                # breaker. Never emit a no_result harness for an API outage —
                # that would fake a fachliches analysis result (#provider-errors).
                trace(type="provider_error", reason=_clip(f"API call failed: {err}"))
                raise ProviderError(f"{self.name} API error: {err}")

            choice = (resp.get("choices") or [{}])[0].get("message", {})
            usage = resp.get("usage") or {}
            if ctx.meter is not None and usage:
                ctx.meter.add_usage({"input_tokens": usage.get("prompt_tokens", 0),
                                     "output_tokens": usage.get("completion_tokens", 0)})
            for thought in _reasoning(choice):
                trace(type="reasoning", iter=it, text=_clip(thought))
            if choice.get("content"):
                trace(type="text", iter=it, text=_clip(choice["content"]))

            tool_calls = choice.get("tool_calls") or []
            if not tool_calls:
                # In interactive mode the agent drives tools, not fenced harnesses —
                # never accept a stray code block as a harness (#6).
                text_harness = None if self.interactive else _extract_text_harness(choice.get("content") or "")
                if self.text_harness_fallback and text_harness:
                    trace(type="submit_text_fallback", iter=it, source_len=len(text_harness))
                    return AuthorResult(
                        harness_src=text_harness,
                        notes=f"{self.name}: accepted fenced Python harness fallback",
                        metadata={
                            "strategy": "text-fallback-submit",
                            "hypothesis": "Provider returned a complete angr harness as text instead of a tool call.",
                            "expected_evidence": "The verifier will execute the harness and replay any emitted witness.",
                            "delta": "Adapter used text harness fallback because no tool_call was emitted.",
                        },
                    )
                if force_submit:
                    auto_submit_nudges += 1
                    if not can_force_tool and auto_submit_nudges < self.max_auto_submit_nudges:
                        trace(type="nudge", iter=it, auto_only=True,
                              count=auto_submit_nudges)
                        if choice.get("role"):
                            _append_assistant(messages, choice)
                        messages.append({"role": "user", "content": nudge_text})
                        continue
                    if not can_force_tool:
                        trace(type="fallback", iter=it,
                              reason="provider did not produce submit_harness in auto-only tool mode")
                        return AuthorResult(
                            harness_src=no_result_harness(
                                f"{self.name}: no submit_harness tool call in auto-only mode"
                            ),
                            notes=f"{self.name}: no submit_harness tool call in auto-only mode"
                        )
                    trace(type="fallback", iter=it,
                          reason="provider ignored forced submit_harness tool_choice")
                    return AuthorResult(
                        harness_src=_outcome_harness(
                            "provider_tool_ignored",
                            f"{self.name}: ignored forced submit_harness tool call"
                        ),
                        notes=f"{self.name}: ignored forced submit_harness"
                    )
                trace(type="nudge", iter=it, forced_next=True)
                if choice.get("role"):
                    _append_assistant(messages, choice)
                messages.append({"role": "user", "content": nudge_text})
                force_submit = True
                continue

            _append_assistant(messages, choice)
            force_submit = False
            auto_submit_nudges = 0
            submitted = None
            submitted_witness_result = None
            for tc in tool_calls:
                fn = (tc.get("function") or {}).get("name", "")
                raw_args = (tc.get("function") or {}).get("arguments") or "{}"
                if isinstance(raw_args, dict):
                    args = raw_args
                else:
                    try:
                        args = json.loads(raw_args)
                    except Exception:
                        args = {}
                if not isinstance(args, dict):
                    trace(type="malformed_tool_args", iter=it, name=fn,
                          parsed_type=type(args).__name__)
                    args = {}
                if fn == "submit_harness":
                    attempted_submit = True
                    submitted = args
                    trace(type="submit", iter=it, notes=args.get("notes", ""),
                          source_len=len(args.get("source", "")))
                    messages.append({"role": "tool", "tool_call_id": tc.get("id"), "content": "received"})
                elif fn == "submit_witness":
                    attempted_submit = True
                    _hex_len, _w_form = _trace_submit_witness_meta(args)
                    trace(type="submit_witness", iter=it,
                          hex_len=_hex_len,
                          witness_form=_w_form,
                          notes=args.get("notes", ""),
                          source=args.get("source", "session"),
                          claim=args.get("claim"))
                    rejection, witness_result = _validate_interactive_witness(
                        args, toolbox, self.name,
                        lambda **event: trace(iter=it, **event))
                    if rejection is not None:
                        # Contract violations go back as the tool result so the
                        # model can repair and resubmit WITHIN this turn instead
                        # of burning a whole turn per rejection.
                        messages.append({"role": "tool", "tool_call_id": tc.get("id"),
                                         "content": json.dumps({"ok": False, **rejection})})
                        continue
                    messages.append({"role": "tool", "tool_call_id": tc.get("id"), "content": "received"})
                    submitted_witness_result = witness_result
                else:
                    trace(type="tool_use", iter=it, name=fn, input=args)
                    out = toolbox.execute(fn, args)
                    # Cap what goes BACK into the context (decompiled.c / objdump can
                    # be huge and overflow a small local context window).
                    fed = out if len(out) <= self.max_tool_chars else out[:self.max_tool_chars] + "\n…[truncated]"
                    trace(type="tool_result", iter=it, name=fn, result=_clip(out))
                    messages.append({"role": "tool", "tool_call_id": tc.get("id"), "content": fed})

            if submitted_witness_result is not None:
                return submitted_witness_result

            if submitted is not None:
                src = submitted.get("source", "")
                notes = submitted.get("notes", "")
                if _looks_like_harness(src):
                    trace(type="accepted", iter=it, notes=notes)
                    meta = {k: submitted.get(k, "") for k in
                            ("hypothesis", "strategy", "expected_evidence", "delta")}
                    return AuthorResult(harness_src=src, notes=f"{self.name}: {notes}",
                                        metadata=meta)
                trace(type="rejected", iter=it, reason="missing emit()/angr in source")
                break

        trace(type="fallback", reason="no usable harness produced")
        return AuthorResult(harness_src=no_result_harness(f"{self.name}: produced no usable harness"),
                            notes=f"{self.name}: no usable harness")
