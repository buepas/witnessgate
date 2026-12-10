"""The campaign planner — decides WHAT to attack next and WHEN to stop.

This is the part that makes the hunt **result-open**. You feed a binary in, it
gets decompiled, and a planner inspects that code (plus what has already been
found) and *itself* chooses the next goal — it is **not** bounded by a preset
vulnerability-class table. Termination is likewise the planner's own verdict:
`None` (exhausted) means "I have covered what is reachable; there is nothing
more to hunt" — not "I ticked off 3 rows of a CWE table".

Two planners:

* :class:`LLMPlanner` — asks an LLM to pick the next result-open goal or declare
  the campaign exhausted (the mission's "the agent decides how we proceed").
* :class:`AutoSpecPlanner` — deterministic fallback (offline / tests): walks the
  CWE-agnostic structural candidate list in score order, skipping every
  already-attempted (function, claim) pair, then returns `None` (exhausted).

Distinctness is enforced structurally: a goal is keyed by ``(function,
claim.type)`` and the campaign refuses repeats, so the loop always makes
progress or stops cleanly.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from . import providers
from .config import Config


class PlannerError(RuntimeError):
    """The planner could not REACH or PARSE a decision — this is NOT exhaustion.

    Distinguishing an infrastructure/parse failure from a genuine "nothing more
    to hunt" is the honesty fix (OFFEN P0 #10): a transient provider error must
    not masquerade as a clean, exhaustive stop. ``kind`` is one of
    ``provider_error`` | ``invalid_response``.
    """
    def __init__(self, message: str, kind: str = "provider_error"):
        super().__init__(message)
        self.kind = kind


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class CampaignGoal:
    """A single, result-open attack goal chosen by a planner.

    ``function`` + ``claim`` are the minimum. ``claim.type`` is one the
    verifier understands (``crash`` / ``pc_control`` / ``reach_addr``), but it
    is *chosen by the planner* from what it sees — never preset.
    """
    function: str
    claim: dict
    rationale: str = ""
    goal_text: str = ""
    kind: str = "agent"                       # "agent" | autospec kind
    sink_description: str = ""
    input_source: str = ""                    # "argv1" | "stdin" ("" -> auto)
    buffer_size: Optional[int] = None

    @property
    def key(self) -> tuple:
        """Distinctness key: one goal per (function, claim-type)."""
        return (self.function, self.claim.get("type", "crash"))

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CampaignContext:
    """Everything a planner may consult to decide the next step."""
    binary_path: Path
    target_dir: Path
    decompiled: str = ""
    symbols: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)        # verified, dicts
    attempted: list = field(default_factory=list)      # dicts (even failed)
    cost_usd: float = 0.0
    n_goals: int = 0

    @property
    def attempted_keys(self) -> set:
        return {g.get("key") for g in self.attempted}

    @property
    def found_keys(self) -> set:
        return {f.get("key") for f in self.findings}


class Planner:
    name = "base"

    def next_goal(self, ctx: CampaignContext) -> Optional[CampaignGoal]:
        """Return the next goal to attack, or None (= exhausted, nothing more)."""
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Deterministic planner (offline / tests / fallback)
# ---------------------------------------------------------------------------
class AutoSpecPlanner(Planner):
    """CWE-agnostic, deterministic planner.

    Walks the structural candidate list (autospec ``triage``) in score order,
    emitting one goal per candidate whose (function, claim) is not yet
    attempted. Returns None when everything structural has been tried. This is
    the reproducible baseline the LLM planner must beat — never the ceiling.
    """
    name = "autospec"

    def __init__(self, top_k: Optional[int] = None):
        self.top_k = top_k

    def _candidates(self, ctx: CampaignContext) -> list:
        from .autospec import triage
        tasks = triage(str(ctx.binary_path), ctx.target_dir)
        return tasks[:self.top_k] if self.top_k else tasks

    def next_goal(self, ctx: CampaignContext) -> Optional[CampaignGoal]:
        for t in self._candidates(ctx):
            spec = t["spec"]
            fn = spec.get("sink_function", "")
            claim = spec.get("property", {"type": "crash"})
            goal = CampaignGoal(
                function=fn,
                claim=claim,
                rationale="; ".join(t["candidate"].get("reasons", [])) or
                          f"structural candidate (score {t['score']})",
                goal_text=spec.get("goal", ""),
                kind=t["candidate"].get("kind", "copy_overflow"),
                sink_description=spec.get("sink_description", ""),
                input_source=spec.get("exec", {}).get("input_source", ""),
                buffer_size=t["candidate"].get("buffer_size"),
            )
            if goal.key not in ctx.attempted_keys:
                return goal
        return None  # everything structural tried -> exhausted


# ---------------------------------------------------------------------------
# LLM planner (the mission: the agent looks and decides)
# ---------------------------------------------------------------------------
_CAP_CODE = 60000  # decompiled code cap for the planning prompt
_CAP_HISTORY = 24   # findings/attempts to include (newest first)


def _safe_json(raw: str) -> dict:
    try:
        v = json.loads(raw)
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def _extract_json(text: str) -> dict:
    """Pull the first balanced JSON object out of possibly-prose-wrapped text."""
    text = (text or "").strip()
    start = text.find("{")
    if start < 0:
        raise ValueError("no JSON object in planner response")
    depth = 0
    for i in range(start, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return json.loads(text[start:i + 1])
    raise ValueError("unbalanced JSON in planner response")


PLANNER_SYSTEM = """You are the STRATEGIST for an automated angr-based reverse-engineering campaign on a single binary. Your only job is to decide ONE of two things:

1. ATTACK a new, distinct security hypothesis: name which function to go after and a verifiable claim, OR
2. EXHAUSTED: conclude there is nothing more worth hunting in this binary.

You choose based ONLY on the decompiled code and static facts of THIS binary, plus what the campaign has already found or tried. You are NOT limited to any preset list of vulnerability classes — the whole point is that you explore what the code actually shows you. You may target anything you can see: an overflow, an out-of-bounds index, a custom crash, a logic error, a reachable-only-under-input state, etc. Do not assume this binary matches some known CWE; let the code speak.

An ATTACK goal must be DISTINCT from everything already attempted (same function + same claim type is a repeat — do not repeat). Prefer the strongest credible claim you can see, but only claim what the binary can actually exhibit (the engine will verify it by re-running the binary).

Reply with ONLY one JSON object, no prose, no markdown fences, in EXACTLY one of these two shapes:
{"action": "attack", "goal": {"function": "<function name>", "claim": {"type": "crash"|"pc_control"|"reach_addr", ...optional fields...}, "rationale": "<why this is worth attacking>", "goal_text": "<one-line objective>", "sink_description": "<what to look for>"}}
{"action": "exhausted", "reason": "<why nothing more is worth hunting>"}

Claims: {"type":"crash"} means reproduce a fatal crash; {"type":"pc_control","sentinel":"0x…"} means hijack control flow to that value; {"type":"reach_addr","addr":"0x…"} means make execution reach that address. Choose based on what the code supports. Never invent an address you cannot see."""


# --- tool-loop planner (B3): the strategist PROBES the binary before deciding -
PLANNER_SYSTEM_TOOLS = """You are the STRATEGIST for an automated angr-based reverse-engineering campaign on a single binary. You decide ONE of two things: ATTACK a new, distinct, verifiable security hypothesis (which function, which claim), or declare the binary EXHAUSTED.

Unlike a one-shot guesser, you may PROBE the binary first with read-only tools before you commit:
- `list_functions` — paged inventory of functions (name, addr, size, frame, callees)
- `get_function` — one function's decompiled body + callers/callees
- `find_candidates` — a ranked, CWE-agnostic scan of plausible exploitable conditions
- `disassemble` — objdump, optionally sliced to one function
- `read_file` — decompiled.c / symbols.json

Use a few of these to ground your choice in what the code actually shows — then call `choose_goal` EXACTLY ONCE to commit. An ATTACK must be DISTINCT from everything already attempted (same function + same claim type is a repeat). Prefer the strongest credible claim, but only claim what the binary can actually exhibit — the engine verifies it by re-running the binary, so a bluff fails.

Do not over-investigate: a handful of tool calls is enough. When you are ready, call `choose_goal`."""


def _planner_tool_schemas(toolbox) -> list:
    """Read-only inspection tools (no submit_harness / se_*) plus choose_goal."""
    from .tools import SCHEMAS
    reading = [s for s in SCHEMAS if s["name"] != "submit_harness"]
    choose = {
        "name": "choose_goal",
        "description": "Commit to your decision, exactly once. action='attack' names a "
                       "function + claim to go after; action='exhausted' declares nothing "
                       "more is worth hunting.",
        "input_schema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["attack", "exhausted"]},
                "function": {"type": "string", "description": "(attack) function to attack"},
                "claim": {"type": "object", "description": "(attack) e.g. {\"type\":\"crash\"}"},
                "rationale": {"type": "string", "description": "(attack) why this is worth attacking"},
                "goal_text": {"type": "string", "description": "(attack) one-line objective"},
                "sink_description": {"type": "string", "description": "(attack) what to look for"},
                "reason": {"type": "string", "description": "(exhausted) why nothing more"},
            },
            "required": ["action"], "additionalProperties": False,
        },
    }
    return reading + [choose]


def _build_plan_prompt(ctx: CampaignContext) -> str:
    code = ctx.decompiled or ("(decompiled source unavailable — inspect symbols / disassembly)")
    if len(code) > _CAP_CODE:
        code = code[:_CAP_CODE] + f"\n…[decompiled source truncated, total {len(ctx.decompiled)} chars]"
    lines = [
        "# Target",
        f"binary: {ctx.binary_path}",
        "",
        "# Decompiled code",
        code,
        "",
        f"# Symbols (call-graph / frames)", json.dumps(ctx.symbols, indent=2)[:20000],
        "",
        "# Already found (verified exploits)",
    ]
    if ctx.findings:
        for f in ctx.findings[:_CAP_HISTORY]:
            lines.append(f"- {f.get('key')}: {f.get('goal', {}).get('rationale', '')}  witness {str(f.get('witness_hex',''))[:40]}")
    else:
        lines.append("- none yet")
    lines += [
        "",
        "# Already attempted (including failed)",
    ]
    if ctx.attempted:
        for a in ctx.attempted[:_CAP_HISTORY]:
            lines.append(f"- {a.get('key')}: {a.get('goal', {}).get('rationale', '')} -> {a.get('final_outcome', '')}")
    else:
        lines.append("- none yet")
    lines += [
        "",
        "# Budget",
        f"- goals so far: {ctx.n_goals}, cost: ${round(ctx.cost_usd, 4)}",
    ]
    return "\n".join(lines)


class LLMPlanner(Planner):
    """Result-open planner backed by an LLM.

    Sends the decompiled code + findings + attempts to the model and parses a
    strict JSON decision (attack | exhausted). On any failure to reach/parse
    the model we return `None` (exhausted) so the campaign always stops
    cleanly rather than spinning.
    """
    name = "llm"

    def __init__(self, config: Config, provider_name: str | None = None,
                 meter: object | None = None, complete=None, toolbox=None):
        self.config = config
        self.provider_name = provider_name
        self.meter = meter
        # Injected completion for tests: complete(system, user) -> str
        self._complete = complete
        # When present (and the provider is OpenAI-compatible), the planner PROBES
        # the binary with read-only tools before deciding (B3). Without it, the
        # proven single-shot path is used.
        self.toolbox = toolbox

    def _call(self, system: str, user: str) -> str:
        if self._complete is not None:
            return self._complete(system, user)
        name, cfg = providers.get(self.provider_name)
        if not cfg:
            raise RuntimeError(f"no provider {self.provider_name!r}")
        ptype = cfg.get("type")
        if ptype == "openai":
            from .agent.openai_agent import _post_retry
            payload = {
                "model": cfg.get("model", self.config.model),
                "messages": [{"role": "system", "content": system},
                             {"role": "user", "content": user}],
                "temperature": 0.0,
                "max_tokens": int(cfg.get("max_tokens", 2048) or 2048),
            }
            # The provider's flags (thinking switches) apply to planning too.
            payload.update(cfg.get("extra_body") or {})
            resp, err = _post_retry(cfg.get("base_url", ""), providers.resolve_api_key(cfg),
                                    payload, timeout=cfg.get("request_timeout", 180),
                                    retries=cfg.get("request_retries", 2))
            if resp is None:
                raise RuntimeError(f"planner openai call failed: {err}")
            usage = resp.get("usage") or {}
            if self.meter is not None:
                self.meter.add_usage({"input_tokens": usage.get("prompt_tokens", 0),
                                      "output_tokens": usage.get("completion_tokens", 0)})
            msg = (((resp.get("choices") or [{}])[0]).get("message") or {}).get("content") or ""
            return msg
        if ptype == "anthropic":
            import anthropic
            client = anthropic.Anthropic()
            r = client.messages.create(
                model=cfg.get("model", self.config.model),
                max_tokens=int(cfg.get("max_tokens", 4096) or 4096),
                system=system,
                messages=[{"role": "user", "content": user}],
                thinking={"type": "adaptive"},
                output_config={"effort": self.config.author_effort},
            )
            if self.meter is not None:
                self.meter.add_usage(r.usage)
            return "".join(getattr(b, "text", "") for b in r.content if getattr(b, "type", "") == "text")
        raise RuntimeError(f"unsupported planner provider type {ptype!r}")

    def _provider_is_openai(self) -> bool:
        if self._complete is not None:
            return False
        try:
            _, cfg = providers.get(self.provider_name)
            return bool(cfg) and cfg.get("type") == "openai"
        except Exception:
            return False

    def next_goal(self, ctx: CampaignContext) -> Optional[CampaignGoal]:
        """Decide the next goal, or None (= genuinely exhausted).

        Raises :class:`PlannerError` when the model could not be reached or its
        output could not be parsed — the campaign turns that into an HONEST
        termination reason instead of a false "exhausted".
        """
        if self.toolbox is not None and self._provider_is_openai():
            decision = self._decide_with_tools(ctx)
        else:
            decision = self._decide_single_shot(ctx)
        return self._goal_from_decision(decision)

    def _decide_single_shot(self, ctx: CampaignContext) -> dict:
        try:
            text = self._call(PLANNER_SYSTEM, _build_plan_prompt(ctx))
        except Exception as e:
            raise PlannerError(f"planner call failed: {type(e).__name__}: {e}",
                               "provider_error") from e
        try:
            return _extract_json(text)
        except Exception as e:
            raise PlannerError(f"planner response not parseable: {e}",
                               "invalid_response") from e

    def _decide_with_tools(self, ctx: CampaignContext, *, max_iters: int = 8) -> dict:
        """Let the strategist PROBE the binary with read-only tools, then commit.

        Mirrors the inner agent's OpenAI tool loop but with a read-only toolbox
        and a terminal ``choose_goal``. Any transport failure is a PlannerError
        (provider_error), never a silent exhaustion.
        """
        from .agent.openai_agent import _post_retry
        _, cfg = providers.get(self.provider_name)
        if not cfg:
            raise PlannerError(f"no provider {self.provider_name!r}", "provider_error")
        tools = [{"type": "function",
                  "function": {"name": s["name"], "description": s["description"],
                               "parameters": s["input_schema"]}}
                 for s in _planner_tool_schemas(self.toolbox)]
        messages = [{"role": "system", "content": PLANNER_SYSTEM_TOOLS},
                    {"role": "user", "content": _build_plan_prompt(ctx)}]
        base_url = cfg.get("base_url", "")
        api_key = providers.resolve_api_key(cfg)
        extra = cfg.get("extra_body") or {}
        nudged = False
        for _ in range(max_iters):
            payload = {"model": cfg.get("model", self.config.model), "messages": messages,
                       "tools": tools, "tool_choice": "auto", "temperature": 0.0,
                       "max_tokens": int(cfg.get("max_tokens", 2048) or 2048)}
            payload.update(extra)
            resp, err = _post_retry(base_url, api_key, payload,
                                    timeout=cfg.get("request_timeout", 180),
                                    retries=cfg.get("request_retries", 2))
            if resp is None:
                raise PlannerError(f"planner tool call failed: {err}", "provider_error")
            choice = (resp.get("choices") or [{}])[0].get("message", {})
            usage = resp.get("usage") or {}
            if self.meter is not None and usage:
                self.meter.add_usage({"input_tokens": usage.get("prompt_tokens", 0),
                                      "output_tokens": usage.get("completion_tokens", 0)})
            tool_calls = choice.get("tool_calls") or []
            if not tool_calls:
                content = choice.get("content") or ""
                try:
                    return _extract_json(content)   # free-text decision fallback
                except Exception:
                    if nudged:
                        raise PlannerError("planner never called choose_goal", "invalid_response")
                    nudged = True
                    messages.append({"role": "assistant", "content": content})
                    messages.append({"role": "user",
                                     "content": "Call choose_goal now with your decision."})
                    continue
            messages.append({"role": "assistant", "content": choice.get("content") or "",
                             "tool_calls": tool_calls})
            for tc in tool_calls:
                fn = (tc.get("function") or {}).get("name", "")
                raw = (tc.get("function") or {}).get("arguments") or "{}"
                args = raw if isinstance(raw, dict) else _safe_json(raw)
                if fn == "choose_goal":
                    return args
                out = self.toolbox.execute(fn, args)
                if len(out) > 8000:
                    out = out[:8000] + "\n…[truncated]"
                messages.append({"role": "tool", "tool_call_id": tc.get("id"), "content": out})
        raise PlannerError("planner did not choose a goal within budget", "invalid_response")

    def _goal_from_decision(self, decision) -> Optional[CampaignGoal]:
        if not isinstance(decision, dict):
            raise PlannerError("planner decision was not an object", "invalid_response")
        action = decision.get("action")
        if action == "exhausted":
            return None
        if action == "attack":
            g = decision.get("goal") if isinstance(decision.get("goal"), dict) else decision
            fn = str(g.get("function", "")).strip()
            claim = g.get("claim") or {"type": "crash"}
            if not fn or not isinstance(claim, dict):
                raise PlannerError("attack goal missing function/claim", "invalid_response")
            return CampaignGoal(
                function=fn, claim=claim,
                rationale=str(g.get("rationale", "")),
                goal_text=str(g.get("goal_text", "")),
                sink_description=str(g.get("sink_description", "")),
                input_source="", kind="agent",
            )
        raise PlannerError(f"unknown planner action {action!r}", "invalid_response")


def make_planner(config: Config, planner_mode: str,
                 provider_name: str | None = None,
                 meter: object | None = None,
                 complete=None, toolbox=None) -> Planner:
    """Build a planner: "autospec" -> deterministic; "llm"/"auto" -> LLM.

    A ``toolbox`` (read-only) turns the LLM planner into a tool-loop strategist
    that probes the binary before deciding (B3); without one it stays single-shot.
    """
    mode = (planner_mode or "auto").strip().lower()
    if mode == "autospec":
        return AutoSpecPlanner()
    if mode in ("llm", "auto"):
        return LLMPlanner(config, provider_name=provider_name, meter=meter,
                          complete=complete, toolbox=toolbox)
    raise ValueError(f"unknown planner mode {planner_mode!r}")
