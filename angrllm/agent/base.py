"""Proposer interface — the swappable "brain" that authors angr harnesses.

The orchestrator owns the loop and, crucially, owns running + verifying the
harness. A proposer ONLY authors harness source. It never runs the binary and
never decides whether a crash is real — that separation is what makes the
verification gate impossible to game from the LLM side (Naptime's "Perfect
Verification" principle, SYNTHESIS.md D.2).

The proposer is always an LLM; which backend is chosen by the provider registry
(``providers.py``), built via ``agent.factory.make_proposer``:
  * AnthropicProposer — native Anthropic Messages API (tool_use + thinking).
  * OpenAIProposer    — any OpenAI-compatible server (LM Studio, Ollama, vLLM, …).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Protocol

from ..spec import Spec


@dataclass
class AuthorContext:
    spec: Spec
    recon: dict                      # explore.Recon.to_dict()
    run_dir: Path
    history: list = field(default_factory=list)   # [{turn, outcome, ...}]
    meter: Optional[object] = None   # CostMeter; proposers record usage here
    analysis_mode: str = "directed"
    agent_binary_path: Optional[Path] = None
    interactive: bool = False        # drive a live angr session (se_*) vs author a harness
    context_profile: str = "legacy"
    structured_context: Optional[dict] = None
    structured_context_error: Optional[str] = None
    repeat_guard: bool = False

    @property
    def last(self) -> Optional[dict]:
        return self.history[-1] if self.history else None


@dataclass
class AuthorResult:
    harness_src: str
    notes: str = ""
    cost_usage: Optional[object] = None   # anthropic usage object, if any
    metadata: dict = field(default_factory=dict)


def no_result_harness(reason: str) -> str:
    """A minimal, valid harness that just emits `no_result` — used as the fallback
    when an LLM proposer fails to submit a usable harness this turn (there is no
    scripted proposer anymore)."""
    import json
    payload = json.dumps({"outcome": "no_result", "description": reason[:300]})
    return "import sys\nprint(%r)\n" % payload


class ProviderError(RuntimeError):
    """Technical provider/transport failure (HTTP 5xx, connection reset, timeout,
    billing, auth) — never a fachliches analysis result.

    The orchestrator catches this separately: the failed attempt is retried as
    the SAME turn under a documented circuit breaker, so a provider outage
    neither consumes the refinement budget (``r_max``) nor feeds the fachliche
    stuck signature."""


class Proposer(Protocol):
    name: str

    def author(self, ctx: AuthorContext) -> AuthorResult:
        """Return harness.py source for the next attempt, given the run so far."""
        ...
