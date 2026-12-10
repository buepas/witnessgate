"""Run configuration, model pinning, and token/$ accounting.

Reproducibility hygiene (per SYNTHESIS.md D.4, ConcoLLMic-style): we pin the
model snapshot and record it in every run. Note that on Claude Opus 4.8 the
sampling parameters (temperature/top_p/top_k) are *removed* from the API — so
unlike the original plan of "temperature per role", we steer determinism with
the ``effort`` parameter instead. That is strictly better for reproducibility:
there is no temperature knob to drift.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, asdict
from pathlib import Path


# Pinned model snapshot. Bare ID is canonical for Opus 4.8 (no date suffix).
DEFAULT_MODEL = "claude-opus-4-8"

# USD per 1M tokens, keyed by model id. Cache reads ~0.1x input, writes ~1.25x.
PRICING = {
    "claude-opus-5-5":   {"input": 4.00, "output": 20.00},   # Opus 5.5 (cache reads $0.20/1M)
    "claude-opus-4-8":   {"input": 5.00, "output": 25.00},
    "claude-opus-4-7":   {"input": 5.00, "output": 25.00},
    "claude-sonnet-5":   {"input": 3.00, "output": 15.00},   # standard Sonnet tier — ~2x cheaper than Opus
    "claude-sonnet-4-6": {"input": 3.00, "output": 15.00},
    "claude-haiku-4-5":  {"input": 1.00, "output": 5.00},    # cheapest — 5x cheaper than Opus
    # Z.ai text model prices, USD per 1M tokens. Source:
    # https://docs.z.ai/guides/overview/pricing (checked 2026-07-15)
    "glm-5.2":           {"input": 1.40, "output": 4.40},
    "glm-5.1":           {"input": 1.40, "output": 4.40},
    "glm-5":             {"input": 1.00, "output": 3.20},
    "glm-5-turbo":       {"input": 1.20, "output": 4.00},
    "glm-4.7":           {"input": 0.60, "output": 2.20},
    "glm-4.6":           {"input": 0.60, "output": 2.20},
    "glm-4.5":           {"input": 0.60, "output": 2.20},
    # FHNW-hosted DeepSeek (llm.cybersec-fhnw.org). Flash-tier list price;
    # cache reads bill at ~0.1x input. Adjust if the lab settles another rate.
    "deepseek-v4.1-flash-1017": {"input": 0.28, "output": 0.42},
    "deepseek-v4.1-flash":      {"input": 0.28, "output": 0.42},
}

# Sailor Algorithm 1 iteration budgets (SYNTHESIS.md D.1).
T_EXPLORE_MAX = 12   # max tool-calls in the explore phase
R_MAX = 15           # max refinement turns
HARNESS_TIMEOUT_S = 300   # one turn may solve; 60 s only buys ~30 steps on a 125 KB binary
VERIFY_TIMEOUT_S = 30

# Technical provider/transport failures (ProviderError) are retried as the SAME
# turn: they consume neither r_max nor the fachliche stuck signature. Two
# documented bounds keep a dead provider from looping forever:
#   * consecutive breaker — stop after this many technical failures in a row;
#   * total budget — stop after this many technical failures per run, even if
#     fachliche turns in between reset the streak.
# Between technical retries the orchestrator backs off exponentially
# (2**streak seconds, capped at 30 s); the per-request 180 s timeout stays.
PROVIDER_ERROR_MAX_CONSECUTIVE = 3
PROVIDER_ERROR_MAX_TOTAL = 8


@dataclass
class Config:
    model: str = DEFAULT_MODEL
    # Per-role effort. Explore is deterministic recon -> low; authoring/refining
    # the angr harness is the hard part -> high.
    explore_effort: str = "low"
    author_effort: str = "high"
    r_max: int = R_MAX
    t_explore_max: int = T_EXPLORE_MAX
    harness_timeout_s: int = HARNESS_TIMEOUT_S
    verify_timeout_s: int = VERIFY_TIMEOUT_S
    # Circuit breaker / budget for technical provider failures (see module docs).
    provider_error_max_consecutive: int = PROVIDER_ERROR_MAX_CONSECUTIVE
    provider_error_max_total: int = PROVIDER_ERROR_MAX_TOTAL
    # "spec" uses spec.json; the UI/CLI may override it per execution.
    analysis_mode: str = "spec"            # spec | directed | blind | sealed
    # "harness": the agent authors a whole harness.py each turn (the proven
    # baseline). "interactive": the agent drives a LIVE angr session via se_*
    # tools and submits the concrete witness it finds (UMBAU scope §3.1). Both
    # feed the SAME verification gate.
    agent_mode: str = "harness"            # harness | interactive
    context_profile: str = "legacy"        # legacy | structured-shadow (interactive only)
    repeat_guard: bool = False             # advisory identical-operation/result reminders
    repo_root: str = str(Path(__file__).resolve().parent.parent)

    def pricing(self) -> dict:
        return PRICING.get(self.model, {"input": 0.0, "output": 0.0})

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CostMeter:
    """Accumulates token usage across the run and prices it (SYNTHESIS.md D.7:
    report $/run and $/bug like ConcoLLMic/LATTE)."""
    model: str = DEFAULT_MODEL
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    api_calls: int = 0

    def pricing(self) -> dict:
        return PRICING.get(self.model) or PRICING.get(str(self.model).lower(),
                                                      {"input": 0.0, "output": 0.0})

    def add_usage(self, usage) -> None:
        """Accepts an Anthropic ``usage`` object or a dict."""
        get = (lambda k: getattr(usage, k, 0)) if not isinstance(usage, dict) else usage.get
        self.input_tokens += get("input_tokens") or 0
        self.output_tokens += get("output_tokens") or 0
        self.cache_read_tokens += get("cache_read_input_tokens") or 0
        self.cache_write_tokens += get("cache_creation_input_tokens") or 0
        self.api_calls += 1

    def usd(self) -> float:
        p = self.pricing()
        return (
            (self.input_tokens / 1e6) * p["input"]
            + (self.cache_read_tokens / 1e6) * p["input"] * 0.1
            + (self.cache_write_tokens / 1e6) * p["input"] * 1.25
            + (self.output_tokens / 1e6) * p["output"]
        )

    def summary(self) -> dict:
        return {
            "model": self.model,
            "api_calls": self.api_calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
            "usd": round(self.usd(), 4),
        }


def has_api_key() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
