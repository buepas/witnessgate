"""Build the proposer for a provider — the single place proposers are created.

The proposer is ALWAYS an LLM; ``provider_name`` (or the active provider from
the registry) decides which backend. Reading the registry here, per call, is
what makes live provider-swapping work without a restart.
"""
from __future__ import annotations

from .. import providers
from ..config import Config
from .base import Proposer


def make_proposer(config: Config, provider_name: str | None = None) -> Proposer:
    name, cfg = providers.get(provider_name)
    if not cfg:
        raise ValueError(f"no LLM provider configured (requested={provider_name!r}); "
                         "add one in the dashboard settings")
    config.model = cfg.get("model", config.model)
    ptype = cfg.get("type", "anthropic")
    if ptype == "anthropic":
        from .anthropic_agent import AnthropicProposer
        return AnthropicProposer(config)
    if ptype == "openai":
        from .openai_agent import OpenAIProposer
        return OpenAIProposer(config, base_url=cfg.get("base_url", ""),
                              model=cfg.get("model", ""),
                              api_key=providers.resolve_api_key(cfg), provider_name=name,
                              max_tokens=cfg.get("max_tokens", 2048),
                              max_tool_chars=cfg.get("max_tool_chars", 12000),
                              request_timeout=cfg.get("request_timeout", 180),
                              request_retries=cfg.get("request_retries", 2),
                              tool_choice_mode=cfg.get("tool_choice_mode", "forced"),
                              text_harness_fallback=cfg.get("text_harness_fallback", True),
                              max_auto_submit_nudges=cfg.get("max_auto_submit_nudges", 3),
                              extra_body=cfg.get("extra_body", {}))
    raise ValueError(f"unknown provider type {ptype!r} for provider {name!r}")
