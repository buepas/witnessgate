"""LLM provider registry — swap models/backends live, without restarting.

Providers live in ``<repo>/providers.json`` and are read FRESH on every run, so
picking a different provider in the dashboard takes effect on the next run with
no server restart. Two provider types:

  - ``anthropic``: the native Anthropic Messages API (tool_use + thinking).
  - ``openai``: any OpenAI-compatible ``/chat/completions`` endpoint — LM Studio,
    Ollama, vLLM, OpenAI, … — configured with ``base_url`` + ``model`` (+ an
    optional ``api_key``; local servers accept any dummy key).

There is no scripted/deterministic proposer anymore: the proposer is always an
LLM; only which LLM is swappable.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
STORE = REPO / "providers.json"

DEFAULTS = {
    "active": "anthropic",
    "providers": {
        "anthropic": {"type": "anthropic", "model": "claude-opus-4-8"},
        "lmstudio": {"type": "openai", "base_url": "http://localhost:1234/v1",
                     "model": "local-model", "api_key": "lm-studio"},
    },
}


def _load() -> dict:
    if STORE.exists():
        try:
            d = json.loads(STORE.read_text())
            d.setdefault("providers", {})
            return d
        except Exception:
            pass
    return json.loads(json.dumps(DEFAULTS))


def _save(d: dict) -> None:
    STORE.write_text(json.dumps(d, indent=2))


def list_all() -> dict:
    d = _load()
    # never leak stored api keys to the UI — report only whether one is set
    provs = {}
    for name, cfg in d.get("providers", {}).items():
        c = dict(cfg)
        if c.get("api_key"):
            c["api_key"] = "••••" + str(cfg["api_key"])[-3:]
            c["_has_key"] = True
        provs[name] = c
    return {"active": d.get("active"), "providers": provs}


def get(name: str | None = None):
    """Return (name, full_config) for the given/active provider, or (None, None)."""
    d = _load()
    name = name or d.get("active")
    cfg = d.get("providers", {}).get(name)
    return (name, cfg) if cfg else (None, None)


def set_active(name: str) -> None:
    d = _load()
    if name not in d.get("providers", {}):
        raise KeyError(name)
    d["active"] = name
    _save(d)


def upsert(name: str, cfg: dict) -> None:
    d = _load()
    existing = d.setdefault("providers", {}).get(name, {})
    # keep the previous api_key if the UI sent back the masked placeholder / blank
    new = dict(cfg)
    merged = dict(existing)
    if not new.get("api_key") or str(new.get("api_key", "")).startswith("••••"):
        new["api_key"] = existing.get("api_key", "")
    # extra_body (thinking switches, provider flags) arrives as a PARTIAL from
    # the UI — merge it key by key instead of replacing the whole dict, so
    # toggling one flag does not silently drop the others. A null/"" value at
    # top level removes that key.
    incoming_body = new.pop("extra_body", None)
    merged.update(new)
    if isinstance(incoming_body, dict):
        body = dict(existing.get("extra_body") or {})
        for k, v in incoming_body.items():
            if v in (None, ""):
                body.pop(k, None)
            else:
                body[k] = v
        if body:
            merged["extra_body"] = body
        else:
            merged.pop("extra_body", None)
    d["providers"][name] = {k: v for k, v in merged.items() if not k.startswith("_")}
    if d.get("active") not in d["providers"]:
        d["active"] = name
    _save(d)


def remove(name: str) -> None:
    d = _load()
    d.get("providers", {}).pop(name, None)
    if d.get("active") == name:
        d["active"] = next(iter(d.get("providers", {})), None)
    _save(d)


def resolve_api_key(cfg: dict) -> str:
    """A literal api_key, an env-var reference (api_key_env), or a sane default."""
    if cfg.get("api_key"):
        return cfg["api_key"]
    if cfg.get("api_key_env"):
        return os.environ.get(cfg["api_key_env"], "")
    if cfg.get("type") == "openai":
        return os.environ.get("OPENAI_API_KEY", "not-needed")
    return ""
