"""Small append-only runtime telemetry; no prompts, payloads or credentials."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path

_LOCK = threading.Lock()


class RunTelemetry:
    def __init__(self, run_dir: str | Path | None):
        self.path = Path(run_dir) / "telemetry.jsonl" if run_dir else None

    @staticmethod
    def start() -> tuple[float, float]:
        return time.time(), time.monotonic()

    def event(self, kind: str, started: tuple[float, float], **fields) -> None:
        if self.path is None:
            return
        wall_start, monotonic_start = started
        record = {
            "schema_version": 1,
            "kind": kind,
            "wall_start": round(wall_start, 3),
            "duration_s": round(max(0.0, time.monotonic() - monotonic_start), 6),
            **fields,
        }
        try:
            line = json.dumps(record, sort_keys=True, allow_nan=False, default=str)
            with _LOCK, self.path.open("a") as handle:
                handle.write(line + "\n")
        except Exception:
            pass


def usage_fields(usage) -> dict:
    if usage is None:
        return {}
    get = usage.get if isinstance(usage, dict) else lambda key: getattr(usage, key, 0)
    fields = {}
    for source, target in (
        ("input_tokens", "input_tokens"),
        ("output_tokens", "output_tokens"),
        ("prompt_tokens", "input_tokens"),
        ("completion_tokens", "output_tokens"),
        ("cache_read_input_tokens", "cache_read_tokens"),
        ("cache_creation_input_tokens", "cache_write_tokens"),
    ):
        value = get(source) or 0
        if value:
            fields[target] = fields.get(target, 0) + value
    return fields
