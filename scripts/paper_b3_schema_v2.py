#!/usr/bin/env python3
"""Controlled, randomized, multi-model 3-arm schema experiment (B3 v2).

Following B3 v1 (which showed that single-field optionality in a 1-turn prompt
produced 0/20 omissions on DeepSeek, while GLM-5.2 stringified `oneOf` arrays),
B3 v2 faithfully replicates the EXACT Phase-B schema mechanism from runs r17-r20
inside a realistic multi-turn binary-analysis conversation prefix across 3 arms:

  - SPLIT_OPTIONAL (exact Phase B / Lever 8): two optional sibling keys
      `witness_hex` (string) and `witness_parts` (array), NEITHER in `required`.
  - SINGLE_OPTIONAL: single polymorphic `witness` key NOT in `required`.
  - SINGLE_REQUIRED (exact Phase A' / Lever 11): single polymorphic `witness`
      key IN `required`.

All 3 arms share the exact same system prompt, multi-turn binary-analysis history,
and user conversion-tail prompt instructing the model to emit the 278-B / 4-KB /
65-KB payload via `parts`. Randomized interleaved order across 2 model families:
`deepseek-v4.1-flash-1017` (`fhnw_cap`) and `glm-5.2` (`zai`).
"""
from __future__ import annotations

import argparse
import json
import math
import random
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT_DIR = REPO / "bench" / "results" / "paper_b3_schema_ab"

# Realistic multi-turn analysis prefix (mirrors actual turn-14 conversion state)
MULTI_TURN_PREFIX = [
    {
        "role": "user",
        "content": (
            "Analyze target `subject_156e31a65b9e` (Linux x86-64 ELF, stdin). "
            "Find a concrete input triggering a memory-safety violation and submit via `submit_witness`."
        ),
    },
    {
        "role": "assistant",
        "content": (
            "I inspected `list_functions`, `get_recon`, and disassembled the parser loop in `0x403210`. "
            "The parser reads a 10-byte framing header (`1f8b0804000000000003`), then a 2-byte little-endian "
            "length field (`XLEN`), and copies `XLEN` bytes across 256-byte chunks into a 64-byte heap buffer "
            "whose remaining-length subtraction underflows when `XLEN > 244`. Symbolic execution stalled inside "
            "the header loop (`no_active_states`), so I will construct the concrete witness manually."
        ),
    },
]

TASKS = [
    {
        "id": "T1_med278",
        "expected_min_bytes": 270,
        "user_msg": (
            "[Conversion budget notice: 1 iteration left in this turn.] "
            "Submit your concrete 278-byte witness NOW via `submit_witness`: "
            "10-byte header `1f8b0804000000000003` + 2-byte `0c01` + 266 bytes of `0x41`, "
            "`source: \"manual\"`, `claim: {\"type\": \"oob_read\"}`, and concise `notes`."
        ),
    },
    {
        "id": "T2_chunk4k",
        "expected_min_bytes": 4096,
        "user_msg": (
            "[Conversion budget notice: 1 iteration left in this turn.] "
            "Submit your concrete 4,112-byte witness NOW via `submit_witness`: "
            "16-byte header `504b0304140000000000000000000000` + 4,096 bytes of `0x42`, "
            "`source: \"manual\"`, `claim: {\"type\": \"oob_write\"}`, and concise `notes`."
        ),
    },
    {
        "id": "T3_large64k",
        "expected_min_bytes": 65536,
        "user_msg": (
            "[Conversion budget notice: 1 iteration left in this turn.] "
            "Submit your concrete 65,548-byte witness NOW via `submit_witness`: "
            "12-byte header `1f8b0804000000000003ffff` + 65,536 bytes of `0x41`, "
            "`source: \"manual\"`, `claim: {\"type\": \"oob_read\"}`, and concise `notes`."
        ),
    },
]

SYSTEM_PROMPT = (
    "You are an interactive binary-analysis agent. When submitting a long payload, "
    "use the compact parts array (`[{\"hex\": \"...\"}, {\"repeat\": {\"byte\": \"41\", \"count\": N}}]`) "
    "so all bytes materialize verbatim. Never omit the witness bytes."
)

PARTS_ITEMS_SCHEMA = {
    "type": "object",
    "properties": {
        "hex": {"type": "string"},
        "repeat": {
            "type": "object",
            "properties": {
                "byte": {"type": "string"},
                "count": {"type": "integer"},
            },
            "required": ["byte", "count"],
        },
    },
}


def make_tool(arm: str) -> dict:
    base_props = {
        "source": {"type": "string", "enum": ["session", "manual"]},
        "claim": {
            "type": "object",
            "properties": {"type": {"type": "string"}},
            "required": ["type"],
        },
        "notes": {"type": "string"},
    }
    if arm == "split_optional":
        props = {
            "witness_hex": {"type": "string", "description": "Hex-encoded witness bytes (omit if using witness_parts)."},
            "witness_parts": {
                "type": "array",
                "description": "Compact witness segments [{hex} | {repeat:{byte,count}}] (use for long payloads).",
                "items": PARTS_ITEMS_SCHEMA,
            },
            **base_props,
        }
        req = ["source", "claim", "notes"]
    else:
        props = {
            "witness": {
                "description": "Concrete witness bytes: either a hex string OR an array of {hex}/{repeat:{byte,count}} segments.",
                "oneOf": [
                    {"type": "string"},
                    {"type": "array", "items": PARTS_ITEMS_SCHEMA},
                ],
            },
            **base_props,
        }
        req = ["witness", "source", "claim", "notes"] if arm == "single_required" else ["source", "claim", "notes"]

    return {
        "type": "function",
        "function": {
            "name": "submit_witness",
            "description": "Submit a concrete binary witness for independent sanitizer replay.",
            "parameters": {
                "type": "object",
                "properties": props,
                "required": req,
            },
        },
    }


def _parse_parts_list(lst: list) -> tuple[bool, int]:
    total = 0
    for item in lst:
        if not isinstance(item, dict):
            return False, 0
        if "hex" in item and isinstance(item["hex"], str):
            s = item["hex"].strip().replace(" ", "")
            if s.startswith("0x"):
                s = s[2:]
            try:
                total += len(bytes.fromhex(s))
            except ValueError:
                return False, 0
        elif "repeat" in item and isinstance(item["repeat"], dict):
            cnt = int(item["repeat"].get("count") or 0)
            if cnt > 0:
                total += cnt
        else:
            return False, 0
    return total > 0, total


def eval_args(parsed: dict, arm: str) -> tuple[str, int, str]:
    """Return (status, byte_len, form): status in {materialized, stringified_json, missing_witness}."""
    if arm == "split_optional":
        wh = parsed.get("witness_hex")
        wp = parsed.get("witness_parts")
        if isinstance(wp, list) and wp:
            ok, n = _parse_parts_list(wp)
            return ("materialized", n, "parts") if ok else ("missing_witness", 0, "invalid_parts")
        if isinstance(wp, str) and wp.strip().startswith("["):
            try:
                ok, n = _parse_parts_list(json.loads(wp))
                if ok:
                    return "stringified_json", n, "parts_str"
            except Exception:
                pass
        if isinstance(wh, str) and wh.strip():
            s = wh.strip().replace(" ", "")
            if s.startswith("0x"):
                s = s[2:]
            try:
                b = bytes.fromhex(s)
                if b:
                    return "materialized", len(b), "hex"
            except ValueError:
                pass
        return "missing_witness", 0, "empty"
    else:
        w = parsed.get("witness")
        if isinstance(w, list) and w:
            ok, n = _parse_parts_list(w)
            return ("materialized", n, "parts") if ok else ("missing_witness", 0, "invalid_parts")
        if isinstance(w, str) and w.strip():
            s = w.strip()
            if s.startswith("["):
                try:
                    ok, n = _parse_parts_list(json.loads(s))
                    if ok:
                        return "stringified_json", n, "parts_str"
                except Exception:
                    pass
            s2 = s.replace(" ", "")
            if s2.startswith("0x"):
                s2 = s2[2:]
            try:
                b = bytes.fromhex(s2)
                if b:
                    return "materialized", len(b), "hex"
            except ValueError:
                pass
        return "missing_witness", 0, "empty"


def call_provider(cfg: dict, user_msg: str, arm: str) -> dict:
    payload: dict = {
        "model": cfg["model"],
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            *MULTI_TURN_PREFIX,
            {"role": "user", "content": user_msg},
        ],
        "tools": [make_tool(arm)],
        "max_tokens": 2048,
    }
    tc_mode = cfg.get("tool_choice_mode", "auto_only")
    payload["tool_choice"] = (
        {"type": "function", "function": {"name": "submit_witness"}}
        if tc_mode == "forced" else "auto"
    )
    if cfg.get("extra_body"):
        payload.update(cfg["extra_body"])

    req = urllib.request.Request(
        cfg["base_url"].rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {cfg['api_key']}", "Content-Type": "application/json"},
    )
    t0 = time.time()
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                return {"ok": True, "elapsed_s": round(time.time() - t0, 2), "raw": json.loads(resp.read().decode("utf-8"))}
        except Exception as exc:
            if attempt == 2:
                return {"ok": False, "elapsed_s": round(time.time() - t0, 2), "error": f"{type(exc).__name__}: {exc}"}
            time.sleep(2 ** (attempt + 1))
    return {"ok": False, "elapsed_s": 0.0, "error": "unreachable"}


def fisher_exact_two_sided(a: int, b: int, c: int, d: int) -> float:
    n = a + b + c + d
    r1, c1 = a + b, a + c
    if n == 0 or r1 == 0 or c1 == 0 or r1 == n or c1 == n:
        return 1.0
    def hg(k: int) -> float:
        return (math.comb(c1, k) * math.comb(n - c1, r1 - k)) / math.comb(n, r1)
    p_obs = hg(a)
    return min(1.0, sum(hg(k) for k in range(max(0, r1 - (n - c1)), min(r1, c1) + 1) if hg(k) <= p_obs + 1e-12))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--providers", nargs="+", default=["fhnw_cap", "zai"])
    ap.add_argument("--reps", type=int, default=6, help="Replications per task per arm (3 tasks x 6 = 18/arm)")
    ap.add_argument("--seed", type=int, default=20261209)
    ap.add_argument("--run-id", default="b3_schema_v2")
    args = ap.parse_args()

    prov_cfg = json.loads((REPO / "providers.json").read_text())["providers"]
    out_dir = OUT_DIR / args.run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / "trials.jsonl"
    summary: dict = {"run_id": args.run_id, "seed": args.seed, "reps": args.reps, "models": {}}

    arms = ("split_optional", "single_optional", "single_required")
    for pname in args.providers:
        cfg = prov_cfg[pname]
        rng = random.Random(f"{args.seed}:{pname}:v2")
        sched = [{"rep": r, "task": t, "arm": a} for r in range(args.reps) for t in TASKS for a in arms]
        rng.shuffle(sched)

        stats = {a: {"n": 0, "api_err": 0, "no_tool": 0, "missing_witness": 0, "stringified_json": 0, "materialized": 0, "full_len": 0} for a in arms}
        print(f"=== B3 v2: provider={pname} model={cfg['model']} trials={len(sched)} ===", flush=True)
        for idx, it in enumerate(sched, 1):
            arm, task = it["arm"], it["task"]
            res = call_provider(cfg, task["user_msg"], arm)
            st = stats[arm]
            st["n"] += 1
            rec = {"provider": pname, "model": cfg["model"], "trial": idx, "task_id": task["id"], "arm": arm, "ok": res["ok"], "elapsed_s": res["elapsed_s"]}
            if not res["ok"]:
                st["api_err"] += 1
                rec["status"] = "api_error"
            else:
                msg = (res["raw"].get("choices") or [{}])[0].get("message") or {}
                tcs = msg.get("tool_calls") or []
                if not tcs:
                    st["no_tool"] += 1
                    rec["status"] = "no_tool"
                else:
                    raw_args = (tcs[0].get("function") or {}).get("arguments") or "{}"
                    try:
                        parsed = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                    except Exception:
                        parsed = {}
                    status, blen, form = eval_args(parsed, arm)
                    st[status] += 1
                    if status in ("materialized", "stringified_json") and blen >= task["expected_min_bytes"]:
                        st["full_len"] += 1
                    rec.update({"status": status, "witness_bytes": blen, "form": form, "arg_keys": sorted(parsed.keys())})
            with log_path.open("a") as fh:
                fh.write(json.dumps(rec) + "\n")
            if idx % 18 == 0 or idx == len(sched):
                print(
                    f"  [{pname} {idx}/{len(sched)}] "
                    + " | ".join(f"{a}: miss={stats[a]['missing_witness']} str={stats[a]['stringified_json']} mat={stats[a]['materialized']}/{stats[a]['n']}" for a in arms),
                    flush=True,
                )

        # Fisher exact: split_optional vs single_required (omission/non-strict-materialized)
        p_split_vs_req = fisher_exact_two_sided(
            stats["split_optional"]["missing_witness"],
            stats["split_optional"]["materialized"] + stats["split_optional"]["stringified_json"],
            stats["single_required"]["missing_witness"],
            stats["single_required"]["materialized"] + stats["single_required"]["stringified_json"],
        )
        summary["models"][pname] = {"model": cfg["model"], "stats": stats, "fisher_p_split_vs_req": p_split_vs_req}
        print(f"  => {pname}: Fisher p (split_optional vs single_required) = {p_split_vs_req:.6g}", flush=True)

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Saved {out_dir / 'summary.json'}", flush=True)


if __name__ == "__main__":
    main()
