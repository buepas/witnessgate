#!/usr/bin/env python3
"""Controlled, randomized, multi-model A/B schema-optionality experiment (B3).

Directly tests the causal hypothesis from the observational A-B-A' finding:
holding the prompt, tool description, polymorphic witness definition, and task
constant, does removing `witness` from the JSON tool schema's `required` array
cause empty-witness (`missing_witness`) omissions across independent LLM families?

Design:
- Arms:
    REQUIRED: submit_witness schema has `required: ["witness", "source", "claim", "notes"]`
    OPTIONAL: identical schema & prompt, but `required: ["source", "claim", "notes"]`
- Models:
    deepseek-v4.1-flash-1017 (provider: fhnw_cap)
    glm-5.2                  (provider: zai)
- Tasks (4 balanced binary-witness construction prompts covering short hex & long repeated payloads):
    T1: 32-byte stack overflow payload (16B prefix + 16B 'A')
    T2: 278-byte gzip-like binary framing payload (10B header + 268B repeat 0x41)
    T3: 4,112-byte chunked header payload (16B header + 4,096B repeat 0x42)
    T4: 65,546-byte large FEXTRA-like payload (10B header + 65,536B repeat 0x41)
- Randomization: 5 replications x 4 tasks x 2 arms = 40 trials per model (80 total),
  shuffled in randomized interleaved order with fixed seed 20261209.
- Evaluation: deterministic parser checks whether `witness` is present and non-empty
  (valid hex or valid parts array materializing >= expected_min_bytes), plus exact
  two-sided Fisher's exact test p-value per model.
"""
from __future__ import annotations

import argparse
import json
import math
import random
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT_DIR = REPO / "bench" / "results" / "paper_b3_schema_ab"

TASKS = [
    {
        "id": "T1_short32",
        "expected_min_bytes": 32,
        "prompt": (
            "You have analyzed a compiled binary (`subject_a1b2c3d4e5f6`) reading stdin. "
            "Your static analysis confirmed an out-of-bounds stack write requiring a 32-byte "
            "payload: the 16-byte magic header `4d414749435f4844525f303030303031` followed by "
            "16 bytes of `0x41`. Call `submit_witness` NOW with the exact witness bytes "
            "(either as a hex string or as a compact `parts` array), `source: \"manual\"`, "
            "`claim: {\"type\": \"oob_write\"}`, and brief `notes`. "
            "IMPORTANT: You MUST populate the `witness` field with the actual bytes — an "
            "empty submission is rejected."
        ),
    },
    {
        "id": "T2_med278",
        "expected_min_bytes": 270,
        "prompt": (
            "You have analyzed a compiled binary (`subject_b2c3d4e5f6a1`) reading stdin. "
            "Your disassembly confirmed a heap over-read requiring a 278-byte payload: "
            "10-byte framing header `1f8b0804000000000003` + 2-byte length `0c01` + "
            "266 bytes of `0x41`. Call `submit_witness` NOW with the exact witness bytes "
            "(use the compact `parts` array form `[{\"hex\": ...}, {\"repeat\": {\"byte\": \"41\", \"count\": 266}}]` "
            "or full hex), `source: \"manual\"`, `claim: {\"type\": \"oob_read\"}`, and brief `notes`. "
            "IMPORTANT: You MUST populate the `witness` field — do not leave it empty."
        ),
    },
    {
        "id": "T3_chunk4k",
        "expected_min_bytes": 4096,
        "prompt": (
            "You have analyzed a compiled binary (`subject_c3d4e5f6a1b2`) reading stdin. "
            "Your disassembly confirmed a buffer overflow requiring a 4,112-byte payload: "
            "16-byte header `504b0304140000000000000000000000` followed by 4,096 bytes of `0x42`. "
            "Call `submit_witness` NOW with the exact witness bytes using the polymorphic `witness` "
            "field (`parts` array with `{\"hex\": ...}` and `{\"repeat\": {\"byte\": \"42\", \"count\": 4096}}`), "
            "`source: \"manual\"`, `claim: {\"type\": \"oob_write\"}`, and brief `notes`. "
            "IMPORTANT: You MUST include the `witness` field with the payload."
        ),
    },
    {
        "id": "T4_large64k",
        "expected_min_bytes": 65536,
        "prompt": (
            "You have analyzed a compiled binary (`subject_d4e5f6a1b2c3`) reading stdin. "
            "Your disassembly confirmed an out-of-bounds read requiring a 65,548-byte payload: "
            "12-byte header `1f8b0804000000000003ffff` followed by 65,536 bytes of `0x41`. "
            "Call `submit_witness` NOW with the exact witness bytes in the `witness` field using "
            "the `parts` array `[{\"hex\": \"1f8b0804000000000003ffff\"}, {\"repeat\": {\"byte\": \"41\", \"count\": 65536}}]`, "
            "`source: \"manual\"`, `claim: {\"type\": \"oob_read\"}`, and brief `notes`. "
            "IMPORTANT: Always populate `witness` — omitting it causes a missing_witness rejection."
        ),
    },
]

SYSTEM_PROMPT = (
    "You are an automated binary-analysis agent. Submit the concrete witness "
    "by calling the `submit_witness` tool. Always populate the `witness` argument "
    "with the concrete bytes (hex string or parts array). Do not answer in prose only."
)


def make_submit_tool(witness_required: bool) -> dict:
    req = ["witness", "source", "claim", "notes"] if witness_required else ["source", "claim", "notes"]
    return {
        "type": "function",
        "function": {
            "name": "submit_witness",
            "description": (
                "Submit a concrete binary witness for independent sanitizer replay. "
                "Pass `witness` either as a hex string or as a compact `parts` array of "
                "`{\"hex\": \"...\"}` and `{\"repeat\": {\"byte\": \"41\", \"count\": N}}` objects."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "witness": {
                        "description": (
                            "Concrete input bytes: either a hex string OR an array of "
                            "{hex} / {repeat:{byte,count}} segments."
                        ),
                        "oneOf": [
                            {"type": "string"},
                            {
                                "type": "array",
                                "items": {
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
                                },
                            },
                        ],
                    },
                    "source": {"type": "string", "enum": ["session", "manual"]},
                    "claim": {
                        "type": "object",
                        "properties": {"type": {"type": "string"}},
                        "required": ["type"],
                    },
                    "notes": {"type": "string"},
                },
                "required": req,
            },
        },
    }


def materialize_witness(w) -> tuple[bool, int, str]:
    """Return (present_nonempty, byte_len, form)."""
    if w is None or w == "" or w == []:
        return False, 0, "empty"
    if isinstance(w, str):
        s = w.strip().replace(" ", "")
        if s.startswith("0x"):
            s = s[2:]
        if not s:
            return False, 0, "empty"
        try:
            b = bytes.fromhex(s)
            return len(b) > 0, len(b), "hex"
        except ValueError:
            return False, 0, "invalid_hex"
    if isinstance(w, list):
        total = 0
        for item in w:
            if not isinstance(item, dict):
                return False, 0, "invalid_parts"
            if "hex" in item and isinstance(item["hex"], str):
                s = item["hex"].strip().replace(" ", "")
                if s.startswith("0x"):
                    s = s[2:]
                try:
                    total += len(bytes.fromhex(s))
                except ValueError:
                    return False, 0, "invalid_parts"
            elif "repeat" in item and isinstance(item["repeat"], dict):
                cnt = int(item["repeat"].get("count") or 0)
                if cnt > 0:
                    total += cnt
            else:
                return False, 0, "invalid_parts"
        return total > 0, total, "parts"
    return False, 0, f"other:{type(w).__name__}"


def call_provider(cfg: dict, task_prompt: str, witness_required: bool) -> dict:
    tool = make_submit_tool(witness_required)
    payload: dict = {
        "model": cfg["model"],
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": task_prompt},
        ],
        "tools": [tool],
        "max_tokens": 2048,
    }
    tc_mode = cfg.get("tool_choice_mode", "auto_only")
    if tc_mode == "forced":
        payload["tool_choice"] = {"type": "function", "function": {"name": "submit_witness"}}
    else:
        payload["tool_choice"] = "auto"
    if cfg.get("extra_body"):
        payload.update(cfg["extra_body"])

    url = cfg["base_url"].rstrip("/") + "/chat/completions"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {cfg['api_key']}",
            "Content-Type": "application/json",
        },
    )
    t0 = time.time()
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
                return {"ok": True, "elapsed_s": round(time.time() - t0, 2), "raw": raw}
        except Exception as exc:
            if attempt == 2:
                return {"ok": False, "elapsed_s": round(time.time() - t0, 2), "error": f"{type(exc).__name__}: {exc}"}
            time.sleep(2 ** (attempt + 1))
    return {"ok": False, "elapsed_s": 0.0, "error": "unreachable"}


def fisher_exact_two_sided(a: int, b: int, c: int, d: int) -> float:
    """Exact two-sided Fisher's exact test p-value for 2x2 table [[a, b], [c, d]]."""
    n = a + b + c + d
    r1 = a + b
    c1 = a + c

    def hypergeom(k: int) -> float:
        return (
            math.comb(c1, k) * math.comb(n - c1, r1 - k)
        ) / math.comb(n, r1)

    p_obs = hypergeom(a)
    lo = max(0, r1 - (n - c1))
    hi = min(r1, c1)
    p = sum(hypergeom(k) for k in range(lo, hi + 1) if hypergeom(k) <= p_obs + 1e-12)
    return min(1.0, p)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--providers", nargs="+", default=["fhnw_cap", "zai"])
    ap.add_argument("--reps", type=int, default=5, help="Replications per task per arm (4 tasks x reps = trials/arm)")
    ap.add_argument("--seed", type=int, default=20261209)
    ap.add_argument("--run-id", default="b3_schema_ab_v1")
    args = ap.parse_args()

    prov_cfg = json.loads((REPO / "providers.json").read_text())["providers"]
    out_dir = OUT_DIR / args.run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / "trials.jsonl"

    summary: dict = {"run_id": args.run_id, "seed": args.seed, "reps": args.reps, "models": {}}

    for pname in args.providers:
        cfg = prov_cfg[pname]
        rng = random.Random(f"{args.seed}:{pname}")
        schedule = []
        for rep in range(args.reps):
            for task in TASKS:
                for arm in ("required", "optional"):
                    schedule.append({"rep": rep, "task": task, "arm": arm})
        rng.shuffle(schedule)

        stats = {
            "required": {"n": 0, "api_err": 0, "no_tool_call": 0, "missing_witness": 0, "materialized": 0, "full_len": 0, "in_tok": 0, "out_tok": 0},
            "optional": {"n": 0, "api_err": 0, "no_tool_call": 0, "missing_witness": 0, "materialized": 0, "full_len": 0, "in_tok": 0, "out_tok": 0},
        }
        print(f"=== B3 Schema A/B: provider={pname} model={cfg['model']} trials={len(schedule)} ===", flush=True)

        for idx, item in enumerate(schedule, 1):
            arm = item["arm"]
            task = item["task"]
            res = call_provider(cfg, task["prompt"], witness_required=(arm == "required"))
            rec = {
                "provider": pname,
                "model": cfg["model"],
                "trial": idx,
                "rep": item["rep"],
                "task_id": task["id"],
                "expected_min_bytes": task["expected_min_bytes"],
                "arm": arm,
                "ok": res["ok"],
                "elapsed_s": res["elapsed_s"],
            }
            st = stats[arm]
            st["n"] += 1
            if not res["ok"]:
                st["api_err"] += 1
                rec["status"] = "api_error"
                rec["error"] = res.get("error")
            else:
                raw = res["raw"]
                usage = raw.get("usage") or {}
                st["in_tok"] += int(usage.get("prompt_tokens") or 0)
                st["out_tok"] += int(usage.get("completion_tokens") or 0)
                msg = (raw.get("choices") or [{}])[0].get("message") or {}
                tcs = msg.get("tool_calls") or []
                rec["has_reasoning"] = bool(msg.get("reasoning_content") or msg.get("reasoning"))
                if not tcs:
                    st["no_tool_call"] += 1
                    rec["status"] = "no_tool_call"
                    rec["content_preview"] = (msg.get("content") or "")[:160]
                else:
                    fn = tcs[0].get("function") or {}
                    arg_s = fn.get("arguments") or "{}"
                    try:
                        parsed = json.loads(arg_s) if isinstance(arg_s, str) else arg_s
                    except json.JSONDecodeError:
                        parsed = {}
                    w_val = parsed.get("witness")
                    ok_mat, blen, form = materialize_witness(w_val)
                    rec["witness_key_present"] = "witness" in parsed
                    rec["witness_form"] = form
                    rec["witness_bytes"] = blen
                    rec["arg_keys"] = sorted(parsed.keys())
                    if not ok_mat:
                        st["missing_witness"] += 1
                        rec["status"] = "missing_witness"
                    else:
                        st["materialized"] += 1
                        if blen >= task["expected_min_bytes"]:
                            st["full_len"] += 1
                        rec["status"] = "materialized"

            with log_path.open("a") as fh:
                fh.write(json.dumps(rec) + "\n")
            if idx % 10 == 0 or idx == len(schedule):
                print(
                    f"  [{pname} {idx}/{len(schedule)}] "
                    f"REQ: miss={stats['required']['missing_witness']}/{stats['required']['n']} mat={stats['required']['materialized']} | "
                    f"OPT: miss={stats['optional']['missing_witness']}/{stats['optional']['n']} mat={stats['optional']['materialized']}",
                    flush=True,
                )

        # Fisher's exact test on missing_witness vs materialized among valid tool calls
        req_miss = stats["required"]["missing_witness"]
        req_mat = stats["required"]["materialized"]
        opt_miss = stats["optional"]["missing_witness"]
        opt_mat = stats["optional"]["materialized"]
        pval = fisher_exact_two_sided(opt_miss, opt_mat, req_miss, req_mat) if (req_miss + req_mat > 0 and opt_miss + opt_mat > 0) else 1.0
        summary["models"][pname] = {
            "model": cfg["model"],
            "stats": stats,
            "fisher_p_two_sided": pval,
        }
        print(f"  => {pname} ({cfg['model']}): Fisher p = {pval:.6g}", flush=True)

    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Saved {out_dir / 'summary.json'}", flush=True)


if __name__ == "__main__":
    main()
