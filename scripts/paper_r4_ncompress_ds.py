#!/usr/bin/env python3
"""Run ncompress 4.2.4 (CVE-2006-1168) under flagship sealed_pure DeepSeek Live SE."""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from bench.testbench import run_testbench


def main() -> None:
    run_id = sys.argv[1] if len(sys.argv) > 1 else "paper_b3_ncompress_ds"
    tname = "ncompress_cve_2006_1168"
    src = REPO / "targets" / "real" / tname
    out_dir = REPO / "bench" / "results" / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    panel_root = out_dir / "panel"
    neutral = "subject_" + hashlib.sha256(tname.encode()).hexdigest()[:12]
    dest = panel_root / neutral
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    shutil.copytree(src / "bin", dest / "bin")
    shutil.copy2(src / "spec.json", dest / "spec.json")
    smap = {neutral: tname}
    (out_dir / "staging_map.json").write_text(json.dumps({"neutral_to_target": smap}, indent=2) + "\n")

    print(f"=== B3b RUN {run_id} target={tname} staged={neutral} provider=fhnw_cap mode=sealed_pure ===", flush=True)
    t0 = time.time()
    captured: list[dict] = []

    def _prog(done, total, row):
        if row is not None:
            row["real_target"] = smap.get(row.get("target"), tname)
            captured.append(row)

    run_testbench(
        [str(dest)],
        provider_name="fhnw_cap",
        k=1,
        workers=1,
        run_id=run_id,
        progress=_prog,
        resume=False,
        analysis_mode="sealed_pure",
        suite_name=run_id,
        r_max=15,
        agent_mode="interactive",
    )
    elapsed = round(time.time() - t0, 1)
    row = captured[-1] if captured else {"real_target": tname, "solved": False}
    row["elapsed_s"] = elapsed
    out = {
        "run_id": run_id,
        "provider": "fhnw_cap",
        "analysis_mode": "sealed_pure",
        "r_max": 15,
        "rows": [row],
    }
    (out_dir / "results.json").write_text(json.dumps(out, indent=2) + "\n")
    att = (row.get("attempts") or [{}])[-1]
    print(
        f"DONE {tname}: solved={row.get('solved')} outcome={att.get('final_outcome')} "
        f"turns={att.get('turns')} usd={att.get('usd')} time={elapsed}s",
        flush=True,
    )


if __name__ == "__main__":
    main()
