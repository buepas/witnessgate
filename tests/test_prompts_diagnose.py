"""Failure-diagnosis hint tests (the between-turn feedback the model reads)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from angrllm.agent.base import AuthorContext
from angrllm.prompts import _diagnose, build_user_message
from angrllm.spec import Spec


def _make_spec(tmp):
    root = Path(tmp.name)
    (root / "bin").mkdir()
    (root / "bin" / "prog").write_bytes(b"\x7fELF")
    (root / "spec.json").write_text(json.dumps({
        "binary": "bin/prog",
        "analysis_mode": "sealed",
        "property": {"type": "crash"},
        "exec": {"mode": "docker", "input_source": "stdin", "benign_input": "ok"},
    }))
    return Spec.load(root)


class CleanExitFalsePositiveTests(unittest.TestCase):
    def test_clean_exit_witness_pushes_trigger_magnitude(self):
        hint = _diagnose("false_positive", {
            "reproduced": False,
            "detail": "crash (ASan build): witness rc=0 (exit); benign rc=0 (exit)",
        })
        self.assertIn("EXITED CLEANLY", hint)
        self.assertIn("Strengthen the trigger", hint)

    def test_crashing_but_mismatched_witness_keeps_the_parser_hint(self):
        hint = _diagnose("false_positive", {
            "reproduced": False,
            "detail": "crash (ASan build): witness rc=-11 (SIGSEGV); benign rc=0 (exit)",
        })
        self.assertIn("DECODES to the crashing argument", hint)
        self.assertNotIn("Strengthen the trigger", hint)

    def test_bare_false_positive_unchanged(self):
        hint = _diagnose("false_positive", {})
        self.assertIn("DECODES to the crashing argument", hint)
        self.assertNotIn("Strengthen the trigger", hint)

    def test_verification_fields_reach_the_diagnosis(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        spec = _make_spec(tmp)
        ctx = AuthorContext(spec=spec, recon={"arch": "AMD64"},
                            run_dir=Path(tmp.name), analysis_mode="sealed",
                            interactive=True)
        ctx.history = [{
            "turn": 1, "proposer_notes": "manual witness",
            "strategy": "interactive-se-manual", "final_outcome": "false_positive",
            "verification": {
                "reproduced": False, "benign_clean": True,
                "detail": "crash (ASan build): witness rc=0 (exit); benign rc=0 (exit)",
                "property_type": "crash", "verdict": "false_positive",
            },
            "harness_detail": {},
        }]
        text = build_user_message(ctx)
        self.assertIn("EXITED CLEANLY", text)
        self.assertIn("Strengthen the trigger", text)


if __name__ == "__main__":
    unittest.main()
