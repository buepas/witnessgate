import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from angrllm.agent.base import AuthorContext
from angrllm.orchestrator import _loop_metrics
from angrllm.prompts import build_user_message, system_prompt
from angrllm.session.replay import _target
from angrllm.session.state import Claim, SubmissionError, TargetPublic
from angrllm.spec import Spec
from angrllm.tools import ToolBox


class BlindModeTests(unittest.TestCase):
    def make_target(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        (root / "bin").mkdir()
        (root / "bin" / "prog").write_bytes(b"\x7fELF")
        (root / "src").mkdir()
        (root / "src" / "prog.c").write_text("strcpy(secret, argv[1]);\n")
        (root / "decompiled.c").write_text("int main(int argc,char **argv){ return argc; }\n")
        (root / "symbols.json").write_text("{}\n")
        (root / "spec.json").write_text(json.dumps({
            "binary": "bin/prog",
            "analysis_mode": "sealed",
            "cwe": "CWE-120",
            "sink_function": "dangerous_copy",
            "goal": "Overflow dangerous_copy with a long argv string.",
            "property": {"type": "pc_control"},
            "exec": {"mode": "docker", "input_source": "argv1", "benign_input": "ok"},
        }))
        return tmp, Spec.load(root)

    def test_agent_summary_hides_directed_hints(self):
        tmp, spec = self.make_target()
        self.addCleanup(tmp.cleanup)
        public = spec.agent_summary("sealed", binary_path="/opaque/subject.bin")
        text = json.dumps(public)
        self.assertEqual(public["name"], "subject")
        self.assertEqual(public["binary"], "/opaque/subject.bin")
        self.assertNotIn("CWE-120", text)
        self.assertNotIn("dangerous_copy", text)
        self.assertNotIn("Overflow dangerous_copy", text)
        self.assertEqual(public["property"], {"type": "any_supported"})
        self.assertEqual(public["supported_claim_types"], [
            "crash", "oob_write", "oob_read", "int_overflow", "reach_addr", "pc_control",
        ])

    def test_prompt_offers_claim_choices_without_target_hints(self):
        tmp, spec = self.make_target()
        self.addCleanup(tmp.cleanup)
        ctx = AuthorContext(spec=spec, recon={"arch": "AMD64"},
                            run_dir=Path(tmp.name), analysis_mode="sealed", interactive=True)
        text = build_user_message(ctx)
        self.assertIn("any_supported", text)
        self.assertIn("oob_read", text)
        self.assertIn("int_overflow", text)
        self.assertNotIn("CWE-120", text)
        self.assertNotIn("dangerous_copy", text)

    def test_any_supported_is_public_only_not_a_submission_claim(self):
        with self.assertRaises(SubmissionError):
            Claim.from_dict({"type": "any_supported"})
        public = TargetPublic(target_sha256="a" * 64, goal_sha256="b" * 64,
                              property_type="any_supported", analysis_mode="sealed")
        self.assertEqual(public.property_type, "any_supported")

    def test_replay_reads_public_claim_placeholder_without_inventing_submission(self):
        tmp, spec = self.make_target()
        self.addCleanup(tmp.cleanup)
        outcome = {"target": {
            "binary": str(Path(tmp.name) / "bin/prog"),
            "goal": "discover",
            "property": {"type": "any_supported"},
            "analysis_mode": "sealed",
        }}
        public, claim = _target(outcome, Path(tmp.name))
        self.assertEqual(public.property_type, "any_supported")
        self.assertEqual(claim.kind, "crash")

    def test_blind_toolbox_denies_ground_truth_files(self):
        tmp, spec = self.make_target()
        self.addCleanup(tmp.cleanup)
        tb = ToolBox(spec, {}, str(Path(tmp.name).parent), analysis_mode="sealed",
                     binary_path=Path(tmp.name) / "runs" / "r1" / "subject.bin")
        self.assertIn("denies", tb.execute("read_file", {"path": "spec.json"}))
        self.assertIn("denies", tb.execute("read_file", {"path": "src/prog.c"}))
        self.assertIn("int main", tb.execute("read_file", {"path": "decompiled.c"}))

    def test_template_free_toolbox_has_no_recipe_tools(self):
        # No pre-formed templates: list_recipes/read_recipe are gone and the
        # toolbox offers only evidence-driven tools, so the agent must write
        # harnesses from scratch.
        tmp, spec = self.make_target()
        self.addCleanup(tmp.cleanup)
        tb = ToolBox(spec, {}, str(Path(tmp.name).parent), analysis_mode="sealed",
                     binary_path=Path(tmp.name) / "runs" / "r1" / "subject.bin")
        names = {s["name"] for s in tb.schemas()}
        self.assertNotIn("list_recipes", names)
        self.assertNotIn("read_recipe", names)
        self.assertIn("find_candidates", names)
        self.assertIn("read_file", names)
        self.assertIn("disassemble", names)

    def test_loop_metrics_distinguish_refinement_success(self):
        hist = [
            {"final_outcome": "timeout", "strategy": "entry"},
            {"final_outcome": "target_unreached", "strategy": "entry"},
            {"final_outcome": "crash_verified", "strategy": "call-state"},
        ]
        metrics = _loop_metrics(hist, "crash_verified")
        self.assertFalse(metrics["first_shot_success"])
        self.assertTrue(metrics["refinement_success"])
        self.assertEqual(metrics["refinement_turns"], 2)
        self.assertEqual(metrics["strategy_changes"], 1)


class SealedPureTests(unittest.TestCase):
    """sealed_pure: the public contract withholds the verifier's claim
    vocabulary; free-form claims are normalized evaluator-side without
    leaking the valid set."""

    def make_target(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        (root / "bin").mkdir()
        (root / "bin" / "prog").write_bytes(b"\x7fELF")
        (root / "decompiled.c").write_text("int main(){ return 0; }\n")
        (root / "symbols.json").write_text("{}\n")
        (root / "spec.json").write_text(json.dumps({
            "binary": "bin/prog",
            "analysis_mode": "sealed",
            "cwe": "CWE-190",
            "sink_function": "overflow_here",
            "goal": "Trigger the overflow in overflow_here.",
            "property": {"type": "int_overflow"},
            "exec": {"mode": "docker", "input_source": "stdin", "benign_input": "1"},
        }))
        return tmp, Spec.load(root)

    def test_pure_summary_omits_claim_vocabulary(self):
        tmp, spec = self.make_target()
        self.addCleanup(tmp.cleanup)
        public = spec.agent_summary("sealed_pure", binary_path="/opaque/subject.bin")
        text = json.dumps(public)
        self.assertEqual(public["property"], {"type": "any_verifiable_failure"})
        self.assertNotIn("supported_claim_types", public)
        self.assertNotIn("oob_write", text)
        self.assertNotIn("int_overflow", text)
        self.assertNotIn("CWE-190", text)
        self.assertNotIn("overflow_here", text)
        self.assertEqual(public["name"], "subject")

    def test_pure_prompt_withholds_vocabulary(self):
        tmp, spec = self.make_target()
        self.addCleanup(tmp.cleanup)
        ctx = AuthorContext(spec=spec, recon={"arch": "AMD64"},
                            run_dir=Path(tmp.name), analysis_mode="sealed_pure",
                            interactive=True)
        text = build_user_message(ctx)
        self.assertIn("any_verifiable_failure", text)
        self.assertNotIn("supported_claim_types", text)
        # Claim vocabulary as such (tool names like se_find_oob_write stay —
        # they are capability, not oracle labels).
        self.assertNotIn('"type": "oob_write"', text)
        self.assertNotIn('"type": "oob_read"', text)
        self.assertNotIn("int_overflow", text)
        self.assertNotIn("pc_control", text)
        self.assertNotIn("CWE-190", text)
        self.assertNotIn("overflow_here", text)

    def test_hinted_prompt_keeps_vocabulary(self):
        tmp, spec = self.make_target()
        self.addCleanup(tmp.cleanup)
        ctx = AuthorContext(spec=spec, recon={"arch": "AMD64"},
                            run_dir=Path(tmp.name), analysis_mode="sealed",
                            interactive=True)
        text = build_user_message(ctx)
        self.assertIn("any_supported", text)
        self.assertIn("oob_write", text)
        self.assertIn("int_overflow", text)

    def test_pure_system_prompt_withholds_claim_vocabulary(self):
        pure = system_prompt(interactive=True, mode="sealed_pure")
        self.assertNotIn('{"type":"oob_write"}', pure)
        self.assertNotIn('{"type":"oob_read"}', pure)
        self.assertNotIn("int_overflow", pure)
        self.assertNotIn("pc_control", pure)
        self.assertNotIn("CWE121", pure)
        self.assertNotIn("CWE126", pure)
        # The hinted variant keeps its routing vocabulary.
        hinted = system_prompt(interactive=True, mode="sealed")
        self.assertIn('{"type":"oob_write"}', hinted)
        self.assertIn("int_overflow", hinted)
        # Non-interactive pure variant likewise names no claim types.
        pure_static = system_prompt(interactive=False, mode="sealed_pure")
        self.assertNotIn("oob_write", pure_static)
        self.assertNotIn("int_overflow", pure_static)

    def test_pure_toolbox_scrubs_descriptions(self):
        tmp, spec = self.make_target()
        self.addCleanup(tmp.cleanup)
        pure = ToolBox(spec, {}, str(Path(tmp.name).parent),
                       analysis_mode="sealed_pure", interactive=True,
                       binary_path=Path(tmp.name) / "runs" / "r1" / "subject.bin")
        descs = {s["name"]: s["description"] for s in pure.schemas()}
        self.assertNotIn('{"type":"oob_write"}', descs["se_find_oob_write"])
        self.assertNotIn("CWE121", descs["se_find_oob_write"])
        self.assertNotIn('{"type":"oob_read"}', descs["se_find_oob_read"])
        self.assertNotIn("CWE126", descs["se_find_oob_read"])
        submit = descs["submit_witness"]
        self.assertNotIn("crash, oob_write", submit)
        self.assertNotIn("oob_read", submit)
        self.assertNotIn("int_overflow", submit)
        self.assertNotIn("pc_control", submit)
        # The hinted toolbox keeps its claim vocabulary.
        hinted = ToolBox(spec, {}, str(Path(tmp.name).parent),
                         analysis_mode="sealed", interactive=True,
                         binary_path=Path(tmp.name) / "runs" / "r1" / "subject.bin")
        hinted_submit = next(s for s in hinted.schemas()
                             if s["name"] == "submit_witness")["description"]
        self.assertIn("oob_write", hinted_submit)

    def test_normalizer_maps_free_form_claims(self):
        self.assertEqual(Claim.from_dict({"type": "heap-buffer-overflow write"}).kind,
                         "oob_write")
        self.assertEqual(Claim.from_dict({"type": "SIGSEGV"}).kind, "crash")
        self.assertEqual(Claim.from_dict({"type": "signed integer overflow"}).kind,
                         "int_overflow")
        self.assertEqual(Claim.from_dict({"type": "buffer overread"}).kind, "oob_read")
        self.assertEqual(Claim.from_dict({"type": "out-of-bounds write"}).kind,
                         "oob_write")
        # Divide-by-zero is gated via the fatal-signal (crash) oracle.
        for phrase in ("divide by zero", "division_by_zero", "integer divide by zero",
                       "SIGFPE", "modulo by zero"):
            self.assertEqual(Claim.from_dict({"type": phrase}).kind, "crash")
        # Canonical types pass through unchanged.
        self.assertEqual(Claim.from_dict({"type": "oob_read"}).kind, "oob_read")
        self.assertEqual(Claim.from_dict({"type": "int_overflow"}).kind, "int_overflow")

    def test_normalizer_rejects_without_leaking_vocabulary(self):
        for bad in ("heap-buffer-overflow", "use-after-free", "format string",
                    "any_verifiable_failure", "any_supported"):
            with self.assertRaises(SubmissionError) as caught:
                Claim.from_dict({"type": bad})
            message = str(caught.exception)
            self.assertNotIn("oob_write", message)
            self.assertNotIn("oob_read", message)
            self.assertNotIn("int_overflow", message)
            self.assertNotIn("pc_control", message)

    def test_pure_property_is_public_only(self):
        public = TargetPublic(target_sha256="a" * 64, goal_sha256="b" * 64,
                              property_type="any_verifiable_failure",
                              analysis_mode="sealed_pure")
        self.assertEqual(public.property_type, "any_verifiable_failure")

    def test_replay_reads_pure_property_placeholder(self):
        tmp, spec = self.make_target()
        self.addCleanup(tmp.cleanup)
        outcome = {"target": {
            "binary": str(Path(tmp.name) / "bin/prog"),
            "goal": "discover",
            "property": {"type": "any_verifiable_failure"},
            "analysis_mode": "sealed_pure",
        }}
        public, claim = _target(outcome, Path(tmp.name))
        self.assertEqual(public.property_type, "any_verifiable_failure")
        self.assertEqual(public.analysis_mode, "sealed_pure")
        self.assertEqual(claim.kind, "crash")
