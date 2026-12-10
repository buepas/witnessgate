import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from angrllm.agent.base import AuthorContext, ProviderError
from angrllm.agent.openai_agent import OpenAIProposer
from angrllm.config import Config
from angrllm import providers
from angrllm.spec import Spec


HARNESS = """import angr
from angrllm.outcome import emit

proj = angr.Project('/tmp/subject.bin', auto_load_libs=False)
print(emit('no_result', strategy='smoke'))
"""


class OpenAIAdapterTests(unittest.TestCase):
    def make_ctx(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        (root / "bin").mkdir()
        (root / "bin" / "prog").write_bytes(b"\x7fELF")
        (root / "spec.json").write_text(json.dumps({
            "binary": "bin/prog",
            "analysis_mode": "blind",
            "exec": {"mode": "native", "input_source": "argv1", "benign_input": "ok"},
        }))
        spec = Spec.load(root)
        ctx = AuthorContext(
            spec=spec,
            recon={},
            run_dir=root,
            analysis_mode="blind",
            agent_binary_path=root / "subject.bin",
        )
        return tmp, ctx

    def test_auto_only_provider_uses_text_harness_fallback(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        calls = []

        def fake_post_retry(base_url, api_key, payload, timeout=180, retries=2, telemetry=None):
            calls.append(payload)
            if len(calls) == 1:
                return {"choices": [{"message": {
                    "role": "assistant",
                    "content": "I found a plan and will now submit."
                }}]}, None
            return {"choices": [{"message": {
                "role": "assistant",
                "content": f"```python\n{HARNESS}\n```"
            }}]}, None

        proposer = OpenAIProposer(
            Config(), "https://example.invalid/v1", "glm-test", provider_name="zai",
            tool_choice_mode="auto_only",
            extra_body={"thinking": {"type": "disabled"}},
        )
        with mock.patch("angrllm.agent.openai_agent._post_retry", side_effect=fake_post_retry):
            result = proposer.author(ctx)

        self.assertIn("angr.Project", result.harness_src)
        self.assertEqual(result.metadata["strategy"], "text-fallback-submit")
        self.assertTrue(all(c["tool_choice"] == "auto" for c in calls))
        self.assertTrue(all(c["thinking"] == {"type": "disabled"} for c in calls))
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn("submit_text_fallback", trace)
        self.assertIn("extra_body_keys", trace)

    def test_forced_tool_choice_degrades_to_auto_only_on_provider_error(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        calls = []

        def fake_post_retry(base_url, api_key, payload, timeout=180, retries=2, telemetry=None):
            calls.append(payload)
            if len(calls) == 1:
                return {"choices": [{"message": {
                    "role": "assistant",
                    "content": "Preparing the harness."
                }}]}, None
            if len(calls) == 2:
                return None, "HTTP 400: tool_choice only supports auto"
            return {"choices": [{"message": {
                "role": "assistant",
                "content": f"```python\n{HARNESS}\n```"
            }}]}, None

        proposer = OpenAIProposer(
            Config(), "https://example.invalid/v1", "glm-test", provider_name="generic",
            tool_choice_mode="forced",
        )
        with mock.patch("angrllm.agent.openai_agent._post_retry", side_effect=fake_post_retry):
            result = proposer.author(ctx)

        self.assertIn("angr.Project", result.harness_src)
        self.assertIsInstance(calls[1]["tool_choice"], dict)
        self.assertEqual(calls[2]["tool_choice"], "auto")
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn("tool_choice_degrade", trace)

    def test_non_object_tool_arguments_do_not_crash_adapter(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)

        def fake_post_retry(base_url, api_key, payload, timeout=180, retries=2, telemetry=None):
            return {"choices": [{"message": {
                "role": "assistant",
                "content": "Submitting malformed args.",
                "tool_calls": [{
                    "id": "tc_bad",
                    "type": "function",
                    "function": {
                        "name": "submit_harness",
                        "arguments": "[]",
                    },
                }],
            }}]}, None

        proposer = OpenAIProposer(
            Config(), "https://example.invalid/v1", "glm-test", provider_name="zai",
            tool_choice_mode="auto_only",
        )
        with mock.patch("angrllm.agent.openai_agent._post_retry", side_effect=fake_post_retry):
            result = proposer.author(ctx)

        self.assertIn("no usable harness", result.notes)
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn("malformed_tool_args", trace)


    # --- chain of thought reaches the trace ---------------------------------
    # The three serving dialects seen in the wild (vLLM `reasoning`, most
    # OpenAI-compatible gateways `reasoning_content`, OpenRouter-style
    # `reasoning_details[].text`) must all land as `reasoning` events.
    def _run_with_message(self, message: dict):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        replies = [
            {"choices": [{"message": {
                "role": "assistant", "content": None,
                "tool_calls": [{"id": "c1", "type": "function", "function": {
                    "name": "list_functions", "arguments": "{}"}}], **message}}]},
            {"choices": [{"message": {
                "role": "assistant",
                "tool_calls": [{"id": "c2", "type": "function", "function": {
                    "name": "submit_harness",
                    "arguments": json.dumps({"source": HARNESS, "notes": "done"})}}]}}]},
        ]
        calls = []

        def fake_post_retry(base_url, api_key, payload, timeout=180, retries=2, telemetry=None):
            calls.append(payload)
            return replies[len(calls) - 1], None

        proposer = OpenAIProposer(Config(), "https://example.invalid/v1", "m")
        with mock.patch("angrllm.agent.openai_agent._post_retry", side_effect=fake_post_retry):
            proposer.author(ctx)
        events = [json.loads(l) for l in
                  (Path(tmp.name) / "agent.turn1.jsonl").read_text().splitlines()]
        return events, calls

    def test_reasoning_key_becomes_a_reasoning_event(self):
        events, _ = self._run_with_message({"reasoning": "main reads argv[1] into a 32 byte buf"})
        thoughts = [e["text"] for e in events if e["type"] == "reasoning"]
        self.assertEqual(thoughts, ["main reads argv[1] into a 32 byte buf"])

    def test_reasoning_content_key_is_accepted_too(self):
        events, _ = self._run_with_message({"reasoning_content": "check vuln()"})
        self.assertIn("check vuln()", [e["text"] for e in events if e["type"] == "reasoning"])

    def test_reasoning_details_text_is_accepted(self):
        events, _ = self._run_with_message(
            {"reasoning_details": [{"type": "reasoning.text", "text": "strcpy overflow"}]})
        self.assertIn("strcpy overflow", [e["text"] for e in events if e["type"] == "reasoning"])

    def test_mirrored_reasoning_is_not_duplicated(self):
        events, _ = self._run_with_message(
            {"reasoning": "same", "reasoning_content": "same"})
        self.assertEqual([e["text"] for e in events if e["type"] == "reasoning"], ["same"])

    def test_replay_drops_reasoning_but_keeps_tool_calls(self):
        _, calls = self._run_with_message({"reasoning_content": "thinking hard"})
        replayed = [m for m in calls[1]["messages"] if m.get("role") == "assistant"][0]
        self.assertNotIn("reasoning_content", replayed)
        self.assertNotIn("reasoning", replayed)
        self.assertEqual(replayed["tool_calls"][0]["function"]["name"], "list_functions")


    def test_structured_context_is_an_explicit_opt_in(self):
        from angrllm.prompts import build_user_message
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        ctx.interactive = True
        legacy = build_user_message(ctx)
        evidence = '{"public_anchor":{"budgets":{"compute":{"used":7}}}}'
        ctx.context_profile = "structured-shadow"
        ctx.structured_context = {
            "context_profile": "structured-shadow",
            "messages": [{"role": "user", "content": evidence}],
        }
        structured = build_user_message(ctx)
        self.assertIn("Deterministic session evidence", structured)
        self.assertIn(evidence, structured)
        self.assertNotIn(evidence, legacy)
        ctx.context_profile = "legacy"
        ctx.structured_context = None
        self.assertEqual(build_user_message(ctx), legacy)

    def test_inner_iter_budget_scales_with_binary_size(self):
        from angrllm.agent.openai_agent import (inner_iter_budget, MAX_INNER_ITERS,
                                               MAX_INNER_ITERS_LARGE)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        small, large = Path(tmp.name) / "small", Path(tmp.name) / "large"
        small.write_bytes(b"\x7fELF" + b"\x00" * 16_000)          # ~16 KB toy
        large.write_bytes(b"\x7fELF" + b"\x00" * 1_150_000)       # ~1.15 MB app
        self.assertEqual(inner_iter_budget(small), MAX_INNER_ITERS)
        self.assertGreater(inner_iter_budget(large), MAX_INNER_ITERS)
        self.assertLessEqual(inner_iter_budget(large), MAX_INNER_ITERS_LARGE)
        self.assertEqual(inner_iter_budget(None), MAX_INNER_ITERS)
        self.assertEqual(inner_iter_budget(Path(tmp.name) / "missing"), MAX_INNER_ITERS)
    def test_retry_telemetry_records_attempts_without_payload_or_credentials(self):
        import urllib.error
        from angrllm.agent.openai_agent import _post_retry
        from angrllm.telemetry import RunTelemetry
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        telemetry = RunTelemetry(tmp.name)
        responses = [urllib.error.URLError("temporary"),
                     {"choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": 2}}]
        with mock.patch("angrllm.agent.openai_agent._post", side_effect=responses), \
             mock.patch("angrllm.agent.openai_agent.time.sleep", return_value=None):
            response, error = _post_retry(
                "https://example.invalid/v1", "secret-key", {"messages": ["private-prompt"]},
                retries=1, telemetry=telemetry)
        self.assertIsNone(error)
        self.assertIsNotNone(response)
        text = (Path(tmp.name) / "telemetry.jsonl").read_text()
        events = [json.loads(line) for line in text.splitlines()]
        self.assertEqual([event["attempt"] for event in events], [1, 2])
        self.assertFalse(events[0]["success"])
        self.assertTrue(events[1]["success"])
        self.assertEqual(events[1]["input_tokens"], 3)
        self.assertEqual(events[1]["output_tokens"], 2)
        self.assertNotIn("secret-key", text)
        self.assertNotIn("private-prompt", text)


class ManualWitnessAdapterTests(unittest.TestCase):
    """Both adapters share the explicit manual witness route: the tool schema
    exposes it, and a source='manual' submit_witness call is packaged with its
    bytes, claim, channel, digest and rationale for the same real replay."""

    def make_ctx(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        (root / "bin").mkdir()
        (root / "bin" / "prog").write_bytes(b"\x7fELF")
        (root / "spec.json").write_text(json.dumps({
            "binary": "bin/prog",
            "analysis_mode": "blind",
            "exec": {"mode": "native", "input_source": "argv1", "benign_input": "ok"},
        }))
        spec = Spec.load(root)
        ctx = AuthorContext(
            spec=spec,
            recon={},
            run_dir=root,
            analysis_mode="blind",
            agent_binary_path=root / "subject.bin",
            interactive=True,
        )
        return tmp, ctx

    @staticmethod
    def _manual_args():
        return {"witness_hex": "31300a",
                "claim": {"type": "oob_write"},
                "notes": "fscanf('%d', &index) writes data[index]; 10 exceeds the 10-int buffer",
                "source": "manual", "input_source": "stdin"}

    def _assert_manual_result(self, result):
        self.assertIn("31300a", result.harness_src)
        self.assertIn("oob_write", result.harness_src)
        self.assertIn("stdin", result.harness_src)
        self.assertEqual(result.metadata["strategy"], "interactive-se-manual")
        self.assertIn("witness_sha256", result.metadata)

    def test_interactive_tool_schema_exposes_the_manual_route(self):
        from angrllm.tools import ToolBox
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        toolbox = ToolBox(ctx.spec, str(tmp.name), interactive=True)
        schema = next(s for s in toolbox.schemas() if s["name"] == "submit_witness")
        props = schema["input_schema"]["properties"]
        self.assertEqual(props["source"]["enum"], ["session", "manual"])
        self.assertEqual(props["input_source"]["enum"], ["argv1", "stdin"])
        self.assertIn("manual", schema["description"])

    def test_openai_manual_submit_witness_is_bound_for_real_replay(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        response = {"choices": [{"message": {
            "role": "assistant",
            "tool_calls": [{"id": "t1", "function": {
                "name": "submit_witness",
                "arguments": json.dumps(self._manual_args())}}],
        }}], "usage": {"prompt_tokens": 5, "completion_tokens": 3}}
        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        return_value=(response, None)):
            result = proposer.author(ctx)
        self._assert_manual_result(result)

    @unittest.skipUnless(importlib.util.find_spec("anthropic"), "optional anthropic extra not installed")
    def test_anthropic_manual_submit_witness_is_bound_for_real_replay(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        import anthropic  # installed; patched below before any network happens
        # note: Mock(name=...) is reserved by unittest.mock, so set it afterwards
        block = mock.Mock(type="tool_use", id="t1")
        block.name = "submit_witness"
        block.input = self._manual_args()
        with mock.patch.object(anthropic, "Anthropic") as client_cls:
            client_cls.return_value.messages.create.return_value = mock.Mock(
                content=[block], usage=None)
            from angrllm.agent.anthropic_agent import AnthropicProposer
            config = Config()
            config.agent_mode = "interactive"
            proposer = AnthropicProposer(config)
            result = proposer.author(ctx)
        self._assert_manual_result(result)

    def test_openai_session_route_still_requires_solver_bytes(self):
        # The default route must keep its strict binding: bytes that were never
        # produced by the current session are rejected, not repackaged.
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        args = self._manual_args()
        del args["source"]
        del args["input_source"]
        response = {"choices": [{"message": {
            "role": "assistant",
            "tool_calls": [{"id": "t1", "function": {
                "name": "submit_witness", "arguments": json.dumps(args)}}],
        }}], "usage": {}}
        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        return_value=(response, None)):
            result = proposer.author(ctx)
        # rejected submissions now go back INTO the turn as tool results; with
        # the provider never repairing, the turn ends without a witness
        self.assertNotIn("result_candidate", result.harness_src)

    def test_rejected_submission_is_repaired_within_the_same_turn(self):
        # The observed smoke-panel failure mode: a manual submission without
        # rationale ended the whole turn and the model repeated it until stuck.
        # Now the rejection is the tool result and the model resubmits in-turn.
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        bad = self._manual_args()
        bad["notes"] = ""
        responses = [
            {"choices": [{"message": {"role": "assistant", "tool_calls": [
                {"id": "t1", "function": {"name": "submit_witness",
                                          "arguments": json.dumps(bad)}}]}}],
             "usage": {}},
            {"choices": [{"message": {"role": "assistant", "tool_calls": [
                {"id": "t2", "function": {"name": "submit_witness",
                                          "arguments": json.dumps(self._manual_args())}}]}}],
             "usage": {}},
        ]
        calls = []

        def fake_post_retry(base_url, api_key, payload, timeout=180, retries=2,
                            telemetry=None):
            calls.append(payload)
            return responses[len(calls) - 1], None

        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        side_effect=fake_post_retry):
            result = proposer.author(ctx)

        self._assert_manual_result(result)          # repaired and accepted, same turn
        self.assertEqual(len(calls), 2)             # no extra turn was burned
        # the payload holds a live reference to the messages list, so check all
        # tool results sent back before the accepted resubmission
        feedback = "".join(str(m.get("content", "")) for m in calls[1]["messages"]
                           if m.get("role") == "tool")
        self.assertIn("missing_rationale", feedback)
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn('"submission_rejected"', trace)
        self.assertIn('"accepted_witness"', trace)


    def test_conversion_tail_forces_submit_before_budget_exhaustion(self):
        # Observed in r09: the agent burned the whole iteration budget on
        # recon and the turn fell back to "no usable harness" with zero gate
        # candidates. The conversion tail reserves the last iterations: nudge at
        # remaining<=4, forced submit tool at remaining<=2.
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        recon = {"choices": [{"message": {"role": "assistant", "tool_calls": [
            {"id": "r", "function": {"name": "get_function",
                                     "arguments": json.dumps({"name": "main"})}}]}}],
            "usage": {}}
        submit = {"choices": [{"message": {"role": "assistant", "tool_calls": [
            {"id": "s", "function": {"name": "submit_witness",
                                     "arguments": json.dumps(self._manual_args())}}]}}],
            "usage": {}}
        # 5 recon answers, then the submit when the tail forces it
        responses = [recon] * 5 + [submit]
        payloads = []

        def fake_post_retry(base_url, api_key, payload, timeout=180, retries=2,
                            telemetry=None):
            payloads.append(payload)
            return responses[len(payloads) - 1], None

        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent.inner_iter_budget",
                        return_value=6), \
             mock.patch("angrllm.agent.openai_agent._post_retry",
                        side_effect=fake_post_retry):
            result = proposer.author(ctx)

        self._assert_manual_result(result)   # converted, not "no usable harness"
        # remaining<=2 (it=4,5) forces the submit tool
        self.assertEqual(payloads[4]["tool_choice"],
                         {"type": "function", "function": {"name": "submit_witness"}})
        # earlier iterations stay free
        self.assertEqual(payloads[0]["tool_choice"], "auto")
        self.assertEqual(payloads[3]["tool_choice"], "auto")
        # exactly one conversion nudge was injected into the conversation
        nudges = [m for m in payloads[4]["messages"]
                  if m.get("role") == "user" and "Stop recon now" in str(m.get("content"))]
        self.assertEqual(len(nudges), 1)
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn('"conversion_nudge"', trace)

    def test_no_conversion_nudge_when_model_submits_early(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        submit = {"choices": [{"message": {"role": "assistant", "tool_calls": [
            {"id": "s", "function": {"name": "submit_witness",
                                     "arguments": json.dumps(self._manual_args())}}]}}],
            "usage": {}}
        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent.inner_iter_budget",
                        return_value=6), \
             mock.patch("angrllm.agent.openai_agent._post_retry",
                        return_value=(submit, None)):
            result = proposer.author(ctx)
        self._assert_manual_result(result)
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertNotIn('"conversion_nudge"', trace)


    def test_unbound_witness_rejection_points_to_manual_route(self):
        # Observed in r11: after an invalid_claim rejection the model
        # resubmitted its constructed bytes on the DEFAULT session route and
        # died on unbound_witness, because that message did not mention the
        # manual alternative. The feedback must name both ways forward.
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        session_args = self._manual_args()
        del session_args["source"]          # default route = session, but no
        del session_args["input_source"]    # se_eval witness exists in this ctx
        responses = [
            {"choices": [{"message": {"role": "assistant", "tool_calls": [
                {"id": "t1", "function": {"name": "submit_witness",
                                          "arguments": json.dumps(session_args)}}]}}],
             "usage": {}},
            {"choices": [{"message": {"role": "assistant", "tool_calls": [
                {"id": "t2", "function": {"name": "submit_witness",
                                          "arguments": json.dumps(self._manual_args())}}]}}],
             "usage": {}},
        ]
        calls = []

        def fake_post_retry(base_url, api_key, payload, timeout=180, retries=2,
                            telemetry=None):
            calls.append(payload)
            return responses[len(calls) - 1], None

        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        side_effect=fake_post_retry):
            result = proposer.author(ctx)

        self._assert_manual_result(result)   # repaired via the manual route
        feedback = "".join(str(m.get("content", "")) for m in calls[1]["messages"]
                           if m.get("role") == "tool")
        self.assertIn("unbound_witness", feedback)
        self.assertIn("source='manual'", feedback)   # the way out is named
        self.assertIn("se_eval", feedback)           # both alternatives named
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn('"unbound_witness"', trace)


    def test_contract_error_is_repaired_in_turn_instead_of_killing_it(self):
        # Observed in r14 (fhnw_cap): HTTP 4xx "did not produce a response
        # conforming to the supplied tool or JSON contract" killed turns via the
        # circuit breaker, because the identical retry payload reproduces the
        # malformed completion. The adapter now feeds a repair hint back and
        # lets the model re-answer within the same iteration budget.
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        contract_err = ('HTTP 400: {"error":{"message":"The model did not produce '
                        'a response conforming to the supplied tool or JSON '
                        'contract. No invalid message allowed."}}')
        submit = {"choices": [{"message": {"role": "assistant", "tool_calls": [
            {"id": "s", "function": {"name": "submit_witness",
                                     "arguments": json.dumps(self._manual_args())}}]}}],
            "usage": {}}
        responses = [(None, contract_err), (submit, None)]
        calls = []

        def fake_post_retry(base_url, api_key, payload, timeout=180, retries=2,
                            telemetry=None):
            calls.append(payload)
            return responses[len(calls) - 1]

        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        side_effect=fake_post_retry):
            result = proposer.author(ctx)

        self._assert_manual_result(result)   # recovered, no ProviderError
        self.assertEqual(len(calls), 2)
        repair = [m for m in calls[1]["messages"]
                  if m.get("role") == "user" and "malformed" in str(m.get("content"))]
        self.assertEqual(len(repair), 1)
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn('"contract_repair"', trace)

    def test_contract_error_escalates_after_two_repairs(self):
        # Three malformed responses in a row: still a technical failure
        # (ProviderError), never a fake fachliches fallback.
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        contract_err = ('HTTP 400: {"error":{"message":"The model did not produce '
                        'a response conforming to the supplied tool or JSON '
                        'contract."}}')
        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        return_value=(None, contract_err)):
            with self.assertRaises(ProviderError):
                proposer.author(ctx)
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertEqual(trace.count('"contract_repair"'), 2)
        self.assertIn('"provider_error"', trace)


    def test_witness_parts_expand_to_full_payload(self):
        # r15/16: the model derived the full payload correctly but elided
        # it to a header prefix when hex-encoding by hand. witness_parts lets it
        # state long uniform runs compactly (hex parts + repeat runs).
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        args = self._manual_args()
        del args["witness_hex"]
        args["witness_parts"] = [{"hex": "3130"}, {"repeat": {"byte": "00", "count": 4}},
                                 {"hex": "0a"}]
        response = {"choices": [{"message": {
            "role": "assistant",
            "tool_calls": [{"id": "t1", "function": {
                "name": "submit_witness", "arguments": json.dumps(args)}}],
        }}], "usage": {}}
        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        return_value=(response, None)):
            result = proposer.author(ctx)
        # expanded bytes: "10" + 4 NULs + "\n" = 7 bytes
        self.assertIn("3130000000000a", result.harness_src.replace("00", "00"))
        self.assertIn(b"10\x00\x00\x00\x00\n".hex(), result.harness_src)

    def test_witness_parts_reject_malformed_parts(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        args = self._manual_args()
        del args["witness_hex"]
        args["witness_parts"] = [{"hex": "3130", "repeat": {"byte": "00", "count": 2}}]
        response = {"choices": [{"message": {
            "role": "assistant",
            "tool_calls": [{"id": "t1", "function": {
                "name": "submit_witness", "arguments": json.dumps(args)}}],
        }}], "usage": {}}
        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        return_value=(response, None)):
            result = proposer.author(ctx)
        # rejected in-turn, provider never repaired -> no witness bound
        self.assertNotIn("result_candidate", result.harness_src)
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn('"invalid_parts"', trace)

    def test_witness_field_accepts_hex_string_and_parts_array(self):
        # lever 11 (r18-20): with witness_hex optional the model stopped
        # emitting ANY byte field; the schema now has one required `witness`
        # field that takes a hex string OR a parts array.
        for witness in ("3130000000000a",
                        [{"hex": "3130"}, {"repeat": {"byte": "00", "count": 4}},
                         {"hex": "0a"}]):
            with self.subTest(witness=witness):
                tmp, ctx = self.make_ctx()
                self.addCleanup(tmp.cleanup)
                args = self._manual_args()
                del args["witness_hex"]
                args["witness"] = witness
                response = {"choices": [{"message": {
                    "role": "assistant",
                    "tool_calls": [{"id": "t1", "function": {
                        "name": "submit_witness", "arguments": json.dumps(args)}}],
                }}], "usage": {}}
                config = Config()
                config.agent_mode = "interactive"
                proposer = OpenAIProposer(config, "https://example.invalid/v1",
                                          "glm-test", provider_name="generic")
                with mock.patch("angrllm.agent.openai_agent._post_retry",
                                return_value=(response, None)):
                    result = proposer.author(ctx)
                self.assertIn(b"10\x00\x00\x00\x00\n".hex(), result.harness_src)

    def test_witness_field_and_legacy_key_together_are_rejected(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        args = self._manual_args()  # carries legacy witness_hex
        args["witness"] = [{"repeat": {"byte": "00", "count": 8}}]
        response = {"choices": [{"message": {
            "role": "assistant",
            "tool_calls": [{"id": "t1", "function": {
                "name": "submit_witness", "arguments": json.dumps(args)}}],
        }}], "usage": {}}
        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        return_value=(response, None)):
            result = proposer.author(ctx)
        self.assertNotIn("result_candidate", result.harness_src)
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn('"invalid_submission"', trace)

    def test_submit_witness_schema_requires_witness_field(self):
        from angrllm.tools import SE_SCHEMAS
        schema = next(s for s in SE_SCHEMAS if s["name"] == "submit_witness")
        input_schema = schema.get("input_schema") or schema.get("parameters")
        self.assertIn("witness", input_schema["required"])
        self.assertIn("witness", input_schema["properties"])

    def test_witness_hex_and_parts_together_are_rejected(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        args = self._manual_args()
        args["witness_parts"] = [{"repeat": {"byte": "00", "count": 8}}]
        response = {"choices": [{"message": {
            "role": "assistant",
            "tool_calls": [{"id": "t1", "function": {
                "name": "submit_witness", "arguments": json.dumps(args)}}],
        }}], "usage": {}}
        config = Config()
        config.agent_mode = "interactive"
        proposer = OpenAIProposer(config, "https://example.invalid/v1", "glm-test",
                                  provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        return_value=(response, None)):
            result = proposer.author(ctx)
        self.assertNotIn("result_candidate", result.harness_src)
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn('"invalid_submission"', trace)


class ProviderErrorAdapterTests(unittest.TestCase):
    """Exhausted API retries are a technical failure (ProviderError), never a
    fake no_result harness — the orchestrator owns the retry/circuit breaker."""

    def make_ctx(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        (root / "bin").mkdir()
        (root / "bin" / "prog").write_bytes(b"\x7fELF")
        (root / "spec.json").write_text(json.dumps({
            "binary": "bin/prog",
            "analysis_mode": "blind",
            "exec": {"mode": "native", "input_source": "argv1", "benign_input": "ok"},
        }))
        spec = Spec.load(root)
        ctx = AuthorContext(
            spec=spec,
            recon={},
            run_dir=root,
            analysis_mode="blind",
            agent_binary_path=root / "subject.bin",
        )
        return tmp, ctx

    def test_openai_exhausted_api_retries_raise_provider_error(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        proposer = OpenAIProposer(
            Config(), "https://example.invalid/v1", "glm-test", provider_name="generic")
        with mock.patch("angrllm.agent.openai_agent._post_retry",
                        return_value=(None, "HTTP 500: synthetic outage")):
            with self.assertRaises(ProviderError) as caught:
                proposer.author(ctx)
        self.assertIn("HTTP 500", str(caught.exception))
        trace = (Path(tmp.name) / "agent.turn1.jsonl").read_text()
        self.assertIn("provider_error", trace)

    @unittest.skipUnless(importlib.util.find_spec("anthropic"), "optional anthropic extra not installed")
    def test_anthropic_sdk_error_raises_provider_error(self):
        tmp, ctx = self.make_ctx()
        self.addCleanup(tmp.cleanup)
        import anthropic  # installed; patched below before any network happens
        with mock.patch.object(anthropic, "Anthropic") as client_cls:
            client_cls.return_value.messages.create.side_effect = (
                RuntimeError("connection reset by peer"))
            from angrllm.agent.anthropic_agent import AnthropicProposer
            proposer = AnthropicProposer(Config())
            with self.assertRaises(ProviderError) as caught:
                proposer.author(ctx)
        self.assertIn("connection reset", str(caught.exception))


class ProviderRegistryTests(unittest.TestCase):
    def test_upsert_preserves_advanced_fields_when_ui_saves_visible_fields(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = Path(tmp.name) / "providers.json"
        store.write_text(json.dumps({
            "active": "zai",
            "providers": {
                "zai": {
                    "type": "openai",
                    "base_url": "https://api.z.ai/api/paas/v4",
                    "model": "glm-5.2",
                    "api_key": "secret",
                    "tool_choice_mode": "auto_only",
                    "extra_body": {"thinking": {"type": "disabled"}},
                }
            },
        }))
        with mock.patch.object(providers, "STORE", store):
            providers.upsert("zai", {
                "type": "openai",
                "base_url": "https://api.z.ai/api/paas/v4",
                "model": "glm-5.2",
                "max_tokens": 4096,
            })
            _, cfg = providers.get("zai")

        self.assertEqual(cfg["api_key"], "secret")
        self.assertEqual(cfg["tool_choice_mode"], "auto_only")
        self.assertEqual(cfg["extra_body"], {"thinking": {"type": "disabled"}})
        self.assertEqual(cfg["max_tokens"], 4096)
    def test_upsert_merges_extra_body_instead_of_replacing_it(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = Path(tmp.name) / "providers.json"
        store.write_text(json.dumps({"active": "p", "providers": {
            "p": {"type": "openai", "model": "m",
                  "extra_body": {"thinking": {"type": "enabled"}}}}}))
        with mock.patch.object(providers, "STORE", store):
            providers.upsert("p", {"extra_body": {"chat_template_kwargs":
                                                  {"enable_thinking": True}}})
            _, cfg = providers.get("p")
        self.assertEqual(cfg["extra_body"], {"thinking": {"type": "enabled"},
                                             "chat_template_kwargs": {"enable_thinking": True}})

    def test_upsert_removes_extra_body_key_on_null(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = Path(tmp.name) / "providers.json"
        store.write_text(json.dumps({"active": "p", "providers": {
            "p": {"type": "openai", "model": "m",
                  "extra_body": {"thinking": {"type": "enabled"},
                                 "chat_template_kwargs": {"enable_thinking": True}}}}}))
        with mock.patch.object(providers, "STORE", store):
            providers.upsert("p", {"extra_body": {"thinking": None}})
            _, cfg = providers.get("p")
        self.assertEqual(cfg["extra_body"], {"chat_template_kwargs": {"enable_thinking": True}})



if __name__ == "__main__":
    unittest.main()
