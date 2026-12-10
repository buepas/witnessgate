"""Tests for the interactive-angr redesign (UMBAU scope §3.1).

Three layers:
  * SESession — the live angr session drives to a crash and reads a witness.
  * ToolBox(interactive=True) — exposes the se_* tools and dispatches them.
  * run_target(agent_mode="interactive") — the full orchestrator drives the
    live session via a scripted model and the UNCHANGED gate verifies it.

The gen targets are hand-written CWE-120 stack overflows (bin/prog), loadable
by angr cross-arch; the gate replay needs docker (linux/amd64).
"""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
GEN_ARGV1 = REPO / "targets" / "gen" / "gen_argv1_b16_d1"
GEN_BIN = GEN_ARGV1 / "bin" / "prog"
CWE124 = REPO / "targets" / "juliet" / "CWE124_Buffer_Underwrite__CWE839_fgets_01"
CWE124_BIN = CWE124 / "bin" / "prog"
CWE126 = REPO / "targets" / "juliet" / "CWE126_Buffer_Overread__CWE129_fgets_01"
CWE126_BIN = CWE126 / "bin" / "prog"


def _angr_ok() -> bool:
    try:
        import angr  # noqa: F401
        return GEN_BIN.exists()
    except Exception:
        return False


def _docker() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True,
                              timeout=5).returncode == 0
    except Exception:
        return False


def _drive_to_crash(se, src="argv1", input_len=120, max_calls=8):
    se.setup(input_source=src, input_len=input_len)
    for _ in range(max_calls):
        r = se.explore(steps=200, call_seconds=20)
        if r.get("crash_available") or r.get("stop_reason") in ("no_active_states", "session_budget"):
            break
    return se


@unittest.skipUnless(_angr_ok(), "angr + gen target required")
class SESessionTests(unittest.TestCase):
    def test_setup_explore_eval_produces_witness(self):
        from angrllm.se_session import SESession
        se = _drive_to_crash(SESession(str(GEN_BIN)))
        self.assertTrue(se.status()["crash_available"],
                        "undirected search should reach an unconstrained PC on a stack overflow")
        w = se.eval_witness()
        self.assertTrue(w["ok"], w.get("error"))
        self.assertGreater(w["witness_len"], 0)
        self.assertEqual(w["kind"], "unconstrained_pc")
        # the witness round-trips as hex and is remembered on the session
        self.assertEqual(bytes.fromhex(w["witness_hex"]), se.last_witness)

    def test_eval_before_crash_is_a_clean_error(self):
        from angrllm.se_session import SESession
        se = SESession(str(GEN_BIN))
        se.setup(input_source="argv1", input_len=64)
        w = se.eval_witness()  # no exploration yet
        self.assertFalse(w["ok"])
        self.assertIn("no crashing", w["error"])

    def test_explore_before_setup_is_a_clean_error(self):
        from angrllm.se_session import SESession
        r = SESession(str(GEN_BIN)).explore()
        self.assertFalse(r["ok"])
        self.assertIn("se_setup", r["error"])

    def test_setup_auto_reports_and_resolves_detected_source(self):
        # #5: input_source defaults to 'auto' -> detected from the binary and
        # reported, and the session resolves to that channel (gen target = argv1).
        from angrllm.se_session import SESession
        se = SESession(str(GEN_BIN))
        r = se.setup()  # no input_source -> 'auto'
        self.assertTrue(r["ok"], r.get("error"))
        self.assertIn("detected_input_source", r)
        self.assertEqual(r["detected_input_source"], "argv1")
        self.assertEqual(se.input_source, r["detected_input_source"])

    def test_setup_prefix_hex_pins_head_bytes(self):
        from angrllm.se_session import SESession
        se = SESession(str(GEN_BIN))
        r = se.setup(input_source="argv1", input_len=64, prefix_hex="1f8b0800")
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(r["pinned_prefix_bytes"], 4)
        st = se.simgr.active[0]
        for i, b in enumerate(b"\x1f\x8b\x08\x00"):
            self.assertEqual(st.solver.eval(se.sym.get_byte(i)), b)
        # the bytes AFTER the prefix stay symbolic
        self.assertFalse(st.solver.unique(se.sym.get_byte(10)))

    def test_setup_prefix_hex_validation(self):
        from angrllm.se_session import SESession
        se = SESession(str(GEN_BIN))
        r = se.setup(input_source="argv1", prefix_hex="zz")
        self.assertFalse(r["ok"])
        self.assertIn("hex", r["error"])
        r = se.setup(input_source="argv1", input_len=4, prefix_hex="41" * 5)
        self.assertFalse(r["ok"])
        self.assertIn("input_len", r["error"])

    def test_setup_prefix_survives_reset_and_zero_byte_wins(self):
        # reset() rebuilds the state but must keep the pinned prefix; a pinned
        # 0x00 must override the call_state non-zero byte rule.
        from angrllm.se_session import SESession
        se = SESession(str(GEN_BIN))
        r = se.setup(input_source="argv1", input_len=32, start_function="main",
                     prefix_hex="4100")
        self.assertTrue(r["ok"], r.get("error"))
        st = se.simgr.active[0]
        self.assertTrue(st.satisfiable())
        self.assertEqual(st.solver.eval(se.sym.get_byte(1)), 0)
        r = se.reset()
        self.assertTrue(r.get("ok"), r.get("error"))
        st = se.simgr.active[0]
        self.assertEqual(st.solver.eval(se.sym.get_byte(0)), 0x41)
        self.assertEqual(st.solver.eval(se.sym.get_byte(1)), 0)

    def test_reset_keeps_session_usable(self):
        from angrllm.se_session import SESession
        se = _drive_to_crash(SESession(str(GEN_BIN)))
        se.eval_witness()
        self.assertIsNotNone(se.last_witness)
        r = se.reset()
        self.assertTrue(r.get("ok"))
        self.assertIsNone(se.last_witness)
        self.assertFalse(se.status()["witness_ready"])

    def test_reset_preserves_compute_budget(self):
        # #3: se_reset must NOT hand the agent a fresh compute budget / clock.
        from angrllm.se_session import SESession
        se = _drive_to_crash(SESession(str(GEN_BIN)))
        before_compute, before_tstart = se._compute_seconds, se._t_start
        self.assertGreater(before_compute, 0)
        se.reset()
        self.assertEqual(se._compute_seconds, before_compute)
        self.assertEqual(se._t_start, before_tstart)

    def test_memory_budget_stops_exploration_cleanly(self):
        # Real-world hardening: a 1-byte budget is instantly exceeded, so
        # explore() must stop with the memory_budget reason instead of an
        # OOM kill losing the whole run.
        from angrllm.se_session import SESession
        se = SESession(str(GEN_BIN), memory_budget_bytes=1)
        r0 = se.setup(input_source="argv1", input_len=64)
        self.assertTrue(r0["ok"], r0.get("error"))
        r = se.explore(steps=50, call_seconds=20)
        self.assertFalse(r["ok"])
        self.assertIn("memory budget", r["error"])

    def test_input_len_clamped_to_max(self):
        # The 4096 clamp moved to MAX_INPUT_LEN (65536) so real-world targets
        # can request bigger inputs; a request beyond that still clamps.
        from angrllm.se_session import MAX_INPUT_LEN, SESession
        se = SESession(str(GEN_BIN))
        se.setup(input_source="argv1", input_len=10**9)
        self.assertEqual(se.input_len, MAX_INPUT_LEN)

    def _setup_with_cfg_toward(self, se, func_name="main"):
        """setup() + build_cfg() toward a named function; returns its addr."""
        r = se.setup(input_source="argv1", input_len=64)
        self.assertTrue(r["ok"], r.get("error"))
        sym = se.proj.loader.find_symbol(func_name)
        if sym is None:
            return None
        addr = sym.rebased_addr
        cres = se.build_cfg(addr)
        self.assertTrue(cres["ok"], cres.get("error"))
        return addr

    def test_budget_stop_carries_reentry_suggestion(self):
        # Lever 1 of the realworld scaling goal: a budget wall with a known
        # find target must propose the CONCRETE function to re-enter at
        # (r06: the prose hint alone was re-entered at 'entry').
        from angrllm.se_session import SESession
        se = SESession(str(GEN_BIN))
        addr = self._setup_with_cfg_toward(se)
        if addr is None:
            self.skipTest("gen binary has no main symbol")
        se.memory_budget_bytes = 1     # the next explore trips the wall instantly
        r = se.explore(find=hex(addr), steps=10)
        self.assertFalse(r["ok"])
        sug = r.get("reentry_suggestion")
        self.assertIsNotNone(sug, "budget wall with a find target must propose re-entry")
        self.assertEqual(sug["re_enter_at"]["addr"], hex(addr))
        self.assertEqual(sug["re_enter_at"]["name"], "main")
        self.assertIn(hex(addr), sug["suggested_call"])

    def test_in_loop_budget_stop_carries_reentry_suggestion(self):
        # Same contract on the normal return path (wall hit while stepping,
        # not at the pre-check): stop_reason=memory_budget + suggestion.
        from angrllm.se_session import SESession
        se = SESession(str(GEN_BIN))
        addr = self._setup_with_cfg_toward(se)
        if addr is None:
            self.skipTest("gen binary has no main symbol")
        # pre-check passes, the in-loop check trips the wall
        with mock.patch.object(se, "_over_memory_budget", side_effect=[False, True]):
            r = se.explore(find=hex(addr), steps=50)
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(r["stop_reason"], "memory_budget")
        sug = r.get("reentry_suggestion")
        self.assertIsNotNone(sug)
        self.assertEqual(sug["re_enter_at"]["addr"], hex(addr))

    def test_no_reentry_suggestion_without_find_target(self):
        # Undirected search: no target, nothing concrete to propose — the
        # field must be absent, not null-ish noise.
        from angrllm.se_session import SESession
        se = SESession(str(GEN_BIN), memory_budget_bytes=1)
        se.setup(input_source="argv1", input_len=64)
        r = se.explore(steps=10)
        self.assertFalse(r["ok"])
        self.assertNotIn("reentry_suggestion", r)

    def test_no_reentry_suggestion_when_already_entered_there(self):
        # Re-entering at the function you already started from changes
        # nothing — the session must not propose it.
        from angrllm.se_session import SESession
        se = SESession(str(GEN_BIN))
        r = se.setup(input_source="argv1", input_len=64, start_function="main")
        self.assertTrue(r["ok"], r.get("error"))
        cres = se.build_cfg(se.start_addr)   # populates kb.functions, sets target
        self.assertTrue(cres["ok"], cres.get("error"))
        self.assertIsNone(se._reentry_suggestion())


@unittest.skipUnless(_angr_ok(), "angr + gen target required")
class InteractiveToolBoxTests(unittest.TestCase):
    def _toolbox(self, interactive):
        from angrllm.spec import Spec
        from angrllm.tools import ToolBox
        spec = Spec.load(GEN_ARGV1)
        return ToolBox(spec, str(REPO), analysis_mode="directed", interactive=interactive)

    def test_se_tools_only_exposed_when_interactive(self):
        plain = {s["name"] for s in self._toolbox(False).schemas()}
        inter = {s["name"] for s in self._toolbox(True).schemas()}
        self.assertNotIn("se_setup", plain)
        self.assertNotIn("submit_witness", plain)
        for t in ("se_setup", "se_explore", "se_inspect", "se_eval", "se_find_oob_write",
                  "se_find_oob_read", "se_reset", "submit_witness", "run_input"):
            self.assertIn(t, inter)
        self.assertNotIn("run_input", plain)

    def test_run_input_validation(self):
        tb = self._toolbox(True)
        r = json.loads(tb.execute("run_input", {"input_hex": "zz"}))
        self.assertFalse(r["ok"])
        self.assertIn("hex", r["error"])
        r = json.loads(tb.execute("run_input", {"input_hex": ""}))
        self.assertFalse(r["ok"])
        big = "41" * (tb._RUN_INPUT_MAX_BYTES + 1)
        r = json.loads(tb.execute("run_input", {"input_hex": big}))
        self.assertFalse(r["ok"])
        self.assertIn("too large", r["error"])

    def test_run_input_maps_replay_result(self):
        from angrllm import verifier as v
        tb = self._toolbox(True)
        # plain exit
        with mock.patch.object(v, "_replay_with_input",
                               return_value=v.ReplayResult(0, "")) as rp:
            r = json.loads(tb.execute("run_input", {"input_hex": "41414141"}))
        self.assertTrue(r["ok"])
        self.assertEqual(r["returncode"], 0)
        self.assertFalse(r["crashed"])
        self.assertIsNone(r["signal"])
        self.assertFalse(r["sanitized"])
        # spec channel (argv1) used, no session yet
        self.assertEqual(r["channel"], "argv1")
        # crash maps to a signal name
        with mock.patch.object(v, "_replay_with_input",
                               return_value=v.ReplayResult(-11, "segv")):
            r = json.loads(tb.execute("run_input", {"input_hex": "41414141"}))
        self.assertTrue(r["crashed"])
        self.assertEqual(r["signal"], "SIGSEGV")
        self.assertEqual(r["stderr_excerpt"], "segv")
        # timeout / transport failure
        with mock.patch.object(v, "_replay_with_input",
                               return_value=v.ReplayResult(v.TIMEOUT_RC)):
            r = json.loads(tb.execute("run_input", {"input_hex": "41414141"}))
        self.assertFalse(r["ok"])
        self.assertTrue(r["timeout"])
        with mock.patch.object(v, "_replay_with_input",
                               return_value=v.ReplayResult(v.UNAVAILABLE_RC, "no docker")):
            r = json.loads(tb.execute("run_input", {"input_hex": "41414141"}))
        self.assertFalse(r["ok"])
        self.assertTrue(r["transport_error"])

    def test_run_input_session_channel_wins(self):
        # Once the live session detected stdin, run_input must deliver there —
        # the same channel a submitted witness would take.
        from angrllm import verifier as v
        tb = self._toolbox(True)
        tb.execute("se_setup", {"input_source": "stdin", "input_len": 32})
        seen = {}

        def fake(spec, repo_root, data, timeout, **kw):
            seen["channel"] = spec.exec.input_source
            return v.ReplayResult(0, "")
        with mock.patch.object(v, "_replay_with_input", side_effect=fake):
            r = json.loads(tb.execute("run_input", {"input_hex": "41414141"}))
        self.assertEqual(r["channel"], "stdin")
        self.assertEqual(seen["channel"], "stdin")

    def test_dispatch_setup_explore_eval(self):
        tb = self._toolbox(True)
        self.assertTrue(json.loads(tb.execute("se_setup", {"input_source": "argv1", "input_len": 120}))["ok"])
        crash = False
        for _ in range(8):
            r = json.loads(tb.execute("se_explore", {"steps": 200}))
            if r.get("crash_available"):
                crash = True
                break
        self.assertTrue(crash, "ToolBox-driven exploration should reach a crash")
        ev = json.loads(tb.execute("se_eval", {}))
        self.assertTrue(ev["ok"], ev.get("error"))
        self.assertEqual(tb.last_se_witness_hex(), ev["witness_hex"])
    def test_repeat_guard_is_advisory_inside_toolbox_results(self):
        from angrllm.loopguard import OperationRepeatGuard
        from angrllm.telemetry import RunTelemetry
        tb = self._toolbox(True)
        tb._repeat_guard = OperationRepeatGuard()
        with tempfile.TemporaryDirectory() as tmp:
            tb._telemetry = RunTelemetry(tmp)
            raw = json.dumps({"ok": True, "stashes": {"active": 1}})
            with mock.patch.object(tb, "_execute", side_effect=[raw, raw]):
                first = json.loads(tb.execute("se_inspect", {}))
                second = json.loads(tb.execute("se_inspect", {}))
            events = [json.loads(line) for line in
                      (Path(tmp) / "telemetry.jsonl").read_text().splitlines()]
        self.assertNotIn("repeat_guard", first)
        self.assertEqual(second["repeat_guard"]["kind"], "identical_operation_result")
        self.assertTrue(second["ok"])
        self.assertEqual([event["tool"] for event in events], ["se_inspect", "se_inspect"])
        self.assertEqual([event["repeat_guard"] for event in events], [False, True])


class WitnessHarnessTests(unittest.TestCase):
    """The emitter that packages an interactive witness for the unchanged runner."""

    def test_witness_harness_emits_result_candidate(self):
        from angrllm.agent.openai_agent import _witness_harness
        src = _witness_harness("41414141", {"type": "crash"})
        out = subprocess.run(["python3", "-c", src], capture_output=True, text=True, timeout=30)
        line = json.loads(out.stdout.strip().splitlines()[-1])
        self.assertEqual(line["outcome"], "result_candidate")
        self.assertEqual(line["witness_hex"], "41414141")
        self.assertEqual(line["claim"], {"type": "crash"})

    def test_witness_harness_carries_input_source(self):
        # #2: the channel the agent used must reach the candidate (so the replay
        # can honor it instead of the spec's guess).
        from angrllm.agent.openai_agent import _witness_harness
        src = _witness_harness("4141", {"type": "crash"}, "stdin")
        out = subprocess.run(["python3", "-c", src], capture_output=True, text=True, timeout=30)
        line = json.loads(out.stdout.strip().splitlines()[-1])
        self.assertEqual(line["input_source"], "stdin")
        # omitted when unknown -> replay falls back to the spec channel
        src2 = _witness_harness("4141", {"type": "crash"}, None)
        line2 = json.loads(subprocess.run(["python3", "-c", src2], capture_output=True,
                                          text=True, timeout=30).stdout.strip().splitlines()[-1])
        self.assertNotIn("input_source", line2)


class InteractiveSubmissionTests(unittest.TestCase):
    class _ToolBox:
        def __init__(self, raw=b"AA", channel="stdin"):
            self.raw = raw
            self.channel = channel

        def last_se_witness_hex(self):
            return None if self.raw is None else self.raw.hex()

        def last_se_input_source(self):
            return self.channel

    def _result(self, submitted, *, raw=b"AA", channel="stdin"):
        from angrllm.agent.openai_agent import _validate_interactive_witness
        events = []
        rejection, result = _validate_interactive_witness(
            submitted, self._ToolBox(raw, channel), "mock",
            lambda **event: events.append(event))
        if rejection is not None:
            return {"outcome": rejection["code"]}, events
        payload = json.loads(subprocess.run(
            ["python3", "-c", result.harness_src], capture_output=True, text=True,
            timeout=30).stdout.strip().splitlines()[-1])
        return payload, events

    def test_exact_current_bytes_and_claim_are_bound_with_digest(self):
        import hashlib
        payload, events = self._result({
            "witness_hex": "4141", "claim": {"type": "crash"}, "notes": "exact"})
        self.assertEqual(payload["outcome"], "result_candidate")
        self.assertEqual(payload["witness_hex"], "4141")
        self.assertEqual(payload["input_source"], "stdin")
        self.assertEqual(payload["witness_sha256"], hashlib.sha256(b"AA").hexdigest())
        accepted = next(event for event in events if event["type"] == "accepted_witness")
        self.assertEqual(accepted["witness_sha256"], payload["witness_sha256"])

    def test_missing_empty_and_malformed_bytes_never_fall_back_to_session(self):
        cases = [
            ({}, "missing_witness"),
            ({"witness_hex": None}, "missing_witness"),
            ({"witness_hex": ""}, "empty_witness"),
            ({"witness_hex": "abc"}, "odd_length_hex"),
            ({"witness_hex": "zz"}, "non_hex"),
            ({"witness_hex": ["00"]}, "invalid_hex"),
        ]
        for submitted, expected in cases:
            with self.subTest(expected=expected):
                submitted["claim"] = {"type": "crash"}
                payload, events = self._result(submitted)
                self.assertEqual(payload["outcome"], expected)
                self.assertFalse(any(event["type"] == "accepted_witness" for event in events))

    def test_different_or_unbound_bytes_are_rejected(self):
        payload, _ = self._result({"witness_hex": "4242", "claim": {"type": "crash"}})
        self.assertEqual(payload["outcome"], "witness_mismatch")
        payload, _ = self._result({"witness_hex": "4141", "claim": {"type": "crash"}}, raw=None)
        self.assertEqual(payload["outcome"], "unbound_witness")

    def test_missing_or_invalid_claim_is_not_defaulted_to_crash(self):
        for claim in (None, "crash", {"type": "unknown"}, {"type": "crash", "sentinel": "0x41"}):
            with self.subTest(claim=claim):
                submitted = {"witness_hex": "4141"}
                if claim is not None:
                    submitted["claim"] = claim
                payload, _ = self._result(submitted)
                self.assertEqual(payload["outcome"], "invalid_claim")

    def test_nul_witness_and_int_overflow_claim_remain_valid(self):
        payload, _ = self._result(
            {"witness_hex": "00", "claim": {"type": "int_overflow"}}, raw=b"\x00")
        self.assertEqual(payload["outcome"], "result_candidate")
        self.assertEqual(payload["witness_hex"], "00")
        self.assertEqual(payload["claim"], {"type": "int_overflow"})

    def test_socket_channel_is_not_silently_replayed_as_another_channel(self):
        payload, _ = self._result(
            {"witness_hex": "4141", "claim": {"type": "crash"}}, channel="socket")
        self.assertEqual(payload["outcome"], "unsupported_channel")

    def test_manual_route_binds_explicit_bytes_claim_channel_and_digest(self):
        import hashlib
        # Manual bytes deliberately DIFFER from the session witness: the explicit
        # construction route must not require solver equality.
        payload, events = self._result(
            {"witness_hex": "31300a", "claim": {"type": "oob_write"},
             "notes": "fscanf('%d', &index) writes data[index]; 10 is past the 10-int buffer",
             "source": "manual", "input_source": "stdin"},
            raw=b"AA", channel="stdin")
        self.assertEqual(payload["outcome"], "result_candidate")
        self.assertEqual(payload["witness_hex"], "31300a")
        self.assertEqual(payload["claim"], {"type": "oob_write"})
        self.assertEqual(payload["input_source"], "stdin")
        self.assertEqual(payload["witness_sha256"], hashlib.sha256(b"10\n").hexdigest())
        accepted = next(event for event in events if event["type"] == "accepted_witness")
        self.assertEqual(accepted["source"], "manual")

    def test_manual_route_requires_a_concrete_rationale(self):
        for notes in (None, "", "   "):
            with self.subTest(notes=notes):
                submitted = {"witness_hex": "3130", "claim": {"type": "crash"},
                             "source": "manual", "input_source": "stdin"}
                if notes is not None:
                    submitted["notes"] = notes
                payload, events = self._result(submitted)
                self.assertEqual(payload["outcome"], "missing_rationale")
                self.assertFalse(any(e["type"] == "accepted_witness" for e in events))

    def test_manual_route_falls_back_to_session_channel_but_never_to_socket(self):
        payload, _ = self._result(
            {"witness_hex": "3130", "claim": {"type": "crash"},
             "notes": "constructed", "source": "manual"}, channel="argv1")
        self.assertEqual(payload["outcome"], "result_candidate")
        self.assertEqual(payload["input_source"], "argv1")
        payload, _ = self._result(
            {"witness_hex": "3130", "claim": {"type": "crash"},
             "notes": "constructed", "source": "manual"}, channel="socket")
        self.assertEqual(payload["outcome"], "unsupported_channel")

    def test_manual_route_has_no_fallback_for_bytes_or_claim(self):
        payload, _ = self._result(
            {"witness_hex": "zz", "claim": {"type": "crash"},
             "notes": "constructed", "source": "manual", "input_source": "stdin"})
        self.assertEqual(payload["outcome"], "non_hex")
        payload, _ = self._result(
            {"witness_hex": "3130", "notes": "constructed",
             "source": "manual", "input_source": "stdin"})
        self.assertEqual(payload["outcome"], "invalid_claim")

    def test_session_only_arm_rejects_manual_witnesses(self):
        # Hebel 12 / r26: the session-only experiment arm closes the
        # manual route via env flag; the default keeps it open (both routes
        # are replayed by the same independent gate).
        import os
        args = {"witness_hex": "31300a", "claim": {"type": "oob_write"},
                "notes": "constructed from the decompiled input logic",
                "source": "manual", "input_source": "stdin"}
        with mock.patch.dict(os.environ, {"ANGRLLM_SESSION_ONLY_WITNESS": "1"}):
            payload, events = self._result(args)
            self.assertEqual(payload["outcome"], "invalid_submission")
            self.assertFalse(any(e["type"] == "accepted_witness" for e in events))
        payload, events = self._result(args)
        self.assertEqual(payload["outcome"], "result_candidate")
        accepted = next(e for e in events if e["type"] == "accepted_witness")
        self.assertEqual(accepted["source"], "manual")

    def test_session_route_rejects_route_confusion(self):
        # An explicit input_source that restates the session channel is harmless
        # redundancy and accepted; a CONTRADICTING one is a real conflict.
        payload, _ = self._result(
            {"witness_hex": "4141", "claim": {"type": "crash"},
             "input_source": "stdin"}, channel="stdin")
        self.assertEqual(payload["outcome"], "result_candidate")
        self.assertEqual(payload["input_source"], "stdin")
        payload, _ = self._result(
            {"witness_hex": "4141", "claim": {"type": "crash"},
             "input_source": "argv1"}, channel="stdin")
        self.assertEqual(payload["outcome"], "channel_conflict")
        payload, _ = self._result(
            {"witness_hex": "4141", "claim": {"type": "crash"}, "source": "guessed"})
        self.assertEqual(payload["outcome"], "invalid_submission")


class OperationRepeatGuardTests(unittest.TestCase):
    def test_timing_only_changes_do_not_hide_identical_operation_results(self):
        from angrllm.loopguard import OperationRepeatGuard
        guard = OperationRepeatGuard()
        args = {"steps": 200}
        first = {"ok": True, "stashes": {"active": 1},
                 "compute_seconds": 1.0, "steps_total": 10}
        second = {"ok": True, "stashes": {"active": 1},
                  "compute_seconds": 2.0, "steps_total": 20}
        self.assertIsNone(guard.observe("se_explore", args, first))
        notice = guard.observe("se_explore", args, second)
        self.assertEqual(notice["kind"], "identical_operation_result")
        self.assertEqual(notice["count"], 2)

    def test_same_witness_is_repeated_even_with_changed_arguments(self):
        from angrllm.loopguard import OperationRepeatGuard
        guard = OperationRepeatGuard()
        result = {"ok": True, "witness_hex": "4141", "compute_seconds": 1.0}
        self.assertIsNone(guard.observe("se_find_oob_write",
                                        {"buf_elems": 10}, result))
        notice = guard.observe("se_find_oob_write", {"buf_elems": 100},
                               {**result, "compute_seconds": 2.0})
        self.assertEqual(notice["kind"], "repeated_witness")
        self.assertNotIn("4141", json.dumps(notice))

    def test_new_result_or_new_witness_remains_progress(self):
        from angrllm.loopguard import OperationRepeatGuard
        guard = OperationRepeatGuard()
        args = {"steps": 200}
        self.assertIsNone(guard.observe("se_explore", args,
                                        {"ok": True, "stashes": {"active": 1}}))
        self.assertIsNone(guard.observe("se_explore", args,
                                        {"ok": True, "stashes": {"active": 2}}))
        self.assertIsNone(guard.observe("se_eval", {},
                                        {"ok": True, "witness_hex": "4141"}))
        self.assertIsNone(guard.observe("se_eval", {},
                                        {"ok": True, "witness_hex": "4242"}))

    def test_notice_preserves_tool_json_and_does_not_block_execution(self):
        from angrllm.loopguard import add_repeat_notice
        result = add_repeat_notice('{"ok":true,"witness_hex":"4141"}',
                                   {"kind": "repeated_witness", "count": 2})
        payload = json.loads(result)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["witness_hex"], "4141")
        self.assertEqual(payload["repeat_guard"]["count"], 2)


class ErroredClassificationTests(unittest.TestCase):
    """#4: a real segfault is a crash; other Sim* errors are analysis noise."""

    def test_classify_errored_distinguishes_segfault_from_analysis(self):
        from angrllm.se_session import SESession

        class _Rec:
            def __init__(self, error):
                self.error = error

        class SimSegfaultError(Exception):
            pass

        class SimEngineError(Exception):
            pass

        k1, name1, _ = SESession._classify_errored(_Rec(SimSegfaultError("bad deref")))
        self.assertEqual(k1, "memory_error")
        self.assertIn("Segfault", name1)
        k2, _, _ = SESession._classify_errored(_Rec(SimEngineError("unsupported")))
        self.assertEqual(k2, "analysis_error")


class PruneReachableTests(unittest.TestCase):
    """Directed pruning bounds the frontier WITHOUT ever emptying it.

    An unresolvable indirect jump leaves the CFG disconnected, so the
    reverse-reachable set can exclude every currently-active block. The old hard
    filter then dropped ALL states (advanced_steps 0, active->0) and silently
    killed the directed search. The guard keeps the frontier instead.
    """

    class _S:
        def __init__(self, addr):
            self.addr = addr

    def test_prune_keeps_reachable_subset(self):
        from angrllm.se_session import SESession
        a = [self._S(0x10), self._S(0x20), self._S(0x30)]
        kept = SESession._prune_to_reachable(a, {0x10, 0x30})
        self.assertEqual([s.addr for s in kept], [0x10, 0x30])

    def test_prune_never_empties_the_frontier(self):
        from angrllm.se_session import SESession
        a = [self._S(0x10), self._S(0x20)]
        # reachable set excludes every active block (incomplete CFG) -> keep all
        kept = SESession._prune_to_reachable(a, {0x999})
        self.assertEqual(kept, a)

    def test_prune_empty_in_empty_out(self):
        from angrllm.se_session import SESession
        self.assertEqual(SESession._prune_to_reachable([], {0x10}), [])


class InputSourceDetectTests(unittest.TestCase):
    """#5: infer the untrusted-input channel from the binary's imports.
    Pure (no angr): a fake project supplies the import set.
    """

    def _se(self, names):
        from angrllm.se_session import SESession
        se = SESession("/does/not/exist")
        mo = type("MO", (), {"imports": {n: None for n in names}})()
        loader = type("L", (), {"main_object": mo})()
        se.proj = type("P", (), {"loader": loader})()
        return se

    def test_stdin_from_fgets(self):
        self.assertEqual(self._se(["fgets", "printf"])._detect_input_source(), "stdin")

    def test_stdin_from_isoc99_fscanf(self):
        self.assertEqual(self._se(["__isoc99_fscanf"])._detect_input_source(), "stdin")

    def test_socket_recv_wins_over_string_scan(self):
        self.assertEqual(self._se(["recv", "socket", "__isoc99_sscanf"])
                         ._detect_input_source(), "socket")

    def test_argv1_when_no_read_imports(self):
        self.assertEqual(self._se(["strcpy", "printf", "puts"])._detect_input_source(), "argv1")

    def test_sscanf_is_a_string_scan_not_input(self):
        self.assertEqual(self._se(["__isoc99_sscanf", "strcpy"])._detect_input_source(), "argv1")

    def test_crashsafe_without_a_loaded_project(self):
        from angrllm.se_session import SESession
        self.assertEqual(SESession("/x")._detect_input_source(), "argv1")


class SessionPersistenceTests(unittest.TestCase):
    """#5: the live session persists across author() turns of one run."""

    def _ctx(self, run_dir):
        from angrllm.agent.base import AuthorContext
        from angrllm.spec import Spec
        return AuthorContext(spec=Spec.load(GEN_ARGV1), recon={}, run_dir=Path(run_dir),
                             analysis_mode="directed", agent_binary_path=GEN_BIN,
                             interactive=True)

    @unittest.skipUnless(GEN_BIN.exists(), "gen target required")
    def test_session_reused_within_run_fresh_across_runs(self):
        from angrllm.agent.openai_agent import OpenAIProposer
        from angrllm.config import Config
        p = OpenAIProposer(Config(agent_mode="interactive"), "http://x/v1", "m",
                           provider_name="mock")
        ctx = self._ctx("/tmp/run_A")
        se1 = p._session_for(ctx)
        se2 = p._session_for(ctx)              # same run -> same live session
        self.assertIs(se1, se2)
        se_other = p._session_for(self._ctx("/tmp/run_B"))
        self.assertIsNot(se_other, se1)        # different run -> fresh session


@unittest.skipUnless(_angr_ok() and _docker(), "angr + docker required for the gate replay")
class InteractiveE2ETests(unittest.TestCase):
    def test_run_target_interactive_verifies_through_the_gate(self):
        from angrllm.agent.openai_agent import OpenAIProposer
        from angrllm.config import Config
        from angrllm import orchestrator

        state = {"setup": False, "evaled": False, "explores": 0}

        def _tc(name, args):
            return {"choices": [{"message": {"role": "assistant", "tool_calls": [
                {"id": "c1", "type": "function",
                 "function": {"name": name, "arguments": json.dumps(args)}}]}}]}, None

        def fake_post_retry(base_url, api_key, payload, timeout=180, retries=2, telemetry=None):
            last_tool = next((m.get("content") or "" for m in reversed(payload["messages"])
                              if m.get("role") == "tool"), "")
            crash = '"crash_available": true' in last_tool
            if not state["setup"]:
                state["setup"] = True
                return _tc("se_setup", {"input_source": "argv1", "input_len": 120})
            if crash and not state["evaled"]:
                state["evaled"] = True
                return _tc("se_eval", {})
            if state["evaled"]:
                evaluation = json.loads(last_tool)
                return _tc("submit_witness", {
                    "witness_hex": evaluation["witness_hex"],
                    "claim": {"type": "crash"}, "notes": "overflow"})
            state["explores"] += 1
            return _tc("se_explore", {"steps": 200})

        proposer = OpenAIProposer(Config(agent_mode="interactive"),
                                  "https://example.invalid/v1", "mock",
                                  provider_name="mock", tool_choice_mode="auto_only")
        cfg = Config(agent_mode="interactive", r_max=2)
        with mock.patch("angrllm.agent.openai_agent._post_retry", side_effect=fake_post_retry):
            summary = orchestrator.run_target(GEN_ARGV1, proposer, cfg,
                                              run_id="test_interactive_e2e", verbose=False)
        self.assertTrue(summary.get("success"), summary.get("final_outcome"))
        self.assertEqual(summary.get("final_outcome"), "crash_verified")
        self.assertTrue(summary.get("witness_hex"))


@unittest.skipUnless(_angr_ok() and CWE124_BIN.exists(), "angr + CWE124 target required")
class OobWriteDetectionTests(unittest.TestCase):
    """The mem_write watchpoint finds a NON-FAULTING OOB write (CWE124 underwrite,
    index from atoi guarded only on the upper bound) that the crash search is
    structurally blind to, and solves a witness for it."""

    def test_find_oob_write_underflow(self):
        from angrllm.se_session import SESession
        se = SESession(str(CWE124_BIN))
        se.setup(input_source="stdin", input_len=10)
        r = se.find_oob_write(buf_elems=10, elem_bytes=4)
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(r["kind"], "oob_write")
        self.assertEqual(r["direction"], "underflow")
        self.assertTrue(se.last_witness)
        self.assertEqual(se.last_witness_kind, "oob_write")

    def test_crash_search_is_blind_to_the_non_faulting_write(self):
        # the WHY: se_explore (crash search) finds nothing on this target, because
        # angr's flat memory never faults on the out-of-bounds write.
        from angrllm.se_session import SESession
        se = SESession(str(CWE124_BIN))
        se.setup(input_source="stdin", input_len=10)
        for _ in range(4):
            se.explore(steps=200, call_seconds=15)
        self.assertFalse(se.status()["crash_available"],
                         "crash search must be blind to a non-faulting OOB write")


@unittest.skipUnless(_angr_ok() and _docker() and CWE124_BIN.exists(),
                     "angr + docker + CWE124 target required for the ASan gate")
class OobWriteGateE2ETests(unittest.TestCase):
    """End-to-end: the interactively-found OOB witness passes the UNCHANGED gate."""

    def test_oob_witness_verifies_through_the_asan_gate(self):
        from angrllm.se_session import SESession
        from angrllm.spec import Spec
        from angrllm import verifier
        se = SESession(str(CWE124_BIN))
        setup = se.setup(input_source="stdin", input_len=64)
        self.assertTrue(setup["ok"], setup.get("error"))
        self.assertEqual(setup.get("witness_scope"), "program_entry")
        self.assertIsNone(se.start_addr)
        r = se.find_oob_write(buf_elems=10, elem_bytes=4)
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(r.get("witness_scope"), "program_entry")
        vr = verifier.validate(Spec.load(CWE124), str(REPO), se.last_witness,
                               {"type": "oob_write"})
        self.assertIn(vr.verdict, ("verified", "crash_verified"), vr.detail)


@unittest.skipUnless(_angr_ok() and CWE124_BIN.exists(), "angr + CWE124 target required")
class StdinStartFunctionTests(unittest.TestCase):
    """start_function on a stdin target: honored (byte-identity warning), and
    reset() is the way back — re-enter at a function or return to entry."""

    def test_stdin_start_function_is_honored_with_warning(self):
        from angrllm.se_session import SESession
        se = SESession(str(CWE124_BIN))
        r = se.setup(input_source="stdin", input_len=64, start_function="main")
        self.assertTrue(r["ok"], r.get("error"))
        self.assertIsNotNone(se.start_addr)
        self.assertEqual(r.get("witness_scope"), "function_local_argument")
        self.assertIn("byte identity", r.get("start_function_warning", ""))

    def test_reset_reenters_at_function_and_returns_to_entry(self):
        from angrllm.se_session import SESession
        se = SESession(str(CWE124_BIN))
        se.setup(input_source="stdin", input_len=64)
        r = se.reset(start_function="main")
        self.assertTrue(r["ok"], r.get("error"))
        self.assertIsNotNone(se.start_addr)
        self.assertIn("call_state", r["message"])
        r2 = se.reset("entry")
        self.assertTrue(r2["ok"], r2.get("error"))
        self.assertIsNone(se.start_addr)
        self.assertIn("entry_state", r2["message"])


@unittest.skipUnless(_angr_ok() and CWE126_BIN.exists(), "angr + CWE126 target required")
class OobReadDetectionTests(unittest.TestCase):
    """The mem_read watchpoint finds a NON-FAULTING OOB read (CWE126 overread,
    index from atoi guarded only on the lower bound) that the crash search is
    structurally blind to, and solves a witness for it."""

    def test_find_oob_read_overflow(self):
        from angrllm.se_session import SESession
        se = SESession(str(CWE126_BIN))
        se.setup(input_source="stdin", input_len=10)
        r = se.find_oob_read(buf_elems=10, elem_bytes=4)
        self.assertTrue(r["ok"], r.get("error"))
        self.assertEqual(r["kind"], "oob_read")
        # either direction is a valid OOB read; the guard decides which window
        # is satisfiable, ASan only cares that the read leaves the buffer
        self.assertIn(r["direction"], ("underflow", "overflow"))
        self.assertTrue(se.last_witness)
        self.assertEqual(se.last_witness_kind, "oob_read")

    def test_crash_search_can_only_find_far_wild_reads_not_the_redzone_read(self):
        """Timing-independent blindness property.

        The crash search either stays blind to the OOB read entirely, or it
        finds only a FAR wild read (index ~200+, an artifact of angr's flat
        memory erroring on addresses far above the mapped stack). A
        redzone-adjacent overread (index 10..18, the window find_oob_read
        solves for) reads memory angr considers mapped and can therefore never
        be the crashing state — which is exactly why the dedicated read
        watchpoint is needed.
        """
        import re as _re
        from angrllm.se_session import SESession
        se = SESession(str(CWE126_BIN))
        se.setup(input_source="stdin", input_len=10)
        for _ in range(4):
            se.explore(steps=200, call_seconds=15)
        if not se.status()["crash_available"]:
            return  # fully blind: the property holds trivially
        r = se.eval_witness()
        self.assertTrue(r["ok"], r.get("error"))
        # atoi semantics: skip whitespace, optional sign, then digits. A witness
        # with no leading number parses to 0 — in-bounds — so the crash the
        # search found is a spurious artifact UNRELATED to the index read, and
        # the property holds trivially.
        m = _re.match(rb"\s*[+-]?\d+", se.last_witness)
        if m is None:
            return
        index = int(m.group(0))
        self.assertNotIn(index, range(10, 19),
                         f"crash search faulted on a redzone-adjacent read (index {index}) — "
                         "the read watchpoint would be redundant")


@unittest.skipUnless(_angr_ok() and _docker() and CWE126_BIN.exists(),
                     "angr + docker + CWE126 target required for the ASan gate")
class OobReadGateE2ETests(unittest.TestCase):
    """End-to-end: the interactively-found OOB-read witness passes the gate, and
    ONLY under the read claim (the direction check is mutual)."""

    def test_oob_read_witness_verifies_through_the_asan_gate(self):
        from angrllm.se_session import SESession
        from angrllm.spec import Spec
        from angrllm import verifier
        se = SESession(str(CWE126_BIN))
        se.setup(input_source="stdin", input_len=10)
        r = se.find_oob_read(buf_elems=10, elem_bytes=4)
        self.assertTrue(r["ok"], r.get("error"))
        vr = verifier.validate(Spec.load(CWE126), str(REPO), se.last_witness,
                               {"type": "oob_read"})
        self.assertIn(vr.verdict, ("verified", "crash_verified"), vr.detail)

    def test_the_same_witness_is_rejected_as_oob_write(self):
        from angrllm.se_session import SESession
        from angrllm.spec import Spec
        from angrllm import verifier
        se = SESession(str(CWE126_BIN))
        se.setup(input_source="stdin", input_len=10)
        r = se.find_oob_read(buf_elems=10, elem_bytes=4)
        self.assertTrue(r["ok"], r.get("error"))
        vr = verifier.validate(Spec.load(CWE126), str(REPO), se.last_witness,
                               {"type": "oob_write"})
        self.assertNotIn(vr.verdict, ("verified", "crash_verified"),
                         f"an overread witness must not verify as oob_write: {vr.detail}")


if __name__ == "__main__":
    unittest.main()
