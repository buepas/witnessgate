"""Verification-gate regression tests.

The gate is the load-bearing part of the project and had NO test coverage at
all: `tests/` imported `verifier` and `runner` nowhere. Each test below pins one
defect found on 2026-10-22 (see notes/AUDIT_p8_lagebild_2026-10-22.md §6).

Targets are real ELF binaries compiled per-test so the properties hold on
whatever host arch runs them (ptrace-dependent assertions are skipped off
x86-64 Linux, matching the gate's own degradation).
"""
from __future__ import annotations

import platform
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from angrllm import verifier
from angrllm.outcome import OUTCOMES, is_success, next_action
from angrllm.spec import ExecConfig, Spec
from angrllm.session.state import Claim

REPO = Path(__file__).resolve().parent.parent

# Sandboxes must live under REPO because Docker mounts {REPO}:/work — but not
# in the repo root, where interrupted test runs leak gate_* dirs. tmp/ is
# gitignored, so even a leaked sandbox stays invisible.
SCRATCH = REPO / "tmp" / "gate_scratch"
SCRATCH.mkdir(parents=True, exist_ok=True)


def _docker() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _return_offset(spec: Spec) -> int:
    """Distance from the overflowed buffer to the saved return address.

    Measured from `objdump` inside the target's own exec environment so the
    tests never depend on a hardcoded frame layout: dst sits `d` bytes below rbp
    (the largest negative lea displacement), the saved rip two words above rbp.
    """
    import re
    rel = spec.binary_path.relative_to(REPO).as_posix()
    if spec.exec.is_docker:
        cmd = ["docker", "run", "--rm", "--platform", spec.exec.platform,
               "-v", f"{REPO}:/work", "-w", "/work", spec.exec.image,
               "objdump", "-d", "-M", "intel", rel]
    else:
        cmd = ["objdump", "-d", "-M", "intel", rel]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    body = out.split("<main>:", 1)[1].split("ret", 1)[0]
    disps = [int(m.group(1), 16)
             for m in re.finditer(r"lea\s+\w+,\[rbp-0x([0-9a-f]+)\]", body)]
    if not disps:
        raise unittest.SkipTest("could not measure the frame layout")
    return max(disps)          # dst is the outermost buffer


@unittest.skipUnless(_docker(), "docker required (ELF targets run linux/amd64)")
class GateTests(unittest.TestCase):
    """End-to-end gate behaviour on real, tiny ELF targets."""

    @classmethod
    def setUpClass(cls):
        cls.dirs = []

    def _build(self, body: str, *, source: str = "argv1",
               benign: str = "A") -> Spec:
        d = Path(tempfile.mkdtemp(prefix="gate_", dir=SCRATCH))
        self.dirs.append(d)
        src = d / "t.c"
        src.write_text(textwrap.dedent(body))
        out = d / "prog"
        rel = d.relative_to(REPO).as_posix()
        build = subprocess.run(
            ["docker", "run", "--rm", "--platform", "linux/amd64",
             "-v", f"{REPO}:/work", "-w", f"/work/{rel}", "gcc:13",
             "gcc", "-O0", "-o", "prog", "t.c"],
            capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr[-800:])
        (d / "spec.json").write_text("{}")
        return Spec(name="gate", target_dir=d, binary="prog",
                    exec=ExecConfig(mode="docker", platform="linux/amd64",
                                    input_source=source, benign_input=benign),
                    prop={"type": "crash"})

    def _build_oob(self, body: str, *, source: str = "stdin",
                   benign: str = "0\n") -> Spec:
        """Build a normal + a parallel -fsanitize=address binary and return a
        spec whose oracle_binary points at the ASan build (for oob_write)."""
        d = Path(tempfile.mkdtemp(prefix="gate_oob_", dir=SCRATCH))
        self.dirs.append(d)
        (d / "t.c").write_text(textwrap.dedent(body))
        rel = d.relative_to(REPO).as_posix()
        flags = "-O0 -g -fno-stack-protector -no-pie"
        build = subprocess.run(
            ["docker", "run", "--rm", "--platform", "linux/amd64",
             "-v", f"{REPO}:/work", "-w", f"/work/{rel}", "gcc:13", "bash", "-c",
             f"gcc {flags} -o prog t.c && gcc {flags} -fsanitize=address -o prog_asan t.c"],
            capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr[-800:])
        (d / "spec.json").write_text("{}")
        return Spec(name="gate_oob", target_dir=d, binary="prog",
                    exec=ExecConfig(mode="docker", platform="linux/amd64",
                                    input_source=source, benign_input=benign,
                                    oracle_binary="prog_asan"),
                    prop={"type": "oob_write"})

    @classmethod
    def tearDownClass(cls):
        for d in getattr(cls, "dirs", []):
            shutil.rmtree(d, ignore_errors=True)

    # ---- defect 2: NUL truncation ----
    def test_stdin_witness_keeps_bytes_after_nul(self):
        """stdin is a byte stream: a NUL in the payload must not truncate it."""
        spec = self._build("""
            #include <stdio.h>
            int main(void){
                char buf[64];
                if (!fgets(buf, sizeof buf, stdin)) return 2;
                /* NUL at 24: a truncated stream reports 1, a whole one 24. */
                return buf[23] == 'Z' ? 0 : 1;
            }
        """, source="stdin")
        # 24 delivered bytes with a NUL in the middle, last byte 'Z'.
        witness = b"A" * 23 + b"Z" + b"\x00" + b"B" * 8
        rc = verifier._run_with_input(spec, str(REPO), witness, 20)
        self.assertEqual(rc, 0, "bytes after the NUL were lost (rc=%r)" % (rc,))

    def test_argv_witness_still_truncates_at_nul(self):
        """argv is a C string: truncation there is correct and must remain."""
        spec = self._build("""
            #include <string.h>
            int main(int c, char**v){
                /* argv ends at the NUL: after truncation the tail is gone. */
                return strlen(v[1]) == 1 ? 0 : 1;
            }
        """)
        rc = verifier._run_with_input(spec, str(REPO), b"A\x00BBBB", 20)
        self.assertEqual(rc, 0)

    # ---- defect 3: timeout is not an exit code ----
    def test_timeout_is_not_reported_as_clean_exit(self):
        spec = self._build("""
            #include <unistd.h>
            int main(void){ sleep(30); return 0; }
        """)
        rc = verifier._run_with_input(spec, str(REPO), b"A", 1)
        self.assertEqual(rc, verifier.TIMEOUT_RC)
        self.assertEqual(verifier._signal_name(rc), "TIMEOUT")
        self.assertFalse(verifier._is_fatal(rc))

    def test_timed_out_control_is_not_clean(self):
        """A control that times out must not certify input-specificity."""
        spec = self._build("""
            #include <unistd.h>
            int main(void){ sleep(30); return 0; }
        """)
        res = verifier.verify(spec, str(REPO), b"A", timeout=1)
        self.assertFalse(res.benign_clean)
        self.assertIn("timeout", res.detail)
        # Not "false_positive": a timeout refutes nothing. A witness needing 175 s
        # at a 30 s limit was binned as disproven before this distinction existed.
        self.assertEqual(res.verdict, "inconclusive")

    # ---- defect 4: pc_control needs more than a crash ----
    def test_pc_control_without_rip_is_not_concrete(self):
        """A crash alone must not be reported as concrete PC control.

        Layout note: `dst[8]` is declared BEFORE `src[64]` so the 64-byte fgets
        bound cannot cap the copy before it reaches dst; `dst` then sits 8 bytes
        below the saved rbp and the return address is dst+16 — in `-O0` code
        dst+72. The offset is measured from the disassembly, never hardcoded.
        """
        spec = self._build("""
            #include <string.h>
            #include <stdio.h>
            int main(void){
                char dst[8];
                char src[64];
                fgets(src, sizeof src, stdin);
                strcpy(dst, src);
                return 0;
            }
        """, source="stdin", benign="AA")
        offset = _return_offset(spec)
        # Fill up to the return address, then a dead address -> SIGSEGV.
        witness = b"A" * offset + b"\xef\xbe\xad\xde\x00\x00\x00\x00"
        res = verifier.verify(spec, str(REPO), witness, sentinel=0x4141414141414141,
                              timeout=20, property_type="pc_control")
        self.assertTrue(res.reproduced, res.detail)
        if res.fault_rip is None:                     # macOS / emulated
            self.assertEqual(res.pc_control, "unknown")
            self.assertIn("unproven", res.detail)
            # P0 #2: crash is real but PC control is not proven -> degraded.
            self.assertEqual(res.success_label, "crash_verified")
            self.assertEqual(res.verdict, "crash_verified")
        else:                                          # native x86-64
            self.assertIn(res.pc_control, {"concrete", "symbolic"})
            # A captured RIP proves the pc_control claim.
            self.assertEqual(res.success_label, "verified")
            self.assertEqual(res.verdict, "verified")

    def test_claim_type_reaches_verify(self):
        spec = self._build("int main(void){ return 0; }")
        res = verifier.validate(spec, str(REPO), b"A",
                                {"type": "pc_control", "sentinel": "0x41414141"},
                                timeout=10)
        self.assertEqual(res.property_type, "pc_control")

    # ---- P0 #3 V2: oob_write verified via the AddressSanitizer oracle ----
    # A heap index-write whose index comes from stdin. An out-of-bounds index
    # does NOT crash the normal build (it quietly corrupts adjacent memory), so
    # only the ASan oracle can confirm the violation. A modest overrun lands in
    # ASan's heap redzone — the common, reliably-detected index-write shape.
    _OOB_SRC = """
        #include <stdio.h>
        #include <stdlib.h>
        int main(void){
            char line[64];
            if(!fgets(line, sizeof line, stdin)) return 2;
            long idx = strtol(line, NULL, 10);
            char *buf = malloc(16);
            buf[idx] = 'X';               /* heap OOB when idx >= 16 */
            int r = buf[0];
            free(buf);
            return r == 'X' ? 0 : 1;
        }
    """

    _OOB_READ_SRC = """
        #include <stdio.h>
        #include <stdlib.h>
        int main(void){
            char line[64];
            if(!fgets(line, sizeof line, stdin)) return 2;
            long idx = strtol(line, NULL, 10);
            volatile char *buf = calloc(1, 16);
            volatile char value = buf[idx];
            free((void*)buf);
            return value == 0 ? 0 : 1;
        }
    """

    def test_oob_write_asan_oracle_verifies(self):
        spec = self._build_oob(self._OOB_SRC, source="stdin", benign="0\n")
        res = verifier.validate(spec, str(REPO), b"20\n",
                                {"type": "oob_write"}, timeout=20)
        self.assertEqual(res.property_type, "oob_write")
        self.assertTrue(res.reproduced, res.detail)     # ASan aborted on the witness
        self.assertTrue(res.benign_clean, res.detail)   # in-bounds benign stayed clean
        self.assertEqual(res.verdict, "verified")
        self.assertNotIn("must ALL be inside witness_hex", res.detail)

    def test_oob_read_asan_oracle_verifies(self):
        spec = self._build_oob(self._OOB_READ_SRC, source="stdin", benign="0\n")
        res = verifier.validate(spec, str(REPO), b"20\n",
                                {"type": "oob_read"}, timeout=20)
        self.assertEqual(res.property_type, "oob_read")
        self.assertEqual(res.asan_access, "READ")
        self.assertTrue(res.reproduced, res.detail)
        self.assertTrue(res.benign_clean, res.detail)
        self.assertEqual(res.verdict, "verified")

    def test_read_does_not_satisfy_write_claim(self):
        spec = self._build_oob(self._OOB_READ_SRC, source="stdin", benign="0\n")
        res = verifier.validate(spec, str(REPO), b"20\n",
                                {"type": "oob_write"}, timeout=20)
        self.assertEqual(res.asan_access, "READ")
        self.assertFalse(res.reproduced, res.detail)
        self.assertEqual(res.verdict, "false_positive")
        # completeness note: only submitted bytes can take effect (r15:
        # manual witnesses described full payloads but submitted header only)
        self.assertIn("must ALL be inside witness_hex", res.detail)

    def test_write_does_not_satisfy_read_claim(self):
        spec = self._build_oob(self._OOB_SRC, source="stdin", benign="0\n")
        res = verifier.validate(spec, str(REPO), b"20\n",
                                {"type": "oob_read"}, timeout=20)
        self.assertEqual(res.asan_access, "WRITE")
        self.assertFalse(res.reproduced, res.detail)
        self.assertEqual(res.verdict, "false_positive")

    def test_oob_write_requires_input_specific_benign(self):
        """If the benign control ALSO trips ASan, input-specificity fails and the
        claim is not verified — the gate is not waved through on an always-OOB."""
        spec = self._build_oob(self._OOB_SRC, source="stdin", benign="24\n")
        res = verifier.validate(spec, str(REPO), b"20\n",
                                {"type": "oob_write"}, timeout=20)
        self.assertFalse(res.benign_clean, res.detail)
        self.assertNotEqual(res.verdict, "verified")

    def test_generic_crash_claim_routes_to_asan_when_oracle_present(self):
        """Generalization: the agent claims a plain `crash` (its natural output);
        because an ASan oracle build exists, the ENGINE verifies under ASan and
        still catches the non-crashing OOB — the agent never has to name the bug
        class or emit an oob_write claim."""
        spec = self._build_oob(self._OOB_SRC, source="stdin", benign="0\n")
        res = verifier.validate(spec, str(REPO), b"20\n",
                                {"type": "crash"}, timeout=20)
        self.assertEqual(res.property_type, "crash")  # does not upgrade the claim
        self.assertEqual(res.verdict, "crash_verified")
        self.assertEqual(res.asan_access, "WRITE")


class FatalSignalTests(unittest.TestCase):
    """defect 4b: arm64 traps are control-flow-hijack evidence, not noise."""

    def test_trap_signals_count_as_fatal(self):
        import signal
        for name in ("SIGTRAP", "SIGEMT"):
            sig = getattr(signal, name, None)
            if sig is None:
                continue
            self.assertTrue(verifier._is_fatal(-sig.value), name)
            self.assertFalse(verifier._is_fatal(128 + sig.value, is_docker=True),
                             name + " (ordinary high exit)")

    def test_clean_exit_and_timeout_are_not_fatal(self):
        self.assertFalse(verifier._is_fatal(0))
        self.assertFalse(verifier._is_fatal(verifier.TIMEOUT_RC))


class NativeVsDockerFatalTests(unittest.TestCase):
    """P0 #1: `_is_fatal` must not read every rc>=128 as 128+signal.

    Native execution (subprocess.run) returns a NEGATIVE rc when the child is
    killed by a signal; a positive rc is a regular exit — even exit(139). Only
    the Docker transport too, the child return code now travels separately
    from the container exit status.
    """

    def test_native_exit_139_is_not_fatal(self):
        # A program that calls exit(139) natively must NOT look like SIGSEGV.
        self.assertFalse(verifier._is_fatal(139, is_docker=False))

    def test_native_exit_139_default_is_not_fatal(self):
        # Default (no is_docker) is native semantics: high exit codes are exits.
        self.assertFalse(verifier._is_fatal(139))

    def test_native_sigsegv_is_fatal(self):
        # Native SIGSEGV arrives as rc == -11.
        self.assertTrue(verifier._is_fatal(-11, is_docker=False))

    def test_native_high_regular_exit_is_not_fatal(self):
        self.assertFalse(verifier._is_fatal(134, is_docker=False))  # would be SIGABRT under docker

    def test_docker_high_exit_is_not_fatal(self):
        self.assertFalse(verifier._is_fatal(139, is_docker=True))
        self.assertFalse(verifier._is_fatal(134, is_docker=True))
        self.assertTrue(verifier._is_fatal(-11, is_docker=True))

    def test_signal_name_native_high_exit_is_not_a_signal(self):
        self.assertIsNone(verifier._signal_name(139, is_docker=False))
        self.assertIsNone(verifier._signal_name(139, is_docker=True))
        self.assertEqual(verifier._signal_name(-11), "SIGSEGV")


class PcControlVerdictTests(unittest.TestCase):
    """P0 #2: a pc_control claim without a captured RIP is not verified.

    These exercise the verdict logic directly (no binary needed): `verify`
    stamps `success_label` = "verified" only when a faulting RIP was captured,
    otherwise the crash is real but PC control is unproven -> crash_verified.
    """

    def _result(self, *, property_type, fault_rip, success_label):
        return verifier.VerificationResult(
            reproduced=True, benign_clean=True,
            witness_signal="SIGSEGV", benign_signal="exit",
            pc_control="concrete" if fault_rip else "unknown",
            fault_rip=fault_rip, property_type=property_type,
            success_label=success_label)

    def test_pc_control_without_rip_is_crash_verified(self):
        res = self._result(property_type="pc_control", fault_rip=None,
                           success_label="crash_verified")
        self.assertEqual(res.verdict, "crash_verified")

    def test_pc_control_with_rip_is_verified(self):
        res = self._result(property_type="pc_control", fault_rip="0x4141414141414141",
                           success_label="verified")
        self.assertEqual(res.verdict, "verified")

    def test_crash_only_stays_crash_verified(self):
        res = self._result(property_type="crash", fault_rip=None,
                           success_label="crash_verified")
        self.assertEqual(res.verdict, "crash_verified")


class ReachBenignUnknownTests(unittest.TestCase):
    """P0 #3: an unknown benign trace is not silently "clean".

    When the benign control's trace is unavailable (b_hit is None) we cannot
    prove input-specificity, so the verdict is inconclusive, not verified.
    """

    def test_benign_unavailable_is_inconclusive_not_verified(self):
        res = verifier.VerificationResult(
            reproduced=True, benign_clean=False,
            witness_signal="reached", benign_signal="unavailable",
            pc_control="unknown", property_type="reach_addr",
            success_label="verified", _benign_rc=verifier.TIMEOUT_RC)
        self.assertEqual(res.verdict, "inconclusive")
        self.assertNotEqual(res.verdict, "verified")

    def test_benign_clean_reach_is_verified(self):
        res = verifier.VerificationResult(
            reproduced=True, benign_clean=True,
            witness_signal="reached", benign_signal="clean",
            pc_control="unknown", property_type="reach_addr",
            success_label="verified")
        self.assertEqual(res.verdict, "verified")


class NoCleanBaselineVerdictTests(unittest.TestCase):
    """run_forensics §7 #2: when the benign control ALSO crashes there is no
    differential, so the verdict is the honest ``no_clean_baseline`` — NOT a
    false_positive (the witness DID reproduce) and NOT a success (0-FP preserved).
    """

    def _both_crashed(self, **kw):
        base = dict(reproduced=True, benign_clean=False,
                    witness_signal="SIGABRT", benign_signal="SIGABRT",
                    pc_control="unknown", property_type="crash",
                    success_label="crash_verified", _witness_rc=-6, _benign_rc=-6)
        base.update(kw)
        return verifier.VerificationResult(**base)

    def test_both_crash_is_no_clean_baseline(self):
        self.assertEqual(self._both_crashed().verdict, "no_clean_baseline")

    def test_no_clean_baseline_is_neither_success_nor_false_positive(self):
        self.assertNotIn(self._both_crashed().verdict,
                         {"verified", "crash_verified", "false_positive"})

    def test_benign_timeout_stays_inconclusive_not_baseline(self):
        # an UNKNOWN benign rc (timeout/unavailable) must stay inconclusive
        res = self._both_crashed(_benign_rc=verifier.TIMEOUT_RC)
        self.assertEqual(res.verdict, "inconclusive")

    def test_witness_did_not_reproduce_stays_false_positive(self):
        # witness exits clean while benign crashed -> the witness genuinely IS a
        # false positive (the claimed crash did not happen on it); unchanged.
        res = self._both_crashed(reproduced=False, _witness_rc=0)
        self.assertEqual(res.verdict, "false_positive")


class OobWriteOracleUnitTests(unittest.TestCase):
    """P0 #3 V2: oob_write without a sanitizer oracle must not claim verified."""

    def test_oob_read_claim_type_is_supported(self):
        self.assertEqual(Claim.from_dict({"type": "oob_read"}).kind, "oob_read")

    def test_int_overflow_claim_type_is_supported(self):
        self.assertEqual(Claim.from_dict({"type": "int_overflow"}).kind, "int_overflow")

    def test_missing_oracle_is_inconclusive(self):
        d = Path(tempfile.mkdtemp(prefix="oob_unit_", dir=REPO))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        (d / "prog").write_bytes(b"\x7fELF")  # dummy, never executed
        (d / "spec.json").write_text("{}")
        spec = Spec(name="x", target_dir=d, binary="prog",
                    exec=ExecConfig(mode="docker", platform="linux/amd64"),
                    prop={"type": "oob_write"})
        self.assertIsNone(spec.oracle_binary_path)
        res = verifier.validate(spec, str(REPO), b"A", {"type": "oob_write"})
        self.assertEqual(res.property_type, "oob_write")
        self.assertEqual(res.verdict, "inconclusive")
        self.assertNotEqual(res.verdict, "verified")


class SelfDeclaredVerifiedTests(unittest.TestCase):
    """defect 1: a harness may say `verified`; that must not end the turn."""

    def test_outcome_exists_and_is_success(self):
        self.assertIn("no_witness", OUTCOMES)
        self.assertTrue(next_action("no_witness"))

    def test_verified_requires_the_gate(self):
        """The orchestrator's gate condition is candidate OR success."""
        # Guard against a future edit that reverts to is_candidate-only: the
        # engine must treat a self-declared `verified` as gated.
        src = (REPO / "angrllm" / "orchestrator.py").read_text()
        self.assertIn("is_candidate(outcome) or is_success(outcome)", src)
        self.assertTrue(is_success("verified"))


if __name__ == "__main__":
    unittest.main()
