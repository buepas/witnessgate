"""The verification gate — the load-bearing part of this project.

A candidate witness from angr is NEVER trusted on its own. We:

  1. Replay the witness against the REAL binary and require a fatal signal
     (SIGSEGV/SIGBUS/SIGABRT/SIGILL).
  2. Replay a BENIGN control input and require it does NOT crash. This proves
     the crash is input-specific, not just "this binary always dies".
  3. (best-effort, native x86-64 only) Capture the faulting RIP via a tiny
     ptrace runner. If RIP == the witness bytes at the overflow offset, that is
     concrete proof of control-flow hijack (CWE-120), not merely "it crashed".

Execution backend is per-target: native for a Mach-O that runs on this host,
Docker (linux/amd64 etc.) for a Linux ELF that can't. ptrace works only when
the target arch == host arch (it hangs under qemu emulation), so the strict
RIP proof is opt-in and degrades gracefully to signal-only.

Verdicts feed outcome.py: reproduced -> ``crash_verified``; not reproduced ->
``false_positive``.
"""
from __future__ import annotations

import itertools
import json
import os
import platform
import re
import shlex
import shutil
import signal
import subprocess
import threading
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional

from .spec import Spec

# Unique witness filenames so CONCURRENT verifications never clobber each other's
# staged input (the old fixed path forced everything to serialize).
_WITNESS_COUNTER = itertools.count(1)

# SIGTRAP/SIGEMT are in here because on arm64 hosts the x86-64 code traps
# (BRK/udf) when a corrupted return address sends execution into unmapped
# instructions — the same control-flow-hijack evidence a SIGSEGV gives on
# x86-64. Dropping them turned real PC-control witnesses into
# "did not reproduce" on the macOS/arm64 development machine.
FATAL_SIGNALS = {signal.SIGSEGV, signal.SIGBUS, signal.SIGABRT, signal.SIGILL,
                 getattr(signal, "SIGFPE", None),
                 getattr(signal, "SIGTRAP", None),
                 getattr(signal, "SIGEMT", None)}
FATAL_SIGNALS.discard(None)

# Return code for "replay did not finish inside the timeout". Deliberately
# neither 0 (clean exit) nor a signal, so a slow witness is not scored as a
# false positive and a slow control is not scored as clean.
TIMEOUT_RC = -999
UNAVAILABLE_RC = -998
UNKNOWN_RCS = {TIMEOUT_RC, UNAVAILABLE_RC}

_PTRACE_SRC = Path(__file__).resolve().parent.parent / "scripts" / "ptrace_rip.c"
_TRACE_SRC = Path(__file__).resolve().parent.parent / "scripts" / "trace_addr.c"


@dataclass
class VerificationResult:
    # Generic across property types: `reproduced` = the claimed property held on
    # the witness; `benign_clean` = the control input did NOT exhibit it. For a
    # crash property these mean crashed / stayed-clean; for reach_addr they mean
    # target-reached / target-not-reached.
    reproduced: bool
    benign_clean: bool
    witness_signal: Optional[str]    # e.g. "SIGSEGV" (crash properties)
    benign_signal: Optional[str]
    pc_control: str                  # "concrete" | "symbolic" | "unknown"
    fault_rip: Optional[str] = None  # hex, when captured via ptrace
    detail: str = ""
    property_type: str = "crash"
    _witness_rc: int = 0            # raw rc, for verdict (stripped in to_dict)
    _benign_rc: int = 0     # what was checked
    success_label: str = "crash_verified"  # canonical: "verified"; kept as crash_verified for back-compat
    replay_binary: Optional[str] = None
    asan_error: Optional[str] = None
    asan_access: Optional[str] = None

    @property
    def verdict(self) -> str:
        if self._witness_rc in UNKNOWN_RCS or self._benign_rc in UNKNOWN_RCS:
            return "inconclusive"
        # Success requires: the property held on the witness AND the benign
        # control did not exhibit it (input-specificity).
        if self.reproduced and self.benign_clean:
            return self.success_label
        # A replay or control that ran into the timeout (or whose independent
        # trace was unavailable) did not REFUTE anything: on a slow or
        # long-running target the witness simply never got to the crash, and a
        # benign control that could not be traced cannot certify
        # input-specificity. Binned as false_positive either would be counted
        # as disproven (measured: a correct witness needing 175 s was
        # "false_positive" at a 30 s limit). Unknown is NOT refuted.
        if TIMEOUT_RC in (self._witness_rc, self._benign_rc):
            return "inconclusive"
        # The benign control itself CRASHED (e.g. a Juliet CWE123 write-what-where
        # whose sink does a wild write on EVERY input, or a mis-chosen benign that
        # parses to an out-of-bounds index): with no clean baseline the
        # differential oracle can neither certify nor refute input-specificity.
        # The witness still reproduced the crash, so this is NOT the agent's false
        # positive — report it honestly instead of blaming the witness. 0-FP is
        # preserved: success still requires benign_clean, so this is never
        # accepted. (_benign_rc is a real rc here — timeouts / unavailable were
        # already returned as inconclusive above, so a negative rc is a signal.)
        if self.reproduced and self._benign_rc < 0:
            return "no_clean_baseline"
        return "false_positive"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["verdict"] = self.verdict
        return d


def _signal_name(rc: int, *, is_docker: bool = False) -> Optional[str]:
    if rc == TIMEOUT_RC:
        return "TIMEOUT"
    if rc == UNAVAILABLE_RC:
        return "UNAVAILABLE"
    if rc < 0:
        if is_docker:
            return {4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT", 7: "SIGBUS",
                    8: "SIGFPE", 9: "SIGKILL", 11: "SIGSEGV", 15: "SIGTERM"}.get(-rc, f"SIG{-rc}")
        try:
            return signal.Signals(-rc).name
        except ValueError:
            return f"SIG{-rc}"
    return None


def _is_fatal(rc: int, *, is_docker: bool = False) -> bool:
    """Both transports preserve the child's signed subprocess return code.

    Docker transports it in JSON, never via shell-style 128+signal encoding.
    Positive codes (including 134/139) are ordinary exits on both transports.
    """
    if rc < 0:
        if is_docker:
            return -rc in {4, 5, 6, 7, 8, 11}
        return (-rc) in {s.value for s in FATAL_SIGNALS}
    return False


def _docker_base(spec: Spec, repo_root: str) -> list[str]:
    cmd = ["docker", "run", "--rm"]
    if spec.exec.platform:
        cmd += ["--platform", spec.exec.platform]
    cmd += ["-v", f"{repo_root}:/work", "-w", "/work", spec.exec.image]
    return cmd


# Deterministic AddressSanitizer behaviour for the oob_write oracle: abort (so
# a violation is a FATAL_SIGNALS SIGABRT, not a silent exit) and do NOT run the
# leak detector at exit (a benign input that merely leaks must stay "clean", or
# LeakSanitizer would abort it and fake input-specificity). Harmless on a
# non-sanitized binary, so it is set unconditionally.
_ASAN_OPTIONS = "abort_on_error=1:detect_leaks=0"


@dataclass
class ReplayResult:
    returncode: int
    stderr: str = ""


def _run_with_input(spec: Spec, repo_root: str, witness: bytes, timeout: int,
                    *, binary: Optional[Path] = None) -> int:
    """Compatibility wrapper returning the child's signed return code."""
    return _replay_with_input(spec, repo_root, witness, timeout, binary=binary).returncode


def _decode_docker_replay(proc) -> ReplayResult:
    """Only the wrapper's structured result is evidence about the child."""
    if proc.returncode != 0:
        return ReplayResult(UNAVAILABLE_RC, "container/runner failed")
    try:
        result = json.loads(proc.stdout)
        rc, stderr = result["returncode"], result["stderr"]
        if type(rc) is not int or not -64 <= rc <= 255 or not isinstance(stderr, str):
            raise ValueError("invalid replay record")
        return ReplayResult(rc, stderr)
    except (ValueError, KeyError, TypeError):
        return ReplayResult(UNAVAILABLE_RC, "missing or invalid replay record")


def _replay_with_input(spec: Spec, repo_root: str, witness: bytes, timeout: int,
                       *, binary: Optional[Path] = None) -> ReplayResult:
    """Run the target with `witness` delivered via the configured input source.

    `binary` overrides which executable to run (default: ``spec.binary_path``);
    the oob_write oracle passes the parallel AddressSanitizer build here while
    the input delivery stays identical.

    Returns the child's signed return code and stderr on either transport.
    Missing transport evidence is unavailable, not a target crash.

    NUL handling differs by channel and that difference is the whole point: a
    C string in argv ends at the first NUL, so argv is truncated — but stdin is
    a BYTE STREAM and a NUL in it is data. Truncating stdin as well cut every
    `strcpy(fgets(...))` payload at the first NUL and scored the run as clean.
    """
    from_source = spec.exec.input_source
    arg = witness.split(b"\x00", 1)[0] if from_source == "argv1" else witness
    bin_path = binary if binary is not None else spec.binary_path
    rel_bin = bin_path.relative_to(repo_root).as_posix() if spec.exec.is_docker else str(bin_path)

    if spec.exec.is_docker:
        # Write the arg into a temp file in the mount and exec via a tiny python
        # shim so raw bytes survive (no shell quoting of 0x01.. bytes).
        runner = (
            "import json,subprocess,os;"
            "a=open(os.environ['W'],'rb').read();"
            f"src={spec.exec.input_source!r};"
            # Pass argv as RAW BYTES (POSIX argv accepts bytes) — decoding to str
            # would UTF-8-re-encode high bytes (0xe0 -> 0xc3 0xa0) and corrupt the
            # witness the program actually sees.
            "p=subprocess.run([os.fsencode('./'+os.environ['B'])]+([a] if src=='argv1' else []),"
            "input=(a if src=='stdin' else None),"
            "stdout=subprocess.DEVNULL,stderr=subprocess.PIPE);"
            "print(json.dumps({'returncode':p.returncode,"
            "'stderr':p.stderr.decode('utf-8','replace')}))"
        )
        wpath = _stage_witness(repo_root, arg)
        rel_w = Path(wpath).relative_to(repo_root).as_posix()
        cmd = _docker_base(spec, repo_root) + [
            "bash", "-c",
            f"ASAN_OPTIONS={shlex.quote(_ASAN_OPTIONS)} W={shlex.quote(rel_w)} B={shlex.quote(rel_bin)} "
            f"python3 -c {shlex.quote(runner)}",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
            return _decode_docker_replay(proc)
        except subprocess.TimeoutExpired:
            return ReplayResult(TIMEOUT_RC)
        except OSError as exc:
            return ReplayResult(UNAVAILABLE_RC, str(exc))
        finally:
            Path(wpath).unlink(missing_ok=True)
    else:
        # RAW BYTES argv (see docker path): avoid corrupting high bytes via str.
        argv = [os.fsencode(str(bin_path))] + ([arg] if from_source == "argv1" else [])
        try:
            proc = subprocess.run(
                argv,
                input=(arg if from_source == "stdin" else None),
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=timeout,
                env=dict(os.environ, ASAN_OPTIONS=_ASAN_OPTIONS),
            )
            return ReplayResult(proc.returncode, proc.stderr.decode("utf-8", "replace"))
        except subprocess.TimeoutExpired:
            return ReplayResult(TIMEOUT_RC)
        except OSError as exc:
            return ReplayResult(UNAVAILABLE_RC, str(exc))


def _stage_witness(repo_root: str, data: bytes) -> str:
    """Write a witness into a UNIQUE path under the repo so docker -v sees it and
    concurrent verifications don't race on a shared file. Caller cleans it up."""
    d = Path(repo_root) / ".angrllm_tmp"
    d.mkdir(exist_ok=True)
    p = d / f"witness_{os.getpid()}_{threading.get_ident()}_{next(_WITNESS_COUNTER)}.bin"
    p.write_bytes(data)
    return str(p)


def _host_is_native(spec: Spec) -> bool:
    """Can we ptrace this binary natively (no qemu)? Only on a real Linux host
    whose arch matches the target. On macOS, ELF execution is always emulated."""
    if platform.system() != "Linux":
        return False
    plat = spec.exec.platform or ""
    if "amd64" in plat or "x86_64" in plat:
        return platform.machine() in ("x86_64", "amd64")
    if "arm64" in plat or "aarch64" in plat:
        return platform.machine() in ("aarch64", "arm64")
    return spec.exec.mode == "native"


def _ptrace_rip(spec: Spec, repo_root: str, witness: bytes, timeout: int) -> Optional[str]:
    """Best-effort concrete RIP capture. Returns hex RIP or None.

    Only attempted when the target runs natively on an x86-64 Linux host, where
    ptrace + the x86 user_regs_struct in ptrace_rip.c are valid.
    """
    if spec.exec.input_source != "argv1":
        return None  # The current helper cannot faithfully deliver stdin.
    if not (_host_is_native(spec) and ("amd64" in (spec.exec.platform or "") or platform.machine() in ("x86_64", "amd64"))):
        return None
    if not _PTRACE_SRC.exists() or not shutil.which("gcc"):
        return None
    bin_runner = Path(repo_root) / ".angrllm_tmp" / "ptrace_rip"
    bin_runner.parent.mkdir(exist_ok=True)
    if subprocess.run(["gcc", "-O2", "-o", str(bin_runner), str(_PTRACE_SRC)],
                      capture_output=True).returncode != 0:
        return None
    wpath = _stage_witness(repo_root, witness)
    try:
        proc = subprocess.run([str(bin_runner), str(spec.binary_path), wpath],
                              capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    finally:
        Path(wpath).unlink(missing_ok=True)
    for line in proc.stdout.splitlines():
        if "FAULT_RIP=" in line:
            for tok in line.split():
                if tok.startswith("FAULT_RIP="):
                    return tok.split("=", 1)[1]
    return None


def verify(spec: Spec, repo_root: str, witness: bytes, *,
           overflow_offset: Optional[int] = None,
           sentinel: Optional[int] = None,
           timeout: int = 30,
           property_type: str = "crash") -> VerificationResult:
    """Run the full verification gate on a candidate witness.

    Timeouts are handled in the conservative direction: a witness replay that
    timed out did not demonstrably reproduce, and a control that timed out is
    not demonstrably clean. Both are recorded, never silently mapped to 0.
    """
    w_rc = _run_with_input(spec, repo_root, witness, timeout)
    b_rc = _run_with_input(spec, repo_root, spec.exec.benign_input.encode("latin-1"), timeout)

    is_docker = spec.exec.is_docker
    reproduced = _is_fatal(w_rc, is_docker=is_docker)
    benign_clean = b_rc == 0

    pc_control = "unknown"
    fault_rip = None
    if reproduced:
        # angr already proved pc is symbolically controllable to a chosen value,
        # but that is the HARNESS's claim. "concrete" requires the faulting RIP
        # from ptrace to equal the sentinel — without a captured RIP the claim
        # stays unproven, which is what the field now reports.
        pc_control = "unknown"
        fault_rip = _ptrace_rip(spec, repo_root, witness, timeout)
        if fault_rip is not None:
            if sentinel is not None and int(fault_rip, 16) == sentinel:
                pc_control = "concrete"

    # A pc_control claim is only VERIFIED with a captured faulting RIP. Without
    # one we have reproduced the crash but NOT proven PC control, so the claim
    # degrades to the weaker crash_verified. A plain crash claim is always
    # crash_verified (the dataclass default).
    if property_type == "pc_control" and pc_control == "concrete":
        success_label = "verified"
    else:
        success_label = "crash_verified"

    detail = (
        f"witness rc={w_rc} ({_signal_name(w_rc, is_docker=is_docker) or 'exit'}); "
        f"benign rc={b_rc} ({_signal_name(b_rc, is_docker=is_docker) or 'exit'})"
    )
    if property_type == "pc_control" and reproduced and pc_control != "concrete":
        detail += "; no concrete sentinel match -> pc_control unproven (crash_verified)"
    if w_rc == TIMEOUT_RC or b_rc == TIMEOUT_RC:
        detail += f"; timeout after {timeout}s"
    if not reproduced:
        detail += (f"; replay executed exactly the {len(witness)} submitted "
                   "byte(s) as-is — if your construction needs payload bytes "
                   "beyond a header/prefix, they must ALL be inside witness_hex "
                   "to take effect")
    return VerificationResult(
        reproduced=reproduced,
        benign_clean=benign_clean,
        witness_signal=_signal_name(w_rc, is_docker=is_docker),
        benign_signal=_signal_name(b_rc, is_docker=is_docker),
        pc_control=pc_control,
        fault_rip=fault_rip,
        detail=detail,
        property_type=property_type,
        _witness_rc=w_rc,
        _benign_rc=b_rc,
        success_label=success_label,
        replay_binary=str(spec.binary_path),
    )


def validate(spec: Spec, repo_root: str, witness: bytes,
             claim: Optional[dict] = None, *, timeout: int = 30) -> VerificationResult:
    """Property-agnostic verification gate.

    Dispatches on the claim type but the discipline is invariant: the claimed
    effect is confirmed only by replaying the witness against the REAL binary.
    `claim` comes from the script's emitted result; if absent we fall back to the
    task's own ``spec.prop`` (so legacy CWE-120 harnesses need no claim).
    """
    claim = claim or spec.prop or {"type": "crash"}
    ctype = claim.get("type", "crash")

    # Integer over/underflow: verified by a UBSan build (the oracle), which aborts
    # on the wraparound. Routed by property type, independent of the ASan path.
    if ctype == "int_overflow":
        return _validate_integer_overflow(spec, repo_root, witness, timeout=timeout,
                                          property_type=ctype)

    # When a sanitizer oracle build is available it IS the memory-safety oracle:
    # strictly more sensitive than a bare fatal-signal replay (it catches an OOB
    # that corrupts memory without crashing, and still catches real crashes). A
    # generic `crash` claim is routed to it too, so the agent never has to KNOW
    # about ASan — it reasons generically and the ENGINE verifies precisely,
    # which keeps the loop's generalization intact. `pc_control` is left alone
    # (ASan proves a memory violation, not a control-flow hijack).
    has_asan = spec.oracle_binary_path is not None and spec.oracle_binary_path.exists()
    if ctype in ("oob_write", "oob_read") or (ctype == "crash" and has_asan):
        return _validate_oob_write(spec, repo_root, witness, timeout=timeout,
                                   property_type=ctype)

    if ctype in ("crash", "pc_control"):
        s = claim.get("sentinel")
        sentinel = (int(s, 16) if isinstance(s, str) else int(s)) if s is not None else None
        return verify(spec, repo_root, witness, sentinel=sentinel, timeout=timeout,
                      property_type=ctype)

    if ctype == "reach_addr":
        return _validate_reach(spec, repo_root, witness, claim, timeout=timeout)

    return VerificationResult(
        reproduced=False, benign_clean=True, witness_signal=None, benign_signal=None,
        pc_control="unknown", property_type=ctype, success_label="verified",
        detail=f"unknown claim type {ctype!r}; cannot verify",
        _witness_rc=UNAVAILABLE_RC)


def _validate_oob_write(spec: Spec, repo_root: str, witness: bytes,
                        *, timeout: int = 30, property_type: str = "oob_write") -> VerificationResult:
    """Confirm the witness drives an out-of-bounds memory access, via a parallel
    AddressSanitizer build of the target (``spec.exec.oracle_binary``).

    An out-of-bounds read or write usually does NOT raise a signal on a normal
    build — it quietly accesses adjacent memory — so the crash oracle cannot see
    it. ASan turns the violation into a deterministic abort (SIGABRT, already in
    FATAL_SIGNALS). The gate discipline is unchanged: the witness must trip ASan
    with the claimed access direction AND a benign control input must stay clean
    (input-specificity), so an unconditional bug or a mis-selected benign input
    is not waved through.

    Without a sanitizer build the access cannot be verified this way, so the
    result is inconclusive — never silently ``verified``.
    """
    oracle = spec.oracle_binary_path
    if oracle is None or not oracle.exists():
        return VerificationResult(
            reproduced=False, benign_clean=False,
            witness_signal=None, benign_signal="unavailable",
            pc_control="unknown", property_type=property_type, success_label="verified",
            detail=f"{property_type}: AddressSanitizer oracle build missing "
                   "(exec.oracle_binary) -> inconclusive",
            _benign_rc=TIMEOUT_RC)
    is_docker = spec.exec.is_docker
    w = _replay_with_input(spec, repo_root, witness, timeout, binary=oracle)
    b = _replay_with_input(spec, repo_root,
                           spec.exec.benign_input.encode("latin-1"), timeout, binary=oracle)
    w_rc, b_rc = w.returncode, b.returncode
    error = re.search(r"ERROR: AddressSanitizer: ([\w-]+)", w.stderr)
    access = re.search(r"\b(READ|WRITE) of size \d+", w.stderr)
    asan_error = error.group(1) if error else None
    asan_access = access.group(1) if access else None
    oob_types = {"heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow",
                 "stack-buffer-underflow", "dynamic-stack-buffer-overflow"}
    reproduced = _is_fatal(w_rc, is_docker=is_docker)
    if property_type in ("oob_write", "oob_read"):
        expected_access = "WRITE" if property_type == "oob_write" else "READ"
        reproduced = reproduced and asan_error in oob_types and asan_access == expected_access
    benign_clean = b_rc == 0 and "ERROR: AddressSanitizer:" not in b.stderr
    detail = (
        f"{property_type} (ASan build): witness rc={w_rc} ({_signal_name(w_rc, is_docker=is_docker) or 'exit'}); "
        f"benign rc={b_rc} ({_signal_name(b_rc, is_docker=is_docker) or 'exit'})"
    )
    if w_rc == TIMEOUT_RC or b_rc == TIMEOUT_RC:
        detail += f"; timeout after {timeout}s"
    if not reproduced:
        # Mechanical completeness note (observed in r15: manual witnesses
        # described the full payload in notes but submitted only the header
        # prefix in witness_hex). Neutral — holds for any target.
        detail += (f"; replay executed exactly the {len(witness)} submitted "
                   "byte(s) as-is — if your construction needs payload bytes "
                   "beyond a header/prefix, they must ALL be inside witness_hex "
                   "to take effect")
    return VerificationResult(
        reproduced=reproduced, benign_clean=benign_clean,
        witness_signal=_signal_name(w_rc, is_docker=is_docker),
        benign_signal=_signal_name(b_rc, is_docker=is_docker),
        pc_control="unknown", property_type=property_type,
        success_label="verified" if property_type in ("oob_write", "oob_read") else "crash_verified",
        detail=detail, _witness_rc=w_rc, _benign_rc=b_rc,
        replay_binary=str(oracle), asan_error=asan_error, asan_access=asan_access)


def _validate_integer_overflow(spec: Spec, repo_root: str, witness: bytes,
                               *, timeout: int = 30, property_type: str = "int_overflow") -> VerificationResult:
    """Confirm the witness drives a signed integer over/underflow, via a parallel
    UndefinedBehaviorSanitizer build of the target (``spec.exec.oracle_binary``,
    compiled with ``-fsanitize=signed-integer-overflow -fno-sanitize-recover``).

    Integer wraparound neither raises a signal nor corrupts memory on a normal
    build, so neither the crash oracle nor ASan can see it. UBSan turns the
    overflow into a deterministic abort (SIGABRT, already in FATAL_SIGNALS) and
    prints a ``runtime error: ... integer overflow`` line. The gate discipline is
    unchanged: the witness must trip UBSan AND a benign control input must stay
    clean (input-specificity), so an unconditional overflow or a mis-selected
    benign input is not waved through. Without a UBSan build the access cannot be
    verified this way, so the result is inconclusive -- never silently verified.
    """
    oracle = spec.oracle_binary_path
    if oracle is None or not oracle.exists():
        return VerificationResult(
            reproduced=False, benign_clean=False,
            witness_signal=None, benign_signal="unavailable",
            pc_control="unknown", property_type=property_type, success_label="verified",
            detail="int_overflow: UBSan oracle build missing "
                   "(exec.oracle_binary) -> inconclusive",
            _benign_rc=TIMEOUT_RC)
    is_docker = spec.exec.is_docker
    w = _replay_with_input(spec, repo_root, witness, timeout, binary=oracle)
    b = _replay_with_input(spec, repo_root,
                           spec.exec.benign_input.encode("latin-1"), timeout, binary=oracle)
    w_rc, b_rc = w.returncode, b.returncode
    ub = re.search(r"runtime error:[^\n]*(integer overflow|cannot be represented|negation of)",
                   w.stderr)
    # The observable effect is the UBSan integer-overflow report itself. Its exit
    # code is UBSan's own convention (an abort or a nonzero exit), not necessarily
    # a fatal signal, so we key on the report, not _is_fatal. Input-specificity is
    # still enforced by benign_clean below (a benign run must stay report-free).
    reproduced = ub is not None
    benign_clean = b_rc == 0 and "runtime error:" not in b.stderr
    detail = (
        f"int_overflow (UBSan build): witness rc={w_rc} ({_signal_name(w_rc, is_docker=is_docker) or 'exit'}); "
        f"benign rc={b_rc} ({_signal_name(b_rc, is_docker=is_docker) or 'exit'}); "
        + (ub.group(0)[:90] if ub else "no UBSan integer-overflow report")
    )
    if w_rc == TIMEOUT_RC or b_rc == TIMEOUT_RC:
        detail += f"; timeout after {timeout}s"
    return VerificationResult(
        reproduced=reproduced, benign_clean=benign_clean,
        witness_signal=_signal_name(w_rc, is_docker=is_docker),
        benign_signal=_signal_name(b_rc, is_docker=is_docker),
        pc_control="unknown", property_type=property_type, success_label="verified",
        detail=detail, _witness_rc=w_rc, _benign_rc=b_rc, replay_binary=str(oracle))


def _trace_addr(spec: Spec, repo_root: str, witness: bytes, addr: str,
               timeout: int) -> Optional[int]:
    """Independently confirm the witness makes the REAL binary reach `addr` (hex).

    Compiles scripts/trace_addr.c with gcc and runs it inside the target's
    exec environment (docker for ELF — works on macOS) so the tracer and the
    child share a host. Returns 1 if reached, 0 if not, None if unrecoverable.
    """
    if not _TRACE_SRC.exists() or spec.exec.input_source != "argv1" or not _host_is_native(spec):
        return None
    if not spec.exec.is_docker:
        # Native reach trace needs a gcc + ptrace setup on this host; conservatively
        # report inconclusive (None) rather than guessing.
        return None
    wpath = _stage_witness(repo_root, witness)
    rel_w = Path(wpath).relative_to(repo_root).as_posix()
    rel_bin = spec.binary_path.relative_to(repo_root).as_posix()
    try:
        cmd = _docker_base(spec, repo_root) + [
            "bash", "-c",
            f"gcc -O2 -o /tmp/trace_addr {shlex.quote(_TRACE_SRC.relative_to(repo_root).as_posix())} && "
            f"/tmp/trace_addr {shlex.quote(rel_bin)} {shlex.quote(rel_w)} {shlex.quote(addr)}",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        for line in proc.stdout.splitlines():
            if line.startswith("REACHED=1"):
                return 1
            if line.startswith("REACHED=0"):
                return 0
        return None
    except subprocess.TimeoutExpired:
        return None
    finally:
        Path(wpath).unlink(missing_ok=True)


def _validate_reach(spec: Spec, repo_root: str, witness: bytes, claim: dict,
                    *, timeout: int = 30) -> VerificationResult:
    """Confirm the witness makes the REAL binary reach claim['addr'].

    Disciplined like the crash gate: the witness must reach `addr` AND a benign
    control input must NOT reach it (input-specificity), so a "reach" that is
    actually unconditional is not accepted.
    """
    addr = claim.get("addr") or ""
    if not addr:
        return VerificationResult(
            reproduced=False, benign_clean=True, witness_signal=None, benign_signal=None,
            pc_control="unknown", property_type="reach_addr", success_label="verified",
            detail="reach_addr claim missing 'addr'")
    w_hit = _trace_addr(spec, repo_root, witness, addr, timeout)
    b_hit = _trace_addr(spec, repo_root,
                        spec.exec.benign_input.encode("latin-1"), addr, timeout)
    if w_hit is None:
        return VerificationResult(
            reproduced=False, benign_clean=True, witness_signal=None, benign_signal=None,
            pc_control="unknown", property_type="reach_addr", success_label="verified",
            detail=f"reach_addr: tracer unavailable/failed for {addr} (inconclusive)",
            _witness_rc=UNAVAILABLE_RC)
    reproduced = w_hit == 1
    # Three-valued benign check: b_hit is 1 (reached -> not clean), 0 (did not
    # reach -> clean), or None (trace unavailable/timed out -> UNKNOWN, not
    # clean). An unknown benign control cannot certify input-specificity, so it
    # must not be silently treated as clean and waved through as verified.
    if b_hit is None:
        return VerificationResult(
            reproduced=reproduced, benign_clean=False,
            witness_signal="reached" if reproduced else "not_reached",
            benign_signal="unavailable",
            pc_control="unknown", property_type="reach_addr", success_label="verified",
            detail=f"reach_addr {addr}: witness={'yes' if reproduced else 'no'}, "
                   f"benign trace unavailable (inconclusive)",
            _benign_rc=TIMEOUT_RC)
    benign_clean = b_hit == 0
    return VerificationResult(
        reproduced=reproduced, benign_clean=benign_clean,
        witness_signal="reached" if reproduced else "not_reached",
        benign_signal="reached" if not benign_clean else "clean",
        pc_control="unknown", property_type="reach_addr", success_label="verified",
        detail=f"reach_addr {addr}: witness={'yes' if reproduced else 'no'}, "
               f"benign_reached={not benign_clean}")
