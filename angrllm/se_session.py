"""A live, interactive angr session the agent drives one tool call at a time.

This is the heart of the autonomy redesign (see ``notes/UMBAU_autonomy_scope.md``,
§3.1). Instead of authoring a whole ``harness.py`` blind and learning only
pass/fail, the agent operates a **persistent** ``SimulationManager``: it sets up
symbolic input, steps / steers exploration, inspects the reached states, and
reads a concrete witness off a real state — each as a discrete, observable
operation.

The idioms here are copied verbatim in spirit from the proven templates
``templates/scale/blind.py`` and ``templates/scale/directed.py`` (symbolic
``entry_state``, ``save_unconstrained=True``, CFG reverse-reachability pruning,
``solver.eval(sym, cast_to=bytes)``). The point is only to make them *interactive*.

**Honesty invariant.** A witness produced here is NOT trusted. ``submit_witness``
(in the agent loop) packages it as an ordinary candidate and the unchanged
verification gate (``verifier.py``) replays it against the real binary. Nothing
in this module can declare success; a fabricated or wrong witness simply fails
the gate. The live session is a *search method*, not a verifier.
"""
from __future__ import annotations

import json
import os
import sys
import time
from collections import deque
from pathlib import Path

DEFAULT_INPUT_LEN = 200       # symbolic input length in bytes
DEFAULT_STEP_BUDGET = 300     # steps advanced per explore() call
DEFAULT_CALL_SECONDS = 20.0   # wall-clock budget per explore() call
MAX_INPUT_LEN = 65536         # hard clamp on symbolic input bytes (was 4096:
                              # real-world targets can legitimately need more;
                              # the memory budget below bounds the risk)
# COMPUTE budget: cumulative seconds spent INSIDE angr (stepping + CFG build), NOT
# wall-clock since setup. Model "thinking" time between tool calls must not eat the
# symbolic-execution budget (#3); preserved across se_reset so the agent cannot
# reset the clock to buy unlimited compute.
# 120 s was too tight for the niche targets: the CFG build plus a single
# symbolic-libc explore() call (fgets/atoi/scanf) can spend 40+ s, leaving no room
# for the setup + inspect + a second steer the investigation actually needs. The
# run-forensics pass found budget/timeout to be the single biggest miss cause, so
# the interactive arm gets a more realistic ceiling (still bounded, still kept
# across reset).
COMPUTE_BUDGET_SECONDS = 240.0
STATE_CAP = 400               # active states before we call it explosion
# RSS ceiling per session. State COUNT (STATE_CAP) does not bound state WEIGHT:
# on large real-world binaries a few hundred heavy states can eat tens of GB
# (observed: 42 GB RSS -> OOM kill, row lost). The watchdog below turns that
# into a clean stop reason the agent can react to.
MEMORY_BUDGET_BYTES = 8 * 2**30

# Stop reasons after which the session proposes a concrete function-near
# re-entry (reentry_suggestion). r06 showed the prose hint alone is
# absorbed syntactically but not strategically — the agent re-entered at
# 'entry', the one place that just blew the budget. A structured, computed
# proposal (lever 1 of notes/GOAL_realworld_skalierung_2026-12-04.md) gives
# the agent something it can act on directly. compute_budget is deliberately
# NOT here: that budget survives se_reset, so re-entering buys nothing.
_BUDGET_WALL_STOPS = ("memory_budget", "state_explosion")


def _rss_bytes() -> int:
    """Current resident set size of this process in bytes (0 if undeterminable)."""
    try:
        with open("/proc/self/status") as fh:            # Linux
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        import resource
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # Linux: KiB (but /proc above already covered it); macOS: bytes.
        return peak if sys.platform == "darwin" else peak * 1024
    except Exception:
        return 0

# Imported libc reads that reveal the untrusted-input channel (#5). sscanf /
# swscanf are STRING scans, not input, so they are deliberately excluded.
_STDIN_READS = frozenset({"fgets", "gets", "getchar", "getc", "fgetc", "fread",
                          "scanf", "__isoc99_scanf", "fscanf", "__isoc99_fscanf"})
_SOCKET_READS = frozenset({"recv", "recvfrom", "recvmsg", "accept"})
_VALID_SOURCES = ("argv1", "stdin", "socket")


class SESession:
    """A single interactive angr investigation over one binary.

    Lifecycle: ``setup()`` once, then any number of ``explore()`` / ``inspect()``
    calls, then ``eval_witness()`` to read a concrete input off a crashing or
    reached state. ``reset()`` rebuilds the manager from the initial state
    (keeping the cached CFG) so the agent can leave a dead end cheaply.
    """

    def __init__(self, binary_path, *, compute_budget: float = COMPUTE_BUDGET_SECONDS,
                 memory_budget_bytes: int = MEMORY_BUDGET_BYTES):
        self.binary_path = str(binary_path)
        self.compute_budget = float(compute_budget)
        self.memory_budget_bytes = int(memory_budget_bytes)
        self._t_start = None            # wall-clock since setup (display only)
        self._compute_seconds = 0.0     # cumulative time spent INSIDE angr (the budget)
        self.proj = None
        self.sym = None                 # claripy symbolic input BV
        self.simgr = None
        self.input_source = "argv1"
        self._detected_input_source = None   # inferred from the binary at setup()
        self.input_len = DEFAULT_INPUT_LEN
        self.prefix_bytes = b""         # concrete bytes pinned at the input head
        self.cfg = None
        self.reachable = None           # set[int] of blocks that can reach target
        self.target_addr = None         # int, when steering toward a sink
        self.start_addr = None          # int, when entering at a function (call_state)
        self.found_state = None         # a state that reached target_addr
        self.last_witness = None        # bytes, from the most recent eval
        self.last_witness_kind = None   # "unconstrained_pc" | "memory_error" | "reach"
        self.steps = 0
        self.reason = ""                # why the last explore() stopped

    # -- internals ----------------------------------------------------------
    @staticmethod
    def _angr():
        import logging
        import angr
        import claripy
        for _n in ("angr", "cle", "pyvex", "claripy"):
            logging.getLogger(_n).setLevel(logging.ERROR)
        return angr, claripy

    def _session_elapsed(self) -> float:
        return 0.0 if self._t_start is None else round(time.time() - self._t_start, 2)

    def _over_compute_budget(self) -> bool:
        return self._compute_seconds > self.compute_budget

    def _over_memory_budget(self) -> bool:
        rss = _rss_bytes()
        return (self.memory_budget_bytes > 0 and rss > 0
                and rss > self.memory_budget_bytes)

    def _emit_live_status(self) -> None:
        """Best-effort live telemetry for external observers (widget/automation).

        Written atomically to the path in ANGRLLM_LIVE_STATUS when set; never
        raises — telemetry must not break analysis.
        """
        path = os.environ.get("ANGRLLM_LIVE_STATUS")
        if not path or self.simgr is None:
            return
        try:
            funcs: dict[str, int] = {}
            addrs: list[str] = []
            for st in list(self.simgr.active)[:200]:
                addrs.append(hex(st.addr))
                try:
                    desc = self.proj.loader.describe_addr(st.addr)
                except Exception:
                    desc = hex(st.addr)
                funcs[desc] = funcs.get(desc, 0) + 1
            payload = {
                "ts": time.time(),
                "binary": os.path.basename(self.binary_path),
                "entry": (hex(self.start_addr) if self.start_addr is not None
                          else "program_entry"),
                "input_source": self.input_source,
                "steps": self.steps,
                "reason": self.reason,
                "compute_seconds": round(self._compute_seconds, 1),
                "rss_mb": round(_rss_bytes() / 2**20),
                "stashes": {k: len(v) for k, v in self.simgr.stashes.items()},
                "active_functions": sorted(funcs.items(), key=lambda kv: -kv[1])[:12],
                "active_addrs": addrs[:50],
            }
            tmp = path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(payload, fh)
            os.replace(tmp, path)
        except Exception:
            pass

    @staticmethod
    def _classify_errored(rec):
        """Tell a real program memory-safety crash from an angr analysis failure.

        A program-level segfault (the binary dereferenced bad memory under
        STRICT_PAGE_ACCESS) is a genuine crash. Every other Sim* error —
        unsupported instruction, symbolic-memory blow-up, engine bug — is an
        ANALYSIS failure, not evidence about the target (#4). Conflating them
        made analysis noise look like a crash and halted exploration.
        """
        err = getattr(rec, "error", None)
        name = type(err).__name__ if err is not None else "UnknownError"
        is_segfault = "Segfault" in name or "SigSegv" in name
        return ("memory_error" if is_segfault else "analysis_error"), name, str(err)[:200]

    def _crashing_state(self):
        """The best REAL crashing state: unconstrained PC, then a program segfault.

        angr analysis errors are deliberately NOT treated as crashes — they are
        reported separately so the agent can see them and keep exploring.
        """
        if self.simgr is None:
            return None, None
        if self.simgr.unconstrained:
            return self.simgr.unconstrained[0], "unconstrained_pc"
        for rec in self.simgr.errored:
            kind, _, _ = self._classify_errored(rec)
            if kind == "memory_error":
                return rec.state, "memory_error"
        return None, None

    def _errored_summary(self, limit: int = 5):
        """Breakdown of the errored stash so analysis noise is visible, not a crash."""
        out = []
        for rec in (self.simgr.errored if self.simgr else [])[:limit]:
            kind, name, msg = self._classify_errored(rec)
            out.append({"kind": kind, "error": name, "detail": msg})
        return out

    # -- lifecycle ----------------------------------------------------------
    def setup(self, input_source: str = "auto", input_len: int = DEFAULT_INPUT_LEN,
              start_function=None, prefix_hex: str | None = None) -> dict:
        """Load the binary and build the symbolic state + manager.

        By default this is a symbolic ``entry_state`` (the program entry, with the
        input injected as argv/stdin). Pass ``start_function`` (a function address
        or name) to enter directly at a function whose first pointer argument is
        treated as the symbolic input buffer. For stdin targets this models the
        buffer the program hands to its parser — honest only when the program
        copies stdin verbatim (byte identity); the gate replays every witness
        from program entry over stdin and rejects anything else. ``reset()``
        takes an optional new ``start_function`` so a wrong choice is cheap to
        leave.
        """
        angr, claripy = self._angr()
        self.input_len = max(1, min(int(input_len or DEFAULT_INPUT_LEN), MAX_INPUT_LEN))
        # Concrete prefix pinning (e.g. a fixed file magic/header): the first N
        # input bytes are constrained to these values, the rest stays symbolic.
        # This is what lets exploration start PAST a parser's format checks
        # instead of dying state-by-state on magic-byte branches.
        prefix_hex = str(prefix_hex).strip() if prefix_hex else ""
        try:
            self.prefix_bytes = bytes.fromhex(prefix_hex) if prefix_hex else b""
        except ValueError:
            return {"ok": False, "error": "prefix_hex is not valid hex"}
        if len(self.prefix_bytes) > self.input_len:
            return {"ok": False, "error": f"prefix_hex ({len(self.prefix_bytes)} "
                    f"bytes) is longer than input_len ({self.input_len}) — raise "
                    "input_len or shorten the prefix"}
        try:
            self.proj = angr.Project(self.binary_path, auto_load_libs=False)
        except Exception as e:
            return {"ok": False, "error": f"angr_load_failed: {type(e).__name__}: {e}"}
        # Resolve the input channel: auto-detect from the binary's imports unless
        # the caller pinned one explicitly. 'auto' (and any unknown value) -> the
        # detected channel; an explicit argv1/stdin/socket is honoured so the agent
        # can override a wrong guess.
        self._detected_input_source = self._detect_input_source()
        want = str(input_source or "auto").strip().lower()
        self.input_source = want if want in _VALID_SOURCES else self._detected_input_source
        stdin_start = False
        if start_function is not None and str(start_function) != "":
            addr = self._resolve_func(start_function)
            if addr is None:
                return {"ok": False, "error": f"start_function {start_function!r} not "
                        "resolvable to an address (give a hex address or a symbol name)"}
            self.start_addr = addr
            stdin_start = self.input_source == "stdin"
        else:
            self.start_addr = None
        try:
            self._fresh_simgr(angr, claripy)
        except Exception as e:
            return {"ok": False, "error": f"state build failed: {type(e).__name__}: {e}"}
        self._t_start = time.time()
        self._compute_seconds = 0.0
        self.steps = 0
        self.reason = "setup"
        if not self.simgr.active:
            return {"ok": False, "error": "initial state produced no active states",
                    **self.status()}
        entry = (f"call_state @ {hex(self.start_addr)}" if self.start_addr is not None
                 else f"entry_state ({self.input_source})")
        extra = {"detected_input_source": self._detected_input_source}
        if self.prefix_bytes:
            extra["pinned_prefix_bytes"] = len(self.prefix_bytes)
        if self.start_addr is not None:
            extra["witness_scope"] = "function_local_argument"
            if stdin_start:
                extra["start_function_warning"] = (
                    "stdin target: the symbolic bytes model this function's first "
                    "pointer argument. The gate replays witnesses from program entry "
                    "over stdin, so this verifies only if the program copies stdin "
                    "verbatim into that buffer (byte identity) — otherwise the gate "
                    "rejects the witness. se_reset(start_function=...) re-enters "
                    "elsewhere, se_reset('entry') returns to program entry.")
            else:
                extra["start_function_warning"] = (
                    "the solved bytes describe this function's first pointer argument; "
                    "they are replayable only if that is also the real program input")
        else:
            extra["witness_scope"] = "program_entry"
        if self.start_addr is None and self.input_source != self._detected_input_source:
            extra["input_source_note"] = (
                f"you opened with input_source={self.input_source!r} but the binary looks "
                f"like it reads from {self._detected_input_source!r}; symbolic bytes may "
                "never reach the vulnerable read if this channel is wrong")
        if self.input_source == "socket":
            extra["socket_warning"] = (
                "this binary reads untrusted input from a network SOCKET (recv). The live "
                "session cannot inject symbolic bytes into a socket read, and the "
                "verification gate cannot replay a socket witness, so a crash found here "
                "will NOT verify. Socket targets are out of scope for the current gate.")
        self._emit_live_status()
        return {"ok": True, "message": f"session ready: {entry}, "
                f"{self.input_len} symbolic bytes", **extra, **self.status()}

    def _resolve_func(self, ref):
        """Resolve a function reference (hex/int address or symbol name) to an addr."""
        addr = self._coerce_addr(ref)
        if addr is not None:
            return addr
        try:
            sym = self.proj.loader.find_symbol(str(ref))
            if sym is not None:
                return sym.rebased_addr
        except Exception:
            pass
        return None

    def _detect_input_source(self) -> str:
        """Infer the untrusted-input channel from the binary's imported libc calls:
        a socket read (recv…) -> 'socket'; a stdin read (fgets/scanf/fread…) ->
        'stdin'; otherwise 'argv1' (reading argv[1] leaves no import trace).

        Validated against 1073 Juliet specs: it agrees with every stdin/socket
        label and corrects 16 int_fscanf specs mislabeled 'argv1' that in fact
        read stdin. The live session's channel propagates to the gate
        (ToolBox.last_se_input_source), so detecting it here keeps the witness
        verifiable on the SAME channel the program actually reads.
        """
        try:
            imports = set(self.proj.loader.main_object.imports.keys())
        except Exception:
            return "argv1"
        if imports & _SOCKET_READS:
            return "socket"
        if imports & _STDIN_READS:
            return "stdin"
        return "argv1"

    def _fresh_simgr(self, angr=None, claripy=None):
        """(Re)build the symbolic entry state + manager from the loaded project.

        Used by both setup() and reset(); never touches the compute budget or the
        session clock, so reset() leaves those intact (#3).
        """
        if angr is None or claripy is None:
            angr, claripy = self._angr()
        state = self._make_state(angr, claripy)
        self.simgr = self.proj.factory.simulation_manager(state, save_unconstrained=True)
        self.found_state = None
        self.last_witness = None
        self.last_witness_kind = None

    def _make_state(self, angr, claripy):
        """Build the initial symbolic state for the configured input channel.

        Shared by _fresh_simgr (the stepping frontier) and find_oob_write (the
        OOB-write watchpoint search) so both wire the symbolic input identically.
        """
        self.sym = claripy.BVS("inp", self.input_len * 8)
        zf = {angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
              angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS}
        if self.start_addr is not None:
            # Enter directly at a function, its one pointer argument aimed at a
            # fresh buffer holding the symbolic input (NUL-terminated so strlen /
            # strcpy behave). The agent reads a witness off the input buffer, so
            # ``self.sym`` stays the thing solver.eval reconstructs.
            state = self.proj.factory.call_state(
                self.start_addr, angr.PointerWrapper(self.sym, buffer=True),
                add_options=zf)
        elif self.input_source == "stdin":
            state = self.proj.factory.entry_state(
                stdin=angr.SimFileStream(name="stdin", content=self.sym, has_end=True),
                add_options=zf)
        elif self.input_source == "socket":
            # No reliable symbolic channel for a socket read, and the gate cannot
            # replay one (see setup()'s socket_warning). Build a plain entry state
            # so the session is still inspectable; exploration here will not yield
            # a verifiable witness.
            state = self.proj.factory.entry_state(add_options=zf)
        else:
            state = self.proj.factory.entry_state(
                args=[self.binary_path, self.sym], add_options=zf)
        try:
            state.options.add(angr.options.STRICT_PAGE_ACCESS)
        except Exception:
            pass
        # Concrete prefix pinning applies on every channel: the pinned head
        # bytes are exactly these values, the rest of the input stays symbolic.
        if self.prefix_bytes:
            try:
                for i, b in enumerate(self.prefix_bytes):
                    state.solver.add(self.sym.get_byte(i) == b)
            except Exception:
                pass
        # call_state only: a function entered directly gets a raw symbolic buffer
        # as its pointer argument, with no loader to NUL-terminate it. A
        # fully-symbolic buffer lets strlen concretise to 0 (byte 0 taken as the
        # terminator) and a length-gated path deadends before the real work; it
        # also lets the solved witness carry an embedded NUL that argv cannot
        # deliver. Pinning the bytes non-zero fixes both. The normal entry_state
        # path keeps angr's own argv/stdin string handling untouched (constraining
        # it there over-constrains targets whose crash needs a NUL terminator).
        # Pinned prefix bytes are exempt: an explicit 0x00 there must win.
        if self.start_addr is not None:
            try:
                for i in range(len(self.prefix_bytes), self.input_len):
                    state.solver.add(self.sym.get_byte(i) != 0)
            except Exception:
                pass
        return state

    def build_cfg(self, target_addr: int) -> dict:
        """CFGFast + reverse-reachable block set for directed pruning toward target."""
        if self.proj is None:
            return {"ok": False, "error": "call se_setup first"}
        self.target_addr = int(target_addr)
        t0 = time.time()
        try:
            if self.cfg is None:
                self.cfg = self.proj.analyses.CFGFast(normalize=True)
        except Exception as e:
            self._compute_seconds += time.time() - t0   # the CFG build is real compute
            return {"ok": False, "error": f"CFGFast failed: {type(e).__name__}: {e}"}
        reachable, n_reach = self._reachable_blocks(self.cfg, self.target_addr)
        dt = time.time() - t0
        self._compute_seconds += dt
        if self._over_memory_budget():
            self.cfg = None   # do not cache a CFG we cannot afford to keep
            return {"ok": False, "error": f"session RSS exceeded the memory budget "
                    f"({self.memory_budget_bytes >> 20} MiB) during CFG build",
                    "cfg_seconds": round(dt, 2)}
        if reachable is None:
            self.reachable = None
            return {"ok": False, "error": f"target {hex(self.target_addr)} not a CFG node",
                    "cfg_seconds": round(dt, 2)}
        self.reachable = reachable
        return {"ok": True, "cfg_seconds": round(dt, 2),
                "reachable_blocks": n_reach, "target": hex(self.target_addr)}

    @staticmethod
    def _reachable_blocks(cfg, target_addr):
        """Addrs of all CFG blocks that can forward-reach the target block."""
        graph = cfg.graph
        targets = [n for n in graph.nodes()
                   if n.addr == target_addr or
                   (getattr(n, "size", None) and n.addr <= target_addr < n.addr + n.size)]
        if not targets:
            return None, 0
        preds = {}
        for u, v in graph.edges():
            preds.setdefault(v, []).append(u)
        reachable = set(targets)
        dq = deque(targets)
        while dq:
            n = dq.popleft()
            for p in preds.get(n, ()):
                if p not in reachable:
                    reachable.add(p)
                    dq.append(p)
        return {n.addr for n in reachable}, len(reachable)

    @staticmethod
    def _prune_to_reachable(active, reachable):
        """Active states whose current block can still reach the target.

        SOFT optimisation only — it NEVER empties a non-empty frontier. When an
        indirect jump table is unresolvable the CFG is left disconnected, so the
        reverse-reachable set can exclude every currently-active block; the old
        hard filter then dropped ALL states (``advanced_steps 0``, ``active->0``)
        and silently killed the search. If pruning would leave nothing, we skip it
        and let the caller keep stepping undirected. Empty in -> empty out.
        """
        keep = [st for st in active if st.addr in reachable]
        return keep if keep else list(active)

    def _reentry_suggestion(self) -> dict | None:
        """Concrete function-near re-entry proposal after a budget-walled search.

        Computes the function containing the current find target from the
        knowledge base (populated by the CFG build the directed search already
        paid for — no new heavy analysis here) plus its direct callers as
        alternatives one frame up. Pure binary evidence; no evaluator knowledge.
        Returns None when there is nothing useful to propose: no target, no
        functions known, the target sits in no function, or the session already
        entered at exactly that function (re-entering there changes nothing).
        """
        if self.target_addr is None or self.proj is None:
            return None
        funcs = getattr(getattr(self.proj, "kb", None), "functions", None)
        if not funcs:
            return None
        try:
            func = funcs.floor_func(self.target_addr)
        except Exception:
            return None
        if func is None:
            return None
        # floor_func also answers for addresses in the GAP after a function
        # (padding, PLT region) — only trust it when the target is provably
        # inside the function body.
        try:
            if func.size and not func.addr <= self.target_addr < func.addr + func.size:
                return None
        except Exception:
            pass
        if self.start_addr == func.addr:
            return None
        sug = {
            "re_enter_at": {"addr": hex(func.addr), "name": func.name},
            "suggested_call": f'se_reset(start_function="{hex(func.addr)}")',
            "why": (f"your find target {hex(self.target_addr)} sits inside this "
                    f"function; entering here skips the entry-side dispatch that "
                    f"just consumed the budget"),
        }
        callers = []
        try:
            for pred in list(funcs.callgraph.predecessors(func.addr))[:4]:
                if pred in (func.addr, self.start_addr):
                    continue
                try:
                    callers.append({"addr": hex(pred), "name": funcs[pred].name})
                except Exception:
                    callers.append({"addr": hex(pred)})
                if len(callers) >= 3:
                    break
        except Exception:
            pass
        if callers:
            sug["one_frame_up"] = callers
        if self.input_source == "stdin":
            sug["caveat"] = ("stdin byte identity still applies: the witness "
                             "verifies only if the program copies stdin verbatim "
                             "into this function's buffer argument")
        return sug

    def explore(self, find=None, avoid=None, steps: int = DEFAULT_STEP_BUDGET,
                call_seconds: float = DEFAULT_CALL_SECONDS) -> dict:
        """Advance exploration up to ``steps`` / ``call_seconds``.

        Stops early on a crash (unconstrained PC or memory error), on reaching
        ``find``, on state explosion, or when no active states remain. When
        ``find`` is given and a CFG is available, prunes active states that
        provably cannot reach it (keeps the frontier bounded).
        """
        if self.simgr is None:
            return {"ok": False, "error": "call se_setup first"}
        if self._over_compute_budget():
            self.reason = "compute_budget"
            return {"ok": False, "error": f"angr compute budget exhausted "
                    f"({round(self._compute_seconds,1)}s of {self.compute_budget}s used)",
                    **self.status()}
        if self._over_memory_budget():
            self.reason = "memory_budget"
            self._emit_live_status()
            res = {"ok": False, "error": f"session RSS exceeded the memory budget "
                   f"({self.memory_budget_bytes >> 20} MiB). Do NOT rebuild the same "
                   f"exploration from the ELF entry — shrink the problem: smaller "
                   f"input_len, tighter find=/avoid=, or se_reset(start_function=<the "
                   f"function you actually want to reach>) to re-enter near your sink "
                   f"with a fresh frontier; or give up on this target",
                   **self.status()}
            sug = self._reentry_suggestion()
            if sug is not None:
                res["reentry_suggestion"] = sug
            return res

        target = self._coerce_addr(find)
        avoid_set = {a for a in (self._coerce_addr(x) for x in _as_list(avoid)) if a is not None}
        if target is not None and (self.reachable is None or self.target_addr != target):
            cres = self.build_cfg(target)
            # A failed CFG build is not fatal — fall back to undirected stepping.
            if not cres.get("ok"):
                self.reachable = None

        budget = max(1, min(int(steps or DEFAULT_STEP_BUDGET), 5000))
        t0 = time.time()
        took = 0
        self.reason = "step_budget"
        while self.simgr.active:
            crash, _kind = self._crashing_state()
            if crash is not None:
                self.reason = "crash"
                break
            if target is not None and any(st.addr == target for st in self.simgr.active):
                self.found_state = next(st for st in self.simgr.active if st.addr == target)
                self.reason = "reached_target"
                break
            # directed pruning toward the target (keeps the frontier bounded).
            # Guarded so an incomplete CFG (unresolvable indirect jump) can never
            # prune the frontier to empty and kill the search — see
            # _prune_to_reachable.
            if target is not None and self.reachable is not None:
                pruned = self._prune_to_reachable(self.simgr.active, self.reachable)
                if len(pruned) != len(self.simgr.active):
                    self.simgr.stashes["active"] = pruned
            if avoid_set:
                self.simgr.stashes["active"] = [st for st in self.simgr.active
                                                if st.addr not in avoid_set]
            if len(self.simgr.active) > STATE_CAP:
                self.reason = "state_explosion"
                break
            if took >= budget:
                self.reason = "step_budget"
                break
            if (time.time() - t0) > call_seconds:
                self.reason = "call_timeout"
                break
            # Budget is checked between steps (a single runaway step/CFG build can
            # still overrun; call_seconds bounds the per-call wall time as a guard).
            if self._compute_seconds + (time.time() - t0) > self.compute_budget:
                self.reason = "compute_budget"
                break
            if self._over_memory_budget():
                self.reason = "memory_budget"
                break
            if not self.simgr.active:
                break
            self.simgr.step()
            self.steps += 1
            took += 1
        else:
            # no active states left
            crash, _kind = self._crashing_state()
            self.reason = "crash" if crash is not None else "no_active_states"

        self._compute_seconds += time.time() - t0   # stepping time is real compute
        self._emit_live_status()
        res = {"ok": True, "advanced_steps": took, "stop_reason": self.reason,
               "call_seconds": round(time.time() - t0, 2), **self.status()}
        if self.reason in _BUDGET_WALL_STOPS and self.target_addr is not None:
            sug = self._reentry_suggestion()
            if sug is not None:
                res["reentry_suggestion"] = sug
        return res

    def eval_witness(self) -> dict:
        """Read a concrete witness off the best crashing or reached state.

        Uses ``solver.eval(sym, cast_to=bytes)`` — the witness is whatever input
        drives execution into that real state, not a hand-constructed guess.
        """
        if self.simgr is None:
            return {"ok": False, "error": "call se_setup first"}
        state, kind = self._crashing_state()
        if state is None and self.found_state is not None:
            state, kind = self.found_state, "reach"
        if state is None:
            return {"ok": False, "error": "no crashing or reached state to read a witness from; "
                    "explore further (no unconstrained/errored state, target not reached yet)",
                    **self.status()}
        try:
            witness = state.solver.eval(self.sym, cast_to=bytes)
        except Exception as e:
            return {"ok": False, "error": f"solver.eval failed: {type(e).__name__}: {e}"}
        self.last_witness = witness
        self.last_witness_kind = kind
        return {"ok": True, "witness_hex": witness.hex(), "witness_len": len(witness),
                "kind": kind, "input_source": self.input_source,
                "preview": _ascii_preview(witness)}

    def find_oob_write(self, buf_elems: int = 10, elem_bytes: int = 4,
                       steps: int = 3000, call_seconds: float = 60.0) -> dict:
        """Find a NON-FAULTING out-of-bounds write and solve a witness for it.

        angr's flat memory never faults on an OOB write, so the crash-search
        (unconstrained PC / memory error) is blind to CWE121/122/123/124
        under/overwrites. Here we watch every memory write; when a write's
        address is SYMBOLIC and attacker-controlled over a wide range, we
        constrain it just OUTSIDE a buffer of ``buf_elems * elem_bytes`` bytes —
        under- or over-flow, whichever the path's guard allows — and solve the
        input. The witness is submitted as an ``oob_write`` claim and the gate's
        AddressSanitizer oracle verifies it; no angr fault is required, and a
        wrong guess simply fails the gate (the 0-FP property is unaffected).

        Give ``buf_elems`` / ``elem_bytes`` from the decompiled buffer (e.g. an
        ``int`` array of 10 -> buf_elems=10, elem_bytes=4).
        """
        if self.proj is None:
            return {"ok": False, "error": "call se_setup first"}
        if self._over_compute_budget():
            self.reason = "compute_budget"
            return {"ok": False, "error": "angr compute budget exhausted", **self.status()}
        angr, claripy = self._angr()
        elem = max(1, int(elem_bytes))
        buf_bytes = max(1, int(buf_elems)) * elem
        hits: list = []

        def _on_write(state):
            try:
                a = state.inspect.attrs.mem_write_address    # angr >= 9.3 attr API
            except AttributeError:
                a = state.inspect.mem_write_address          # older fallback
            if a is None or isinstance(a, int) or not getattr(a, "symbolic", False):
                return
            try:
                lo = state.solver.min(a); hi = state.solver.max(a)
            except Exception:
                return
            if hi - lo > buf_bytes * 4:    # ranges well beyond a single buffer
                hits.append((state.addr, a, lo, hi, state.copy()))   # freeze at write time

        try:
            state = self._make_state(angr, claripy)
        except Exception as e:
            return {"ok": False, "error": f"state build failed: {type(e).__name__}: {e}"}
        state.inspect.b("mem_write", when=angr.BP_BEFORE, action=_on_write)
        simgr = self.proj.factory.simulation_manager(state, save_unconstrained=True)
        t0 = time.time()
        took = 0
        budget = max(1, min(int(steps or 3000), 20000))
        while simgr.active and took < budget and (time.time() - t0) < call_seconds and not hits:
            if self._compute_seconds + (time.time() - t0) > self.compute_budget:
                break
            try:
                simgr.step()
            except Exception:
                break
            took += 1
        self._compute_seconds += time.time() - t0
        self.steps += took
        if not hits:
            self.reason = "no_oob_write"
            return {"ok": False, "error": "no attacker-controlled memory write reached — "
                    "raise steps or adjust input_len; for argv pointer-argument targets "
                    "start_function may skip a dispatcher, while stdin targets must stay "
                    "at program entry_state",
                    "advanced_steps": took, **self.status()}
        pc, addr, lo, hi, snap = hits[0]
        # max(addr) is the top of the reachable write region (guard-limited to the
        # last valid index); the buffer sits just under it, so a small under/overflow
        # lands in ASan's redzone -> a clean stack/heap-buffer-{under,over}flow.
        for label, window in (
                ("underflow", (hi - buf_bytes - elem * 9, hi - buf_bytes)),
                ("overflow", (lo + buf_bytes, lo + buf_bytes + elem * 9))):
            lo_c, hi_c = window
            if lo_c < 0 or hi_c < 0:
                continue
            s2 = snap.copy()
            s2.solver.add(claripy.And(addr >= lo_c, addr <= hi_c))
            try:
                sat = s2.solver.satisfiable()
            except Exception:
                sat = False
            if not sat:
                continue
            # Prefer the MINIMAL satisfying input. For a decimal index (atoi/scanf)
            # this yields a clean short "-1"-style string rather than an atoi-OVERFLOW
            # value (e.g. 8589934591) whose real-libc result may diverge from angr's
            # model and fail the gate. Falls back to a plain eval.
            try:
                witness = s2.solver.min(self.sym).to_bytes(self.input_len, "big")
            except Exception:
                try:
                    witness = s2.solver.eval(self.sym, cast_to=bytes)
                except Exception as e:
                    return {"ok": False, "error": f"solver.eval failed: {type(e).__name__}: {e}"}
            self.last_witness = witness
            self.last_witness_kind = "oob_write"
            self.reason = f"oob_{label}"
            scope = ("function_local_argument" if self.start_addr is not None
                     else "program_entry")
            note = ("submit exact witness_hex with claim {\"type\": \"oob_write\"}; "
                    "the ASan oracle checks the program input" if scope == "program_entry"
                    else "function-local candidate: replay succeeds only if this pointer "
                         "argument is the actual untransformed program input")
            return {"ok": True, "kind": "oob_write", "direction": label,
                    "store_pc": hex(pc), "witness_hex": witness.hex(),
                    "witness_len": len(witness), "input_source": self.input_source,
                    "witness_scope": scope, "preview": _ascii_preview(witness),
                    "note": note, **self.status()}
        self.reason = "oob_unsat"
        return {"ok": False, "error": "reached an attacker-controlled write but could not "
                "constrain it just outside a buffer of this shape — check buf_elems / "
                "elem_bytes against the decompiled", "store_pc": hex(pc), **self.status()}

    def find_oob_read(self, buf_elems: int = 10, elem_bytes: int = 4,
                      steps: int = 3000, call_seconds: float = 60.0) -> dict:
        """Find a NON-FAULTING out-of-bounds READ and solve a witness for it.

        angr's flat memory never faults on an OOB read either, so the crash
        search is just as blind to CWE126/127 over/underreads as it is to OOB
        writes. Mirror of find_oob_write on the load side: watch every memory
        read; when a read's address is SYMBOLIC and attacker-controlled over a
        wide range, constrain it just OUTSIDE a buffer of
        ``buf_elems * elem_bytes`` and solve the input. The witness is
        submitted as an ``oob_read`` claim; the gate's AddressSanitizer oracle
        checks the READ direction, so an oob_write witness cannot satisfy it.

        Give ``buf_elems`` / ``elem_bytes`` from the decompiled buffer (e.g. an
        ``int`` array of 10 -> buf_elems=10, elem_bytes=4).
        """
        if self.proj is None:
            return {"ok": False, "error": "call se_setup first"}
        if self._over_compute_budget():
            self.reason = "compute_budget"
            return {"ok": False, "error": "angr compute budget exhausted", **self.status()}
        angr, claripy = self._angr()
        elem = max(1, int(elem_bytes))
        buf_bytes = max(1, int(buf_elems)) * elem
        hits: list = []

        def _on_read(state):
            try:
                a = state.inspect.attrs.mem_read_address     # angr >= 9.3 attr API
            except AttributeError:
                a = state.inspect.mem_read_address           # older fallback
            if a is None or isinstance(a, int) or not getattr(a, "symbolic", False):
                return
            try:
                lo = state.solver.min(a); hi = state.solver.max(a)
            except Exception:
                return
            if hi - lo > buf_bytes * 4:    # ranges well beyond a single buffer
                hits.append((state.addr, a, lo, hi, state.copy()))   # freeze at read time

        try:
            state = self._make_state(angr, claripy)
        except Exception as e:
            return {"ok": False, "error": f"state build failed: {type(e).__name__}: {e}"}
        state.inspect.b("mem_read", when=angr.BP_BEFORE, action=_on_read)
        simgr = self.proj.factory.simulation_manager(state, save_unconstrained=True)
        t0 = time.time()
        took = 0
        budget = max(1, min(int(steps or 3000), 20000))
        while simgr.active and took < budget and (time.time() - t0) < call_seconds and not hits:
            if self._compute_seconds + (time.time() - t0) > self.compute_budget:
                break
            try:
                simgr.step()
            except Exception:
                break
            took += 1
        self._compute_seconds += time.time() - t0
        self.steps += took
        if not hits:
            self.reason = "no_oob_read"
            return {"ok": False, "error": "no attacker-controlled memory read reached — "
                    "raise steps or adjust input_len; for argv pointer-argument targets "
                    "start_function may skip a dispatcher, while stdin targets must stay "
                    "at program entry_state",
                    "advanced_steps": took, **self.status()}
        pc, addr, lo, hi, snap = hits[0]
        # Same window logic as the write side: the buffer sits just under the
        # guard-limited max index, so a small under/overflow lands in ASan's
        # redzone -> a clean stack/heap-buffer-{under,over}flow READ.
        # A window whose addresses are not canonical x86-64 userspace (>= 2^47)
        # is WILD: it sits on the unguarded side of the index range (e.g. a
        # `data >= 0` lower-bound guard lets the read address run to
        # buf + INT_MAX * elem, far above the canonical ceiling). ASan reports
        # such a read as plain SEGV, not a redzone hit, and the gate would
        # reject it as a false positive — so skip that window and let the
        # guarded side's window be tried instead.
        for label, window in (
                ("underflow", (hi - buf_bytes - elem * 9, hi - buf_bytes)),
                ("overflow", (lo + buf_bytes, lo + buf_bytes + elem * 9))):
            lo_c, hi_c = window
            if lo_c < 0 or hi_c < 0:
                continue
            if hi_c >= (1 << 47):
                continue
            s2 = snap.copy()
            s2.solver.add(claripy.And(addr >= lo_c, addr <= hi_c))
            try:
                sat = s2.solver.satisfiable()
            except Exception:
                sat = False
            if not sat:
                continue
            # Prefer the MINIMAL satisfying input (clean short decimal index
            # rather than an atoi-overflow value whose real-libc result may
            # diverge from angr's model and fail the gate).
            try:
                witness = s2.solver.min(self.sym).to_bytes(self.input_len, "big")
            except Exception:
                try:
                    witness = s2.solver.eval(self.sym, cast_to=bytes)
                except Exception as e:
                    return {"ok": False, "error": f"solver.eval failed: {type(e).__name__}: {e}"}
            self.last_witness = witness
            self.last_witness_kind = "oob_read"
            self.reason = f"oob_{label}_read"
            scope = ("function_local_argument" if self.start_addr is not None
                     else "program_entry")
            note = ("submit exact witness_hex with claim {\"type\": \"oob_read\"}; "
                    "the ASan oracle checks the read direction" if scope == "program_entry"
                    else "function-local candidate: replay succeeds only if this pointer "
                         "argument is the actual untransformed program input")
            return {"ok": True, "kind": "oob_read", "direction": label,
                    "load_pc": hex(pc), "witness_hex": witness.hex(),
                    "witness_len": len(witness), "input_source": self.input_source,
                    "witness_scope": scope, "preview": _ascii_preview(witness),
                    "note": note, **self.status()}
        self.reason = "oob_read_unsat"
        return {"ok": False, "error": "reached an attacker-controlled read but could not "
                "constrain it just outside a buffer of this shape — check buf_elems / "
                "elem_bytes against the decompiled", "load_pc": hex(pc), **self.status()}

    def reset(self, start_function=None) -> dict:
        """Rebuild the manager from a fresh state (keeps the cached CFG).

        The compute budget and the session clock are PRESERVED — leaving a dead
        end must not hand the agent a fresh budget (#3). Pass ``start_function``
        to re-enter at a different function (address or symbol), or the string
        ``"entry"`` to go back to the program entry state.
        """
        if self.proj is None:
            return {"ok": False, "error": "call se_setup first"}
        if start_function is not None:
            want = str(start_function).strip()
            if want.lower() in ("", "entry", "program_entry"):
                self.start_addr = None
            else:
                addr = self._resolve_func(want)
                if addr is None:
                    return {"ok": False, "error": f"start_function {start_function!r} "
                            "not resolvable to an address (give a hex address or a "
                            "symbol name)"}
                self.start_addr = addr
        self._fresh_simgr()
        self.reason = "reset"
        if not self.simgr.active:
            return {"ok": False, "error": "rebuilt entry produced no active states",
                    **self.status()}
        entry = (f"call_state @ {hex(self.start_addr)}" if self.start_addr is not None
                 else f"entry_state ({self.input_source})")
        self._emit_live_status()
        return {"ok": True, "message": f"frontier reset: {entry} (CFG + budget kept)",
                **self.status()}

    def status(self, extra: dict | None = None) -> dict:
        if self.simgr is None:
            return {"state": "uninitialized"}
        sg = self.simgr
        crash, kind = self._crashing_state()
        active_addrs = []
        try:
            active_addrs = sorted({hex(st.addr) for st in sg.active})[:12]
        except Exception:
            pass
        out = {
            "stashes": {
                "active": len(sg.active),
                "deadended": len(sg.deadended),
                "errored": len(sg.errored),
                "unconstrained": len(sg.unconstrained),
            },
            "active_addrs": active_addrs,
            "steps_total": self.steps,
            "session_seconds": self._session_elapsed(),
            "compute_seconds": round(self._compute_seconds, 2),
            "crash_available": crash is not None,
            "crash_kind": kind,
            "target_reached": self.found_state is not None,
            "witness_ready": self.last_witness is not None,
            "input_source": self.input_source,
        }
        if sg.errored:
            # Show WHY states errored and whether it's a real crash or analysis
            # noise, so the agent can judge instead of treating it as a crash (#4).
            out["errored_detail"] = self._errored_summary()
        if extra:
            out.update(extra)
        return out

    @staticmethod
    def _coerce_addr(v):
        if v is None or v == "":
            return None
        if isinstance(v, int):
            return v
        s = str(v).strip()
        try:
            return int(s, 16) if s.lower().startswith("0x") else int(s, 0)
        except ValueError:
            try:
                return int(s)
            except ValueError:
                return None


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return list(v)
    return [v]


def _ascii_preview(b: bytes, n: int = 48) -> str:
    head = b[:n]
    shown = "".join(chr(c) if 32 <= c < 127 else "." for c in head)
    return shown + ("…" if len(b) > n else "")
