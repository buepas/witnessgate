"""Exploratory tool surface: index, on-demand function read, paged file reads.

These are what makes the agent explore instead of accepting a ranked candidate
list (notes/GOAL_explorativ_ohne_rezepte.md, criterion 1/3/5).
"""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from angrllm.spec import ExecConfig, Spec
from angrllm.tools import ToolBox

REPO = Path(__file__).resolve().parent.parent

SYMBOLS = {
    "main": {"addr": "0x401136", "callees": ["parse"], "size_bytes": 40,
             "stack_frame_bytes": 64},
    "parse": {"addr": "0x401200", "callees": ["strcpy"], "size_bytes": 90,
              "stack_frame_bytes": 96},
    "helper": {"addr": "0x401300", "callees": [], "size_bytes": 8,
               "stack_frame_bytes": None},
    "strcpy": {"addr": "0x401040", "callees": [], "size_bytes": 4,
               "stack_frame_bytes": None},
}

DECOMPILED = """// ====================
// function: main
// ====================
int main(void) { return parse(); }

// ====================
// function: parse
// ====================
void parse(void){ char b[16]; strcpy(b, src); }

// ====================
// function: helper
// ====================
int helper(void){ return 0; }
"""


class ToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="tools_", dir=REPO))
        (cls.dir / "spec.json").write_text("{}")
        (cls.dir / "bin").mkdir()
        (cls.dir / "bin" / "prog").write_bytes(b"\x7fELF")
        (cls.dir / "symbols.json").write_text(json.dumps(SYMBOLS))
        (cls.dir / "decompiled.c").write_text(DECOMPILED)
        cls.spec = Spec(name="t", target_dir=cls.dir, binary="bin/prog",
                        exec=ExecConfig(mode="native"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def _box(self, mode="directed"):
        return ToolBox(self.spec, str(REPO), analysis_mode=mode)

    # ---- index ----
    def test_list_functions_pages_and_offers_cursor(self):
        out = self._box().execute("list_functions", {"limit": 2})
        self.assertIn("4 matching function(s)", out)
        self.assertIn("next cursor=2", out)
        page2 = self._box().execute("list_functions", {"limit": 2, "cursor": "2"})
        self.assertNotIn("main", page2)
        self.assertIn("strcpy", page2)

    def test_list_functions_filters(self):
        out = self._box().execute("list_functions", {"callers_of": "strcpy"})
        self.assertIn("parse", out)
        self.assertNotIn("helper", out)

    def test_list_functions_min_size(self):
        out = self._box().execute("list_functions", {"min_size": 50})
        self.assertIn("parse", out)
        self.assertNotIn("helper", out)

    def test_missing_index_is_an_error_not_a_crash(self):
        empty = Path(tempfile.mkdtemp(prefix="noindex_", dir=REPO))
        try:
            (empty / "spec.json").write_text("{}")
            spec = Spec(name="e", target_dir=empty, binary="x", exec=ExecConfig())
            out = ToolBox(spec, str(REPO)).execute("list_functions", {})
            self.assertTrue(out.startswith("error:"))
            self.assertIn("symbols.json", out)
        finally:
            shutil.rmtree(empty, ignore_errors=True)

    # ---- on-demand function ----
    def test_get_function_returns_metadata_body_and_edges(self):
        out = self._box().execute("get_function", {"name": "parse"})
        self.assertIn("callers: main", out)
        self.assertIn("callees: strcpy", out)
        self.assertIn("char b[16]", out)

    def test_get_function_accepts_an_address(self):
        out = self._box().execute("get_function", {"name": "0x401300"})
        self.assertIn("# helper", out)

    def test_get_function_unknown_name_lists_the_tool(self):
        out = self._box().execute("get_function", {"name": "nope"})
        self.assertTrue(out.startswith("error:"))
        self.assertIn("list_functions", out)

    def test_get_function_body_honours_cap(self):
        out = self._box().execute("get_function", {"name": "parse", "max_chars": 10})
        self.assertIn("body truncated", out)

    def test_failed_decompile_is_a_partial_error(self):
        (self.dir / "decompiled.c").rename(self.dir / "dec.bak")
        try:
            out = self._box().execute("get_function", {"name": "parse"})
            self.assertIn("# parse", out)            # metadata still there
            self.assertIn("decompilation unavailable", out)
        finally:
            (self.dir / "dec.bak").rename(self.dir / "decompiled.c")

    # ---- paged reads ----
    def test_read_file_pages_through_the_whole_artifact(self):
        box = self._box()
        seen, offset = "", 0
        for _ in range(40):
            out = box.execute("read_file", {"path": "decompiled.c", "offset": offset,
                                            "limit": 20})
            self.assertFalse(out.startswith("error:"), out)
            body = out.split("\n", 1)[1] if out.startswith("[") else out
            body = body.split("\n[next offset", 1)[0]
            seen += body
            i = out.find("next offset=")
            if i < 0:
                break
            offset = int(out[i + len("next offset="):].split()[0])
        self.assertEqual(seen, DECOMPILED)

    def test_read_file_offset_past_end(self):
        out = self._box().execute("read_file", {"path": "decompiled.c", "offset": 99999})
        self.assertIn("past end", out)

    def test_read_file_works_with_a_relative_based_spec(self):
        """Regression: containment must be checked on the RESOLVED root.

        `Spec.target_dir` may be relative when built in-process; comparing the
        unresolved value against a resolved parent rejected every valid read.
        """
        rel = self.dir.relative_to(REPO)
        spec = Spec(name="r", target_dir=rel, binary="bin/prog", exec=ExecConfig())
        out = ToolBox(spec, str(REPO)).execute("read_file", {"path": "symbols.json"})
        self.assertFalse(out.startswith("error:"), out)
        self.assertIn("main", out)

    def test_read_file_still_blocks_blind_leaks(self):
        out = self._box("blind").execute("read_file", {"path": "spec.json"})
        self.assertIn("denies", out)

    # ---- schemas expose no recipes ----
    # ---- disassemble paging (lever 2 of the realworld scaling goal: a long
    # function was silently capped at its head, which hid mid-function stores
    # and fed the r05/06 HDR misdiagnosis) ----
    @staticmethod
    def _fake_objdump(n_lines=400):
        head = ["", "Disassembly of section .text:", "",
                "0000000000401000 <big>:"]
        body = [f"  {0x401000 + 4 * i:x}:\t90                   \tnop"
                for i in range(n_lines)]
        tail = ["", "0000000000402000 <other>:",
                "  402000:\t90                   \tnop", ""]
        return "\n".join(head + body + tail)

    def test_disassemble_function_slice_is_paged(self):
        from unittest import mock
        tb = self._box()
        with mock.patch("angrllm.tools.subprocess.run") as run:
            run.return_value = mock.Mock(stdout=self._fake_objdump())
            p1 = tb.execute("disassemble", {"function": "big"})
        # label line + 400 body lines = 401; page 1 shows the head only
        self.assertIn("[big lines 0-150 of 401]", p1)
        self.assertIn("[next offset=150 (251 lines left)]", p1)
        self.assertIn("401000:", p1)          # first instruction visible
        self.assertNotIn("40131f:", p1)       # mid-function NOT in page 1
        self.assertNotIn("<other>:", p1)      # no bleed into the next function

    def test_disassemble_offset_reaches_mid_function(self):
        from unittest import mock
        tb = self._box()
        with mock.patch("angrllm.tools.subprocess.run") as run:
            run.return_value = mock.Mock(stdout=self._fake_objdump())
            p2 = tb.execute("disassemble", {"function": "big", "offset": 150})
        self.assertIn("[big lines 150-300 of 401]", p2)
        self.assertIn("401280:", p2)          # mid-function instruction visible

    def test_disassemble_last_page_has_no_cursor(self):
        from unittest import mock
        tb = self._box()
        with mock.patch("angrllm.tools.subprocess.run") as run:
            run.return_value = mock.Mock(stdout=self._fake_objdump())
            p3 = tb.execute("disassemble", {"function": "big", "offset": 300})
        self.assertIn("[big lines 300-401 of 401]", p3)
        self.assertNotIn("next offset", p3)

    def test_disassemble_offset_beyond_body_is_a_clean_error(self):
        from unittest import mock
        tb = self._box()
        with mock.patch("angrllm.tools.subprocess.run") as run:
            run.return_value = mock.Mock(stdout=self._fake_objdump())
            out = tb.execute("disassemble", {"function": "big", "offset": 500})
        self.assertIn("error", out)
        self.assertIn("401", out)

    def test_index_tools_are_advertised(self):
        names = [s["name"] for s in self._box().schemas()]
        self.assertIn("list_functions", names)
        self.assertIn("get_function", names)
        self.assertNotIn("list_recipes", names)


if __name__ == "__main__":
    unittest.main()
