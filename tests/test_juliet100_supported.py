"""Supported-set selection, verdict and resume tests (no docker, no provider)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bench import juliet100_oracle
from bench.run_juliet100_supported import (
    EXPECTED_SUPPORTED, _load_previous, completed_targets, main, run_verdict,
    supported_entries,
)


class SupportedEntryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.matrix = juliet100_oracle.build_inventory()
        cls.entries = supported_entries(cls.matrix)

    def test_exactly_the_frozen_supported_set(self):
        self.assertEqual(len(self.entries), EXPECTED_SUPPORTED)
        for entry in self.entries:
            self.assertIs(entry["supported"], True)
            self.assertEqual(entry["status"], "ready")
        self.assertEqual(len({entry["target"] for entry in self.entries}),
                         EXPECTED_SUPPORTED)

    def test_unsupported_groups_stay_out(self):
        # CWE123/CWE617 are fully unsupported; CWE369 contributes only its
        # supported integer variants.
        names = [entry["target"] for entry in self.entries]
        self.assertFalse(any(name.startswith("CWE123_") for name in names))
        self.assertFalse(any(name.startswith("CWE617_") for name in names))
        for name in names:
            if name.startswith("CWE369_"):
                self.assertIn("__int_", name)

    def test_unfrozen_or_unvalidated_matrix_is_rejected(self):
        with self.assertRaises(ValueError):
            supported_entries({"frozen": False, "unvalidated_count": 0, "targets": []})
        with self.assertRaises(ValueError):
            supported_entries({"frozen": True, "unvalidated_count": 2, "targets": []})

    def test_a_changed_supported_count_is_rejected(self):
        matrix = {"frozen": True, "unvalidated_count": 0,
                  "targets": [{"supported": True, "target": "X"}]}
        with self.assertRaises(ValueError):
            supported_entries(matrix)


class RunVerdictTests(unittest.TestCase):
    def test_only_all_solved_passes(self):
        self.assertEqual(run_verdict({"a": "solved", "b": "solved"}), "passed")
        self.assertEqual(run_verdict({"a": "solved", "b": "model_failure"}), "failed")
        self.assertEqual(run_verdict({"a": "solved", "b": "technical_error"}),
                         "blocked:technical")
        self.assertEqual(run_verdict({"a": "solved", "b": "excluded"}),
                         "incomplete:excluded")
        # a model failure outranks a technical error, as on the panel
        self.assertEqual(run_verdict({"a": "technical_error", "b": "model_failure"}),
                         "failed")


class ResumeTests(unittest.TestCase):
    def setUp(self):
        self.matrix = juliet100_oracle.build_inventory()
        self.entries = supported_entries(self.matrix)
        self.sha = juliet100_oracle._sha256(juliet100_oracle.MATRIX)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _write(self, payload: dict) -> Path:
        (self.root / "supported_results.json").write_text(json.dumps(payload))
        return self.root

    def _payload(self, rows, **overrides):
        payload = {
            "matrix_sha256": self.sha,
            "targets": [entry["target"] for entry in self.entries],
            "rows": rows,
        }
        payload.update(overrides)
        return payload

    def test_no_resume_source_carries_nothing(self):
        self.assertEqual(_load_previous(None, self.entries), [])

    def test_missing_results_file_is_rejected(self):
        with self.assertRaises(FileNotFoundError):
            _load_previous(self.root, self.entries)

    def test_matrix_mismatch_is_rejected(self):
        source = self._write(self._payload([], matrix_sha256="0" * 64))
        with self.assertRaises(ValueError):
            _load_previous(source, self.entries)

    def test_selection_mismatch_is_rejected(self):
        source = self._write(self._payload([], targets=["only_one"]))
        with self.assertRaises(ValueError):
            _load_previous(source, self.entries)

    def test_unknown_or_duplicate_rows_are_rejected(self):
        row = {"target": self.entries[0]["target"], "solved": True}
        source = self._write(self._payload([row, row]))
        with self.assertRaises(ValueError):
            _load_previous(source, self.entries)
        source = self._write(self._payload([{"target": "Nope", "solved": True}]))
        with self.assertRaises(ValueError):
            _load_previous(source, self.entries)

    def test_completed_rows_are_carried(self):
        rows = [{"target": entry["target"], "solved": True}
                for entry in self.entries[:5]]
        source = self._write(self._payload(rows))
        self.assertEqual(_load_previous(source, self.entries), rows)


class CompletedTargetsTests(unittest.TestCase):
    def test_technical_errors_are_rerun_everything_else_is_final(self):
        rows = [
            {"target": "solved_t", "solved": True, "attempts": []},
            {"target": "mf_t", "solved": False,
             "attempts": [{"final_outcome": "stuck:no_result"}]},
            {"target": "excl_t", "solved": False,
             "attempts": [{"final_outcome": "no_clean_baseline"}]},
            {"target": "te_t", "solved": False,
             "attempts": [{"final_outcome": "error:provider"}]},
            {"target": "te2_t", "solved": False, "attempts": [], "error": "boom"},
        ]
        self.assertEqual(completed_targets(rows), {"solved_t", "mf_t", "excl_t"})


class DryRunTests(unittest.TestCase):
    def test_dry_run_prints_and_creates_nothing(self):
        run_id = "test_supported_dry_run_never_created"
        out = Path(__file__).resolve().parent.parent / "bench" / "results" / run_id
        self.assertFalse(out.exists())
        self.assertEqual(main(["--run-id", run_id]), 0)
        self.assertFalse(out.exists())

    def test_only_filter_selects_matching_targets(self):
        import contextlib, io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["--run-id", "test_only_filter_never_created",
                                   "--only", "fscanf_multiply_31",
                                   "--only", "fscanf_multiply_01"]), 0)
        self.assertIn("SUPPORTED=2", buf.getvalue())

    def test_only_filter_rejects_empty_matches(self):
        with self.assertRaises(ValueError):
            main(["--run-id", "test_only_filter_never_created",
                  "--only", "no_such_target_xyz"])


if __name__ == "__main__":
    unittest.main()
