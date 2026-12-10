"""Smoke-panel selection and classification tests (no docker, no provider)."""
from __future__ import annotations

import unittest

from bench import juliet100_oracle
from bench.run_juliet100_smoke import (
    PANEL_GROUPS, classify_row, panel_entries, panel_verdict,
)


class PanelEntryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.matrix = juliet100_oracle.build_inventory()
        cls.entries = panel_entries(cls.matrix)

    def test_one_supported_entry_per_group(self):
        self.assertEqual(len(self.entries), len(PANEL_GROUPS))
        self.assertEqual(len({entry["target"] for entry in self.entries}),
                         len(PANEL_GROUPS))
        for prefix, entry in zip(PANEL_GROUPS, self.entries):
            self.assertTrue(entry["target"].startswith(prefix + "_"))
            self.assertIs(entry["supported"], True)
            self.assertEqual(entry["status"], "ready")

    def test_cwe369_panel_entry_is_an_integer_variant(self):
        entry = next(entry for entry in self.entries
                     if entry["target"].startswith("CWE369_"))
        self.assertIn("__int_", entry["target"])
        self.assertEqual(entry["expected_verdict"], "crash_verified")

    def test_unfrozen_or_unvalidated_matrix_is_rejected(self):
        with self.assertRaises(ValueError):
            panel_entries({"frozen": False, "unvalidated_count": 0, "targets": []})
        with self.assertRaises(ValueError):
            panel_entries({"frozen": True, "unvalidated_count": 3, "targets": []})


class ClassifyRowTests(unittest.TestCase):
    def test_solved(self):
        self.assertEqual(classify_row({"solved": True, "attempts": []}), "solved")

    def test_technical_errors_are_not_model_failures(self):
        row = {"solved": False,
               "attempts": [{"final_outcome": "error:provider"}]}
        self.assertEqual(classify_row(row), "technical_error")
        self.assertEqual(classify_row({"solved": False, "attempts": [],
                                       "error": "boom"}), "technical_error")

    def test_ncb_and_unsupported_are_excluded_not_model_failures(self):
        for outcome in ("no_clean_baseline", "unsupported:socket_input"):
            with self.subTest(outcome=outcome):
                row = {"solved": False, "attempts": [{"final_outcome": outcome}]}
                self.assertEqual(classify_row(row), "excluded")

    def test_fachliche_misses_are_model_failures(self):
        for outcome in ("false_positive", "stuck:no_result", "inconclusive:no_result"):
            with self.subTest(outcome=outcome):
                row = {"solved": False, "attempts": [{"final_outcome": outcome}]}
                self.assertEqual(classify_row(row), "model_failure")


class PanelVerdictTests(unittest.TestCase):
    def test_passed_only_when_nothing_failed_or_broke(self):
        self.assertEqual(panel_verdict({"a": "solved", "b": "excluded"}), "passed")
        self.assertEqual(panel_verdict({"a": "solved", "b": "model_failure"}), "failed")
        self.assertEqual(panel_verdict({"a": "solved", "b": "technical_error"}),
                         "blocked:technical")
        # a model failure outranks a technical error on the same panel
        self.assertEqual(panel_verdict({"a": "technical_error", "b": "model_failure"}),
                         "failed")


if __name__ == "__main__":
    unittest.main()
