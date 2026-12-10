"""Final-report assembly tests (no docker, no replay)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bench.final_juliet100_report import combine_rows


def _write_run(root: Path, run_id: str, rows: list[dict]) -> None:
    d = root / run_id
    d.mkdir(parents=True)
    (d / "supported_results.json").write_text(json.dumps({"rows": rows}))


class CombineRowsTests(unittest.TestCase):
    def test_later_runs_override_per_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_run(root, "run_a", [{"target": "t1", "solved": False},
                                       {"target": "t2", "solved": True}])
            _write_run(root, "run_b", [{"target": "t1", "solved": True}])
            combined = combine_rows(root, ["run_a", "run_b"])
            self.assertTrue(combined["t1"]["solved"])   # overridden by run_b
            self.assertTrue(combined["t2"]["solved"])   # carried from run_a

    def test_missing_results_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                combine_rows(Path(tmp), ["no_such_run"])

    def test_rows_without_target_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_run(root, "run_a", [{"solved": True}, {"target": "t1", "solved": True}])
            self.assertEqual(set(combine_rows(root, ["run_a"])), {"t1"})


if __name__ == "__main__":
    unittest.main()
