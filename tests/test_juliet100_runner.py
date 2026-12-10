import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bench import run_juliet100_interactive as runner


def _row(name, solved):
    return {
        "target": name, "solved": solved, "runtime_s": 1.0,
        "attempts": [{
            "usd": 0.01, "turns": 1, "success": solved,
            "loop_metrics": {"first_shot_success": solved, "refinement_success": False},
        }],
    }


class Juliet100RunnerTests(unittest.TestCase):
    @unittest.skipUnless(runner.JULIET.exists(), "Juliet corpus not generated locally")
    def test_selection_contains_exact_stratified_cohort(self):
        targets = runner.selected_targets()
        self.assertEqual(len(targets), 100)
        for prefix, count, _step in runner.COHORT:
            self.assertEqual(sum(path.name.startswith(prefix + "_") for path in targets), count)

    def test_combined_results_are_atomic_and_deduplicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "combined_results.json"
            previous = [_row("a", True)]
            current = [_row("b", False)]
            report = runner._write_combined(path, previous, current, {}, running=True)
            self.assertEqual(report["completed_targets"], 2)
            self.assertEqual(report["solved"], 1)
            self.assertFalse(report["progress"]["complete"])
            self.assertFalse(path.with_suffix(".tmp").exists())

            replacement = [_row("a", False)]
            report = runner._write_combined(path, [], previous + current + replacement,
                                            {}, running=False)
            self.assertEqual(report["completed_targets"], 2)
            self.assertEqual(report["solved"], 0)
            self.assertFalse(next(row for row in report["rows"]
                                  if row["target"] == "a")["solved"])

    def test_resume_prefers_combined_and_ignores_unknown_target_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "results.json").write_text('{"rows": []}')
            (root / "combined_results.json").write_text(json.dumps({
                "rows": [_row("a", True), _row("old", False)]}))
            targets = [Path("/synthetic/a"), Path("/synthetic/b")]
            previous = runner._load_previous(root, targets)
            self.assertEqual([row["target"] for row in previous], ["a"])

    @unittest.skipUnless(runner.JULIET.exists(), "Juliet corpus not generated locally")
    def test_chunked_resume_dry_run_never_calls_testbench(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = runner.selected_targets()[0].name
            (root / "results.json").write_text(json.dumps({"rows": [_row(first, True)]}))
            with mock.patch.object(runner, "run_testbench") as execute:
                runner.main(["--resume-from", str(root), "--chunk-size", "1"])
            execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
