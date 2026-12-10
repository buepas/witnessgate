import unittest

from bench import juliet100_oracle as oracle


class Juliet100OracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.matrix = oracle.build_inventory()

    def test_inventory_maps_every_selected_target_to_one_source(self):
        targets = self.matrix["targets"]
        self.assertEqual(len(targets), 100)
        self.assertEqual(len({entry["target"] for entry in targets}), 100)
        for entry in targets:
            self.assertEqual(len(entry["source_sha256"]), 64)
            self.assertEqual(len(entry["target_binary_sha256"]), 64)
            self.assertEqual(len(entry["spec_sha256"]), 64)

    def test_supported_set_is_frozen_only_when_fully_validated(self):
        # Invariant: frozen requires zero unvalidated targets (enforced by
        # bench.juliet100_oracle.main, which freezes only a complete,
        # fully passed validation). The current snapshot is frozen.
        self.assertEqual(self.matrix["unvalidated_count"], 0)
        self.assertTrue(self.matrix["frozen"])
        self.assertEqual(self.matrix["supported_count"], 85)
        self.assertEqual(self.matrix["unsupported_count"], 15)

    def test_ready_entries_have_complete_evaluator_contracts(self):
        for entry in self.matrix["targets"]:
            if entry["status"] != "ready":
                continue
            self.assertIsNotNone(entry["known_trigger_hex"])
            self.assertTrue(bytes.fromhex(entry["known_trigger_hex"]))
            self.assertTrue(bytes.fromhex(entry["benign_input_hex"]))
            self.assertIsNotNone(entry["expected_verdict"])
            self.assertIn(entry["oracle_kind"], {"asan", "ubsan"})

    def test_validation_requires_expected_bad_and_clean_good_verdicts(self):
        entry = next(entry for entry in self.matrix["targets"]
                     if entry["target"] == "CWE190_Integer_Overflow__int_fgets_add_01")
        self.assertTrue(oracle.validation_passed(entry, "verified", "false_positive"))
        self.assertFalse(oracle.validation_passed(entry, "verified", "verified"))
        self.assertFalse(oracle.validation_passed(entry, "crash_verified", "false_positive"))

    def test_integer_trigger_is_signed_max_and_uses_ubsan(self):
        entry = next(entry for entry in self.matrix["targets"]
                     if entry["target"] == "CWE190_Integer_Overflow__int_fgets_add_01")
        self.assertEqual(bytes.fromhex(entry["known_trigger_hex"]), b"2147483647\n")
        self.assertEqual(entry["claim"], {"type": "int_overflow"})
        self.assertEqual(entry["oracle_kind"], "ubsan")

    def test_all_integer_targets_have_signed_boundary_triggers(self):
        entries = [entry for entry in self.matrix["targets"]
                   if entry["target"].startswith(("CWE190", "CWE191"))]
        self.assertEqual(len(entries), 40)
        for entry in entries:
            self.assertEqual(entry["status"], "ready")
            self.assertTrue(entry["supported"])
            self.assertEqual(entry["oracle_kind"], "ubsan")
            expected = b"65536\n" if "_square_" in entry["target"] else (
                b"2147483647\n" if entry["target"].startswith("CWE190") else b"-2147483648\n")
            self.assertEqual(bytes.fromhex(entry["known_trigger_hex"]), expected)

    def test_remaining_targets_have_explicit_proof_boundaries(self):
        entries = {entry["target"]: entry for entry in self.matrix["targets"]}
        for name, entry in entries.items():
            if "socket" in name:
                self.assertEqual(entry["expected_verdict"], "unsupported:socket_input")
                self.assertFalse(entry["supported"])
            elif name.startswith("CWE369") and "__int_" in name:
                self.assertEqual(entry["expected_verdict"], "crash_verified")
                self.assertTrue(entry["supported"])
            elif name.startswith(("CWE123", "CWE617")):
                self.assertEqual(entry["expected_verdict"], "no_clean_baseline")
                self.assertFalse(entry["supported"])
            elif name.startswith("CWE369"):
                self.assertEqual(entry["expected_verdict"], "false_positive")
                self.assertFalse(entry["supported"])

    def test_format_targets_use_the_validated_printf_payload(self):
        entries = [entry for entry in self.matrix["targets"]
                   if entry["target"].startswith("CWE134")]
        self.assertEqual(len(entries), 15)
        for entry in entries:
            self.assertEqual(entry["status"], "ready")
            self.assertTrue(entry["supported"])
            self.assertEqual(entry["claim"], {"type": "crash"})
            self.assertEqual(entry["expected_verdict"], "crash_verified")
            self.assertEqual(bytes.fromhex(entry["known_trigger_hex"]), b"%s" * 45)

    def test_memory_targets_use_index_and_direction_specific_claims(self):
        entries = [entry for entry in self.matrix["targets"]
                   if entry["target"].startswith(("CWE121", "CWE122", "CWE124", "CWE126", "CWE127"))]
        self.assertEqual(len(entries), 25)
        for entry in entries:
            if "socket" in entry["target"]:
                self.assertEqual(entry["status"], "ready")
                self.assertFalse(entry["supported"])
                self.assertEqual(entry["expected_verdict"], "unsupported:socket_input")
                continue
            self.assertEqual(entry["status"], "ready")
            self.assertEqual(entry["oracle_kind"], "asan")
            name = entry["target"]
            if name.startswith(("CWE126", "CWE127")):
                self.assertEqual(entry["claim"], {"type": "oob_read"})
            else:
                self.assertEqual(entry["claim"], {"type": "oob_write"})
            expected = b"-1\n" if name.startswith(("CWE124", "CWE127")) else b"10\n"
            self.assertEqual(bytes.fromhex(entry["known_trigger_hex"]), expected)


if __name__ == "__main__":
    unittest.main()
