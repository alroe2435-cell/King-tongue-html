import unittest

from tools.restore_verified_gameplay_methods import METHODS, evidence_gated_candidates
from tools.audit_decompiled_gameplay import method_parameters, normalize_parameters


class ExactSignatureMappingTests(unittest.TestCase):
    def test_extracts_parameters_from_api_signature(self):
        self.assertEqual(
            method_parameters("public void MoveController(float deltaTime, Vector2 direction)"),
            "float deltaTime, Vector2 direction",
        )

    def test_normalizes_whitespace_without_merging_overloads(self):
        first = normalize_parameters("float deltaTime")
        second = normalize_parameters("Vector2 direction")
        self.assertNotEqual(first, second)
        self.assertEqual(normalize_parameters(" float   deltaTime "), "float deltaTime")


class EvidenceGatedCandidateTests(unittest.TestCase):
    def candidate(self, **overrides):
        row = {
            "class": "Player",
            "name": "MoveController",
            "parameters": "float deltaTime",
            "triage": "no_decompiler_markers",
            "api_rvas": ["0x123456"],
        }
        row.update(overrides)
        return row

    def native(self, **overrides):
        row = {
            "class": "Player",
            "rva": "0x123456",
            "status": "decompiled",
            "first_instruction_bytes_match": True,
            "instruction_count_matches": True,
            "output": "Player_MoveController.c",
        }
        row.update(overrides)
        return row

    def test_accepts_unique_clean_native_verified_method(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate()]},
            {"methods": [self.native()]},
        )
        self.assertEqual(result, [("Player", "MoveController", "float deltaTime", "0x123456")])

    def test_rejects_method_with_decompiler_markers(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate(triage="requires_native_review")]},
            {"methods": [self.native()]},
        )
        self.assertEqual(result, [])

    def test_rejects_ambiguous_api_rvas(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate(api_rvas=["0x123456", "0x123457"])]},
            {"methods": [self.native()]},
        )
        self.assertEqual(result, [])

    def test_rejects_native_byte_mismatch(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate()]},
            {"methods": [self.native(first_instruction_bytes_match=False)]},
        )
        self.assertEqual(result, [])

    def test_rejects_native_instruction_mismatch(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate()]},
            {"methods": [self.native(instruction_count_matches=False)]},
        )
        self.assertEqual(result, [])

    def test_rejects_explicit_whitelist_duplicates(self):
        explicit_class, explicit_name, explicit_params = METHODS[0]
        result = evidence_gated_candidates(
            {"methods": [self.candidate(
                **{"class": explicit_class, "name": explicit_name, "parameters": explicit_params}
            )]},
            {"methods": [self.native(**{"class": explicit_class})]},
        )
        self.assertEqual(result, [])

    def test_rejects_duplicate_native_matches(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate()]},
            {"methods": [self.native(), self.native()]},
        )
        self.assertEqual(result, [])


if __name__ == "__main__":
    unittest.main()
