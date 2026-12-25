import unittest

from tools.audit_cross_system_gameplay import CORE_CLASSES, build_report, signature_parts
from tools.audit_decompiled_gameplay import CORE as SOURCE_AUDIT_FILES
from tools.disassemble_gameplay_methods import FULL_AUDIT_CLASSES
from tools.restore_verified_gameplay_methods import ALLOWED_CLASSES


class CrossSystemGameplayAuditTests(unittest.TestCase):
    def test_all_core_classes_are_consistent_across_source_native_and_coverage_audits(self):
        source_classes = {name.removesuffix(".cs") for name in SOURCE_AUDIT_FILES}
        self.assertEqual(source_classes, set(CORE_CLASSES))
        self.assertEqual(source_classes, FULL_AUDIT_CLASSES)
        self.assertEqual(source_classes, ALLOWED_CLASSES)

    def test_signature_parser_preserves_overload_parameters(self):
        self.assertEqual(
            signature_parts("public void Move(float deltaTime, Vector2 direction)"),
            ("Move", "float deltaTime, Vector2 direction"),
        )

    def test_cross_system_join_uses_exact_class_signature_and_rva(self):
        api = {"types": [{"name": "Game.Player", "methods": [
            {"signature": "public void Move(float deltaTime)", "rva": "0x1000"},
            {"signature": "public void Move(Vector2 direction)", "rva": "0x2000"},
        ]}]}
        audit = {"methods": [
            {"class": "Player", "name": "Move", "parameters": "float deltaTime", "triage": "no_decompiler_markers"},
            {"class": "Player", "name": "Move", "parameters": "Vector2 direction", "triage": "requires_native_review"},
        ]}
        native = {"methods": [
            {"class": "Player", "rva": "0x1000", "status": "decompiled", "instruction_count": 3},
            {"class": "Player", "rva": "0x2000", "status": "decompiled", "instruction_count": 5},
        ]}
        ghidra = {"methods": [
            {"class": "Player", "rva": "0x1000", "status": "decompiled", "first_instruction_bytes_match": True, "instruction_count_matches": True},
            {"class": "Player", "rva": "0x2000", "status": "decompiled", "first_instruction_bytes_match": False, "instruction_count_matches": True},
        ]}
        restoration = {"methods": [
            {"class": "Player", "method": "Move", "parameters": "float deltaTime", "status": "restored_from_verified_source"}
        ]}
        report = build_report(api, audit, native, ghidra, restoration)
        self.assertEqual(len(report["methods"]), 2)
        by_parameters = {row["parameters"]: row for row in report["methods"]}
        verified = by_parameters["float deltaTime"]
        unverified = by_parameters["Vector2 direction"]
        self.assertTrue(verified["native_verified"])
        self.assertEqual(verified["restoration_status"], "restored_from_verified_source")
        self.assertFalse(unverified["native_verified"])
        self.assertEqual(unverified["source_audit"], "requires_native_review")

    def test_duplicate_audit_rows_are_not_treated_as_verified(self):
        api = {"types": [{"name": "Player", "methods": [
            {"signature": "public void Spawn()", "rva": "0x1234"}
        ]}]}
        audit = {"methods": [
            {"class": "Player", "name": "Spawn", "parameters": "", "triage": "no_decompiler_markers"},
            {"class": "Player", "name": "Spawn", "parameters": "", "triage": "no_decompiler_markers"},
        ]}
        report = build_report(api, audit, {}, {}, {})
        self.assertEqual(report["methods"][0]["source_audit"], "missing_or_ambiguous")


if __name__ == "__main__":
    unittest.main()
