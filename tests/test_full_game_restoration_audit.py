import json
import tempfile
import unittest
from pathlib import Path

from tools.audit_full_game_restoration import DOMAINS, build_report
from tools.audit_cross_system_gameplay import CORE_CLASSES


class WholeGameRestorationAuditTests(unittest.TestCase):
    def test_every_audited_original_class_belongs_to_a_game_system(self):
        domain_classes = set().union(*DOMAINS.values())
        self.assertEqual(domain_classes, set(CORE_CLASSES))

    def write_json(self, root, relative, value):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")

    def test_reports_all_domains_and_separates_native_evidence_from_restoration(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_json(root, "cross-system-gameplay-audit/cross-system-gameplay-audit.json", {
                "methods": [
                    {"class": "Player", "method": "Update", "parameters": "", "native_verified": True,
                     "source_audit": "no_decompiler_markers", "restoration_status": "not_restored"},
                    {"class": "Shoot", "method": "Grap", "parameters": "Vector2 target", "native_verified": True,
                     "source_audit": "has_decompiler_markers", "restoration_status": "not_restored"},
                    {"class": "Save", "method": "SaveData", "parameters": "", "native_verified": True,
                     "source_audit": "no_decompiler_markers", "restoration_status": "already_restored"},
                    {"class": "Mob", "method": "Freeze", "parameters": "", "native_verified": False,
                     "source_audit": "missing_or_ambiguous", "restoration_status": "not_restored"},
                ]
            })
            self.write_json(root, "verified-gameplay-restoration.json", {
                "methods": [
                    {"class": "Save", "method": "SaveData", "parameters": "", "status": "already_restored"}
                ]
            })
            self.write_json(root, "assetripper-scene-script-inventory.json", {
                "mono_behaviour_component_count": 22,
                "persistent_ui_event_count": 7,
            })
            report = build_report(root)

            self.assertEqual(report["status"], "diagnostic_only")
            self.assertFalse(report["playable"])
            self.assertEqual(report["method_coverage"]["total_core_methods"], 4)
            self.assertEqual(report["method_coverage"]["restored_methods"], 1)
            self.assertEqual(report["method_coverage"]["native_verified_methods"], 3)
            self.assertEqual(report["method_coverage"]["pending_methods"], 3)
            domains = {row["domain"]: row for row in report["domains"]}
            self.assertEqual(domains["save_and_progression"]["restored_count"], 1)
            self.assertEqual(domains["tongue_and_physics"]["pending_count"], 1)
            self.assertEqual(domains["enemy_ai_and_spawning"]["native_verified_count"], 0)
            self.assertIn("tongue_and_physics", report["pending_domains"])
            self.assertEqual(report["serialized_scene_script_components"], 22)
            self.assertEqual(report["persistent_ui_event_calls"], 7)

    def test_verified_auto_property_accessors_count_as_restored(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_json(root, "cross-system-gameplay-audit/cross-system-gameplay-audit.json", {
                "methods": [
                    {"class": "Player", "method": "get_shoot", "parameters": "", "native_verified": True,
                     "source_audit": "missing_or_ambiguous", "restoration_status": "not_restored"},
                    {"class": "Player", "method": "set_shoot", "parameters": "Shoot value", "native_verified": True,
                     "source_audit": "missing_or_ambiguous", "restoration_status": "not_restored"},
                ]
            })
            self.write_json(root, "verified-gameplay-restoration.json", {"methods": []})
            self.write_json(root, "verified-auto-property-accessors.json", {
                "methods": [
                    {"class": "Player", "method": "get_shoot", "parameters": "", "status": "already_restored_auto_property"}
                ]
            })
            report = build_report(root)

            self.assertEqual(report["auto_property_accessor_count"], 1)
            self.assertEqual(report["method_coverage"]["restored_methods"], 1)
            self.assertEqual(report["method_coverage"]["pending_methods"], 1)



    def test_verified_constant_overrides_count_as_restored(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_json(root, "cross-system-gameplay-audit/cross-system-gameplay-audit.json", {
                "methods": [
                    {"class": "BananaDino", "method": "get_rotationLerpSpeed", "parameters": "",
                     "native_verified": True, "source_audit": "missing_or_ambiguous",
                     "restoration_status": "not_restored"},
                    {"class": "BananaDino", "method": "get_hitSnd", "parameters": "",
                     "native_verified": True, "source_audit": "missing_or_ambiguous",
                     "restoration_status": "not_restored"},
                ]
            })
            self.write_json(root, "verified-gameplay-restoration.json", {"methods": []})
            self.write_json(root, "verified-constant-overrides.json", {
                "methods": [
                    {"class": "BananaDino", "method": "get_rotationLerpSpeed", "parameters": "",
                     "status": "already_restored_constant_override"}
                ]
            })
            report = build_report(root)
            self.assertEqual(report["verified_constant_override_count"], 1)
            self.assertEqual(report["method_coverage"]["restored_methods"], 1)
            self.assertEqual(report["method_coverage"]["pending_methods"], 1)


    def test_nested_save_data_methods_are_counted_in_save_progression(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_json(root, "cross-system-gameplay-audit/cross-system-gameplay-audit.json", {
                "methods": [
                    {"class": "Save.Data", "method": "get_levelCompletedCount", "parameters": "",
                     "native_verified": True, "source_audit": "missing_or_ambiguous",
                     "restoration_status": "not_restored"},
                    {"class": "Save.Data", "method": "get_medalCount", "parameters": "",
                     "native_verified": True, "source_audit": "missing_or_ambiguous",
                     "restoration_status": "not_restored"},
                ]
            })
            self.write_json(root, "verified-gameplay-restoration.json", {"methods": []})
            report = build_report(root)
            save = next(row for row in report["domains"] if row["domain"] == "save_and_progression")
            self.assertEqual(save["method_count"], 2)
            self.assertEqual(save["classes"], ["Save.Data"])
            self.assertEqual(save["pending_count"], 2)


    def test_verified_save_progression_methods_count_as_restored(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_json(root, "cross-system-gameplay-audit/cross-system-gameplay-audit.json", {
                "methods": [
                    {"class": "Save", "method": "GetWorldFor", "parameters": "",
                     "native_verified": True, "source_audit": "missing_or_ambiguous",
                     "restoration_status": "not_restored"},
                ]
            })
            self.write_json(root, "verified-gameplay-restoration.json", {"methods": []})
            self.write_json(root, "verified-save-progression-restoration.json", {
                "methods": [
                    {"class": "Save", "method": "GetWorldFor", "parameters": "",
                     "status": "restored_from_verified_native"}
                ]
            })
            report = build_report(root)
            save = next(row for row in report["domains"] if row["domain"] == "save_and_progression")
            self.assertEqual(report["verified_save_progression_method_count"], 1)
            self.assertEqual(report["method_coverage"]["restored_methods"], 1)
            self.assertEqual(save["restored_count"], 1)


    def test_verified_game_state_methods_count_as_restored(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_json(root, "cross-system-gameplay-audit/cross-system-gameplay-audit.json", {
                "methods": [
                    {"class": "GameState", "method": "LastOne", "parameters": "",
                     "native_verified": True, "source_audit": "missing_or_ambiguous",
                     "restoration_status": "not_restored"},
                ]
            })
            self.write_json(root, "verified-gameplay-restoration.json", {"methods": []})
            self.write_json(root, "verified-game-state-restoration.json", {
                "methods": [
                    {"class": "GameState", "method": "LastOne", "parameters": "",
                     "status": "restored_from_verified_native"}
                ]
            })
            report = build_report(root)
            flow = next(row for row in report["domains"] if row["domain"] == "game_flow_and_levels")
            self.assertEqual(report["verified_game_state_method_count"], 1)
            self.assertEqual(report["method_coverage"]["restored_methods"], 1)
            self.assertEqual(flow["restored_count"], 1)


    def test_restoration_lookup_keeps_overloads_separate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.write_json(root, "cross-system-gameplay-audit/cross-system-gameplay-audit.json", {
                "methods": [
                    {"class": "Shoot", "method": "Init", "parameters": "", "native_verified": True,
                     "source_audit": "no_decompiler_markers"},
                    {"class": "Shoot", "method": "Init", "parameters": "GameObject source", "native_verified": True,
                     "source_audit": "no_decompiler_markers"},
                ]
            })
            self.write_json(root, "verified-gameplay-restoration.json", {
                "methods": [
                    {"class": "Shoot", "method": "Init", "parameters": "", "status": "already_restored"}
                ]
            })
            report = build_report(root)
            tongue = next(row for row in report["domains"] if row["domain"] == "tongue_and_physics")
            self.assertEqual(tongue["method_count"], 2)
            self.assertEqual(tongue["restored_count"], 1)
            self.assertEqual(tongue["pending_count"], 1)
            self.assertEqual(report["recovery_queue"][0]["parameters"], "GameObject source")


if __name__ == "__main__":
    unittest.main()
