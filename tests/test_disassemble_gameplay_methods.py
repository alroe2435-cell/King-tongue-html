import unittest

from tools.disassemble_gameplay_methods import select_methods


class UnresolvedNativeCallTargetTests(unittest.TestCase):
    def test_exact_unresolved_call_rvas_are_selected_outside_normal_name_filters(self):
        api = {"types": [
            {"name": "Player", "methods": [
                {"signature": "private void MysteryPower()", "rva": "0x8F2384"},
                {"signature": "private void Other()", "rva": "0x8F2388"},
            ]},
            {"name": "Shoot", "methods": [
                {"signature": "public Vector3 LastPoint()", "rva": "0x8FFFF0"},
                {"signature": "private Vector3 HiddenHelper()", "rva": "0x90D6D8"},
                {"signature": "public void Grap(Vector2 point)", "rva": "0x903774"},
            ]},
            {"name": "Feedback", "methods": [
                {"signature": "public void Trigger(Vector2 point)", "rva": "0x8D6BBC"},
            ]},
        ]}
        selected, missing = select_methods(api)
        selected_by_rva = {int(row["rva"], 16): row for row in selected}
        self.assertIn(0x8F2384, selected_by_rva)
        self.assertIn(0x90D6D8, selected_by_rva)
        self.assertIn(0x8D6BBC, selected_by_rva)
        self.assertIn(0x903774, selected_by_rva)
        self.assertIn(0x8F2388, selected_by_rva)
        self.assertIn("full_core_system_audit", selected_by_rva[0x8F2388]["selection_reasons"])
        self.assertEqual(missing, [])
        self.assertIn("unresolved_call_target", selected_by_rva[0x8F2384]["selection_reasons"])


    def test_all_methods_in_core_system_classes_are_selected(self):
        api = {"types": [
            {"name": "Shoot", "methods": [
                {"signature": "private void RareInternalHelper()", "rva": "0x900ABC"}
            ]},
            {"name": "UnrelatedMenu", "methods": [
                {"signature": "private void CosmeticHelper()", "rva": "0x700ABC"}
            ]},
        ]}
        selected, _ = select_methods(api)
        core_rows = [row for row in selected if row["class"] == "Shoot"]
        self.assertEqual(len(core_rows), 1)
        self.assertIn("full_core_system_audit", core_rows[0]["selection_reasons"])
        self.assertNotIn("UnrelatedMenu", [row["class"] for row in selected])

    def test_level_wave_tuning_and_banana_variants_are_in_full_game_audit(self):
        api = {"types": [
            {"name": "LevelData", "methods": [
                {"signature": "public void Validate()", "rva": "0x1001"}
            ]},
            {"name": "WaveData", "methods": [
                {"signature": "public void StartWave()", "rva": "0x1002"}
            ]},
            {"name": "GameplayTweaker", "methods": [
                {"signature": "public void Apply()", "rva": "0x1003"}
            ]},
            {"name": "Bananazooka", "methods": [
                {"signature": "public void Fire()", "rva": "0x1004"}
            ]},
            {"name": "FirePreview", "methods": [
                {"signature": "public void Init(LineRenderer line)", "rva": "0x1005"}
            ]},
        ]}
        selected, _ = select_methods(api)
        selected_classes = {row["class"] for row in selected}
        self.assertTrue({"LevelData", "WaveData", "GameplayTweaker", "Bananazooka", "FirePreview"}.issubset(selected_classes))
        self.assertTrue(all("full_core_system_audit" in row["selection_reasons"] for row in selected if row["class"] != "UnresolvedCallTarget"))

    def test_reports_call_target_when_api_has_no_matching_method(self):
        selected, missing = select_methods({"types": []})
        self.assertEqual(len(selected), 4)
        self.assertTrue(all(row["class"] == "UnresolvedCallTarget" for row in selected))
        self.assertEqual(missing, [0x8D6BBC, 0x8F2384, 0x903774, 0x90D6D8])


if __name__ == "__main__":
    unittest.main()
