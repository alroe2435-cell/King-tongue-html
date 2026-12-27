import json
import tempfile
import unittest
from pathlib import Path

from tools.restore_verified_save_progression import restore_save_progression


class VerifiedSaveProgressionTests(unittest.TestCase):
    def test_restores_save_and_level_data_from_matching_native_and_ghidra_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
            project.mkdir(parents=True)
            (root / "native-gameplay-disassembly").mkdir()
            (root / "ghidra-gameplay").mkdir()
            save_source = project / "Save.cs"
            save_source.write_text(
                "using System.Collections.Generic;\nusing System;\n"
                "public class Save\n{\n"
                "    private class Data\n    {\n"
                "        public List<int> availablePlayers;\n"
                "        public List<LevelData> levels;\n"
                "        public int levelCompletedCount => 0;\n"
                "        public int medalCount => 0;\n"
                "        public bool MergeWith(Data data) { return false; }\n"
                "        public LevelData GetLevel(int id) { return null; }\n"
                "    }\n"
                "    private Data data;\n"
                "    private List<int> levelsToSubmitScore;\n"
                "    private List<int> levelsToSubmitTime;\n"
                "    private List<int> achievmentsToSubmit;\n"
                "    private int preferredPlayer;\n"
                "    private bool needSerialize;\n"
                "    public Save()\n    {\n"
                "        data = new Data();\n"
                "        data.availablePlayers = new List<int> { 0 };\n"
                "        data.levels = new List<LevelData>();\n"
                "        for (int index = 1; index <= TOTAL_LEVEL; index++)\n"
                "        {\n"
                "            LevelData level = new LevelData(index);\n"
                "            level.id = index;\n"
                "            data.levels.Add(level);\n"
                "        }\n"
                "    }\n"
                "    public void ResetData(int levelCompletedCount) { }\n"
                "    public static int GetWorldFor(int level) { return 0; }\n"
                "    public int GetAvailableWorldCount() { return 0; }\n"
                "    public int GetNextRewardMedalCount() { return 0; }\n"
                "    private void SetPlayerAvailable(int player) { }\n"
                "    private void CheckIntegrity() { }\n"
                "    private void LocalSave() { }\n"
                "}\n",
                encoding="utf-8",
            )
            level_source = project / "LevelData.cs"
            level_source.write_text(
                "public class LevelData\n{\n"
                "    public int id;\n"
                "    public bool hasScoreMedal;\n"
                "    public bool hasTimeMedal;\n"
                "    public int highScore;\n"
                "    public int bestTime;\n"
                "    public int medalCount => 0;\n"
                "    public LevelData(int id) { }\n"
                "    public bool MergeWith(LevelData level) { return false; }\n"
                "}\n",
                encoding="utf-8",
            )

            evidence = [
                ("Save", "0x8fb474", "(param_1 + -1) / 10 + 1"),
                ("Save", "0x8fb7ec", "iVar1 = iVar1 / 10\niVar1 = 3\nreturn iVar1 + 1"),
                ("Save", "0x8fbbcc", "iVar1 / 10\niVar1 = 0x78\nreturn iVar1"),
                ("Save.Data", "0x8fc3a8", "*(long *)(param_1 + 0x18)\nreturn"),
                ("Save.Data", "0x8fbac8", "return"),
                ("Save.Data.<>c", "0x8fd688", "*(byte *)(param_1 + 0x14)\n*(byte *)(param_1 + 0x15)"),
                ("Save.Data", "0x8fb39c", "levels at 0x18"),
                ("Save.Data.<>c__DisplayClass5_0", "0x8fd6ac", "closure id at 0x10"),
                ("Save.Data", "0x8f99e8", "param_1 + 0x10\nparam_1 + 0x18"),
                ("Save", "0x8f823c", "Save_public_void_ResetData_int_levelCompletedCount_8F8B5C(param_1,0)"),
                ("Save", "0x8f8b5c", "FUN_019c0568\nFUN_019c04e0\nSave_private_bool_CheckIntegrity_8F8FFC\nSave_private_void_LocalSave_8F9AE8"),
                ("LevelData", "0x8fc3f0", "param_1 + 0x14\nparam_1 + 0x15\n+ 1"),
                ("LevelData", "0x8f9ac0", "param_1 + 0x10\nparam_2"),
                ("LevelData", "0x8fd588", "param_1 + 0x14\nparam_1 + 0x15\nparam_1 + 0x18\nparam_1 + 0x1c"),
            ]
            native_rows, ghidra_rows = [], []
            for i, (cls, rva, body) in enumerate(evidence):
                output = f"evidence_{i}.c"
                (root / "ghidra-gameplay" / output).write_text(body, encoding="utf-8")
                native_rows.append({"class": cls, "rva": rva, "instruction_count": 2})
                ghidra_rows.append({
                    "class": cls, "rva": rva, "status": "decompiled",
                    "first_instruction_bytes_match": True,
                    "instruction_count_matches": True, "output": output,
                })
            (root / "native-gameplay-disassembly/native-gameplay-disassembly.json").write_text(
                json.dumps({"status": "success", "methods": native_rows}), encoding="utf-8"
            )
            (root / "ghidra-gameplay/ghidra-gameplay-summary.json").write_text(
                json.dumps({"methods": ghidra_rows}), encoding="utf-8"
            )

            report = restore_save_progression(root)
            save_updated = save_source.read_text(encoding="utf-8")
            level_updated = level_source.read_text(encoding="utf-8")
            methods = {(row["class"], row["method"]) for row in report}

            expected = {
                ("Save", "GetWorldFor"),
                ("Save", "GetAvailableWorldCount"),
                ("Save", "GetNextRewardMedalCount"),
                ("Save", "ResetData"),
                ("Save", ".ctor"),
                ("Save.Data", "get_levelCompletedCount"),
                ("Save.Data", "get_medalCount"),
                ("Save.Data", "GetLevel"),
                ("Save.Data", ".ctor"),
                ("LevelData", "get_medalCount"),
                ("LevelData", ".ctor"),
                ("LevelData", "MergeWith"),
            }
            self.assertTrue(expected.issubset(methods))
            self.assertIn("return (level - 1) / LEVEL_COUNT_PER_WORLD + 1;", save_updated)
            self.assertIn("return Math.Min(data.levelCompletedCount / LEVEL_COUNT_PER_WORLD, TOTAL_WORLD - 1) + 1;", save_updated)
            self.assertIn("return Math.Min((data.medalCount / MEDAL_COUNT_FOR_REWARD) * MEDAL_COUNT_FOR_REWARD + MEDAL_COUNT_FOR_REWARD, TOTAL_MEDAL);", save_updated)
            self.assertIn("levelCompletedCount => levels.Count;", save_updated)
            self.assertIn("medalCount => levels.Sum(level => level.medalCount);", save_updated)
            self.assertIn("return levels.Find(level => level.id == id);", save_updated)
            self.assertIn("levelsToSubmitScore.Clear();", save_updated)
            self.assertIn("UnityEngine.Random.Range(5, 150)", save_updated)
            self.assertNotIn("for (int index = 1; index <= TOTAL_LEVEL; index++)", save_updated)
            self.assertIn("using System.Linq;", save_updated)
            self.assertIn("medalCount => (hasScoreMedal ? 1 : 0) + (hasTimeMedal ? 1 : 0) + 1;", level_updated)
            self.assertIn("this.id = id;", level_updated)
            self.assertIn("if (level.hasScoreMedal && !hasScoreMedal)", level_updated)
            self.assertIn("if (level.bestTime < bestTime)", level_updated)

    def test_refuses_to_patch_when_native_bytes_are_not_verified(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
            project.mkdir(parents=True)
            (root / "native-gameplay-disassembly").mkdir()
            (root / "ghidra-gameplay").mkdir()
            source = project / "Save.cs"
            original = "public class Save { public static int GetWorldFor(int level) { return 0; } }"
            source.write_text(original, encoding="utf-8")
            (root / "native-gameplay-disassembly/native-gameplay-disassembly.json").write_text(
                json.dumps({"status": "success", "methods": [{"class": "Save", "rva": "0x8fb474", "instruction_count": 2}]}),
                encoding="utf-8",
            )
            (root / "ghidra-gameplay/ghidra-gameplay-summary.json").write_text(
                json.dumps({"methods": [{"class": "Save", "rva": "0x8fb474", "status": "decompiled",
                                         "first_instruction_bytes_match": False,
                                         "instruction_count_matches": True, "output": "missing.c"}]}),
                encoding="utf-8",
            )
            self.assertEqual(restore_save_progression(root), [])
            self.assertEqual(source.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
