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
                "        public bool isInfiniteLevelAvailable;\n"
                "        public bool infiniteLevelPlayed;\n"
                "        public int infiniteLevelHighScore;\n"
                "        public int infiniteLevelHighestWave;\n"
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
                "    private bool iCloudGameUidReceived;\n"
                "    private string iCloudGameUid;\n"
                "    public void ResetData(int levelCompletedCount) { }\n"
                "    private bool CheckIntegrity() { return false; }\n"
                "    private int GetMedalCountForWorld(int world) { return 0; }\n"
                "    public bool IsLevelAvailable(int level) { return false; }\n"
                "    public bool HasExtraIllustration(int player, LastType lastType) { return false; }\n"
                "    public bool HasGameUid() { return false; }\n"
                "    public string GetGameUid() { return null; }\n"
                "    public void SetGameUid(string gameUid) { }\n"
                "    public void DeleteGameUid() { }\n"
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
                ("Save.Data.<>c", "0x8fd688", "*(byte *)(param_2 + 0x14)\n*(byte *)(param_2 + 0x15)"),
                ("Save.Data", "0x8fb39c", "levels at 0x18"),
                ("Save.Data", "0x8fa994", "0x20\n0x21\n0x24\n0x28\nSave_Data_public_LevelData_GetLevel_int_id_8FB39C\nLevelData_public_bool_MergeWith_LevelData_level_8FD588"),
                ("Save.Data.<>c__DisplayClass5_0", "0x8fd6ac", "closure id at 0x10"),
                ("Save.Data", "0x8f99e8", "param_1 + 0x10\nparam_1 + 0x18"),
                ("Save", "0x8f823c", "Save_public_void_ResetData_int_levelCompletedCount_8F8B5C(param_1,0)"),
                ("Save", "0x8f8b5c", "FUN_019c0568\nFUN_019c04e0\nSave_private_bool_CheckIntegrity_8F8FFC\nSave_private_void_LocalSave_8F9AE8"),
                ("Save", "0x8f8ffc", "0x28\n0x20\nSave_public_bool_IsPlayerAvailable_int_player_8F941C\nSave_private_void_SetPlayerAvailable_int_player_8F947C"),
                ("Save", "0x8f95b4", "param_1 + 0x10\nparam_2\nlStack_38 + 0x10\nlStack_38 + 0x14\nlStack_38 + 0x15"),
                ("Save", "0x8fb830", "param_2 == 0\nparam_1 + 0x10\nparam_2 + -1"),
                ("Save", "0x8f6f9c", "param_2 * 0x1e\nparam_2 + 0x14\nparam_2 + 10\nparam_2 + 0x1e"),
                ("Save", "0x8fae00", "PlayerPrefs.HasKey"),
                ("Save", "0x8fae44", "PlayerPrefs.GetString"),
                ("Save", "0x8fae88", "PlayerPrefs.SetString\nPlayerPrefs.Save"),
                ("Save", "0x8faf24", "PlayerPrefs.DeleteKey\nPlayerPrefs.Save"),
                ("LevelData", "0x8fc3f0", "param_1 + 0x14\nparam_1 + 0x15\n+ 1"),
                ("LevelData", "0x8f9ac0", "param_1 + 0x10\nparam_2"),
                ("LevelData", "0x8fd588", "param_1 + 0x14\nparam_1 + 0x15\nparam_1 + 0x18\nparam_1 + 0x1c"),
            ]
            native_rows, ghidra_rows = [], []
            for i, (cls, rva, body) in enumerate(evidence):
                output = f"evidence_{i}.c"
                (root / "ghidra-gameplay" / output).write_text(body, encoding="utf-8")
                native_row = {"class": cls, "rva": rva, "instruction_count": 2}
                if cls == "Save.Data" and rva == "0x8fa994":
                    native_row["disassembly"] = (
                        "0008fa994: f9400008 ldr x8, [x0, #0x10]\n"
                        "0008fa998: f9400009 ldr x9, [x0, #0x18]\n"
                        "0008fa99c: 39408288 ldrb w8, [x20, #0x20]\n"
                        "0008faa00: 39408688 ldrb w8, [x20, #0x21]\n"
                        "0008faa04: b9402688 ldr w8, [x20, #0x24]\n"
                        "0008faa08: b9402a88 ldr w8, [x20, #0x28]\n"
                        "0008faa0c: 940001fb bl 0x8fb39c\n"
                        "0008faa10: 94000a73 bl 0x8fd588\n"
                    )
                native_rows.append(native_row)
                ghidra_rows.append({
                    "class": cls, "rva": rva, "status": "decompiled",
                    "first_instruction_bytes_match": True,
                    "instruction_count_matches": True, "output": output,
                })
            (root / "il2cpp-dump/arm64-v8a").mkdir(parents=True, exist_ok=True)
            (root / "il2cpp-dump/arm64-v8a/stringliteral.json").write_text(
                json.dumps([{"value": "gameUid", "address": "0x24379E0"}]), encoding="utf-8"
            )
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
                ("Save", "CheckIntegrity"),
                ("Save", "GetMedalCountForWorld"),
                ("Save", "IsLevelAvailable"),
                ("Save", "HasExtraIllustration"),
                ("Save", "HasGameUid"),
                ("Save", "GetGameUid"),
                ("Save", "SetGameUid"),
                ("Save", "DeleteGameUid"),
                ("Save", ".ctor"),
                ("Save.Data", "get_levelCompletedCount"),
                ("Save.Data", "get_medalCount"),
                ("Save.Data", "GetLevel"),
                ("Save.Data", "MergeWith"),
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
            self.assertIn("availablePlayers.Contains(player)", save_updated)
            self.assertIn("existingLevel.MergeWith(level)", save_updated)
            self.assertIn("data.infiniteLevelHighestWave > infiniteLevelHighestWave", save_updated)
            self.assertIn("levelsToSubmitScore.Clear();", save_updated)
            self.assertIn("UnityEngine.Random.Range(5, 150)", save_updated)
            self.assertNotIn("for (int index = 1; index <= TOTAL_LEVEL; index++)", save_updated)
            self.assertIn("using System.Linq;", save_updated)
            self.assertIn("data.isInfiniteLevelAvailable = true;", save_updated)
            self.assertIn("return level - 1 <= data.levelCompletedCount;", save_updated)
            self.assertIn("return requiredMedalCount <= data.medalCount;", save_updated)
            self.assertIn('PlayerPrefs.HasKey("gameUid")', save_updated)
            self.assertIn('PlayerPrefs.GetString("gameUid")', save_updated)
            self.assertIn('PlayerPrefs.SetString("gameUid", gameUid)', save_updated)
            self.assertIn('PlayerPrefs.DeleteKey("gameUid")', save_updated)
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
