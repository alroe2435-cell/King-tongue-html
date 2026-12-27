import json
import tempfile
import unittest
from pathlib import Path

from tools.restore_verified_save_progression import restore_save_progression


class VerifiedSaveProgressionTests(unittest.TestCase):
    def test_restores_progression_only_with_matching_native_and_ghidra_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
            project.mkdir(parents=True)
            (root / "native-gameplay-disassembly").mkdir()
            (root / "ghidra-gameplay").mkdir()
            source = project / "Save.cs"
            source.write_text(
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
                "    public static int GetWorldFor(int level) { return 0; }\n"
                "    public int GetAvailableWorldCount() { return 0; }\n"
                "    public int GetNextRewardMedalCount() { return 0; }\n"
                "}\n",
                encoding="utf-8",
            )
            rows = [
                ("Save", "0x8fb474", "(param_1 + -1) / 10 + 1"),
                ("Save", "0x8fb7ec", "iVar1 = iVar1 / 10\niVar1 = 3\nreturn iVar1 + 1"),
                ("Save", "0x8fbbcc", "iVar1 / 10\niVar1 = 0x78\nreturn iVar1"),
                ("Save.Data", "0x8fc3a8", "*(long *)(param_1 + 0x18)\nreturn"),
                ("Save.Data", "0x8fbac8", "return"),
                ("Save.Data.<>c", "0x8fd688", "*(byte *)(param_1 + 0x14)\n*(byte *)(param_1 + 0x15)"),
                ("Save.Data", "0x8f99e8", "param_1 + 0x10\nparam_1 + 0x18"),
                ("Save", "0x8f823c", "Save_public_void_ResetData_int_levelCompletedCount_8F8B5C(param_1,0)"),
                ("Save", "0x8f8b5c", "Save_private_void_CheckIntegrity_8F8FFC\nSave_private_void_LocalSave_8F9AE8"),
            ]
            native_rows = []
            ghidra_rows = []
            for i, (cls, rva, body) in enumerate(rows):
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
            updated = source.read_text(encoding="utf-8")
            methods = {(row["class"], row["method"]) for row in report}

            self.assertIn(("Save", "GetWorldFor"), methods)
            self.assertIn(("Save", "GetAvailableWorldCount"), methods)
            self.assertIn(("Save", "GetNextRewardMedalCount"), methods)
            self.assertIn(("Save.Data", "get_levelCompletedCount"), methods)
            self.assertIn(("Save.Data", "get_medalCount"), methods)
            self.assertIn(("Save.Data", ".ctor"), methods)
            self.assertIn(("Save", ".ctor"), methods)
            self.assertIn("return (level - 1) / LEVEL_COUNT_PER_WORLD + 1;", updated)
            self.assertIn("return Math.Min(data.levelCompletedCount / LEVEL_COUNT_PER_WORLD, TOTAL_WORLD - 1) + 1;", updated)
            self.assertIn("return Math.Min((data.medalCount / MEDAL_COUNT_FOR_REWARD) * MEDAL_COUNT_FOR_REWARD + MEDAL_COUNT_FOR_REWARD, TOTAL_MEDAL);", updated)
            self.assertIn("levelCompletedCount => levels.Count;", updated)
            self.assertIn("medalCount => levels.Sum(level => level.medalCount);", updated)
            self.assertIn("availablePlayers = new List<int>();", updated)
            self.assertIn("levels = new List<LevelData>();", updated)
            self.assertNotIn("for (int index = 1; index <= TOTAL_LEVEL; index++)", updated)
            self.assertIn("using System.Linq;", updated)
            self.assertIn("return null;", updated)  # GetLevel remains untouched without its own reviewed implementation.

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
