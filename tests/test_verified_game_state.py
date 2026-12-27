import json
import tempfile
import unittest
from pathlib import Path

from tools.restore_verified_game_state import restore_game_state


class VerifiedGameStateTests(unittest.TestCase):
    def test_restores_level_labels_and_last_mob_check(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
            project.mkdir(parents=True)
            (root / "native-gameplay-disassembly").mkdir()
            (root / "ghidra-gameplay").mkdir()
            (root / "il2cpp-dump/arm64-v8a").mkdir(parents=True)
            source = project / "GameState.cs"
            source.write_text(
                "using System.Collections.Generic;\n"
                "public class GameState\n{\n"
                "    private List<Mob> currentMobs;\n"
                "    public int level;\n"
                "    public bool LastOne() { return false; }\n"
                "    public static string GetLevelName(int level) { return null; }\n"
                "    public string GetCurrentLevelName() { return null; }\n"
                "}\n",
                encoding="utf-8",
            )
            evidence = [
                ("0x8dc8f0", "param_1 + 0x28\nreturn iVar1 == 1"),
                ("0x8de7a4", "param_1 == 0\nSave_public_static_int_GetWorldFor_int_level_8FB474\nFUN_011e19f8"),
                ("0x8de79c", "param_1 + 0x38\nGameState_public_static_string_GetLevelName_int_level_8DE7A4"),
            ]
            native, ghidra = [], []
            for index, (rva, body) in enumerate(evidence):
                output = f"game_state_{index}.c"
                (root / "ghidra-gameplay" / output).write_text(body, encoding="utf-8")
                native.append({"class": "GameState", "rva": rva, "instruction_count": 2})
                ghidra.append({
                    "class": "GameState", "rva": rva, "status": "decompiled",
                    "first_instruction_bytes_match": True,
                    "instruction_count_matches": True, "output": output,
                })
            (root / "native-gameplay-disassembly/native-gameplay-disassembly.json").write_text(
                json.dumps({"status": "success", "methods": native}), encoding="utf-8"
            )
            (root / "ghidra-gameplay/ghidra-gameplay-summary.json").write_text(
                json.dumps({"methods": ghidra}), encoding="utf-8"
            )
            (root / "il2cpp-dump/arm64-v8a/stringliteral.json").write_text(
                json.dumps([
                    {"value": "Level {0} - {1}", "address": "0x243C000"},
                    {"value": "Infinite Level", "address": "0x243C100"},
                ]),
                encoding="utf-8",
            )

            report = restore_game_state(root)
            updated = source.read_text(encoding="utf-8")
            self.assertEqual({row["method"] for row in report}, {
                "LastOne", "GetLevelName", "GetCurrentLevelName"
            })
            self.assertIn("return currentMobs.Count == 1;", updated)
            self.assertIn('return "Infinite Level";', updated)
            self.assertIn('string.Format("Level {0} - {1}", world, levelInWorld)', updated)
            self.assertIn("return GetLevelName(level);", updated)

    def test_does_not_restore_without_verified_native_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
            project.mkdir(parents=True)
            (root / "native-gameplay-disassembly").mkdir()
            (root / "ghidra-gameplay").mkdir()
            source = project / "GameState.cs"
            original = "public class GameState { public bool LastOne() { return false; } }"
            source.write_text(original, encoding="utf-8")
            (root / "native-gameplay-disassembly/native-gameplay-disassembly.json").write_text(
                json.dumps({"status": "success", "methods": [{"class": "GameState", "rva": "0x8dc8f0", "instruction_count": 2}]}),
                encoding="utf-8",
            )
            (root / "ghidra-gameplay/ghidra-gameplay-summary.json").write_text(
                json.dumps({"methods": [{"class": "GameState", "rva": "0x8dc8f0", "status": "decompiled",
                                         "first_instruction_bytes_match": False,
                                         "instruction_count_matches": True, "output": "missing.c"}]}),
                encoding="utf-8",
            )
            self.assertEqual(restore_game_state(root), [])
            self.assertEqual(source.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
