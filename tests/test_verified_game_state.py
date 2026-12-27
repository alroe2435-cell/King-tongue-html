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


    def test_restores_core_game_state_loop_from_matching_native_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
            project.mkdir(parents=True)
            (root / "native-gameplay-disassembly").mkdir(parents=True)
            (root / "ghidra-gameplay").mkdir(parents=True)
            (root / "il2cpp-dump/arm64-v8a").mkdir(parents=True)

            stubs = """
using System.Collections;
using System.Collections.Generic;
using UnityEngine;
public class GameState : MonoBehaviour
{
    public void Init(int level, int player, int scoreMedal, int timeMedal, IList<WaveData> waves, MobScore mobScore, Sounds music, Vector3 startPosition) { }
    private void Start() { }
    private void DisplayUI() { }
    private void Next(bool sync = false) { }
    private void Spawn(Mob mob, IList<MobPortal> shuffledPortals, IList<int> alreadyUsedPortalIndexes, bool sync) { }
    private IEnumerator SpawnCoroutine(float delay, MobPortal mobPortal, Mob mob) { return null; }
    private IEnumerator NextWave() { return null; }
    private IEnumerator StartGame() { return null; }
    public void Collect(Mob mob, Mob.DestroyedBy destroydBy) { }
    public void GameOver(int killerType) { }
    private void CompleteCombo(float delay) { }
}
"""
            (project / "GameState.cs").write_text(stubs, encoding="utf-8")
            (project / "Player.cs").write_text(
                "public class Player { private bool dead; public bool isInvincible => false; public bool IsDead() { return dead; } }",
                encoding="utf-8",
            )

            native_rows = []
            ghidra_rows = []

            def add_evidence(class_name, rva, text):
                output = f"{class_name.replace('.', '_')}_{rva[2:]}.c"
                (root / "ghidra-gameplay" / output).write_text(text, encoding="utf-8")
                native_rows.append({"class": class_name, "rva": rva, "instruction_count": 4})
                ghidra_rows.append({
                    "class": class_name,
                    "rva": rva,
                    "status": "decompiled",
                    "first_instruction_bytes_match": True,
                    "instruction_count_matches": True,
                    "output": output,
                })

            add_evidence("GameState", "0x8dd290",
                "param_4 + 0x68 param_4 + 0x6c param_4 + 0x60 param_4 + 0x38 "
                "param_4 + 0x3c param_4 + 0x40 param_4 + 0x44 param_4 + 0x20 "
                "param_4 + 0x10 FUN_019d4e08 FUN_019d75b0")
            add_evidence("GameState", "0x8dd67c",
                "FUN_009dd984 FUN_009b5b94 FUN_009b5e50 FUN_009b5f74 "
                "param_1 + 0x28 param_1 + 0x30 param_1 + 0x7c")
            add_evidence("GameState", "0x8ddbc0",
                "param_1 + 0x68 FUN_00a04b34 FUN_009fdc74 FUN_00a10550 FUN_00a11168")
            add_evidence("GameState", "0x8de1b0",
                "param_1 + 0x18 param_1 + 0x20 param_1 + 0x68 param_1 + 0x7c "
                "param_1 + 0x80 param_2 & 1 lVar16 + 0x18")
            add_evidence("GameState", "0x8ddcfc",
                "DAT_01bc5688 SpawnCoroutine lVar8 + 0x18 param_3 + 0x39 param_6")
            add_evidence("GameState", "0x8de0d4", "iterator factory")
            add_evidence("GameState.<SpawnCoroutine>d__74", "0x8e1ca8",
                "FUN_019d4dcc FUN_019db8c8 FUN_00adcfb4 FUN_019d4e08 "
                "FUN_019d75b0 FUN_019d6e20 MobPortal_public_void_Spawn_Mob_mob_8E1F00")
            add_evidence("GameState", "0x8dd0ac", "iterator factory")
            add_evidence("GameState.<NextWave>d__72", "0x8e1ae0",
                "DAT_01bc9e60 FUN_019d6e20 param_1 + 0x20 PTR_DAT_02464860 "
                "lVar3 + 0x50 GameState_private_void_Next_bool_sync_False_8DE1B0")
            add_evidence("GameState", "0x8ddb24", "iterator factory")
            add_evidence("GameState.<StartGame>d__70", "0x8e12a0",
                "KingTongueMain_public_static_void_ResetTimeScale_8E19C8 0x3f800000 "
                "0x3fc00000 DAT_01bc9e38 FUN_019d6e20 Player_public_IEnumerator_Spawn_8E1A0C "
                "DisplayPowerTuto DisplayKillBananaTuto DisplayMoveTuto 0x70 0x72")
            add_evidence("GameState", "0x8dc99c",
                "DAT_01bca050 DAT_01bca070 param_4 + 0x48 param_4 + 0x5c "
                "param_4 + 0x58 param_4 + 0x7c FUN_009fe364 FUN_009dce80 "
                "FUN_009dcfd0 GameState_private_IEnumerator_NextWave_8DD0AC "
                "GameState_private_IEnumerator_LevelComplete_8DC08C")
            add_evidence("GameState", "0x8db974",
                "Player CompleteCombo LevelFailed LevelInfiniteComplete SetUiMix "
                "SetLastPunchMix param_1 + 0x68")
            add_evidence("GameState", "0x8dbdbc",
                "param_2 + 0x48 param_2 + 0x4c FUN_009dc128 FUN_009fe710 FUN_009b6e84")
            add_evidence("Player", "0x8dbb9c",
                "param_1 + 0x4d param_1 + 0x28 param_1 + 0x29")

            (root / "native-gameplay-disassembly/native-gameplay-disassembly.json").write_text(
                json.dumps({"status": "success", "methods": native_rows}), encoding="utf-8"
            )
            (root / "ghidra-gameplay/ghidra-gameplay-summary.json").write_text(
                json.dumps({"methods": ghidra_rows}), encoding="utf-8"
            )
            (root / "il2cpp-dump/arm64-v8a/stringliteral.json").write_text("[]", encoding="utf-8")

            report = restore_game_state(root)
            restored = {row["method"] for row in report}
            self.assertTrue({
                "Init", "Start", "DisplayUI", "Next", "Spawn", "SpawnCoroutine",
                "NextWave", "StartGame", "Collect", "GameOver", "CompleteCombo",
            }.issubset(restored))

            game_state = (project / "GameState.cs").read_text(encoding="utf-8")
            self.assertIn("FindObjectsOfType<MobPortal>()", game_state)
            self.assertIn("Timer.instance.Init()", game_state)
            self.assertIn("alreadyUsedPortalIndexes.Count * 0.1f", game_state)
            self.assertIn("KPI.WaveWin(level, player, currentWave)", game_state)
            self.assertIn("mobPortal.Spawn(newMob)", game_state)
            self.assertIn("Tutorial.instance.DisplayPowerTuto()", game_state)
            self.assertIn("FMODUtils.Play(music, false, null)", game_state)
            player = (project / "Player.cs").read_text(encoding="utf-8")
            self.assertIn("public bool isInvincible => invincible || endWaveInvincible || powerInvincible;", player)
            self.assertIn("Player.instance.IsDead()", game_state)



if __name__ == "__main__":
    unittest.main()
