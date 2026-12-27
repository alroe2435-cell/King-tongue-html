#!/usr/bin/env python3
"""Restore GameState gameplay methods only when original IL2CPP/Ghidra evidence agrees."""
from __future__ import annotations
import argparse
import json
from pathlib import Path

try:
    from .restore_verified_save_progression import (
        evidence_row, find_class_body, read_json, read_json_value, replace_method,
    )
except ImportError:
    from restore_verified_save_progression import (
        evidence_row, find_class_body, read_json, read_json_value, replace_method,
    )

METHODS = {
    "Init": "0x8dd290",
    "Start": "0x8dd67c",
    "Next": "0x8de1b0",
    "Spawn": "0x8ddcfc",
    "SpawnCoroutine": "0x8de0d4",
    "NextWave": "0x8dd0ac",
    "StartGame": "0x8ddb24",
    "DisplayUI": "0x8ddbc0",
    "Collect": "0x8dc99c",
    "GameOver": "0x8db974",
    "CompleteCombo": "0x8dbdbc",
    "PlayerIsInvincible": "0x8dbb9c",
    "LastOne": "0x8dc8f0",
    "GetLevelName": "0x8de7a4",
    "GetCurrentLevelName": "0x8de79c",
}
NESTED = {
    "SpawnCoroutine": ("GameState.<SpawnCoroutine>d__74", "0x8e1ca8"),
    "NextWave": ("GameState.<NextWave>d__72", "0x8e1ae0"),
    "StartGame": ("GameState.<StartGame>d__70", "0x8e12a0"),
}


def restore_game_state(root: Path):
    native = read_json(root / "native-gameplay-disassembly/native-gameplay-disassembly.json")
    summary = read_json(root / "ghidra-gameplay/ghidra-gameplay-summary.json")
    literals = read_json_value(root / "il2cpp-dump/arm64-v8a/stringliteral.json")
    project = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
    path = project / "GameState.cs"
    if not path.is_file() or native.get("status") != "success" or not summary:
        print("GameState recovery skipped: project or verified native evidence unavailable.")
        return []
    literal_values = {row.get("value") for row in literals if isinstance(row, dict)}
    source = path.read_text(encoding="utf-8")
    if "using System;" not in source:
        source = "using System;\n" + source
    if "using System.Linq;" not in source:
        source = "using System.Linq;\n" + source

    report = []

    def apply(method: str, body: str, fragments: tuple[str, ...], parameters: str, logic: str,
              nested_fragments: tuple[str, ...] = ()):
        nonlocal source
        evidence = evidence_row(root, summary, native, "GameState", METHODS[method])
        if not evidence or not all(fragment in evidence["text"] for fragment in fragments):
            return
        if method in NESTED:
            nested_class, nested_rva = NESTED[method]
            nested_evidence = evidence_row(root, summary, native, nested_class, nested_rva)
            if not nested_evidence or not all(fragment in nested_evidence["text"] for fragment in nested_fragments):
                return
        span = find_class_body(source, "GameState")
        if not span:
            return
        source, changed = replace_method(source, span, method, body)
        if changed:
            report.append({
                "class": "GameState",
                "method": method,
                "parameters": parameters,
                "rva": METHODS[method],
                "status": "restored_core_from_verified_native",
                "logic": logic,
            })

    apply(
        "Init",
        """
        infiniteMode = player == 0;
        this.music = music;
        this.player = player;
        this.level = level;
        this.scoreMedal = scoreMedal;
        this.timeMedal = timeMedal;
        tuto = player == 1;
        this.waves = waves;
        this.mobScore = mobScore;
        this.startPosition = startPosition;
        mobPortals = FindObjectsOfType<MobPortal>();
        foreach (MobPortal portal in mobPortals)
        {
            if (portal != null)
            {
                portal.gameObject.SetActive(false);
            }
        }
        Start();
        """,
        ("param_4 + 0x68", "param_4 + 0x6c", "param_4 + 0x60", "param_4 + 0x38",
         "param_4 + 0x3c", "param_4 + 0x40", "param_4 + 0x44", "param_4 + 0x20",
         "param_4 + 0x10", "FUN_019d4e08", "FUN_019d75b0"),
        "int level, int player, int scoreMedal, int timeMedal, IList<WaveData> waves, MobScore mobScore, Sounds music, Vector3 startPosition",
        "assign original game mode, level, medal thresholds, waves, score prefab and start position; find all MobPortals, deactivate their marker GameObjects, then initialize the runtime",
    )
    apply(
        "Start",
        """
        if (!tuto || (Tutorial.instance != null && Tutorial.instance.state == 0))
        {
            KPI.LevelStart(level, player);
        }

        currentScore = 0;
        totalScore = 0;
        lastCombo = 0f;
        maxStreak = 0;
        streak = 0;
        combo = 0;
        maxComboTime = 0f;
        currentWave = 0;
        lastIndex = -1;
        currentMobs = new List<Mob>();
        currentFires = new List<Fire>();

        if (Player.instance != null)
        {
            Player.instance.transform.position = startPosition;
        }
        if (Camera2D.instance != null)
        {
            Camera2D.instance.transform.position = startPosition;
        }

        if (!retry)
        {
            musicLevel.stop(STOP_MODE.ALLOWFADEOUT);
            musicLevel.release();
            musicLevel = FMODUtils.Play(music, false, null);
        }
        musicLevel.getParameter("level", out musicLevelState);

        if (SoundManager.instance != null)
        {
            SoundManager.instance.SetLastPunchMix(false);
            SoundManager.instance.SetUiMix(false);
            SoundManager.instance.SetPowerNinjaMix(false);
            SoundManager.instance.SetPowerPaintballMix(false);
        }
        StartCoroutine(StartGame());
        """,
        ("FUN_009dd984", "FUN_009b5b94", "FUN_009b5e50", "FUN_009b5f74",
         "param_1 + 0x28", "param_1 + 0x30", "param_1 + 0x7c"),
        "",
        "record level start, reset score/combo/wave state, create live mob/fire collections, place player and camera, initialize FMOD level music and parameter, reset sound mixes, and launch StartGame",
    )
    apply(
        "DisplayUI",
        """
        if (!infiniteMode)
        {
            Timer.instance.Init();
        }
        Score.instance.Init();
        Pause.instance.Init();
        PowerFeedback.instance.Init();
        """,
        ("param_1 + 0x68", "FUN_00a04b34", "FUN_009fdc74", "FUN_00a10550", "FUN_00a11168"),
        "",
        "initialize the original timer in normal mode, then initialize score, pause and power-feedback HUD systems in the original order",
    )
    apply(
        "StartGame",
        """
        KingTongueMain.ResetTimeScale();
        bool endTutorial = tuto && Tutorial.instance != null && Tutorial.instance.state == 3;

        if (endTutorial)
        {
            Tutorial.instance.state = 4;
            yield return new WaitForSeconds(1.5f);
        }
        else if (retry)
        {
            DisplayUI();
            if (Player.instance != null)
            {
                yield return Player.instance.Spawn();
            }
        }
        else
        {
            if (Camera2D.instance != null)
            {
                Camera2D.instance.UpdateOverride(true);
                Camera2D.instance.SetOrthoSize(20f);
            }
            yield return new WaitForSeconds(1f);
            if (Camera2D.instance != null)
            {
                Camera2D.instance.UpdateOverride(false);
            }
            yield return new WaitForSeconds(0.7f);
        }

        if (!tuto || endTutorial)
        {
            FMODUtils.Play((Sounds)10, false, null);
        }
        if (!retry || endTutorial)
        {
            DisplayUI();
        }

        if (Player.instance != null)
        {
            Player.instance.StartMove();
        }

        if (tuto && Tutorial.instance != null)
        {
            if (Tutorial.instance.state == 2)
            {
                level = 1;
                Next(true);
                yield return Tutorial.instance.DisplayPowerTuto();
            }
            else if (Tutorial.instance.state == 1)
            {
                Next(false);
                yield return Tutorial.instance.DisplayKillBananaTuto();
            }
            else if (Tutorial.instance.state == 0)
            {
                yield return Tutorial.instance.DisplayMoveTuto();
            }
            else if (Tutorial.instance.state > 2)
            {
                level = 2;
            }
        }

        if (Player.instance != null)
        {
            Player.instance.UpdateInteractivity(true);
        }
        Next(false);
        """,
        (),
        "",
        "rebuild the original start transition, retry spawn, camera zoom, tutorial-stage branches, player movement/interactivity enablement, and first wave dispatch",
        ("ResetTimeScale", "0x3f800000", "0x3fc00000", "DAT_01bc9e38",
         "FUN_019d6e20", "Player_public_IEnumerator_Spawn", "DisplayPowerTuto",
         "DisplayKillBananaTuto", "DisplayMoveTuto", "0x70", "0x72"),
    )
    apply(
        "Next",
        """
        List<MobPortal> shuffledPortals = mobPortals == null
            ? new List<MobPortal>()
            : mobPortals.OrderBy(_ => UnityEngine.Random.value).ToList();
        List<int> alreadyUsedPortalIndexes = new List<int>();

        int waveIndex;
        if (!infiniteMode)
        {
            waveIndex = currentWave;
        }
        else if (currentMobs != null && currentMobs.Count == 1)
        {
            waveIndex = 0;
        }
        else if (lastIndex == -1)
        {
            waveIndex = currentFires == null ? 0 : currentFires.Count;
        }
        else
        {
            waveIndex = (currentFires == null ? 0 : currentFires.Count) - 1;
            if (lastIndex <= waveIndex)
            {
                waveIndex++;
            }
        }

        lastIndex = waveIndex;
        if (waves == null || waveIndex < 0 || waveIndex >= waves.Count)
        {
            return;
        }

        WaveData wave = waves[waveIndex];
        if (wave == null || wave.waveDatas == null)
        {
            return;
        }

        foreach (WaveMobData waveMob in wave.waveDatas)
        {
            if (waveMob == null || waveMob.mob == null)
            {
                continue;
            }
            for (int i = 0; i < waveMob.count; i++)
            {
                Spawn(waveMob.mob, shuffledPortals, alreadyUsedPortalIndexes, sync);
            }
        }

        if (SoundManager.instance != null)
        {
            SoundManager.instance.SetLastPunchMix(false);
        }
        """,
        ("param_1 + 0x18", "param_1 + 0x20", "param_1 + 0x68", "param_1 + 0x7c",
         "param_1 + 0x80", "param_2 & 1", "lVar16 + 0x18"),
        "bool sync = False",
        "select the original normal/infinite wave index, shuffle portal order, prevent portal reuse within a wave, and dispatch every configured WaveMobData count",
    )
    apply(
        "Spawn",
        """
        if (Player.instance == null || !Player.instance.GetInteractivity() || mob == null ||
            shuffledPortals == null || alreadyUsedPortalIndexes == null)
        {
            return;
        }

        for (int i = 0; i < shuffledPortals.Count; i++)
        {
            if (alreadyUsedPortalIndexes.Contains(i))
            {
                continue;
            }

            MobPortal portal = shuffledPortals[i];
            if (portal == null || portal.flying != mob.flying)
            {
                continue;
            }

            float delay = sync ? 0f : alreadyUsedPortalIndexes.Count * 0.1f;
            StartCoroutine(SpawnCoroutine(delay, portal, mob));
            alreadyUsedPortalIndexes.Add(i);
            return;
        }

        throw new InvalidOperationException();
        """,
        ("DAT_01bc5688", "SpawnCoroutine", "lVar8 + 0x18", "param_3 + 0x39", "param_6"),
        "Mob mob, IList<MobPortal> shuffledPortals, IList<int> alreadyUsedPortalIndexes, bool sync",
        "choose an unused portal with matching ground/flying type, apply the original 0.1-second per-index spawn stagger unless synchronous, and schedule the spawn coroutine",
    )
    apply(
        "SpawnCoroutine",
        """
        Mob newMob = Instantiate(mob, mobPortal.transform.position, Quaternion.identity);
        newMob.gameObject.SetActive(false);
        currentMobs.Add(newMob);
        yield return new WaitForSeconds(delay);
        mobPortal.Spawn(newMob);
        """,
        (),
        "float delay, MobPortal mobPortal, Mob mob",
        "instantiate the original mob prefab at the portal position, keep it hidden until its stagger expires, register it in currentMobs, then activate it through MobPortal.Spawn",
        ("FUN_019d4dcc", "FUN_019db8c8", "FUN_00adcfb4", "FUN_019d4e08",
         "FUN_019d75b0", "FUN_019d6e20", "MobPortal_public_void_Spawn_Mob_mob_8E1F00"),
    )
    apply(
        "NextWave",
        """
        yield return new WaitForSeconds(0.8f);
        yield return new WaitForSeconds(0.8f);
        if (Player.instance != null)
        {
            Player.instance.endWaveInvincible = false;
        }
        lastCombo = Time.time;
        Next(false);
        """,
        (),
        "",
        "preserve the two original 0.8-second wave-transition waits, clear end-of-wave invulnerability, refresh the combo timer and dispatch the next wave",
        ("DAT_01bc9e60", "FUN_019d6e20", "param_1 + 0x20", "PTR_DAT_02464860",
         "lVar3 + 0x50", "GameState_private_void_Next_bool_sync_False_8DE1B0"),
    )
    apply(
        "Collect",
        """
        if (Player.instance == null || Player.instance.IsDead() || mob == null)
        {
            return;
        }

        float now = Time.time;
        if (now - lastCombo > 7.5f)
        {
            CompleteCombo(0f);
        }

        if (combo == 14)
        {
            maxComboTime = now;
        }
        combo = Mathf.Min(combo + 1, 15);
        streak++;
        maxStreak = Mathf.Max(maxStreak, streak);
        lastCombo = now;
        musicLevelState.setValue((combo / 15f) * 10f);

        int killerType = (int)destroydBy;
        int[] effectSizes = { 2, 2, 1, 3, 1, 0, 0, 0 };
        float[] scoreMultipliers = { 1.5f, 1.5f, 1f, 2f, 1f, 0.5f, 0.5f, 0.5f };
        int effectSize = killerType < effectSizes.Length ? effectSizes[killerType] : 1;
        float multiplier = killerType < scoreMultipliers.Length ? scoreMultipliers[killerType] : 1f;
        int gainedScore = (int)(multiplier * combo * mob.bananaCount);
        currentScore += gainedScore;

        if (!tutoDisplay)
        {
            if (Score.instance != null)
            {
                Score.instance.SetCurrent(currentScore, combo);
            }
            if (mobScore != null)
            {
                MobScore scorePopup = Instantiate(mobScore, mob.transform.position, Quaternion.identity);
                if (scorePopup != null)
                {
                    scorePopup.Init(gainedScore, (combo / 15f) * 0.5f + 1f, effectSize);
                }
            }
        }

        if (currentMobs != null)
        {
            currentMobs.Remove(mob);
            if (currentMobs.Count == 0)
            {
                currentWave++;
                if (!infiniteMode && waves != null && currentWave == waves.Count)
                {
                    StartCoroutine(LevelComplete());
                }
                KPI.WaveWin(level, player, currentWave);
                if (!tutoDisplay)
                {
                    StartCoroutine(NextWave());
                }
            }
        }
        """,
        ("DAT_01bca050", "DAT_01bca070", "param_4 + 0x48", "param_4 + 0x5c",
         "param_4 + 0x58", "param_4 + 0x7c", "FUN_009fe364", "FUN_009dce80",
         "FUN_009dcfd0", "GameState_private_IEnumerator_NextWave_8DD0AC",
         "GameState_private_IEnumerator_LevelComplete_8DC08C"),
        "Mob mob, Mob.DestroyedBy destroydBy",
        "rebuild combo timing and cap, streak/max-streak, original eight killer score/effect tables, score accumulation, HUD and floating MobScore updates, mob removal, wave completion KPI and next-wave/level-complete transition",
    )
    apply(
        "CompleteCombo",
        """
        int completedScore = currentScore;
        currentScore = 0;
        totalScore += completedScore;
        if (combo == 15)
        {
            int duration = (int)(Time.time - maxComboTime);
            KPI.ComboMaxWasReached(player, 15, duration, level);
        }
        streak = 0;
        if (!tutoDisplay && Score.instance != null)
        {
            Score.instance.ComboComplete(delay);
        }
        musicLevelState.setValue(0f);
        """,
        ("param_2 + 0x48", "param_2 + 0x4c", "FUN_009dc128", "FUN_009fe710", "FUN_009b6e84"),
        "float delay",
        "bank current combo score into total score, record a 15-combo achievement duration, reset streak, notify the original Score UI, and reset the FMOD level parameter",
    )
    apply(
        "GameOver",
        """
        if (Player.instance == null || Player.instance.isDead || Player.instance.isInvincible)
        {
            return;
        }

        if (SoundManager.instance != null)
        {
            SoundManager.instance.SetUiMix(true);
            SoundManager.instance.SetLastPunchMix(true);
        }

        Player.instance.Kill();
        if (currentMobs != null)
        {
            currentMobs.Clear();
        }
        CompleteCombo(0.1f);

        if (infiniteMode)
        {
            StartCoroutine(LevelInfiniteComplete(killerType));
        }
        else
        {
            StartCoroutine(LevelFailed(killerType));
        }
        """,
        ("Player", "CompleteCombo", "LevelFailed", "LevelInfiniteComplete",
         "SetUiMix", "SetLastPunchMix", "param_1 + 0x68"),
        "int killerType",
        "guard repeated/dead/invincible game-over, switch audio mixes, kill the player, clear active mobs, bank the combo and enter the correct normal/infinite failure coroutine",
    )
    apply(
        "LastOne",
        "return currentMobs.Count == 1;",
        ("param_1 + 0x28", "return iVar1 == 1"),
        "",
        "the current mob list contains exactly one mob",
    )
    if "Level {0} - {1}" in literal_values and "Infinite Level" in literal_values:
        apply(
            "GetLevelName",
            """
            if (level == 0)
            {
                return "Infinite Level";
            }
            int world = Save.GetWorldFor(level);
            int levelInWorld = level - (world - 1) * Save.LEVEL_COUNT_PER_WORLD;
            return string.Format("Level {0} - {1}", world, levelInWorld);
            """,
            ("param_1 == 0", "Save_public_static_int_GetWorldFor_int_level_8FB474", "FUN_011e19f8"),
            "int level",
            "level zero uses the original Infinite Level label; other levels use world and within-world numbering",
        )
    apply(
        "GetCurrentLevelName",
        "return GetLevelName(level);",
        ("param_1 + 0x38", "GameState_public_static_string_GetLevelName_int_level_8DE7A4"),
        "",
        "format the current GameState.level through the original level-name formatter",
    )

    if report:
        path.write_text(source, encoding="utf-8")

    player_path = project / "Player.cs"
    player_accessor_restored = False
    if player_path.is_file():
        player_evidence = evidence_row(root, summary, native, "Player", METHODS["PlayerIsInvincible"])
        if player_evidence and all(fragment in player_evidence["text"] for fragment in
                                   ("param_1 + 0x4d", "param_1 + 0x28", "param_1 + 0x29")):
            player_source = player_path.read_text(encoding="utf-8")
            import re
            player_source, replacements = re.subn(
                r"(?m)^(\\s*public bool isInvincible\\s*=>\\s*)false\\s*;",
                r"\\1invincible || endWaveInvincible || powerInvincible;",
                player_source,
                count=1,
            )
            if replacements:
                player_path.write_text(player_source, encoding="utf-8")
                player_accessor_restored = True
                report.append({
                    "class": "Player",
                    "method": "get_isInvincible",
                    "parameters": "",
                    "rva": METHODS["PlayerIsInvincible"],
                    "status": "restored_core_from_verified_native",
                    "logic": "return true when any original invincible, end-wave-invincible or power-invincible field is set",
                })

    output = root / "verified-game-state-restoration.json"
    output.write_text(json.dumps({
        "format": "king-tongue-verified-game-state-restoration-v2",
        "status": "evidence_gated",
        "restored_count": len(report),
        "player_is_invincible_accessor_restored": player_accessor_restored,
        "methods": report,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"Verified GameState restorations: {len(report)}")
    for row in report:
        print(f"GameState.{row['method']} restored @ {row['rva']}")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="diagnostics")
    args = parser.parse_args()
    restore_game_state(Path(args.root))


if __name__ == "__main__":
    main()
