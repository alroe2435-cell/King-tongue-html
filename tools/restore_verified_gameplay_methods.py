#!/usr/bin/env python3
"""Restore only gameplay methods corroborated by clean C# and native Ghidra evidence."""
from __future__ import annotations
import json
import math
import re
from pathlib import Path

ROOT = Path("diagnostics")
SOURCE_DIR = ROOT / "decompiled-gameplay"
TARGET_DIR = ROOT / "assetripper-export/ExportedProject/Assets/Scripts/Assembly-CSharp"
AUDIT_PATH = ROOT / "gameplay-source-audit/gameplay-source-audit.json"
NATIVE_PATH = ROOT / "ghidra-gameplay/ghidra-gameplay-summary.json"
DISASSEMBLY_PATH = ROOT / "native-gameplay-disassembly/native-gameplay-disassembly.json"
DUMP_PATH = ROOT / "il2cpp-dump/arm64-v8a/dump.cs"
OUT = ROOT / "verified-gameplay-restoration.json"

# Keep this whitelist intentionally narrow. Every entry must pass all evidence gates.
METHODS = [
    # Previously restored, evidence-verified methods.
    ("Player", "AllowLastPunch", ""),
    ("Shoot", "IsConnectedTo", "Transform t"),
    ("Shoot", "FixedUpdate", ""),
    # UnityEngine.Object overloaded null comparison is preserved in C#; do not replace with raw pointer equality.
    ("Shoot", "IsHooked", ""),
    ("Shoot", "Stop", ""),
    ("Shoot", "Init", ""),
    ("Shoot", "Awake", ""),
    ("Shoot", "Init", "GameObject source"),
    ("Camera2D", "SetOrthoSize", "float size"),
    ("Banana", "Reset", ""),
    # Cross-system FMOD lifecycle methods recovered from exact native wrappers and field layout.
    ("Bananaballon", "OnDestroy", ""),
    ("Bananacopter", "OnDestroy", ""),
    ("Bananapichon", "OnDestroy", ""),
    ("Banazai", "OnDestroy", ""),
    ("Mob", "OnDestroy", ""),
    ("Pause", "OnDestroy", ""),
    ("Tutorial", "OnDisable", ""),
    # Additional native-reviewed audio and menu analytics callbacks.
    ("InfiniteSpike", "OnDestroy", ""),
    ("KPI", "ClickStart", ""),
    ("KPI", "ClickLevelMenu", ""),
    ("WalkingMob", "FireComplete", ""),
    ("WalkingMob", "ApparitionComplete", ""),
    ("Victory", "OnDisable", ""),
    ("Bumper", "Awake", ""),
    ("InfiniteSpike", "Activate", ""),
    ("Bumper", "UpdateLayer", ""),
    ("InfiniteSpike", "Reset", ""),
    ("SoundManager", "Start", ""),
    ("SoundManager", "IsPlaying", "EventInstance fmodEvent"),
    ("SoundManager", "SetUiMix", "bool ui"),
    ("SoundManager", "SetLastPunchMix", "bool lastPunch"),
    ("SoundManager", "SetPowerNinjaMix", "bool power"),
    ("SoundManager", "SetPowerPaintballMix", "bool power"),
    ("SoundManager", "SetPowerLoveMix", "bool power"),
    ("FMODUtils", "Play", "Sounds sound, bool update3DAttributes, Dictionary<string, float> parameters, Transform transform"),
    ("FMODOneShotEventEmitter", "Init", "EventInstance evt"),
    ("FMODOneShotEventEmitter", "Update", ""),
    ("Victory", "SetMedalSprite", "Image emptyMedal"),
    # Additional field-only Player methods. Each still passes the same
    # marker-free C#, native byte/instruction, exact-signature, and stub gates.
    ("Player", "GetInteractivity", ""),
    ("Player", "IsDead", ""),
    ("Player", "FixedUpdate", ""),
    ("Player", "Awake", ""),
    ("Player", "Update", ""),
    ("Player", "StartPunch", ""),
    ("Player", "UpdateRotation", ""),
    ("Player", "StartMove", ""),
    ("Player", "UpdateInteractivity", "bool value"),
    ("Player", "EndPunch", ""),
    ("Player", "EndBall", ""),
    ("Player", "ApparitionComplete", ""),
    # Small scene/game-state helpers with clean recovered C# and exact native checks.
    ("GameState", "GetCurrentLevelName", ""),
    ("GameState", "OnQuit", ""),
    ("GameState", "ResetStreakParameter", ""),
    ("Level", "Instantiate", "string prefabPath, bool changeParent"),
    ("Level", "OnDestroy", ""),
    # Explicit native-reviewed reconstruction; the C# decompiler left only IL type comments.
    ("Mob", "Freeze", ""),
    ("Mob", "Unfreeze", ""),
    ("Shoot", "FirstPoint", ""),
    ("Shoot", "LastPoint", ""),
    ("Shoot", "CrossProduct", "Vector2 vector1, Vector2 vector2"),
    ("Shoot", "GetAllPoints", ""),
    ("Shoot", "GetTotalDistance", ""),
    ("Shoot", "ProjectPointOnLine", "Vector2 lineA, Vector2 lineB, Vector2 point"),
    ("Shoot", "Grap", "Vector2 target"),
    ("Player", "StartBall", ""),
    ("Player", "FootStep", ""),
    # Animator parameter names and camera constants are resolved from the exact Ghidra summary row before these bodies can be applied.
    ("Player", "StopHook", ""),
    ("Player", "Punch", "float angle"),
    ("Player", "StartHook", "Vector2 point"),
    ("Camera2D", "SetAspectRatio", ""),
    # Clean Cpp2IL bodies corroborated by the exact original ARM64 method mapping.
    ("Save", "GetNextLevel", ""),
    ("Home", "OnLevels", ""),
    ("Home", "OnCredits", ""),
    ("Home", "OnPlay", ""),
    ("Home", "OnBuyIAP", ""),
    ("Home", "OnGameCenter", ""),
    ("Home", "OnRestore", ""),
    ("LoadingScreen", "Awake", ""),
    ("LoadingScreen", "Load", "string levelName"),
    ("SoundButton", "Toggle", ""),
    ("Save", "IsPlayerAvailable", "int player"),
    ("Save", "SetPreferredPlayer", "int preferredPlayer"),
    ("Save", "ToggleMuteMusic", ""),
    ("Save", "ToggleMuteSfx", ""),
]
METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?P<signature>(?:(?:public|private|protected|internal)\s+)"
    r"(?:(?:static|override|virtual|new|async|sealed|unsafe)\s+)*"
    r"[\w.<>?\[\],]+\s+(?P<name>\w+)\s*\((?P<params>[^)\n]*)\)\s*)\{"
)
MANUAL_NATIVE_RESTORATIONS = {
    ("Camera2D", "SetAspectRatio", ""): {
        "body": """
        float aspect = cam.aspect;
        aspectRatio = aspect / 1.33333337f;
    """,
        "body_template": """
        float aspect = cam.aspect;
        aspectRatio = aspect / {{aspectDivisor}};
    """,
        "required_static_floats": {
            "DAT_01bc9e44": "aspectDivisor",
        },
        "source_fragments": [
            "cam__BackingField.aspect;",
            "NoteDecompilerIssue(\"Unmanaged memory load: [1AC9E44]\");",
            "float num2 = num / 0f;",
            "aspectRatio = num2;",
        ],
        "native_fragments": [
            "if (*(long *)(param_1 + 0x48) == 0)",
            "fVar1 = (float)FUN_019d05fc(*(long *)(param_1 + 0x48),0);",
            "*(float *)(param_1 + 0x80) = fVar1 / DAT_01bc9e44;",
        ],
        "native_disassembly_fragments": [
            "8cac10:\tf9402400 \tldr\tx0, [x0, #72]",
            "8cac14:\tb4000120 \tcbz\tx0, 8cac38",
            "8cac1c:\t94401678 \tbl\t18d05fc",
            "8cac20:\tf0008fe8 \tadrp\tx8, 1ac9000",
            "8cac24:\tbd4e4501 \tldr\ts1, [x8, #3652]",
            "8cac28:\t1e211800 \tfdiv\ts0, s0, s1",
            "8cac2c:\tbd008260 \tstr\ts0, [x19, #128]",
        ],
        "dump_fragments": [
            "public class Camera2D : MonoBehaviour // TypeDefIndex: 1720",
            "private Camera <cam>k__BackingField; // 0x48",
            "private float aspectRatio; // 0x80",
            "private void SetAspectRatio() { }",
        ],
        "field_offsets": {
            "Camera2D": {
                "<cam>k__BackingField": "0x48",
                "aspectRatio": "0x80",
            },
        },
    },
    ("Save", "GetNextLevel", ""): {
        "body": """
        int nextLevel = data.levelCompletedCount + 1;
        if (nextLevel > 40)
        {
            return 0;
        }
        return nextLevel;
    """,
        "source_fragments": [
            "int levelCompletedCount = data.levelCompletedCount;",
            "object obj = levelCompletedCount + 1;",
            "if ((nint)obj > 40)",
            "return 0;",
            "return levelCompletedCount + 1;",
        ],
        "native_fragments": [
            "if (*(long *)(param_1 + 0x10) == 0)",
            "iVar2 = Save_Data_public_int_get_levelCompletedCount_8FC3A8();",
            "if (iVar2 + 1 < 0x29)",
            "iVar1 = iVar2 + 1;",
        ],
        "native_disassembly_fragments": [
            "f9400800",
            "b40000e0",
            "940002ca",
            "11000408",
            "7100a11f",
            "1a80c7e0",
        ],
        "dump_fragments": [
            "public class Save // TypeDefIndex: 1830",
            "private Save.Data data; // 0x10",
            "public int GetNextLevel() { }",
            "private class Save.Data // TypeDefIndex: 1826",
            "public List<LevelData> levels; // 0x18",
            "public int get_levelCompletedCount() { }",
            "public const int TOTAL_LEVEL = 40;",
        ],
        "replace_existing_body_if_matches": [
            "if (data == null) return 1; return UnityEngine.Mathf.Clamp(data.levelCompletedCount + 1, 1, TOTAL_LEVEL);",
        ],
        "related_source_fragments": {
            "Save.cs": [
                "public int levelCompletedCount",
                "List<LevelData> list = levels;",
                "return list._size;",
            ],
        },
        "related_native_methods": [
            {"class": "Save.Data", "rva": "0x8FC3A8"},
        ],
        "related_native_fragments": [
            "if (*(long *)(param_1 + 0x18) == 0)",
            "return *(undefined4 *)(*(long *)(param_1 + 0x18) + 0x18);",
        ],
        "field_offsets": {},
    },
    ("FMODUtils", "Play", "Sounds sound, bool update3DAttributes, Dictionary<string, float> parameters, Transform transform"): {
        "body": """
        EventInstance eventInstance = RuntimeManager.CreateInstance(SoundExtensions.GetPath(sound));
        if (parameters != null)
        {
            foreach (KeyValuePair<string, float> parameter in parameters)
            {
                ParameterInstance parameterInstance;
                eventInstance.getParameter(parameter.Key, out parameterInstance);
                parameterInstance.setValue(parameter.Value);
            }
        }
        if (transform != null && update3DAttributes)
        {
            GameObject gameObject = transform.gameObject;
            FMODOneShotEventEmitter emitter = gameObject.GetComponent<FMODOneShotEventEmitter>();
            emitter.Init(eventInstance);
        }
        else
        {
            Vector3 position = transform != null ? transform.position : Vector3.zero;
            ATTRIBUTES_3D attributes = RuntimeUtils.To3DAttributes(position);
            eventInstance.set3DAttributes(attributes);
            eventInstance.start();
            eventInstance.release();
        }
        return eventInstance;
    """,
        "source_fragments": [
            "EventInstance eventInstance = RuntimeManager.CreateInstance(path);",
            "eventInstance2.getParameter(name, out instance);",
            "instance.setValue(num);",
            "if (obj == null && update3DAttributes)",
            "GameObject gameObject = transform.gameObject;",
            "Method not found @9CB4C0",
            "fMODOneShotEventEmitter.Init(eventInstance2);",
            "RuntimeUtils.To3DAttributes(pos);",
            "eventInstance2.set3DAttributes((ATTRIBUTES_3D)(&obj7));",
            "eventInstance2.start();",
            "eventInstance2.release();",
            "throw new NullReferenceException();",
        ],
        "native_fragments": [
            "uVar3 = SoundExtensions_public_static_string_GetPath_Sounds_sound_9040A4(param_1,0);",
            "uStack_38 = FUN_009bfa60(uVar3,0);",
            "FUN_00c6331c(&uStack_a8,param_3,*(undefined8 *)PTR_DAT_0247bdf8);",
            "FUN_009b5f74(&uStack_38,uStack_60,&uStack_78,0);",
            "FUN_009b6e84(uVar5 & 0xffffffff,&uStack_78,0);",
            "uVar5 = FUN_019da5c8(param_4,0,0);",
            "lVar6 = FUN_019d4e08(param_4,0)",
            "lVar6 = FUN_00acb4c0(lVar6,*(undefined8 *)PTR_DAT_02470bd8)",
            "FMODOneShotEventEmitter_public_void_Init_EventInstance_evt_8D71A0(lVar6,uStack_38);",
            "uVar5 = FUN_019db8c8(param_4,0);",
            "FUN_009bffe4(&uStack_a8,uVar5,0);",
            "FUN_009b55cc(&uStack_38,&uStack_e0,0);",
            "FUN_009b5b10(&uStack_38,0);",
            "FUN_009b5e50(&uStack_38,0);",
        ],
        "native_disassembly_fragments": [
            "9400b330",
            "97ff7ac1",
            "97ff7e81",
            "94400c44",
            "943ff64e",
            "9403cff7",
            "97ffff2c",
            "944010d9",
            "97ffa29d",
            "97ff780e",
            "97ff795c",
            "97ff7a29",
        ],
        "dump_fragments": [
            "private static EventInstance Play(Sounds sound, bool update3DAttributes, Dictionary<string, float> parameters, Transform transform) { }",
            "public static string GetPath(Sounds sound) { }",
            "public static EventInstance CreateInstance(string path) { }",
            "public RESULT getParameter(string name, out ParameterInstance instance) { }",
            "public RESULT setValue(float value) { }",
            "public GameObject get_gameObject() { }",
            "public T GetComponent<T>() { }",
            "public void Init(EventInstance evt) { }",
            "public static ATTRIBUTES_3D To3DAttributes(Vector3 pos) { }",
            "public RESULT set3DAttributes(ATTRIBUTES_3D attributes) { }",
            "public RESULT start() { }",
            "public RESULT release() { }",
        ],
        "replace_existing_body_if_matches": [
            "EventInstance instance = RuntimeManager.CreateInstance(SoundExtensions.GetPath(sound)); if (parameters != null) foreach (KeyValuePair<string, float> parameter in parameters) instance.setParameterByName(parameter.Key, parameter.Value); if (transform != null && update3DAttributes) { FMODOneShotEventEmitter emitter = transform.GetComponent<FMODOneShotEventEmitter>(); if (emitter == null) emitter = transform.gameObject.AddComponent<FMODOneShotEventEmitter>(); emitter.Init(instance); return instance; } if (transform != null) instance.set3DAttributes(RuntimeUtils.To3DAttributes(transform.position)); instance.start(); instance.release(); return instance;",
        ],
        "related_native_methods": [
            {"class": "FMODOneShotEventEmitter", "rva": "0x8D71A0"},
        ],
        "related_native_fragments": [
            "FUN_009b5b10",
            "FUN_009b55cc",
        ],
        "field_offsets": {},
    },
    ("Home", "OnLevels", ""): {
        "body": """
        if (levelButton == null)
        {
            throw new NullReferenceException();
        }
        Transform transform = levelButton.transform;
        FMODUtils.Play(Sounds.uiBtnStart, update3DAttributes: false, transform);
        LoadingScreen loadingScreen = LoadingScreen.instance;
        if (loadingScreen == null)
        {
            throw new NullReferenceException();
        }
        loadingScreen.Load("LevelSelect");
        KPI.ClickLevelMenu();
    """,
        "source_fragments": [
            "levelButton.transform;",
            "FMODUtils.Play(Sounds.uiBtnStart, update3DAttributes: false, transform);",
            "NoteDecompilerIssue(\"Unmanaged memory load: [2383678]\");",
            "instance.Load(levelName);",
            "KPI.ClickLevelMenu();",
            "throw new NullReferenceException();",
        ],
        "native_fragments": [
            "if (*(long *)(param_1 + 0x20) != 0)",
            "FMODUtils_public_static_EventInstance_Play_Sounds_sound_bool_update3DAttributes_Transform__8C9B24",
            "lVar2 = LoadingScreen_public_static_LoadingScreen_get_instance_90E6D4(0);",
            "if (lVar2 != 0)",
            "LoadingScreen_public_bool_Load_string_levelName_90E8BC",
            "KPI_public_static_void_ClickLevelMenu_8E9B68(0);",
            "PTR_DAT_02483678",
            "FUN_008059b4();",
        ],
        "native_disassembly_fragments": [
            "f9401260",
            "b4000280",
            "943f32ac",
            "528001a0",
            "97ff05fd",
            "940018e7",
            "b4000140",
            "9400195b",
            "17ff8602",
        ],
        "dump_fragments": [
            "public Button levelButton; // 0x20",
            "private void OnLevels() { }",
            "public bool Load(string levelName) { }",
            "public static void ClickLevelMenu() { }",
        ],
        "project_fragments": {
            "ProjectSettings/EditorBuildSettings.asset": [
                "path: Assets/Levels/LevelSelect.unity",
            ],
        },
        "replace_existing_body_if_matches": [
            "if (levelButton != null) FMODUtils.Play(Sounds.uiBtnStart, false, levelButton.transform); LoadingScreen.instance.Load(\"LevelSelect\"); KPI.ClickLevelMenu();",
        ],
        "field_offsets": {},
    },
    ("Home", "OnCredits", ""): {
        "body": """
        if (creditsButton == null)
        {
            throw new NullReferenceException();
        }
        Transform transform = creditsButton.transform;
        FMODUtils.Play(Sounds.uiBtnStart, update3DAttributes: false, transform);
        LoadingScreen loadingScreen = LoadingScreen.instance;
        if (loadingScreen == null)
        {
            throw new NullReferenceException();
        }
        loadingScreen.Load("Credits");
        KPI.ScreenVisit(ScreenName.Credits);
    """,
        "source_fragments": [
            "playButton.transform;",
            "FMODUtils.Play(Sounds.uiBtnStart, update3DAttributes: false, transform);",
            "NoteDecompilerIssue(\"Unmanaged memory load: [2393518]\");",
            "instance.Load(levelName);",
            "KPI.ScreenVisit(ScreenName.Credits);",
            "throw new NullReferenceException();",
        ],
        "native_fragments": [
            "if (*(long *)(param_1 + 0x18) != 0)",
            "FMODUtils_public_static_EventInstance_Play_Sounds_sound_bool_update3DAttributes_Transform__8C9B24",
            "lVar2 = LoadingScreen_public_static_LoadingScreen_get_instance_90E6D4(0);",
            "if (lVar2 != 0)",
            "LoadingScreen_public_bool_Load_string_levelName_90E8BC",
            "KPI_public_static_void_ScreenVisit_ScreenName_screen_8E9B8C(6,0);",
            "PTR_DAT_02493518",
            "FUN_008059b4();",
        ],
        "native_disassembly_fragments": [
            "f9400e60",
            "b40002a0",
            "943f327a",
            "528001a0",
            "97ff05cb",
            "940018b5",
            "b4000160",
            "94001929",
            "17ff85d8",
        ],
        "dump_fragments": [
            "public Button creditsButton; // 0x18",
            "private void OnCredits() { }",
            "public bool Load(string levelName) { }",
            "public static void ScreenVisit(ScreenName screen) { }",
            "public const ScreenName Credits = 6;",
        ],
        "project_fragments": {
            "ProjectSettings/EditorBuildSettings.asset": [
                "path: Assets/Levels/Credits.unity",
            ],
        },
        "replace_existing_body_if_matches": [
            "if (creditsButton != null) FMODUtils.Play(Sounds.uiBtnStart, false, creditsButton.transform); LoadingScreen.instance.Load(\"Credits\"); KPI.ScreenVisit(ScreenName.Credits);",
        ],
        "field_offsets": {},
    },
    ("Home", "OnPlay", ""): {
        "replace_existing_body_if_matches": [
            "Save.Init(); if (playButton != null) FMODUtils.Play(Sounds.uiBtnStart, false, playButton.transform); int nextLevel = Save.instance.GetNextLevel(); LoadingScreen.instance.Load(\"level\" + nextLevel.ToString()); KPI.ClickStart();",
        ],
        "body": """
        if (playButton != null)
        {
            Transform transform = playButton.transform;
            FMODUtils.Play(Sounds.uiBtnStart, update3DAttributes: false, transform);
            LoadingScreen loadingScreen = LoadingScreen.instance;
            Save save = Save.instance;
            if (save != null)
            {
                string levelName = "level" + save.GetNextLevel().ToString();
                if (loadingScreen != null)
                {
                    loadingScreen.Load(levelName);
                    KPI.ClickStart();
                }
            }
        }
    """,
        "source_fragments": [
            "Transform transform = playButton.transform;",
            "FMODUtils.Play(Sounds.uiBtnStart, update3DAttributes: false, transform);",
            "LoadingScreen instance = LoadingScreen.instance;",
            "Save instance2 = Save.instance;",
            "NoteDecompilerIssue(\"Unmanaged memory load: [236ED10]\");",
            "string levelName = (string)obj + text;",
            "bool flag = instance.Load(levelName);",
            "KPI.ClickStart();",
        ],
        "native_fragments": [
            "puVar1 = PTR_DAT_0246ed10;",
            "if (*(long *)(param_1 + 0x18) != 0)",
            "FMODUtils_public_static_EventInstance_Play_Sounds_sound_bool_update3DAttributes_Transform__8C9B24",
            "LoadingScreen_public_static_LoadingScreen_get_instance_90E6D4(0);",
            "Save_public_static_Save_get_instance_8F6F1C();",
            "Save_public_int_GetNextLevel_8FB874();",
            "uVar2 = FUN_011d2edc(*(undefined8 *)puVar1,uVar2,0);",
            "LoadingScreen_public_bool_Load_string_levelName_90E8BC",
            "KPI_public_static_void_ClickStart_8E9BE8",
        ],
        "native_disassembly_fragments": [
            "b9000fff",
            "f9400e60",
            "97ff062d",
            "94001917",
            "97ffbb27",
            "97ffcd79",
            "941f2b0a",
            "9400197d",
            "97ff8646",
        ],
        "dump_fragments": [
            "public class Home : MonoBehaviour // TypeDefIndex: 1862",
            "public Button playButton; // 0x18",
            "private void OnPlay() { }",
            "public static EventInstance Play(Sounds sound, bool update3DAttributes, Transform transform) { }",
            "public int GetNextLevel() { }",
            "public bool Load(string levelName) { }",
            "public static void ClickStart() { }",
            "public const Sounds uiBtnStart = 13;",
        ],
        "project_fragments": {
            "ProjectSettings/EditorBuildSettings.asset": [
                "path: Assets/Levels/level0.unity",
                "path: Assets/Levels/level40.unity",
            ],
        },
        "related_source_fragments": {
            "Level.cs": [
                "NoteDecompilerIssue(\"Unmanaged memory load: [236ED10]\");",
                "if (!text.StartsWith((string)value))",
                "string s = text2.Substring(5);",
            ],
        },
        "related_native_methods": [
            {"class": "Level", "rva": "0x8ED38C"},
        ],
        "related_native_fragments": [
            "PTR_DAT_0246ed10",
            "FUN_011dfa04",
        ],
        "field_offsets": {},
    },
    ("GameState", "OnQuit", ""): {
        "body": """
        KPI.LevelQuit(level__BackingField, player, currentWave, maxStreak);
    """,
        "source_fragments": [
            "KPI.LevelQuit(level__BackingField, player, currentWave, maxStreak);",
        ],
        "native_fragments": [
            "uVar1 = *(undefined4 *)(param_1 + 0x38);",
            "uVar2 = *(undefined4 *)(param_1 + 0x60);",
            "uVar3 = *(undefined4 *)(param_1 + 0x7c);",
            "uVar4 = *(undefined4 *)(param_1 + 0x54);",
        ],
        "native_disassembly_fragments": [
            "8dc45c:	b9403808 	ldr	w8, [x0, #56]",
            "8dc460:	b9406001 	ldr	w1, [x0, #96]",
            "8dc464:	b9407c02 	ldr	w2, [x0, #124]",
            "8dc468:	b9405403 	ldr	w3, [x0, #84]",
            "8dc46c:	2a0803e0 	mov	w0, w8",
            "8dc470:	14000001 	b	8dc474",
        ],
        "dump_fragments": [
            "private int <level>k__BackingField; // 0x38",
            "private int player; // 0x60",
            "private int maxStreak; // 0x54",
            "private int currentWave; // 0x7C",
            "public void OnQuit() { }",
            "public static void LevelQuit(int level, int character, int wave, int longestStreak) { }",
        ],
        "field_offsets": {},
    },
    ("Victory", "SetMedalSprite", "Image emptyMedal"): {
        "body": """
        emptyMedal.sprite = medalSprite;
        emptyMedal.color = Color.white;
        Behaviour behaviour = emptyMedal.GetComponent<Behaviour>();
        behaviour.enabled = true;
    """,
        "source_fragments": [
            "emptyMedal.sprite = medalSprite;",
            "emptyMedal.color = (Color)1.0;",
            "Method not found @AE4838",
            "behaviour.enabled = true;",
        ],
        "native_fragments": [
            "FUN_01a532a8(param_2,*(undefined8 *)(param_1 + 0xc0),0);",
            "(**(code **)(*param_2 + 0x2a8))",
            "(0x3f800000,0x3f800000,0x3f800000,0x3f800000,param_2,*(undefined8 *)(*param_2 + 0x2b0)",
            ");",
            "lVar2 = FUN_00be4838(param_2,*(undefined8 *)puVar1);",
            "FUN_019d6d3c(lVar2,1,0);",
        ],
        "native_disassembly_fragments": [
            "ldr\tx1, [x20, #192]",
            "bl\t19532a8",
            "fmov\ts0, #1.000000000000000000e+00",
            "blr\tx9",
            "bl\tae4838",
            "mov\tw1, #0x1",
            "b\t18d6d3c",
        ],
        "dump_fragments": [
            "public Sprite medalSprite; // 0xC0",
            "public void set_sprite(Sprite value) { }",
            "public void set_color(Color value) { }",
            "public T GetComponent<T>() { }",
            "public void set_enabled(bool value) { }",
        ],
        "field_offsets": {},
    },
    ("FMODOneShotEventEmitter", "Init", "EventInstance evt"): {
        "body": """
        this.evt = evt;
        evt.start();
        Transform transform = base.transform;
        Vector3 position = transform.position;
        ATTRIBUTES_3D attributes = RuntimeUtils.To3DAttributes(position);
        evt.set3DAttributes(attributes);
    """,
        "source_fragments": [
            "EventInstance eventInstance = evt;",
            "this.evt = evt;",
            "eventInstance.start();",
            "Transform transform = base.transform;",
            "Vector3 position = transform.position;",
            "RuntimeUtils.To3DAttributes(pos);",
            "eventInstance.set3DAttributes((ATTRIBUTES_3D)(&obj));",
        ],
        "native_fragments": [
            "*(undefined8 *)(param_1 + 0x18) = param_2;",
            "FUN_009b5b10(&uStack_18,0);",
            "lVar1 = FUN_019d4dcc(param_1,0);",
            "FUN_019db8c8(lVar1,0);",
            "FUN_009bffe4(&uStack_48,0);",
            "FUN_009b55cc(&uStack_18,&uStack_80,0);",
        ],
        "native_disassembly_fragments": [
            "str\tx1, [x0, #24]",
            "bl\t8b5b10",
            "bl\t18d4dcc",
            "bl\t18db8c8",
            "bl\t8bffe4",
            "bl\t8b55cc",
        ],
        "dump_fragments": [
            "private EventInstance evt; // 0x18",
            "public RESULT start() { }",
            "public Transform get_transform() { }",
            "public Vector3 get_position() { }",
            "public static ATTRIBUTES_3D To3DAttributes(Vector3 pos) { }",
            "public RESULT set3DAttributes(ATTRIBUTES_3D attributes) { }",
        ],
        "field_offsets": {},
    },
    ("FMODOneShotEventEmitter", "Update", ""): {
        "body": """
        PLAYBACK_STATE state;
        evt.getPlaybackState(out state);
        if (state == PLAYBACK_STATE.STOPPED)
        {
            UnityEngine.Object.Destroy(this);
            return;
        }
        Transform transform = base.transform;
        Vector3 position = transform.position;
        ATTRIBUTES_3D attributes = RuntimeUtils.To3DAttributes(position);
        evt.set3DAttributes(attributes);
    """,
        "source_fragments": [
            "EventInstance eventInstance = (EventInstance)(this + 24);",
            "getPlaybackState(out var _);",
            "Transform transform = base.transform;",
            "Vector3 position = transform.position;",
            "RuntimeUtils.To3DAttributes(pos);",
            "set3DAttributes((ATTRIBUTES_3D)(&obj));",
        ],
        "native_fragments": [
            "FUN_009b5d38(param_1 + 0x18,&iStack_14,0);",
            "if (iStack_14 == 2)",
            "FUN_019dad2c(param_1,0);",
            "lVar1 = FUN_019d4dcc(param_1,0);",
            "FUN_019db8c8(lVar1,0);",
            "FUN_009bffe4(&uStack_50,0);",
            "FUN_009b55cc(param_1 + 0x18,&uStack_80,0);",
        ],
        "native_disassembly_fragments": [
            "add\tx19, x20, #0x18",
            "bl\t8b5d38",
            "cmp\tw8, #0x2",
            "bl\t18dad2c",
            "bl\t18d4dcc",
            "bl\t18db8c8",
            "bl\t8bffe4",
            "bl\t8b55cc",
        ],
        "dump_fragments": [
            "private EventInstance evt; // 0x18",
            "public RESULT getPlaybackState(out PLAYBACK_STATE state) { }",
            "public const PLAYBACK_STATE STOPPED = 2;",
            "public static void Destroy(Object obj) { }",
            "public Transform get_transform() { }",
            "public Vector3 get_position() { }",
            "public static ATTRIBUTES_3D To3DAttributes(Vector3 pos) { }",
            "public RESULT set3DAttributes(ATTRIBUTES_3D attributes) { }",
        ],
        "field_offsets": {},
    },
    ("SoundManager", "SetUiMix", "bool ui"): {
        "body": """
        if (ui)
        {
            uisMix.start();
        }
        else if (IsPlaying(uisMix))
        {
            uisMix.stop(STOP_MODE.ALLOWFADEOUT);
        }
    """,
        "source_fragments": [
            "if (ui)",
            "EventInstance eventInstance = (EventInstance)(this + 72);",
            "((EventInstance*)eventInstance)->start();",
            "else if (IsPlaying(uisMix))",
            "((EventInstance*)eventInstance2)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
        ],
        "native_fragments": [
            "FUN_009b5b10(param_1 + 0x48,0);",
            "SoundManager_public_static_bool_IsPlaying_EventInstance_fmodEvent_903FFC",
            "(*(undefined8 *)(param_1 + 0x48));",
            "FUN_009b5b94(param_1 + 0x48,0,0);",
        ],
        "native_disassembly_fragments": [
            "tbz\tw1, #0",
            "add\tx0, x19, #0x48",
            "b\t8b5b10",
            "ldr\tx0, [x19, #72]",
            "bl\t903ffc",
            "b\t8b5b94",
        ],
        "dump_fragments": [
            "private EventInstance uisMix; // 0x48",
            "public RESULT start() { }",
            "public RESULT stop(STOP_MODE mode) { }",
        ],
        "field_offsets": {},
    },
    ("SoundManager", "SetLastPunchMix", "bool lastPunch"): {
        "body": """
        if (lastPunch)
        {
            lastPunchMix.start();
        }
        else if (IsPlaying(lastPunchMix))
        {
            lastPunchMix.stop(STOP_MODE.ALLOWFADEOUT);
        }
    """,
        "source_fragments": [
            "if (lastPunch)",
            "EventInstance eventInstance = (EventInstance)(this + 80);",
            "((EventInstance*)eventInstance)->start();",
            "else if (IsPlaying(lastPunchMix))",
            "((EventInstance*)eventInstance2)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
        ],
        "native_fragments": [
            "FUN_009b5b10(param_1 + 0x50,0);",
            "SoundManager_public_static_bool_IsPlaying_EventInstance_fmodEvent_903FFC",
            "(*(undefined8 *)(param_1 + 0x50));",
            "FUN_009b5b94(param_1 + 0x50,0,0);",
        ],
        "native_disassembly_fragments": [
            "tbz\tw1, #0",
            "add\tx0, x19, #0x50",
            "b\t8b5b10",
            "ldr\tx0, [x19, #80]",
            "bl\t903ffc",
            "b\t8b5b94",
        ],
        "dump_fragments": [
            "private EventInstance lastPunchMix; // 0x50",
            "public RESULT start() { }",
            "public RESULT stop(STOP_MODE mode) { }",
        ],
        "field_offsets": {},
    },
    ("SoundManager", "SetPowerNinjaMix", "bool power"): {
        "body": """
        if (power)
        {
            powerNinjaMix.start();
        }
        else if (IsPlaying(powerNinjaMix))
        {
            powerNinjaMix.stop(STOP_MODE.ALLOWFADEOUT);
        }
    """,
        "source_fragments": [
            "if (power)",
            "EventInstance eventInstance = (EventInstance)(this + 88);",
            "else if (IsPlaying(powerNinjaMix))",
            "((EventInstance*)eventInstance2)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
        ],
        "native_fragments": [
            "FUN_009b5b10(param_1 + 0x58,0);",
            "SoundManager_public_static_bool_IsPlaying_EventInstance_fmodEvent_903FFC",
            "(*(undefined8 *)(param_1 + 0x58));",
            "FUN_009b5b94(param_1 + 0x58,0,0);",
        ],
        "native_disassembly_fragments": [
            "tbz\tw1, #0",
            "add\tx0, x19, #0x58",
            "b\t8b5b10",
            "ldr\tx0, [x19, #88]",
            "bl\t903ffc",
            "b\t8b5b94",
        ],
        "dump_fragments": [
            "private EventInstance powerNinjaMix; // 0x58",
            "public RESULT start() { }",
            "public RESULT stop(STOP_MODE mode) { }",
        ],
        "field_offsets": {},
    },
    ("SoundManager", "SetPowerPaintballMix", "bool power"): {
        "body": """
        if (power)
        {
            powerPaintballMix.start();
        }
        else if (IsPlaying(powerPaintballMix))
        {
            powerPaintballMix.stop(STOP_MODE.ALLOWFADEOUT);
        }
    """,
        "source_fragments": [
            "if (power)",
            "EventInstance eventInstance = (EventInstance)(this + 96);",
            "else if (IsPlaying(powerPaintballMix))",
            "((EventInstance*)eventInstance2)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
        ],
        "native_fragments": [
            "FUN_009b5b10(param_1 + 0x60,0);",
            "SoundManager_public_static_bool_IsPlaying_EventInstance_fmodEvent_903FFC",
            "(*(undefined8 *)(param_1 + 0x60));",
            "FUN_009b5b94(param_1 + 0x60,0,0);",
        ],
        "native_disassembly_fragments": [
            "tbz\tw1, #0",
            "add\tx0, x19, #0x60",
            "b\t8b5b10",
            "ldr\tx0, [x19, #96]",
            "bl\t903ffc",
            "b\t8b5b94",
        ],
        "dump_fragments": [
            "private EventInstance powerPaintballMix; // 0x60",
            "public RESULT start() { }",
            "public RESULT stop(STOP_MODE mode) { }",
        ],
        "field_offsets": {},
    },
    ("SoundManager", "SetPowerLoveMix", "bool power"): {
        "body": """
        if (power)
        {
            powerLoveMix.start();
        }
        else if (IsPlaying(powerLoveMix))
        {
            powerLoveMix.stop(STOP_MODE.ALLOWFADEOUT);
        }
    """,
        "source_fragments": [
            "if (power)",
            "EventInstance eventInstance = (EventInstance)(this + 104);",
            "else if (IsPlaying(powerLoveMix))",
            "((EventInstance*)eventInstance2)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
        ],
        "native_fragments": [
            "FUN_009b5b10(param_1 + 0x68,0);",
            "SoundManager_public_static_bool_IsPlaying_EventInstance_fmodEvent_903FFC",
            "(*(undefined8 *)(param_1 + 0x68));",
            "FUN_009b5b94(param_1 + 0x68,0,0);",
        ],
        "native_disassembly_fragments": [
            "tbz\tw1, #0",
            "add\tx0, x19, #0x68",
            "b\t8b5b10",
            "ldr\tx0, [x19, #104]",
            "bl\t903ffc",
            "b\t8b5b94",
        ],
        "dump_fragments": [
            "private EventInstance powerLoveMix; // 0x68",
            "public RESULT start() { }",
            "public RESULT stop(STOP_MODE mode) { }",
        ],
        "field_offsets": {},
    },
    ("SoundManager", "IsPlaying", "EventInstance fmodEvent"): {
        "body": """
        if (fmodEvent.isValid())
        {
            PLAYBACK_STATE state;
            fmodEvent.getPlaybackState(out state);
            if (state != PLAYBACK_STATE.PLAYING)
            {
                return ((int)(state | PLAYBACK_STATE.STOPPED)) == 3;
            }
            return true;
        }
        return false;
    """,
        "source_fragments": [
            "if (eventInstance.isValid())",
            "eventInstance.getPlaybackState(out var state);",
            "state | PLAYBACK_STATE.STOPPED",
            "(nint)obj == 3",
        ],
        "native_fragments": [
            "uVar2 = FUN_009b6d44(&uStack_8,0);",
            "FUN_009b5d38(&uStack_8,&uStack_14,0);",
            "bVar1 = (uStack_14 | 2) == 3;",
        ],
        "native_disassembly_fragments": [
            "bl\t8b6d44",
            "bl\t8b5d38",
            "orr\tw8, w8, #0x2",
            "cmp\tw8, #0x3",
            "cset\tw0, eq",
        ],
        "dump_fragments": [
            "public bool isValid() { }",
            "public RESULT getPlaybackState(out PLAYBACK_STATE state) { }",
            "public const PLAYBACK_STATE PLAYING = 0;",
            "public const PLAYBACK_STATE SUSTAINING = 1;",
            "public const PLAYBACK_STATE STOPPED = 2;",
            "public const PLAYBACK_STATE STARTING = 3;",
            "public const PLAYBACK_STATE STOPPING = 4;",
        ],
        "field_offsets": {},
    },
    ("SoundManager", "Start", ""): {
        "body": """
        UnityEngine.Object.DontDestroyOnLoad(gameObject);
        if (!string.IsNullOrEmpty(lastPuncMixEvent))
        {
            lastPunchMix = RuntimeManager.CreateInstance(lastPuncMixEvent);
        }
        if (!string.IsNullOrEmpty(uisMixEvent))
        {
            // Preserve the original call argument: the native binary uses lastPuncMixEvent here.
            uisMix = RuntimeManager.CreateInstance(lastPuncMixEvent);
        }
        if (!string.IsNullOrEmpty(powerNinjaEvent))
        {
            powerNinjaMix = RuntimeManager.CreateInstance(powerNinjaEvent);
        }
        if (!string.IsNullOrEmpty(powerPaintballEvent))
        {
            powerPaintballMix = RuntimeManager.CreateInstance(powerPaintballEvent);
        }
        if (!string.IsNullOrEmpty(powerLoveEvent))
        {
            powerLoveMix = RuntimeManager.CreateInstance(powerLoveEvent);
        }
    """,
        "source_fragments": [
            "UnityEngine.Object.DontDestroyOnLoad(target);",
            "RuntimeManager.CreateInstance(lastPuncMixEvent)",
            "RuntimeManager.CreateInstance(powerNinjaEvent)",
            "RuntimeManager.CreateInstance(powerPaintballEvent)",
            "RuntimeManager.CreateInstance(powerLoveEvent)",
        ],
        "native_fragments": [
            "FUN_019daf1c(uVar2,0);",
            "FUN_011e0a44(*(undefined8 *)(param_1 + 0x20),0);",
            "*(undefined8 *)(param_1 + 0x50) = uVar2;",
            "FUN_011e0a44(*(undefined8 *)(param_1 + 0x18),0);",
            "*(undefined8 *)(param_1 + 0x48) = uVar2;",
            "FUN_011e0a44(*(undefined8 *)(param_1 + 0x30),0);",
            "*(undefined8 *)(param_1 + 0x58) = uVar2;",
            "FUN_011e0a44(*(undefined8 *)(param_1 + 0x38),0);",
            "*(undefined8 *)(param_1 + 0x60) = uVar2;",
            "FUN_011e0a44(*(undefined8 *)(param_1 + 0x40),0);",
            "*(undefined8 *)(param_1 + 0x68) = uVar2;",
        ],
        "native_disassembly_fragments": [
            "bl\t18daf1c",
            "ldr\tx0, [x19, #32]",
            "bl\t10e0a44",
            "ldr\tx20, [x19, #32]",
            "bl\t8bfa60",
            "str\tx0, [x19, #80]",
            "ldr\tx0, [x19, #24]",
            "str\tx0, [x19, #72]",
            "ldr\tx0, [x19, #48]",
            "str\tx0, [x19, #88]",
            "ldr\tx0, [x19, #56]",
            "str\tx0, [x19, #96]",
            "ldr\tx0, [x19, #64]",
            "str\tx0, [x19, #104]",
        ],
        "dump_fragments": [
            "public string uisMixEvent; // 0x18",
            "public string lastPuncMixEvent; // 0x20",
            "public string powerNinjaEvent; // 0x30",
            "public string powerPaintballEvent; // 0x38",
            "public string powerLoveEvent; // 0x40",
            "private EventInstance uisMix; // 0x48",
            "private EventInstance lastPunchMix; // 0x50",
            "private EventInstance powerNinjaMix; // 0x58",
            "private EventInstance powerPaintballMix; // 0x60",
            "private EventInstance powerLoveMix; // 0x68",
            "public static void DontDestroyOnLoad(Object target) { }",
            "public static EventInstance CreateInstance(string path) { }",
        ],
        "field_offsets": {},
    },
    ("Bumper", "UpdateLayer", ""): {
        "body": """
        Collider2D collider = GetComponent<Collider2D>();
        if (collider != null)
        {
            GameObject gameObject = base.gameObject;
            string layerName = collider.isTrigger ? "TriggerBumper" : "Map";
            int layer = LayerMask.NameToLayer(layerName);
            gameObject.layer = layer;
        }
    """,
        "source_fragments": [
            "Unmanaged memory load: [236AED8]",
            "Method not found @AE4838",
            "bool isTrigger = ((Collider2D)obj2).isTrigger;",
            "Unmanaged memory load: [237AB08]",
            "Unmanaged memory load: [2371F68]",
            "int layer = LayerMask.NameToLayer((string)layerName);",
            "gameObject.layer = layer;",
        ],
        "native_fragments": [
            "lVar5 = FUN_00be4838(param_1,*(undefined8 *)puVar3);",
            "uVar6 = FUN_019db1c4(lVar5,0,0);",
            "lVar7 = FUN_019d4e08(param_1,0);",
            "uVar6 = FUN_01a1cef0(lVar5,0);",
            "uVar4 = FUN_019d8878(*puVar1,0);",
            "FUN_019d756c(lVar7,uVar4,0);",
        ],
        "native_disassembly_fragments": [
            "bl\tae4838",
            "bl\t18db1c4",
            "tbz\tw0, #0",
            "bl\t18d4e08",
            "bl\t191cef0",
            "csel\tx8, x21, x22, ne",
            "bl\t18d8878",
            "b\t18d756c",
        ],
        "dump_fragments": [
            "public T GetComponent<T>() { }",
            "public bool get_isTrigger() { }",
            "public static int NameToLayer(string layerName) { }",
            "public void set_layer(int value) { }",
        ],
        "asset_fragments": {
            "Levels/level17.unity": [
                "guid: c3b80bd87425e9df81f84a12ca3800cc",
                "m_Layer: 19",
                "m_IsTrigger: 1",
            ],
            "Levels/level19.unity": [
                "guid: c3b80bd87425e9df81f84a12ca3800cc",
                "m_Layer: 8",
                "m_IsTrigger: 0",
            ],
        },
        "project_fragments": {
            "ProjectSettings/TagManager.asset": [
                "- Map",
                "- TriggerBumper",
            ],
        },
        "field_offsets": {},
    },
    ("InfiniteSpike", "Reset", ""): {
        "body": """
        activated = false;
        GameObject gameObject = base.gameObject;
        gameObject.SetActive(false);
        GameObject gameObject2 = base.gameObject;
        gameObject2.SetActive(true);
        spikesnd.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        spikesnd.release();
    """,
        "source_fragments": [
            "activated = false;",
            "gameObject.SetActive(value: false);",
            "gameObject2.SetActive(value: true);",
            "EventInstance eventInstance = (EventInstance)(this + 40);",
            "((EventInstance*)eventInstance)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
            "((EventInstance*)eventInstance)->release();",
        ],
        "native_fragments": [
            "*(undefined1 *)(param_1 + 0x20) = 0;",
            "FUN_019d75b0(lVar1,0,0);",
            "FUN_019d75b0(lVar1,1,0);",
            "FUN_009b5b94(param_1 + 0x28,0,0);",
            "FUN_009b5e50(param_1 + 0x28,0);",
        ],
        "native_disassembly_fragments": [
            "strb\twzr, [x0, #32]",
            "bl\t18d4e08",
            "bl\t18d75b0",
            "bl\t18d4e08",
            "bl\t18d75b0",
            "add\tx19, x19, #0x28",
            "bl\t8b5b94",
            "b\t8b5e50",
        ],
        "dump_fragments": [
            "private bool activated; // 0x20",
            "private EventInstance spikesnd; // 0x28",
            "public void SetActive(bool value) { }",
            "public RESULT stop(STOP_MODE mode) { }",
            "public RESULT release() { }",
        ],
        "field_offsets": {},
    },
    ("Bumper", "Awake", ""): {
        "body": """
        UpdateLayer();
        animator = GetComponent<Animator>();
    """,
        "source_fragments": [
            "UpdateLayer();",
            "Method not found @AE4838",
            "Method not found @705844",
        ],
        "native_fragments": [
            "Bumper_private_void_UpdateLayer_8CA0DC(param_1);",
            "uVar2 = FUN_00be4838(param_1,*(undefined8 *)puVar1);",
            "*(undefined8 *)(param_1 + 0x28) = uVar2;",
            "thunk_FUN_008762bc((undefined8 *)(param_1 + 0x28),uVar2);",
        ],
        "native_disassembly_fragments": [
            "bl\t8ca0dc",
            "ldr\tx1, [x20]",
            "bl\tae4838",
            "str\tx0, [x19, #40]!",
            "b\t705844",
        ],
        "dump_fragments": [
            "private Animator animator; // 0x28",
            "public T GetComponent<T>() { }",
            "|-RVA: 0xAE4838 Offset: 0xAE4838 VA: 0xAE4838",
        ],
        "field_offsets": {},
    },
    ("InfiniteSpike", "Activate", ""): {
        "body": """
        Animator animator = this.animator;
        activated = true;
        animator.SetTrigger("Activate");
    """,
        "source_fragments": [
            "Animator animator = this.animator;",
            "activated = true;",
            "animator.SetTrigger((string)trigger);",
        ],
        "native_fragments": [
            "*(undefined1 *)(param_1 + 0x20) = 1;",
            "FUN_019b42e4(*(long *)(param_1 + 0x18),*(undefined8 *)PTR_DAT_02481440,0);",
        ],
        "native_disassembly_fragments": [
            "ldr\tx0, [x19, #24]",
            "strb\tw8, [x19, #32]",
            "ldr\tx1, [x8]",
            "b\t18b42e4",
        ],
        "dump_fragments": [
            "private Animator animator; // 0x18",
            "private bool activated; // 0x20",
        ],
        "asset_fragments": {
            "AnimatorController/SpikeController.controller": [
                "m_Name: SpikeController",
                "m_Name: Activate",
                "m_Type: 9",
            ],
        },
        "field_offsets": {},
    },
    # Vtable offset 0x348 maps to WalkingMob.set_falling(bool), metadata slot 33.
    # The original dispatch passes true after the base apparition-complete callback.
    ("WalkingMob", "ApparitionComplete", ""): {
        "body": """
        base.ApparitionComplete();
        falling = true;
    """,
        "source_fragments": [
            "base.ApparitionComplete();",
            "Indirect jump: [v7 @ X8_v1 (Il2CppClass<WalkingMob>)+348]",
        ],
        "native_fragments": [
            "Mob_protected_virtual_void_ApparitionComplete_8CF2F0();",
            "(**(code **)(*param_1 + 0x348))(param_1,1,*(undefined8 *)(*param_1 + 0x350));",
        ],
        "native_disassembly_fragments": [
            "bl\t8cf2f0",
            "mov\tw1, #0x1",
            "ldr\tx3, [x8, #840]",
            "ldr\tx2, [x8, #848]",
            "br\tx3",
        ],
        "dump_fragments": [
            "protected virtual void set_falling(bool value) { }",
            "// RVA: 0x8D57E4 Offset: 0x8D57E4 VA: 0x8D57E4 Slot: 33",
        ],
        "field_offsets": {},
    },
    ("Victory", "OnDisable", ""): {
        "body": """
        sndRewardLp.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        sndRewardLp.release();
        sndTimeLp.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        sndTimeLp.release();
        sndScoreLp.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        sndScoreLp.release();
    """,
        "source_fragments": [
            "EventInstance eventInstance = (EventInstance)(this + 408);",
            "((EventInstance*)eventInstance)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
            "((EventInstance*)eventInstance)->release();",
            "EventInstance eventInstance2 = (EventInstance)(this + 400);",
            "EventInstance eventInstance3 = (EventInstance)(this + 392);",
        ],
        "native_fragments": [
            "FUN_009b5b94(param_1 + 0x198,0,0);",
            "FUN_009b5e50(param_1 + 0x198,0);",
            "FUN_009b5b94(param_1 + 400,0,0);",
            "FUN_009b5e50(param_1 + 400,0);",
            "FUN_009b5b94(param_1 + 0x188,0,0);",
            "FUN_009b5e50(param_1 + 0x188,0);",
        ],
        "native_disassembly_fragments": [
            "add\tx20, x0, #0x198",
            "mov\tw1, wzr",
            "mov\tx2, xzr",
            "bl\t8b5b94",
            "mov\tx1, xzr",
            "bl\t8b5e50",
            "add\tx20, x19, #0x190",
            "bl\t8b5b94",
            "bl\t8b5e50",
            "add\tx19, x19, #0x188",
            "bl\t8b5b94",
            "b\t8b5e50",
        ],
        "dump_fragments": [
            "private EventInstance sndRewardLp; // 0x198",
            "private EventInstance sndTimeLp; // 0x190",
            "private EventInstance sndScoreLp; // 0x188",
        ],
        "field_offsets": {},
    },
    # The indirect branch at class-vtable offset 0x368 maps to WalkingMob.set_firing(bool)
    # (metadata slot 35); W1 is zero, so the original operation is firing = false.
    ("WalkingMob", "FireComplete", ""): {
        "body": """
        firing = false;
    """,
        "source_fragments": [
            "nint num = (nint)this;",
            "Indirect jump: [v0 @ X8_v1 (Il2CppClass<WalkingMob>)+368]",
        ],
        "native_fragments": [
            "(**(code **)(*param_1 + 0x368))(param_1,0,*(undefined8 *)(*param_1 + 0x370));",
        ],
        "native_disassembly_fragments": [
            "ldr\tx8, [x0]",
            "mov\tw1, wzr",
            "ldr\tx3, [x8, #872]",
            "ldr\tx2, [x8, #880]",
            "br\tx3",
        ],
        "dump_fragments": [
            "protected virtual void set_firing(bool value) { }",
            "// RVA: 0x8D58C0 Offset: 0x8D58C0 VA: 0x8D58C0 Slot: 35",
        ],
        "field_offsets": {},
    },
    ("InfiniteSpike", "OnDestroy", ""): {
        "body": """
        spikesnd.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        spikesnd.release();
    """,
        "source_fragments": [
            "EventInstance eventInstance = (EventInstance)(this + 40);",
            "((EventInstance*)eventInstance)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
            "((EventInstance*)eventInstance)->release();",
        ],
        "native_fragments": [
            "FUN_009b5b94(param_1 + 0x28,0,0);",
            "FUN_009b5e50(param_1 + 0x28,0);",
        ],
        "native_disassembly_fragments": [
            "add\tx19, x0, #0x28",
            "mov\tw1, wzr",
            "mov\tx2, xzr",
            "bl\t8b5b94",
            "mov\tx1, xzr",
            "b\t8b5e50",
        ],
        "dump_fragments": [
            "private EventInstance spikesnd; // 0x28",
        ],
        "field_offsets": {},
    },
    ("KPI", "ClickStart", ""): {
        "body": """
        Haapi.SendEvent(GameEvent.CLICK_START, null, null);
    """,
        "source_fragments": [
            "Haapi.SendEvent(GameEvent.CLICK_START, null, (DateTime?)(object)0);",
        ],
        "native_fragments": [
            "FUN_009e31fc(0x134,0,0,0);",
        ],
        "native_disassembly_fragments": [
            "mov\tw0, #0x134",
            "mov\tx1, xzr",
            "mov\tx2, xzr",
            "mov\tx3, xzr",
            "b\t8e31fc",
        ],
        "dump_fragments": [
            "public static void SendEvent(GameEvent evt, string data, Nullable<DateTime> date) { }",
            "public const GameEvent CLICK_START = 308;",
        ],
        "field_offsets": {},
    },
    ("KPI", "ClickLevelMenu", ""): {
        "body": """
        Haapi.SendEvent(GameEvent.CLICK_LEVEL_MENU, null, null);
        ScreenVisit(ScreenName.Map);
    """,
        "source_fragments": [
            "Haapi.SendEvent(GameEvent.CLICK_LEVEL_MENU, null, (DateTime?)(object)0);",
            "ScreenVisit(ScreenName.Map);",
        ],
        "native_fragments": [
            "FUN_009e31fc(0x132,0,0,0);",
            "KPI_public_static_void_ScreenVisit_ScreenName_screen_8E9B8C(3);",
        ],
        "native_disassembly_fragments": [
            "mov\tw0, #0x132",
            "mov\tx1, xzr",
            "mov\tx2, xzr",
            "mov\tx3, xzr",
            "bl\t8e31fc",
            "mov\tw0, #0x3",
            "b\t8e9b8c",
        ],
        "dump_fragments": [
            "public static void SendEvent(GameEvent evt, string data, Nullable<DateTime> date) { }",
            "public const GameEvent CLICK_LEVEL_MENU = 306;",
            "public const ScreenName Map = 3;",
        ],
        "field_offsets": {},
    },
    ("Bananaballon", "OnDestroy", ""): {
        "body": """
        base.OnDestroy();
        engine.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        engine.release();
    """,
        "source_fragments": [
          "EventInstance eventInstance = (EventInstance)(this + 120);",
          "((EventInstance*)eventInstance)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
          "((EventInstance*)eventInstance)->release();",
          "EventInstance eventInstance2 = (EventInstance)(this + 232);",
          "((EventInstance*)eventInstance2)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
          "((EventInstance*)eventInstance2)->release();"
        ],
        "native_fragments": [
          "FUN_009b5b94(param_1 + 0x78,0,0);",
          "FUN_009b5e50(param_1 + 0x78,0);",
          "FUN_009b5b94(param_1 + 0xe8,0,0);",
          "FUN_009b5e50(param_1 + 0xe8,0);"
        ],
        "native_disassembly_fragments": [
          "add\tx20, x0, #0x78",
          "mov\tw1, wzr",
          "mov\tx2, xzr",
          "bl\t8b5b94",
          "mov\tx1, xzr",
          "bl\t8b5e50",
          "add\tx19, x19, #0xe8",
          "bl\t8b5b94",
          "b\t8b5e50"
        ],
        "dump_fragments": [
          "private EventInstance m_projectile; // 0x78",
          "private EventInstance engine; // 0xE8"
        ],
        "related_native_methods": [{"class": "Mob", "rva": "0x8CDF68"}],
        "related_native_fragments": [
            "FUN_009b5b94(param_1 + 0x78,0,0);",
            "FUN_009b5e50(param_1 + 0x78,0);",
        ],
        "field_offsets": {},
    },
    ("Bananacopter", "OnDestroy", ""): {
        "body": """
        base.OnDestroy();
        helico.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        helico.release();
    """,
        "source_fragments": [
          "EventInstance eventInstance = (EventInstance)(this + 120);",
          "((EventInstance*)eventInstance)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
          "((EventInstance*)eventInstance)->release();",
          "EventInstance eventInstance2 = (EventInstance)(this + 232);",
          "((EventInstance*)eventInstance2)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
          "((EventInstance*)eventInstance2)->release();"
        ],
        "native_fragments": [
          "FUN_009b5b94(param_1 + 0x78,0,0);",
          "FUN_009b5e50(param_1 + 0x78,0);",
          "FUN_009b5b94(param_1 + 0xe8,0,0);",
          "FUN_009b5e50(param_1 + 0xe8,0);"
        ],
        "native_disassembly_fragments": [
          "add\tx20, x0, #0x78",
          "mov\tw1, wzr",
          "mov\tx2, xzr",
          "bl\t8b5b94",
          "mov\tx1, xzr",
          "bl\t8b5e50",
          "add\tx19, x19, #0xe8",
          "bl\t8b5b94",
          "b\t8b5e50"
        ],
        "dump_fragments": [
          "private EventInstance m_projectile; // 0x78",
          "private EventInstance helico; // 0xE8"
        ],
        "related_native_methods": [{"class": "Mob", "rva": "0x8CDF68"}],
        "related_native_fragments": [
            "FUN_009b5b94(param_1 + 0x78,0,0);",
            "FUN_009b5e50(param_1 + 0x78,0);",
        ],
        "field_offsets": {},
    },
    ("Bananapichon", "OnDestroy", ""): {
        "body": """
        base.OnDestroy();
        engine.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        engine.release();
    """,
        "source_fragments": [
          "EventInstance eventInstance = (EventInstance)(this + 120);",
          "((EventInstance*)eventInstance)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
          "((EventInstance*)eventInstance)->release();",
          "EventInstance eventInstance2 = (EventInstance)(this + 224);",
          "((EventInstance*)eventInstance2)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
          "((EventInstance*)eventInstance2)->release();"
        ],
        "native_fragments": [
          "FUN_009b5b94(param_1 + 0x78,0,0);",
          "FUN_009b5e50(param_1 + 0x78,0);",
          "FUN_009b5b94(param_1 + 0xe0,0,0);",
          "FUN_009b5e50(param_1 + 0xe0,0);"
        ],
        "native_disassembly_fragments": [
          "add\tx20, x0, #0x78",
          "mov\tw1, wzr",
          "mov\tx2, xzr",
          "bl\t8b5b94",
          "mov\tx1, xzr",
          "bl\t8b5e50",
          "add\tx19, x19, #0xe0",
          "bl\t8b5b94",
          "b\t8b5e50"
        ],
        "dump_fragments": [
          "private EventInstance m_projectile; // 0x78",
          "private EventInstance engine; // 0xE0"
        ],
        "related_native_methods": [{"class": "Mob", "rva": "0x8CDF68"}],
        "related_native_fragments": [
            "FUN_009b5b94(param_1 + 0x78,0,0);",
            "FUN_009b5e50(param_1 + 0x78,0);",
        ],
        "field_offsets": {},
    },
    ("Banazai", "OnDestroy", ""): {
        "body": """
        base.OnDestroy();
        engine.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        engine.release();
    """,
        "source_fragments": [
          "EventInstance eventInstance = (EventInstance)(this + 120);",
          "((EventInstance*)eventInstance)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
          "((EventInstance*)eventInstance)->release();",
          "EventInstance eventInstance2 = (EventInstance)(this + 240);",
          "((EventInstance*)eventInstance2)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
          "((EventInstance*)eventInstance2)->release();"
        ],
        "native_fragments": [
          "FUN_009b5b94(param_1 + 0x78,0,0);",
          "FUN_009b5e50(param_1 + 0x78,0);",
          "FUN_009b5b94(param_1 + 0xf0,0,0);",
          "FUN_009b5e50(param_1 + 0xf0,0);"
        ],
        "native_disassembly_fragments": [
          "add\tx20, x0, #0x78",
          "mov\tw1, wzr",
          "mov\tx2, xzr",
          "bl\t8b5b94",
          "mov\tx1, xzr",
          "bl\t8b5e50",
          "add\tx19, x19, #0xf0",
          "bl\t8b5b94",
          "b\t8b5e50"
        ],
        "dump_fragments": [
          "private EventInstance m_projectile; // 0x78",
          "private EventInstance engine; // 0xF0"
        ],
        "related_native_methods": [{"class": "Mob", "rva": "0x8CDF68"}],
        "related_native_fragments": [
            "FUN_009b5b94(param_1 + 0x78,0,0);",
            "FUN_009b5e50(param_1 + 0x78,0);",
        ],
        "field_offsets": {},
    },
    ("Mob", "OnDestroy", ""): {
        "body": """
        m_projectile.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        m_projectile.release();
    """,
        "source_fragments": [
          "EventInstance eventInstance = (EventInstance)(this + 120);",
          "((EventInstance*)eventInstance)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
          "((EventInstance*)eventInstance)->release();"
        ],
        "native_fragments": [
          "FUN_009b5b94(param_1 + 0x78,0,0);",
          "FUN_009b5e50(param_1 + 0x78,0);"
        ],
        "native_disassembly_fragments": [
          "add\tx19, x0, #0x78",
          "mov\tw1, wzr",
          "mov\tx2, xzr",
          "bl\t8b5b94",
          "mov\tx1, xzr",
          "b\t8b5e50"
        ],
        "dump_fragments": [
          "private EventInstance m_projectile; // 0x78"
        ],
        "field_offsets": {},
    },
    ("Pause", "OnDestroy", ""): {
        "body": """
        mixPause.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
        mixPause.release();
        KingTongueMain.ResetTimeScale();
    """,
        "source_fragments": [
          "EventInstance eventInstance = (EventInstance)(this + 160);",
          "((EventInstance*)eventInstance)->stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);",
          "((EventInstance*)eventInstance)->release();",
          "KingTongueMain.ResetTimeScale();"
        ],
        "native_fragments": [
          "FUN_009b5b94(param_1 + 0xa0,0,0);",
          "FUN_009b5e50(param_1 + 0xa0,0);",
          "KingTongueMain_public_static_void_ResetTimeScale_8E19C8(0);"
        ],
        "native_disassembly_fragments": [
          "add\tx19, x0, #0xa0",
          "mov\tw1, wzr",
          "mov\tx2, xzr",
          "bl\t8b5b94",
          "mov\tx1, xzr",
          "bl\t8b5e50",
          "b\t8e19c8"
        ],
        "dump_fragments": [
          "private EventInstance mixPause; // 0xA0"
        ],
        "field_offsets": {},
    },
    ("Tutorial", "OnDisable", ""): {
        "body": """
        m_waitingPlayerLp.stop(FMOD.Studio.STOP_MODE.IMMEDIATE);
        m_waitingPlayerLp.release();
    """,
        "source_fragments": [
          "EventInstance eventInstance = (EventInstance)(this + 72);",
          "((EventInstance*)eventInstance)->stop(FMOD.Studio.STOP_MODE.IMMEDIATE);",
          "((EventInstance*)eventInstance)->release();"
        ],
        "native_fragments": [
          "FUN_009b5b94(param_1 + 0x48,1,0);",
          "FUN_009b5e50(param_1 + 0x48,0);"
        ],
        "native_disassembly_fragments": [
          "add\tx19, x0, #0x48",
          "mov\tw1, #0x1",
          "mov\tx2, xzr",
          "bl\t8b5b94",
          "mov\tx1, xzr",
          "b\t8b5e50"
        ],
        "dump_fragments": [
          "private EventInstance m_waitingPlayerLp; // 0x48"
        ],
        "field_offsets": {},
    },
    # This overload is a five-instruction forwarding stub in the original
    # ARM64 binary: it supplies Vector3.zero and forwards the caller's bool.
    ("Level", "Instantiate", "string prefabPath, bool changeParent"): {
        "body": """
        return Instantiate(prefabPath, (Vector3)0, changeParent);
    """,
        "source_fragments": [
            "return Instantiate(prefabPath, (Vector3)0, changeParent);",
        ],
        "native_fragments": [
            "Level_private_GameObject_Instantiate_string_prefabPath_Vector3_position_bool_changeParent__8EDBC0",
            "(0,0,0,param_1,param_2,param_3 & 1);",
        ],
        "native_disassembly_fragments": [
            "and\tw2, w2, #0x1",
            "fmov\ts0, wzr",
            "fmov\ts1, wzr",
            "fmov\ts2, wzr",
            "b\t8edbc0",
        ],
        "field_offsets": {},
    },
    # The original IL2CPP field layout maps GameState.musicLevelState to 0x90.
    # ResetStreakParameter passes that exact FMOD ParameterInstance and 0.0f
    # to ParameterInstance.setValue; ARM64 tail-branches to the verified
    # FMOD wrapper at RVA 0x8B6E84.
    ("GameState", "ResetStreakParameter", ""): {
        "body": """
        musicLevelState.setValue(0f);
    """,
        "source_fragments": [
            "ParameterInstance parameterInstance = (ParameterInstance)(this + 144);",
            "RESULT rESULT = ((ParameterInstance*)parameterInstance)->setValue(0f);",
        ],
        "native_fragments": [
            "FUN_009b6e84(0,param_1 + 0x90,0);",
        ],
        "native_disassembly_fragments": [
            "add\tx0, x0, #0x90",
            "fmov\ts0, wzr",
            "mov\tx1, xzr",
            "b\t8b6e84",
        ],
        "dump_fragments": [
            "private ParameterInstance musicLevelState; // 0x90",
            "public RESULT setValue(float value) { }",
            "// RVA: 0x8B6E84 Offset: 0x8B6E84 VA: 0x8B6E84",
        ],
        "field_offsets": {},
    },
    ("Shoot", "Grap", "Vector2 target"): {
        "body": """
        Init();
        Vector3 sourcePosition = source.transform.position;
        transform.position = sourcePosition;
        previousSourcePosition = sourcePosition;
        previousPosition = transform.position;
        Vector2 sourcePosition2D = VectorExtensions.To2D(sourcePosition);
        direction = (target - sourcePosition2D).normalized;
        gameObject.SetActive(true);
    """,
        "source_fragments": [
            "Init();",
            "Transform transform = base.transform;",
            "Transform transform2 = source.transform;",
            "Vector3 position = transform2.position;",
            "Transform transform3 = source.transform;",
            "Vector3 position2 = transform3.position;",
            "Transform transform4 = base.transform;",
            "Vector3 position3 = transform4.position;",
            "gameObject2.SetActive(value: true);",
        ],
        "native_fragments": [
            "Shoot_private_void_Init_9001E8(param_4);",
            "lVar2 = FUN_019d4dcc(param_4,0);",
            "lVar3 = FUN_019d74f4(*(long *)(param_4 + 0x30),0)",
            "FUN_019db8c8(lVar3,0)",
            "FUN_019db968(lVar2,0);",
            "*(undefined4 *)(param_4 + 0x80) = uVar4;",
            "*(float *)(param_4 + 0x84) = fVar6;",
            "*(undefined4 *)(param_4 + 0x88) = param_3;",
            "*(undefined4 *)(param_4 + 0x8c) = uVar4;",
            "*(float *)(param_4 + 0x90) = fVar6;",
            "*(undefined4 *)(param_4 + 0x94) = param_3;",
            "fVar5 = (float)FUN_009c9b20(0);",
            "fVar6 = SQRT(param_1 * param_1 + param_2 * param_2);",
            "if (fVar6 <= DAT_01bc9e30)",
            "param_1 = param_1 / fVar6;",
            "param_2 = param_2 / fVar6;",
            "FUN_00f3da10(param_1,param_2,&uStack_50,*(undefined8 *)puVar1);",
            "*(undefined4 *)(param_4 + 0x48) = uStack_48;",
            "*(undefined8 *)(param_4 + 0x40) = uStack_50;",
            "FUN_019d75b0(lVar2,1,0);",
        ],
        "native_disassembly_fragments": [
            "bl\t9001e8",
            "ldr\tx8, [x19, #48]",
            "bl\t18d74f4",
            "bl\t18db8c8",
            "bl\t18db968",
            "stp\ts0, s1, [x19, #128]",
            "str\ts2, [x19, #136]",
            "stp\ts0, s1, [x19, #140]",
            "str\ts2, [x19, #148]",
            "bl\t8c9b20",
            "fsub\ts9, s9, s10",
            "fsub\ts8, s8, s11",
            "fsqrt\ts1, s0",
            "fdiv\ts0, s9, s1",
            "fdiv\ts1, s8, s1",
            "bl\te3da10",
            "str\tw8, [x19, #72]",
            "str\tx9, [x19, #64]",
            "bl\t18d75b0",
        ],
        "field_offsets": {
            "Shoot": {
                "source": "0x30",
                "direction": "0x40",
                "previousSourcePosition": "0x80",
                "previousPosition": "0x8C",
            },
        },
    },
    ("Shoot", "ProjectPointOnLine", "Vector2 lineA, Vector2 lineB, Vector2 point"): {
        "body": """
        Vector2 segment = lineB - lineA;
        float segmentLength = segment.magnitude;
        if (segmentLength <= 0.00001f)
        {
            return lineA;
        }

        Vector2 direction = segment / segmentLength;
        float projection = Vector2.Dot(point - lineA, direction);
        if (projection <= 0f)
        {
            return lineA;
        }
        if (projection >= segmentLength)
        {
            return lineB;
        }
        return lineA + direction * projection;
    """,
        "source_fragments": [
            "object obj2 = lineB - lineA;",
            "object obj8 = obj6 + obj7;",
            "Instruction FSQRT not yet implemented.",
            "object obj14 = point - lineA;",
            "object obj19 = obj18 + obj17;",
            "if ((nint)obj19 > 0)",
            "object obj20 = lineA - lineB;",
            "return (Vector2)obj;",
        ],
        "native_fragments": [
            "fVar8 = param_3._0_4_ - fVar4;",
            "fVar9 = param_4 - param_2;",
            "fVar2 = SQRT(fVar8 * fVar8 + fVar9 * fVar9);",
            "if (fVar2 <= DAT_01bc9e30)",
            "fVar9 = (param_6 - param_2) * fVar9 + (param_5 - fVar4) * fVar8;",
            "if (0.0 < fVar9)",
            "if (SQRT(fVar2 * fVar2 + (param_2 - param_4) * (param_2 - param_4)) <= fVar9)",
            "uVar5 = param_3._0_8_;",
            "uVar5 = (ulong)(uint)(fVar4 + fVar8 * fVar9);",
        ],
        "native_disassembly_fragments": [
            "fsub\ts14, s11, s9",
            "fsub\ts15, s10, s8",
            "fsqrt\ts0, s0",
            "fdiv\ts14, s14, s0",
            "fdiv\ts15, s15, s0",
            "fmul\ts0, s13, s14",
            "fmul\ts1, s12, s15",
            "fadd\ts0, s1, s0",
            "fcmp\ts0, #0.0",
            "fsqrt\ts1, s1",
            "fadd\ts9, s9, s1",
            "fadd\ts8, s8, s0",
        ],
        "field_offsets": {},
    },
    ("Shoot", "GetTotalDistance", ""): {
        "body": """
        IList<Vector3> points = GetAllPoints();
        float totalDistance = 0f;
        for (int i = 1; i < points.Count; i++)
        {
            Vector3 delta = points[i] - points[i - 1];
            Vector2 planarDelta = VectorExtensions.To2D(delta);
            totalDistance += planarDelta.magnitude;
        }
        return totalDistance;
    """,
        "source_fragments": [
            "IList<Vector3> allPoints = GetAllPoints();",
            "Vector2 vector = VectorExtensions.To2D((Vector3)0);",
            "obj3 = 1;",
            "obj9 = obj3 - 1;",
            "obj3++;",
            "return 0f;",
        ],
        "native_fragments": [
            "plVar5 = (long *)Shoot_private_IList_Vector3_GetAllPoints_90172C(param_4);",
            "iVar11 = 1;",
            "if (iVar4 <= iVar11)",
            "fVar14 = (float)FUN_009c9b20(fVar12 - fVar13,param_2,param_3,0);",
            "fVar16 = fVar16 + SQRT(fVar14 * fVar14 + param_2);",
            "iVar11 = iVar11 + 1;",
        ],
        "native_disassembly_fragments": [
            "bl\t90172c",
            "mov\tw21, #0x1",
            "sub\tw22, w21, #0x1",
            "fsub\ts0, s9, s0",
            "fsub\ts1, s10, s1",
            "fsub\ts2, s11, s2",
            "bl\t8c9b20",
            "fmul\ts0, s9, s9",
            "fmul\ts1, s10, s10",
            "fadd\ts0, s0, s1",
            "fsqrt\ts0, s0",
            "fadd\ts8, s8, s0",
            "add\tw21, w21, #0x1",
        ],
        "field_offsets": {},
    },
    ("Shoot", "GetAllPoints", ""): {
        "body": """
        List<Vector3> points = new List<Vector3>();
        points.Add(transform.position);
        points.AddRange(middlePoints);
        points.Add(source.transform.position);
        return points;
    """,
        "source_fragments": [
            "List<Vector3> list = null;",
            "Transform transform = base.transform;",
            "Vector3 position = transform.position;",
            "list.AddRange(middlePoints);",
            "Transform transform2 = source.transform;",
            "Vector3 position2 = transform2.position;",
            "return list;",
        ],
        "native_fragments": [
            "lVar4 = thunk_FUN_00819d54(*(undefined8 *)puVar3);",
            "FUN_00ed0dcc(lVar4,*(undefined8 *)PTR_DAT_02493378);",
            "FUN_019d4dcc(param_4,0);",
            "FUN_019db8c8(lVar5,0);",
            "FUN_00ed1908(lVar4,*(undefined8 *)(param_4 + 0x58),*(undefined8 *)puVar2);",
            "FUN_019d74f4(*(long *)(param_4 + 0x30),0)",
        ],
        "native_disassembly_fragments": [
            "bl\tdd0dcc",
            "bl\t18d4dcc",
            "bl\t18db8c8",
            "stp\ts0, s1, [x8, #32]",
            "str\ts2, [x8, #40]",
            "bl\tdd1908",
            "ldr\tx1, [x20, #88]",
            "ldr\tx0, [x20, #48]",
            "bl\t18d74f4",
        ],
        "field_offsets": {
            "Shoot": {
                "source": "0x30",
                "middlePoints": "0x58",
            },
        },
    },
    ("Shoot", "CrossProduct", "Vector2 vector1, Vector2 vector2"): {
        "body": """
        return vector1.x * vector2.y - vector1.y * vector2.x;
    """,
        "source_fragments": [
            "object obj = vector1 * obj2;",
            "object obj3 = obj4 * vector2;",
            "return (float)obj - (float)obj3;",
        ],
        "native_fragments": [
            "return param_1 * param_4 - param_2 * param_3;",
        ],
        "native_disassembly_fragments": [
            "fmul\ts0, s0, s3",
            "fmul\ts1, s1, s2",
            "fsub\ts0, s0, s1",
        ],
        "field_offsets": {},
    },
    ("Shoot", "Awake", ""): {
        "body": """
        lineRenderer = GetComponent<LineRenderer>();
        lineRenderer.useWorldSpace = true;
        middlePoints = new List<Vector3>();
        Stop();
        Init();
    """,
        "source_fragments": [
            "((LineRenderer)obj2).useWorldSpace = true;",
            "List<Vector3> list = new List<Vector3>();",
            "object obj5 = this + 88;",
            "Stop();",
            "Init();",
        ],
        "native_fragments": [
            "FUN_00be4838(param_1,*(undefined8 *)puVar1)",
            "param_1 + 0x50",
            "FUN_019cdb28(*plVar3,1,0)",
            "thunk_FUN_00819d54(*(undefined8 *)puVar1)",
            "FUN_00ed0dcc(lVar2,*(undefined8 *)PTR_DAT_02493378)",
            "param_1 + 0x58",
            "Shoot_public_void_Stop_8F6ED4(param_1)",
            "Shoot_private_void_Init_9001E8(param_1)",
        ],
        "field_offsets": {
            "Shoot": {
                "lineRenderer": "0x50",
                "middlePoints": "0x58",
            },
        },
    },
    ("Shoot", "Init", "GameObject source"): {
        "body": """
        instance = this;
        this.source = source;
        sourceRigidbody = source.GetComponent<Rigidbody2D>();
    """,
        "source_fragments": [
            "obj5 = source;",
            "obj7 = obj8;",
        ],
        "native_fragments": [
            "PTR_DAT_0248fa48",
            "PTR_DAT_0248a308",
            "param_1 + 0x30",
            "param_1 + 0x38",
            "FUN_00acb5ac(param_2,*(undefined8 *)PTR_DAT_0248a308)",
            "thunk_FUN_008762bc",
        ],
        "field_offsets": {
            "Shoot": {
                "source": "0x30",
                "sourceRigidbody": "0x38",
            },
        },
    },
    ("Shoot", "Init", ""): {
        "body": """
        lineRenderer.positionCount = 0;
        direction = null;
        connectedTransform = null;
        connectedTransformRigidbody = null;
        middlePoints.Clear();
        currentSmoothElasticity = 0f;
    """,
        "source_fragments": [
            "lineRenderer.positionCount = 0;",
            "direction = (Vector2?)(object)0;",
            "object obj = this + 112;",
            "object obj2 = this + 120;",
            "currentSmoothElasticity = 0f;",
            "Indirect call: [v167 @ X0_v11]",
        ],
        "native_fragments": [
            "param_1 + 0x50",
            "param_1 + 0x48",
            "param_1 + 0x40",
            "param_1 + 0x70",
            "param_1 + 0x78",
            "param_1 + 0x58",
            "param_1 + 0x98",
            "FUN_019cdc9c",
            "thunk_FUN_008762bc",
            "uVar3 = (ulong)*(ushort *)(lVar2 + 0x12a)",
        ],
        "field_offsets": {
            "Shoot": {
                "lineRenderer": "0x50",
                "direction": "0x40",
                "connectedTransform": "0x70",
                "connectedTransformRigidbody": "0x78",
                "middlePoints": "0x58",
                "currentSmoothElasticity": "0x98",
            },
        },
    },
    ("Shoot", "Stop", ""): {
        "body": """
        GameObject gameObject = base.gameObject;
        gameObject.SetActive(false);
        connectedTransform = null;
        connectedTransformRigidbody = null;
    """,
        "source_fragments": [
            "gameObject.SetActive(value: false);",
            "object obj = this + 112;",
            "object obj2 = this + 120;",
        ],
        "native_fragments": [
            "FUN_019d4e08(param_1,0)",
            "FUN_019d75b0(lVar1,0,0)",
            "param_1 + 0x70",
            "param_1 + 0x78",
            "thunk_FUN_008762bc",
        ],
        "field_offsets": {
            "Shoot": {
                "connectedTransform": "0x70",
                "connectedTransformRigidbody": "0x78",
            },
        },
    },
    ("Player", "UpdateRotation", ""): {
        "body": """
        Vector3 euler = currentRotation.eulerAngles;
        float angle = euler.z;
        if (Mathf.Cos(angle * Mathf.Deg2Rad) < 0f)
        {
            spriteRenderer.localRotation = Quaternion.Euler(0f, 0f, angle + 180f);
            spriteRenderer.localScale = new Vector3(-1f, 1f, 1f);
        }
        else
        {
            spriteRenderer.localRotation = currentRotation;
            spriteRenderer.localScale = Vector3.one;
        }
    """,
        "source_fragments": [
            "Quaternion quaternion = currentRotation;",
            "Quaternion.Internal_ToEulerRad(currentRotation)",
            "Quaternion.Internal_MakePositive(euler)",
            "spriteRenderer.localRotation = currentRotation;",
            "transform2.localScale = localScale;",
        ],
        "native_fragments": [
            "param_1 + 0x9c",
            "param_1 + 0xa0",
            "param_1 + 0xa4",
            "param_1 + 0xa8",
            "FUN_019b9d78",
            "FUN_019b9cc4",
            "cosf(fVar7 * DAT_01bc5690)",
            "param_1 + 0x60",
            "FUN_019dbcfc",
            "PTR_DAT_02491998",
            "*(undefined4 *)(lVar1 + 0xc)",
            "*(undefined4 *)(lVar1 + 0x10)",
            "*(undefined4 *)(lVar1 + 0x14)",
            "FUN_019dbff8",
            "0xbf800000",
            "0x3f800000",
        ],
        "field_offsets": {
            "Player": {
                "currentRotation": "0x9C",
                "spriteRenderer": "0x60",
            },
        },
    },
    ("Player", "StartPunch", ""): {
        "body": """
        punching = true;
        currentRotation = Quaternion.Euler(0f, 0f, punchAngle);
        UpdateRotation();
    """,
        "source_fragments": [
            "punching__BackingField = true;",
            "float num = punchAngle;",
            "Quaternion.Internal_FromEulerRad((Vector3)0)",
            "currentRotation = (Quaternion)0;",
            "UpdateRotation();",
        ],
        "native_fragments": [
            "*(undefined1 *)(param_1 + 0x30) = 1;",
            "*(float *)(param_1 + 0xac) * fVar3",
            "FUN_019b9de8(0,0)",
            "*(undefined4 *)(param_1 + 0x9c)",
            "*(undefined4 *)(param_1 + 0xa0)",
            "*(float *)(param_1 + 0xa4) = fVar3",
            "*(undefined4 *)(param_1 + 0xa8)",
            "Player_private_void_UpdateRotation_8F10A8(param_1)",
        ],
        "field_offsets": {
            "Player": {
                "<punching>k__BackingField": "0x30",
                "currentRotation": "0x9C",
                "punchAngle": "0xAC",
            },
        },
    },
    ("Player", "FixedUpdate", ""): {
        "body": """
        Vector2 velocity = r2D.velocity;
        float speedLimit = maxSpeed;
        if (velocity.magnitude > speedLimit)
        {
            Vector2 normalizedVelocity = velocity.normalized;
            r2D.velocity = normalizedVelocity * speedLimit;
        }
    """,
        "source_fragments": [
            "Vector2 velocity = r2D__BackingField.velocity;",
            "float num = maxSpeed;",
            "Rigidbody2D rigidbody2D = r2D__BackingField;",
            "rigidbody2D.velocity = velocity3;",
        ],
        "native_fragments": [
            "param_3 + 0xe8",
            "param_3 + 0x3c",
            "FUN_01a1c874",
            "FUN_01a1c904",
            "DAT_01bc9e30",
            "SQRT(fVar3 * fVar3 + param_2 * param_2)",
        ],
        "field_offsets": {
            "Player": {
                "maxSpeed": "0x3C",
                "<r2D>k__BackingField": "0xE8",
            },
        },
    },
    ("Mob", "Freeze", ""): {
        "body": """
        if (!apparitionCompleted || isFreezed || isProjectile)
        {
            return false;
        }

        Rigidbody2D body = base.r2D;
        if ((object)body == null)
        {
            throw new System.NullReferenceException();
        }

        body.isKinematic = true;
        if ((object)body == null)
        {
            throw new System.NullReferenceException();
        }

        body.Sleep();
        isFreezed = true;
        return true;
    """,
        "source_fragments": [
            "apparitionCompleted__BackingField",
            "isFreezed__BackingField",
            "isProjectile",
            "r2D__BackingField.isKinematic = true;",
            "r2D__BackingField.Sleep();",
            "isFreezed__BackingField = true;",
        ],
        "native_fragments": [
            "param_1 + 0x40",
            "param_1 + 0x41",
            "param_1 + 0x42",
            "param_1 + 0x18",
            "FUN_01a1cc88",
            "FUN_01a1cd18",
        ],
        "field_offsets": {
            "Mob": {
                "<apparitionCompleted>k__BackingField": "0x40",
                "<isFreezed>k__BackingField": "0x41",
                "isProjectile": "0x42",
            },
            "Element": {
                "<r2D>k__BackingField": "0x18",
            },
        },
    },
    ("Mob", "Unfreeze", ""): {
        "body": """
        if (!isFreezed)
        {
            return false;
        }

        Rigidbody2D body = base.r2D;
        if ((object)body == null)
        {
            throw new System.NullReferenceException();
        }

        body.isKinematic = false;
        if ((object)body == null)
        {
            throw new System.NullReferenceException();
        }

        body.WakeUp();
        isFreezed = false;
        return true;
    """,
        "source_fragments": [
            "isFreezed__BackingField",
            "r2D__BackingField.isKinematic = false;",
            "r2D__BackingField.WakeUp();",
            "isFreezed__BackingField = false;",
        ],
        "native_fragments": [
            "param_1 + 0x41",
            "param_1 + 0x18",
            "FUN_01a1cc88",
            "FUN_01a1cd54",
        ],
        "field_offsets": {
            "Mob": {
                "<isFreezed>k__BackingField": "0x41",
            },
            "Element": {
                "<r2D>k__BackingField": "0x18",
            },
        },
    },
    ("Shoot", "FirstPoint", ""): {
        "body": """
        if (CollectionExtensions.Any(middlePoints))
        {
            return CollectionExtensions.First(middlePoints);
        }

        return source.transform.position;
    """,
        "source_fragments": [
            "CollectionExtensions.Any(middlePoints)",
            "CollectionExtensions.First(middlePoints)",
            "Transform transform = source.transform;",
            "return transform.position;",
        ],
        "native_fragments": [
            "param_1 + 0x58",
            "param_1 + 0x30",
            "FUN_00be32ac",
            "FUN_00be3470",
            "FUN_019d74f4",
            "FUN_019db8c8",
        ],
        "field_offsets": {
            "Shoot": {
                "source": "0x30",
                "middlePoints": "0x58",
            },
        },
    },
    ("Player", "Awake", ""): {
        "body_template": """
        instance = this;
        animator = GetComponent<Animator>();

        if ((object)spriteRenderer != null)
        {
            sprite = spriteRenderer.GetComponent<SpriteRenderer>();
            trailRenderer = GetComponent<TrailRenderer>();
            r2D = GetComponent<Rigidbody2D>();
            col2D = GetComponent<Collider2D>();
            flipperCount = 0;
            initialRotation = spriteRenderer.localRotation;
            currentRotation = initialRotation;

            if ((object)container != null)
            {
                currentContainerPosition = container.localPosition;
                if ((object)r2D != null)
                {
                    currentDrag = r2D.drag;
                    currentAngularDrag = r2D.angularDrag;
                    if ((object)trailRenderer != null)
                    {
                        currentTrailTime = trailRenderer.time;
                        currentMaxSpeed = maxSpeed;
                        trailRenderer.time = 0f;
                        shoot = Instantiate(shootPrefab);
                        if ((object)shootPrefab != null && (object)shoot != null)
                        {
                            shoot.name = shootPrefab.name;
                            shoot.Init(gameObject);
                            shoot.OnConnected += () => animator.SetBool({{connectedBool}}, true);
                        }
                    }
                }
            }
        }
    """,
        "required_static_strings": {"PTR_DAT_024786b8": "connectedBool"},
        "animator_parameter_fallbacks": {
            "connectedBool": {
                "name": "Connected", "type": "Bool",
                "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"],
            },
        },
        "source_fragments": [
            "Method not found @705844",
            "currentRotation = initialRotation;",
            "currentContainerPosition = (Vector3)quaternion2;",
            "currentDrag = drag;",
            "currentAngularDrag = angularDrag;",
            "currentTrailTime = time;",
            "currentMaxSpeed = num;",
            "trailRenderer2.time = 0f;",
            "shoot.Init(source);",
            "shoot2.OnConnected += value;",
            "obj23.name = text;",
            "Action value = new Action(this, (IntPtr)obj25);",
        ],
        "native_fragments": [
            "PTR_DAT_02464860",
            "param_5 + 0x18",
            "param_5 + 0x20",
            "param_5 + 0x2c",
            "param_5 + 0x60",
            "param_5 + 0x68",
            "param_5 + 0x78",
            "param_5 + 0x80",
            "param_5 + 0x8c",
            "param_5 + 0x9c",
            "param_5 + 0xbc",
            "param_5 + 0xc0",
            "param_5 + 0xcc",
            "param_5 + 0xd0",
            "param_5 + 0xd4",
            "param_5 + 0xe0",
            "param_5 + 0xe8",
            "param_5 + 0xf0",
            "FUN_00be48d0",
            "FUN_00be4838",
            "FUN_00adce7c",
            "FUN_019dbc74",
            "FUN_019dba00",
            "FUN_01a1ca64",
            "FUN_01a1caec",
            "FUN_019cda04",
            "FUN_019cda40",
            "FUN_019da794",
            "FUN_019da844",
            "Shoot_public_void_Init_GameObject_source_8FFE98",
            "Shoot_public_void_add_OnConnected_Action_value_8FFBD8",
            "FUN_012e03b0",
            "PTR_DAT_024a2598",
        ],
        "related_native_methods": [
            {"class": "Player", "rva": "0x8F2328"},
        ],
        "related_native_fragments": [
            "PTR_DAT_024786b8",
            "FUN_019b423c",
            "param_1 + 0x78",
        ],
        "field_offsets": {
            "Player": {
                "shootPrefab": "0x18",
                "<shoot>k__BackingField": "0x20",
                "<flipperCount>k__BackingField": "0x2C",
                "maxSpeed": "0x3C",
                "spriteRenderer": "0x60",
                "container": "0x68",
                "animator": "0x78",
                "sprite": "0x80",
                "initialRotation": "0x8C",
                "currentRotation": "0x9C",
                "currentDrag": "0xBC",
                "currentContainerPosition": "0xC0",
                "currentTrailTime": "0xCC",
                "currentAngularDrag": "0xD0",
                "currentMaxSpeed": "0xD4",
                "<trailRenderer>k__BackingField": "0xE0",
                "<r2D>k__BackingField": "0xE8",
                "<col2D>k__BackingField": "0xF0",
            },
        },
    },
    ("Player", "Update", ""): {
        "body_template": """
        if (dead || !move)
        {
            return;
        }

        Vector2 velocity = r2D.velocity;
        bool hookActive = shoot.gameObject.activeSelf;
        bool moving = velocity.magnitude > {{movingThreshold}} || hookActive;

        if (Input.GetMouseButtonDown(0) && GUIUtility.hotControl == 0)
        {
            UnityEngine.EventSystems.EventSystem eventSystem = UnityEngine.EventSystems.EventSystem.current;
            if ((object)eventSystem != null
                && (object)eventSystem.currentSelectedGameObject == null
                && interactivity)
            {
                if (shoot.gameObject.activeSelf)
                {
                    StopHook();
                }
                else
                {
                    Vector3 mouseWorldPosition = Camera.main.ScreenToWorldPoint(Input.mousePosition);
                    StartHook(VectorExtensions.To2D(mouseWorldPosition));
                }
            }
        }

        container.localRotation = Quaternion.Inverse(transform.localRotation);

        if (punching)
        {
            return;
        }

        Vector2 direction;
        if (shoot.gameObject.activeSelf)
        {
            Vector3 lastPoint = shoot.LastPoint();
            Vector3 playerPosition = transform.position;
            direction = VectorExtensions.To2D(lastPoint - playerPosition);
        }
        else
        {
            velocity = r2D.velocity;
            if (VectorExtensions.EqualTo(velocity, Vector2.zero))
            {
                direction = Vector2.zero;
            }
            else if (dontTurn
                && Mathf.Abs(velocity.x) < 1f
                && Mathf.Abs(velocity.y) < 5f)
            {
                direction = (spriteRenderer.localScale.x <= 0f) ? Vector2.left : Vector2.right;
            }
            else
            {
                dontTurn = false;
                direction = velocity;
            }
        }

        float directionMagnitude = direction.magnitude;
        if (directionMagnitude <= {{epsilon}})
        {
            direction = Vector2.zero;
        }
        else
        {
            direction /= directionMagnitude;
        }

        float angleRadians = Mathf.Atan2(direction.y, direction.x);
        Quaternion targetRotation = Quaternion.Euler(0f, 0f, angleRadians * {{rad2deg}});
        Vector3 currentEuler = currentRotation.eulerAngles;
        Vector3 targetEuler = targetRotation.eulerAngles;
        float currentCos = Mathf.Cos(currentEuler.z * {{deg2rad}});
        float targetCos = Mathf.Cos(targetEuler.z * {{deg2rad}});
        if ((currentCos < 0f && targetCos > 0f) || (currentCos > 0f && targetCos < 0f))
        {
            float currentSin = Mathf.Sin(currentEuler.z * {{deg2rad}});
            float adjustedRadians = Mathf.Atan2(currentSin, -currentCos);
            currentRotation = Quaternion.Euler(0f, 0f, adjustedRadians * {{rad2deg}});
        }

        currentRotation = Quaternion.Slerp(currentRotation, targetRotation, Time.deltaTime * 10f);
        UpdateRotation();

        if ((object)animator != null)
        {
            animator.SetBool({{movingBool}}, moving);
            if ((object)r2D != null)
            {
                animator.SetFloat({{speedFloat}}, r2D.velocity.magnitude);
            }
        }
    """,
        "required_static_strings": {
            "PTR_DAT_02490c28": "movingBool",
            "PTR_DAT_024767d0": "speedFloat",
        },
        "animator_parameter_fallbacks": {
            "movingBool": {
                "name": "Moving", "type": "Bool",
                "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"],
            },
            "speedFloat": {
                "name": "Speed", "type": "Float",
                "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"],
            },
        },
        "required_static_floats": {
            "DAT_01bc5688": "movingThreshold",
            "DAT_01bc5610": "rad2deg",
            "DAT_01bc5690": "deg2rad",
            "DAT_01bc9e30": "epsilon",
        },
        "source_fragments": [
            "if (dead || !move)",
            "Vector2 velocity = r2D__BackingField.velocity;",
            "Input.GetMouseButtonDown(0)",
            "GUIUtility.hotControl",
            "EventSystem.current",
            "StopHook();",
            "StartHook(vector);",
            "transform.localRotation = (Quaternion)vector;",
            "Vector3 vector5 = shoot__BackingField.LastPoint();",
            "dontTurn",
            "Quaternion.Slerp",
            "float t = deltaTime * 10f;",
            "float deltaTime = Time.deltaTime;",
            "UpdateRotation();",
            "this.animator.SetBool((string)obj30, value);",
            "animator.SetFloat((string)obj31, value2);",
        ],
        "native_fragments": [
            "param_5 + 0x20",
            "param_5 + 0x30",
            "param_5 + 0x60",
            "param_5 + 0x68",
            "param_5 + 0x70",
            "param_5 + 0x71",
            "param_5 + 0x72",
            "param_5 + 0x78",
            "param_5 + 0x88",
            "param_5 + 0x9c",
            "param_5 + 0xe8",
            "PTR_DAT_02490c28",
            "PTR_DAT_024767d0",
            "DAT_01bc5688",
            "DAT_01bc5610",
            "DAT_01bc5690",
            "DAT_01bc9e30",
            "Shoot_public_Vector3_LastPoint_8FFFF0",
            "FUN_01a1807c",
            "FUN_01a0bd7c",
            "FUN_01bb2448",
            "FUN_019da5c8",
            "FUN_019d0df0",
            "FUN_01a18030",
            "FUN_019d0bd4",
            "FUN_009c9b20",
            "FUN_009cc900",
            "FUN_019dbf58",
            "FUN_019ba250",
            "FUN_019dbcfc",
            "FUN_019b9de8",
            "FUN_019b9d78",
            "FUN_019b9cc4",
            "FUN_019ba2e8",
            "FUN_019d0358",
            "FUN_019b423c",
            "FUN_019b4194",
            "atan2f",
            "cosf",
            "sinf",
            "SQRT",
        ],
        "field_offsets": {
            "Player": {
                "dead": "0x88",
                "move": "0x70",
                "dontTurn": "0x71",
                "interactivity": "0x72",
                "<r2D>k__BackingField": "0xE8",
                "<shoot>k__BackingField": "0x20",
                "<punching>k__BackingField": "0x30",
                "spriteRenderer": "0x60",
                "container": "0x68",
                "animator": "0x78",
                "currentRotation": "0x9C",
            },
        },
    },
    ("Shoot", "LastPoint", ""): {
        "body": """
        if (CollectionExtensions.Any(middlePoints))
        {
            return CollectionExtensions.Last(middlePoints);
        }

        return transform.position;
    """,
        "source_fragments": [
            "Method not found @90D6D8",
            "Vector3 result = default;",
            "return result;",
        ],
        "native_fragments": [
            "UnresolvedCallTarget_unresolved_call_target_0x90d6d8_90d6d8",
            "DAT_02614c34",
        ],
        "native_disassembly_fragments": [
            "f9402e60",
            "94078c9d",
            "14078d99",
            "943f535a",
            "143f6e14",
        ],
        "field_offsets": {
            "Shoot": {
                "middlePoints": "0x58",
            },
        },
    },
    ("Player", "StartBall", ""): {
        "body": """
        if (!ball)
        {
            Transform playerTransform = base.transform;
            FMODUtils.Play(Sounds.ktTransform, update3DAttributes: true, playerTransform);
            ball = true;
        }
    """,
        "source_fragments": [
            "ball",
            "FMODUtils.Play(Sounds.ktTransform, update3DAttributes: true, transform)",
            "ball = true;",
        ],
        "native_fragments": [
            "param_1 + 0xb9",
            "FUN_019d4dcc",
            "FMODUtils_public_static_EventInstance_Play_Sounds_sound_bool_update3DAttributes_Transform__8C9B24",
            "0x2f",
        ],
        "field_offsets": {
            "Player": {
                "ball": "0xB9",
            },
        },
        "dump_fragments": [
            "public const Sounds ktTransform = 47;",
        ],
    },
    ("Player", "FootStep", ""): {
        "body": """
        Transform playerTransform = base.transform;
        FMODUtils.Play(Sounds.ktHitWall, update3DAttributes: false, playerTransform);
    """,
        "source_fragments": [
            "FMODUtils.Play(Sounds.ktHitWall, update3DAttributes: false, transform)",
        ],
        "native_fragments": [
            "FUN_019d4dcc",
            "FMODUtils_public_static_EventInstance_Play_Sounds_sound_bool_update3DAttributes_Transform__8C9B24",
            "0x30",
        ],
        "field_offsets": {},
        "dump_fragments": [
            "public const Sounds ktHitWall = 48;",
        ],
    },
    ("Player", "StopHook", ""): {
        "body_template": """
        GameObject gameObject = shoot.gameObject;
        if (gameObject.activeSelf)
        {
            shoot.Stop();
            animator.SetBool({{hookedBool}}, false);
        }
    """,
        "required_static_strings": {"PTR_DAT_024786b8": "hookedBool"},
        "animator_parameter_fallbacks": {"hookedBool": {"name": "Connected", "type": "Bool", "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"]}},
        "source_fragments": [
            "shoot__BackingField.gameObject",
            "gameObject.activeSelf",
            "shoot__BackingField.Stop();",
            "animator.SetBool((string)obj, value: false);",
            "Unmanaged memory load: [23786B8]",
        ],
        "native_fragments": [
            "PTR_DAT_024786b8",
            "param_1 + 0x20",
            "param_1 + 0x78",
            "Shoot_public_void_Stop_8F6ED4",
            "FUN_019b423c",
        ],
        "field_offsets": {
            "Player": {
                "<shoot>k__BackingField": "0x20",
                "animator": "0x78",
            },
        },
    },
    ("Player", "Punch", "float angle"): {
        "body_template": """
        if (allowLastPunch)
        {
            punchAngle = (Mathf.Cos(angle * {{deg2rad}}) <= 0f) ? 180f : 0f;
            GameState gameState = GameState.instance;
            if (gameState.LastOne())
            {
                IEnumerator routine = LastPunch(LastType.Punch);
                Coroutine coroutine = StartCoroutine(routine);
            }
            else
            {
                animator.SetTrigger({{punchTrigger}});
            }
        }
    """,
        "required_static_strings": {"PTR_DAT_0245b910": "punchTrigger"},
        "animator_parameter_fallbacks": {"punchTrigger": {"name": "Punch", "type": "Trigger", "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"]}},
        "required_static_floats": {"DAT_01bc5690": "deg2rad"},
        "source_fragments": [
            "if (allowLastPunch)",
            "float num = angle;",
            "punchAngle = num3;",
            "GameState gameState = GameState.instance;",
            "if (gameState.LastOne())",
            "LastPunch(LastType.Punch)",
            "animator.SetTrigger((string)trigger);",
            "Method not found @5A8CD0",
            "Unmanaged memory load: [235B910]",
        ],
        "native_fragments": [
            "PTR_DAT_0245b910",
            "param_2 + 0xb8",
            "param_2 + 0xac",
            "cosf(param_1 * DAT_01bc5690)",
            "FUN_019b42e4",
        ],
        "field_offsets": {
            "Player": {
                "allowLastPunch": "0xB8",
                "punchAngle": "0xAC",
                "animator": "0x78",
            },
        },
    },
    ("Player", "StartHook", "Vector2 point"): {
        "body_template": """
        Feedback.instance.Trigger(point);
        shoot.Grap(point);
        animator.SetTrigger({{hookTrigger}});
        punching = false;
        Transform transform = base.transform;
        FMODUtils.Play(Sounds.ktTongue, update3DAttributes: true, transform);
    """,
        "required_static_strings": {"PTR_DAT_0248b650": "hookTrigger"},
        "animator_parameter_fallbacks": {"hookTrigger": {"name": "Shoot", "type": "Trigger", "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"]}},
        "source_fragments": [
            "((Feedback)obj3).Trigger(point);",
            "shoot__BackingField.Grap(point);",
            "animator.SetTrigger((string)trigger);",
            "punching__BackingField = false;",
            "FMODUtils.Play(Sounds.ktTongue, update3DAttributes: true, transform)",
            "Unmanaged memory load: [236FB18]",
            "Unmanaged memory load: [238B650]",
        ],
        "native_fragments": [
            "PTR_DAT_0248b650",
            "PTR_DAT_0246fb18",
            "param_3 + 0x20",
            "param_3 + 0x78",
            "param_3 + 0x30",
            "Feedback_public_void_Trigger_Vector2_point_8D6BBC",
            "Shoot_public_void_Grap_Vector2_target_903774",
            "FUN_019b42e4",
            "FMODUtils_public_static_EventInstance_Play_Sounds_sound_bool_update3DAttributes_Transform__8C9B24",
        ],
        "field_offsets": {
            "Player": {
                "<shoot>k__BackingField": "0x20",
                "animator": "0x78",
                "<punching>k__BackingField": "0x30",
            },
            "Feedback": {
                "<instance>k__BackingField": "0x0",
            },
        },
    },
}


def dump_class_body(text: str, name: str, base: str) -> str:
    pattern = r"(?m)^(?:public|internal) (?:abstract |sealed |static |partial )*class " + re.escape(name) + r"\s*:\s*" + re.escape(base) + r"\b[^\n]*"
    match = re.search(pattern, text)
    if not match:
        return ""
    end = text.find("\n// Namespace:", match.start() + 1)
    return text[match.start():end if end >= 0 else len(text)]


def extract_animator_controller_parameters(controller_path: Path) -> tuple[str, list[dict]]:
    """Read actual AnimatorController parameter declarations from AssetRipper YAML."""
    text = controller_path.read_text(encoding="utf-8", errors="replace")
    name_match = re.search(r"(?m)^\s*m_Name:\s*(.*?)\s*$", text)
    controller_name = name_match.group(1).strip().strip('"') if name_match else controller_path.stem
    start = text.find("m_AnimatorParameters:")
    if start < 0:
        return controller_name, []
    end = text.find("m_AnimatorLayers:", start)
    region = text[start:end if end >= 0 else len(text)]
    starts = list(re.finditer(r"(?m)^\s*-\s*m_Name:\s*(.*?)\s*$", region))
    type_names = {"1": "Float", "3": "Int", "4": "Bool", "9": "Trigger"}
    parameters = []
    for index, match in enumerate(starts):
        block_end = starts[index + 1].start() if index + 1 < len(starts) else len(region)
        block = region[match.end():block_end]
        type_match = re.search(r"(?m)^\s*m_Type:\s*(\d+)", block)
        raw_name = match.group(1).strip().strip('"')
        type_value = type_match.group(1) if type_match else "unknown"
        parameters.append({
            "name": raw_name,
            "type": type_names.get(type_value, type_value),
            "type_value": type_value,
        })
    return controller_name, parameters


def load_original_animator_controller_parameters() -> dict[str, list[dict]]:
    root = ROOT / "assetripper-export" / "ExportedProject" / "Assets" / "AnimatorController"
    result = {}
    if not root.is_dir():
        return result
    for path in sorted(root.rglob("*.controller")):
        name, parameters = extract_animator_controller_parameters(path)
        result[name] = parameters
        result.setdefault(path.stem, parameters)
    return result


def resolve_animator_parameter_fallback(fallback: dict, controller_index: dict[str, list[dict]]) -> tuple[str | None, str | None]:
    """Accept a parameter only when its exact name/type is present in every listed original controller."""
    name = fallback.get("name")
    expected_type = fallback.get("type")
    controllers = fallback.get("controllers", [])
    if not isinstance(name, str) or not name or not isinstance(expected_type, str) or not controllers:
        return None, "Animator parameter fallback is incomplete."
    missing = []
    for controller_name in controllers:
        parameters = controller_index.get(controller_name)
        if parameters is None:
            missing.append(f"{controller_name} controller is missing")
            continue
        matches = [
            item for item in parameters
            if item.get("name") == name and item.get("type") == expected_type
        ]
        if len(matches) != 1:
            missing.append(f"{controller_name} does not contain one unique {expected_type} parameter named {name}")
    if missing:
        return None, "; ".join(missing)
    return name, None


def resolve_manual_body_template(spec: dict, ghidra_row: dict, animator_controllers: dict | None = None) -> tuple[str, list[str]]:
    body = spec.get("body_template", spec.get("body", ""))
    failures = []
    string_rows = {
        row.get("symbol"): row.get("string")
        for row in ghidra_row.get("static_string_references", [])
        if row.get("status") == "resolved"
    }
    float_rows = {
        row.get("symbol"): row.get("value")
        for row in ghidra_row.get("static_float_references", [])
        if row.get("status") == "resolved"
    }
    animator_controllers = animator_controllers or {}
    for symbol, placeholder in spec.get("required_static_strings", {}).items():
        value = string_rows.get(symbol)
        token = "{{" + placeholder + "}}"
        if not isinstance(value, str) or not value.strip() or "\\x00" in value:
            fallback = spec.get("animator_parameter_fallbacks", {}).get(placeholder)
            if fallback:
                value, fallback_error = resolve_animator_parameter_fallback(
                    fallback, animator_controllers
                )
                if fallback_error:
                    failures.append(f"Required Animator parameter for {symbol} is unverified: {fallback_error}.")
                    continue
            else:
                failures.append(f"Required static string is unresolved or invalid: {symbol}.")
                continue
        if token not in body:
            failures.append(f"String placeholder is missing from the reviewed body template: {token}.")
            continue
        body = body.replace(token, json.dumps(value))
    for symbol, placeholder in spec.get("required_static_floats", {}).items():
        value = float_rows.get(symbol)
        token = "{{" + placeholder + "}}"
        if (isinstance(value, bool) or not isinstance(value, (int, float))
                or not math.isfinite(float(value)) or token not in body):
            failures.append(f"Required static float is unresolved or non-finite: {symbol}.")
            continue
        literal = format(float(value), ".9g")
        if "." not in literal and "e" not in literal.lower():
            literal += ".0"
        body = body.replace(token, literal + "f")
    return body, failures


def verify_manual_native_candidate(spec: dict, source_body: str, native_text: str, native_disassembly: str = "", related_native_texts: list[str] | None = None) -> list[str]:
    failures = []
    missing_source = [fragment for fragment in spec["source_fragments"] if fragment not in source_body]
    if missing_source:
        failures.append("Recovered C# source is missing reviewed fragments: " + " | ".join(missing_source))
    missing_native = [fragment for fragment in spec["native_fragments"] if fragment not in native_text]
    if missing_native:
        failures.append("Ghidra native output is missing reviewed fragments: " + " | ".join(missing_native))
    missing_disassembly = [
        fragment for fragment in spec.get("native_disassembly_fragments", [])
        if fragment not in native_disassembly
    ]
    if missing_disassembly:
        failures.append("Original ARM64 disassembly is missing reviewed fragments: " + " | ".join(missing_disassembly))
    related_fragments = spec.get("related_native_fragments", [])
    if related_fragments and not any(
        all(fragment in related_text for fragment in related_fragments)
        for related_text in (related_native_texts or [])
    ):
        failures.append("Related native callback body does not contain the reviewed Animator/event evidence.")
    dump = DUMP_PATH.read_text(encoding="utf-8", errors="replace") if DUMP_PATH.is_file() else ""
    project_root = ROOT / "assetripper-export/ExportedProject"
    asset_root = project_root / "Assets"
    for relative_path, fragments in spec.get("asset_fragments", {}).items():
        asset_path = asset_root / relative_path
        asset_text = asset_path.read_text(encoding="utf-8", errors="replace") if asset_path.is_file() else ""
        missing_asset = [fragment for fragment in fragments if fragment not in asset_text]
        if missing_asset:
            failures.append(f"Unity asset evidence missing from {relative_path}: " + " | ".join(missing_asset))
    for relative_path, fragments in spec.get("project_fragments", {}).items():
        project_path = project_root / relative_path
        project_text = project_path.read_text(encoding="utf-8", errors="replace") if project_path.is_file() else ""
        missing_project = [fragment for fragment in fragments if fragment not in project_text]
        if missing_project:
            failures.append(f"Unity project evidence missing from {relative_path}: " + " | ".join(missing_project))
    for relative_path, fragments in spec.get("related_source_fragments", {}).items():
        related_path = SOURCE_DIR / relative_path
        related_source = related_path.read_text(encoding="utf-8", errors="replace") if related_path.is_file() else ""
        missing_related = [fragment for fragment in fragments if fragment not in related_source]
        if missing_related:
            failures.append(f"Related recovered source evidence missing from {relative_path}: " + " | ".join(missing_related))
    bases = {"Mob": "Element", "Element": "Resetable", "Shoot": "MonoBehaviour", "Player": "MonoBehaviour", "Camera2D": "MonoBehaviour", "Feedback": "MonoBehaviour"}
    for fragment in spec.get("dump_fragments", []):
        if fragment not in dump:
            failures.append(f"IL2CPP constant evidence missing: {fragment}.")
    for class_name, fields in spec["field_offsets"].items():
        class_text = dump_class_body(dump, class_name, bases[class_name])
        if not class_text:
            failures.append(f"IL2CPP class layout missing: {class_name}.")
            continue
        for field_name, expected_offset in fields.items():
            pattern = re.escape(field_name) + r"\s*;\s*//\s*" + re.escape(expected_offset) + r"\b"
            if not re.search(pattern, class_text):
                failures.append(f"IL2CPP field offset mismatch: {class_name}.{field_name} expected {expected_offset}.")
    return failures


ALLOWED_CLASSES = {
    "KingTongueMain", "GameState", "Player", "Shoot",
    "Level", "Mob", "Camera2D", "Banana", "Feedback",
    "WalkingMob", "FlyingMob", "TargetingMob", "MobPortal",
    "Portal", "Bumper", "InfiniteSpike",
    "Home", "SoundButton", "Save", "LoadingScreen", "PathAttribute", "SoundExtensions", "FMODOneShotEventEmitter", "FMODUtils", "SoundManager", "Settings", "LevelSelect", "Tutorial", "Victory",
    "LevelData", "WaveData", "WaveMobData", "GameplayTweaker",
    "Bananaballon", "Bananabunker", "Bananacopter", "BananaDino",
    "Bananagrenade", "Bananapichon", "Bananazooka", "Banazai",
    "Element", "Resetable", "FirePreview",
    "Score", "Timer", "Pause", "PowerFeedback", "MobScore", "KPI"
}


def evidence_gated_candidates(audit: dict, native: dict) -> list[tuple[str, str, str, str]]:
    """Add only uniquely mapped, clean methods from the audited original core classes."""
    explicit = {(cls, name, params.strip()) for cls, name, params in METHODS}
    # These methods are marker-free but have side effects that need dedicated
    # semantic review before their bodies can be promoted into the Unity project.
    manual_review_required = {
        ("GameState", "OnQuit"),  # invokes KPI.LevelQuit analytics/native integrations
    }
    native_rows = native.get("methods", [])
    candidates = []
    seen = set()
    for row in audit.get("methods", []):
        cls = row.get("class")
        name = row.get("name")
        params = row.get("parameters")
        # The source audit spans the recovered Assembly-CSharp gameplay and UI
        # scripts. Let every class participate, but retain exact native-byte,
        # instruction-count, signature, and marker-free-source gates below.
        # Unity/system classes are absent from the paired project source audit.
        if not cls or not name or params is None:
            continue
        if (cls, name, str(params).strip()) in explicit or (cls, name) in manual_review_required:
            continue
        if row.get("triage") != "no_decompiler_markers":
            continue
        rvas = sorted(set(str(x) for x in row.get("api_rvas", []) if x))
        if len(rvas) != 1:
            continue
        matches = [
            item for item in native_rows
            if item.get("class") == cls
            and str(item.get("rva")) == rvas[0]
            and item.get("status") == "decompiled"
            and item.get("first_instruction_bytes_match") is True
            and item.get("instruction_count_matches") is True
        ]
        if len(matches) != 1:
            continue
        candidate = (cls, name, params, rvas[0])
        if candidate not in seen:
            seen.add(candidate)
            candidates.append(candidate)
    return sorted(candidates, key=lambda item: (item[0], item[1], item[2], item[3]))


UNSAFE_MARKERS = (
    "Cpp2ILHelpers.NoteDecompilerIssue",
    "Unmanaged memory load:",
    "Method not found @",
    "Indirect call:",
    "Not implemented instruction:",
    "Unknown result type",
)

STUB_BODIES = {
    "",
    "return false;",
    "return true;",
    "return 0;",
    "return 0f;",
    "return 0.0f;",
    "return null;",
    "return default;",
}


def is_stub_body(body: str) -> bool:
    return re.sub(r"\s+", " ", body).strip() in STUB_BODIES

def approved_non_stub_replacement(target_body: str, spec: dict | None) -> bool:
    if spec is None:
        return False
    approved = spec.get("replace_existing_body_if_matches", [])
    if isinstance(approved, str):
        approved = [approved]
    target = re.sub(r"\s+", " ", target_body).strip()
    return any(
        target == re.sub(r"\s+", " ", candidate).strip()
        for candidate in approved
        if isinstance(candidate, str)
    )


def source_body_requires_manual_review(source_body: str, manual_spec: dict | None) -> bool:
    return any(marker in source_body for marker in UNSAFE_MARKERS) and manual_spec is None


def block_end(text: str, opening: int) -> int:
    depth = 0
    state = "code"
    i = opening
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if state == "line":
            if ch == "\n": state = "code"
        elif state == "block":
            if ch == "*" and nxt == "/": state = "code"; i += 1
        elif state == "string":
            if ch == "\\": i += 1
            elif ch == '"': state = "code"
        elif state == "verbatim":
            if ch == '"' and nxt == '"': i += 1
            elif ch == '"': state = "code"
        elif state == "char":
            if ch == "\\": i += 1
            elif ch == "'": state = "code"
        else:
            if ch == "/" and nxt == "/": state = "line"; i += 1
            elif ch == "/" and nxt == "*": state = "block"; i += 1
            elif ch == "@" and nxt == '"': state = "verbatim"; i += 1
            elif ch == '"': state = "string"
            elif ch == "'": state = "char"
            elif ch == "{": depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0: return i
        i += 1
    raise ValueError("Unclosed method body")

def find_method(text: str, name: str, params: str):
    for match in METHOD_RE.finditer(text):
        if match.group("name") != name:
            continue
        if match.group("params").strip() != params.strip():
            continue
        opening = match.end() - 1
        closing = block_end(text, opening)
        return match, opening, closing
    return None

def main() -> None:
    audit = json.loads(AUDIT_PATH.read_text(encoding="utf-8")) if AUDIT_PATH.is_file() else {}
    native = json.loads(NATIVE_PATH.read_text(encoding="utf-8")) if NATIVE_PATH.is_file() else {}
    audit_rows = audit.get("methods", [])
    native_rows = native.get("methods", [])
    disassembly_data = (
        json.loads(DISASSEMBLY_PATH.read_text(encoding="utf-8"))
        if DISASSEMBLY_PATH.is_file() else {}
    )
    disassembly_rows = disassembly_data.get("methods", [])
    ghidra_path = ROOT / "ghidra-gameplay" / "ghidra-gameplay-summary.json"
    ghidra_summary = json.loads(ghidra_path.read_text(encoding="utf-8")) if ghidra_path.is_file() else {}
    ghidra_rows = ghidra_summary.get("methods", [])
    dynamic_methods = evidence_gated_candidates(audit, native)
    candidate_methods = [(cls, name, params, None) for cls, name, params in METHODS] + dynamic_methods
    results = []
    errors = []

    for class_name, method_name, params, candidate_rva in candidate_methods:
        key = (class_name, method_name)
        matching_audit = [
            row for row in audit_rows
            if row.get("class") == class_name
            and row.get("name") == method_name
            and str(row.get("parameters", "")).strip() == params.strip()
        ]
        audit_row = matching_audit[0] if len(matching_audit) == 1 else None
        manual_spec = MANUAL_NATIVE_RESTORATIONS.get((class_name, method_name, params.strip()))
        if not audit_row or (audit_row.get("triage") != "no_decompiler_markers" and manual_spec is None):
            errors.append(f"{class_name}.{method_name}: source audit did not certify a marker-free candidate or an explicit native-reviewed exception.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_source_audit"})
            continue

        rvas = sorted(set(str(x) for x in (audit_row or {}).get("api_rvas", []) if x))
        if candidate_rva is not None:
            rvas = [candidate_rva]
        if len(rvas) != 1:
            errors.append(f"{class_name}.{method_name}: exact unique API RVA is missing or ambiguous for this parameter signature.")
            results.append({"class": class_name, "method": method_name, "parameters": params, "status": "blocked_ambiguous_api_rva"})
            continue
        native_matches = [
            x for x in native_rows
            if x.get("class") == class_name
            and str(x.get("rva")) == rvas[0]
            and x.get("status") == "decompiled"
            and x.get("first_instruction_bytes_match") is True
            and x.get("instruction_count_matches") is True
        ]
        native_row = native_matches[0] if len(native_matches) == 1 else None
        if not native_row:
            errors.append(f"{class_name}.{method_name}: original native byte/instruction verification is missing.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_native_verification"})
            continue

        ghidra_file = ROOT / "ghidra-gameplay" / str(native_row.get("output", ""))
        if not ghidra_file.is_file() or not ghidra_file.stat().st_size:
            errors.append(f"{class_name}.{method_name}: Ghidra pseudocode file is missing.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_ghidra_output"})
            continue

        source_path = SOURCE_DIR / f"{class_name}.cs"
        target_path = TARGET_DIR / f"{class_name}.cs"
        if not source_path.is_file() or not target_path.is_file():
            errors.append(f"{class_name}.{method_name}: source or AssetRipper target file is missing.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_file_missing"})
            continue

        source_text = source_path.read_text(encoding="utf-8", errors="replace")
        target_text = target_path.read_text(encoding="utf-8", errors="replace")
        source_method = find_method(source_text, method_name, params)
        target_method = find_method(target_text, method_name, params)
        if not source_method or not target_method:
            errors.append(f"{class_name}.{method_name}: exact source/target method signature was not found.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_signature_mismatch"})
            continue

        sm, so, sc = source_method
        tm, to, tc = target_method
        source_body = source_text[so + 1:sc]
        target_body = target_text[to + 1:tc]
        if source_body_requires_manual_review(source_body, manual_spec):
            errors.append(f"{class_name}.{method_name}: decompiled body contains unresolved markers.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_body_markers"})
            continue

        # A manual native-reviewed exception may contain broken decompiler output,
        # but only its authored replacement body is copied after all evidence gates pass.
        replacement_body = source_body
        restoration_basis = "marker_free_recovered_csharp"
        if manual_spec is not None:
            native_text = ghidra_file.read_text(encoding="utf-8", errors="replace")
            related_native_texts = []
            for related_method in manual_spec.get("related_native_methods", []):
                related_matches = [
                    row for row in ghidra_rows
                    if row.get("class") == related_method.get("class")
                    and str(row.get("rva", "")).lower() == str(related_method.get("rva", "")).lower()
                    and row.get("status") == "decompiled"
                ]
                if len(related_matches) == 1:
                    related_path = ROOT / "ghidra-gameplay" / str(related_matches[0].get("output", ""))
                    if related_path.is_file():
                        related_native_texts.append(related_path.read_text(encoding="utf-8", errors="replace"))
            disassembly_matches = [
                row for row in disassembly_rows
                if row.get("class") == class_name
                and str(row.get("rva", "")).lower() == str(native_row.get("rva", "")).lower()
            ]
            native_disassembly = (
                disassembly_matches[0].get("disassembly", "")
                if len(disassembly_matches) == 1 else ""
            )
            manual_failures = verify_manual_native_candidate(
                manual_spec, source_body, native_text, native_disassembly,
                related_native_texts
            )
            if manual_failures:
                errors.extend(f"{class_name}.{method_name}: {failure}" for failure in manual_failures)
                results.append({"class": class_name, "method": method_name, "status": "blocked_manual_native_review", "evidence_failures": manual_failures})
                continue
            ghidra_matches = [
                row for row in ghidra_rows
                if row.get("class") == class_name and str(row.get("rva")) == rvas[0]
            ]
            if len(ghidra_matches) != 1:
                errors.append(f"{class_name}.{method_name}: exact Ghidra summary row is missing or ambiguous.")
                results.append({"class": class_name, "method": method_name, "status": "blocked_ghidra_summary_mapping"})
                continue
            if "animator_controller_index" not in locals():
                animator_controller_index = load_original_animator_controller_parameters()
            replacement_body, template_failures = resolve_manual_body_template(
                manual_spec, ghidra_matches[0], animator_controller_index
            )
            if template_failures:
                errors.extend(f"{class_name}.{method_name}: {failure}" for failure in template_failures)
                results.append({"class": class_name, "method": method_name, "status": "blocked_static_constant_resolution", "evidence_failures": template_failures})
                continue
            restoration_basis = "manual_reconstruction_from_verified_native_and_field_evidence"

        source_compact = re.sub(r"\s+", " ", replacement_body).strip()
        target_compact = re.sub(r"\s+", " ", target_body).strip()
        if source_compact == target_compact:
            status = "already_restored"
        elif is_stub_body(target_body) or approved_non_stub_replacement(target_body, manual_spec):
            target_text = target_text[:to + 1] + replacement_body + target_text[tc:]
            target_path.write_text(target_text, encoding="utf-8")
            status = "restored_from_native_reviewed_source" if manual_spec is not None else "restored_from_verified_source"
        else:
            errors.append(f"{class_name}.{method_name}: target body is non-stub and was preserved.")
            status = "preserved_existing_body"

        results.append({
            "class": class_name, "method": method_name, "parameters": params,
            "source_signature": audit_row.get("signature"),
            "status": status, "native_rva": native_row.get("rva"),
            "native_instruction_count": native_row.get("expected_instruction_count"),
            "first_instruction_bytes_match": native_row.get("first_instruction_bytes_match"),
            "instruction_count_matches": native_row.get("instruction_count_matches"),
            "source_file": str(source_path), "target_file": str(target_path),
            "ghidra_evidence": str(ghidra_file), "restoration_basis": restoration_basis,
        })

    restored = sum(x.get("status") in {"restored_from_verified_source", "restored_from_native_reviewed_source", "already_restored"} for x in results)
    report = {
        "format": "king-tongue-verified-gameplay-method-restoration-v1",
        "status": "success" if restored == len(candidate_methods) and not errors else "partial",
        "explicit_candidate_count": len(METHODS),
        "dynamic_evidence_gated_candidate_count": len(dynamic_methods),
        "candidate_count": len(candidate_methods),
        "restored_or_already_present_count": restored,
        "errors": errors,
        "methods": results,
        "boundary": "Methods are restored only from marker-free recovered C# plus exact native checks, or from an explicit native-reviewed reconstruction with verified field offsets and matching source/native call semantics. This is not a complete gameplay runtime restoration.",
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Verified gameplay method restoration", "",
        f"- Status: **{report['status']}**",
        f"- Explicit candidates: **{len(METHODS)}**",
        f"- Additional unique evidence-gated candidates: **{len(dynamic_methods)}**",
        f"- Methods restored or already present: **{restored}/{len(candidate_methods)}**", "",
        "| Method | Status | Native RVA | Instructions |",
        "|---|---|---|---:|",
    ]
    for row in results:
        lines.append(f"| {row['class']}.{row['method']} | {row['status']} | {row.get('native_rva', '')} | {row.get('native_instruction_count', '')} |")
    review_failures = [
        row for row in results if row.get("evidence_failures")
    ]
    if review_failures:
        lines += ["", "## Manual native review failures", ""]
        for row in review_failures:
            for failure in row["evidence_failures"]:
                lines.append(f"- {row['class']}.{row['method']}: {failure}")
    lines += ["", "Only evidence-gated method bodies are copied. All other stubs remain untouched.", ""]
    (ROOT / "verified-gameplay-restoration.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    if errors:
        print("Some methods were preserved or skipped; see the JSON report.")

if __name__ == "__main__":
    main()
