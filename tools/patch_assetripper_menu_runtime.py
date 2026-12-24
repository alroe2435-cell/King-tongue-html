#!/usr/bin/env python3
"""Patch evidence-backed Main menu wiring into the AssetRipper Unity project.

This restores menu navigation and mute toggles only. It does not claim that the
IL2CPP gameplay systems (Player, Shoot, GameState, Level, Mob) are playable.
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

SOURCE = Path("diagnostics/assetripper-export/ExportedProject/Assets/Scripts/Assembly-CSharp")
OUT = Path("diagnostics")
PATCHED = []


def replace_method(text: str, name: str, body: str, *, occurrence: int = 0) -> str:
    modifiers = r"(?:(?:static|virtual|override|async|new|unsafe|sealed|extern)\s+)*"
    # Match ordinary methods with a return type, and constructors separately.
    # Constructors have no return type (e.g. private Save()), so treating their
    # class name as a return type silently misses them.
    method_pattern = re.compile(
        r"(?m)^\s*(?:public|private|protected|internal)\s+" + modifiers
        + r"[^;{}\n]+?\s+\b" + re.escape(name)
        + r"\s*\([^;{}\n]*\)\s*\{"
    )
    constructor_pattern = re.compile(
        r"(?m)^\s*(?:public|private|protected|internal)\s+"
        + re.escape(name) + r"\s*\([^;{}\n]*\)\s*\{"
    )
    matches = sorted(
        list(method_pattern.finditer(text)) + list(constructor_pattern.finditer(text)),
        key=lambda match: match.start()
    )
    if len(matches) <= occurrence:
        raise RuntimeError(f"Method {name} occurrence {occurrence} not found")
    match = matches[occurrence]
    open_brace = text.find("{", match.start())
    depth = 0
    quote = None
    escaped = False
    line_comment = False
    block_comment = False
    end = None
    for index in range(open_brace, len(text)):
        char = text[index]
        nxt = text[index + 1] if index + 1 < len(text) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
            continue
        if block_comment:
            if char == "*" and nxt == "/":
                block_comment = False
            continue
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char == "/" and nxt == "/":
            line_comment = True
            continue
        if char == "/" and nxt == "*":
            block_comment = True
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index + 1
                break
    if end is None:
        raise RuntimeError(f"Unbalanced method body for {name}")
    return text[:open_brace] + "{\n" + body.strip("\n") + "\n\t}" + text[end:]


def replace_property(text: str, old: str, new: str) -> str:
    if old not in text:
        raise RuntimeError(f"Property anchor not found: {old}")
    return text.replace(old, new, 1)


def patch_file(name: str, operations):
    path = SOURCE / name
    if not path.is_file():
        raise RuntimeError(f"AssetRipper source file missing: {path}")
    text = path.read_text(encoding="utf-8", errors="replace")
    for method_name, body in operations:
        text = replace_method(text, method_name, body)
    path.write_text(text, encoding="utf-8")
    PATCHED.append({"file": name, "methods": [item[0] for item in operations]})


def main():
    global SOURCE
    original_source = SOURCE
    if not original_source.is_dir():
        raise SystemExit(f"AssetRipper Assembly-CSharp source missing: {original_source}")

    # Apply the complete menu restoration to a staging copy. A failure at any
    # later file must never leave the promoted Unity project half-patched.
    staging_source = original_source.with_name(original_source.name + ".menu-patch-staging")
    if staging_source.exists():
        shutil.rmtree(staging_source)
    shutil.copytree(original_source, staging_source)
    SOURCE = staging_source

    home = [
        ("Start", """
        Save.Init();
        if (playButton == null) playButton = GameObject.Find("Play")?.GetComponent<Button>();
        if (levelButton == null) levelButton = GameObject.Find("Levels")?.GetComponent<Button>();
        if (gameCenterButton == null) gameCenterButton = GameObject.Find("GameCenter")?.GetComponent<Button>();
        if (iapButton == null) iapButton = GameObject.Find("IAP")?.GetComponent<Button>();
        if (restoreButton == null) restoreButton = GameObject.Find("Restore")?.GetComponent<Button>();
        if (creditsButton == null) creditsButton = GameObject.Find("Credits")?.GetComponent<Button>();
        if (musicButton == null) musicButton = GameObject.Find("Music")?.GetComponent<Button>();
        if (sfxButton == null) sfxButton = GameObject.Find("Sfx")?.GetComponent<Button>();
        if (kingTongue == null && GameObject.Find("KingTongue") != null)
            kingTongue = GameObject.Find("KingTongue").GetComponent<RectTransform>();
        if (achievementGoal == null && GameObject.Find("Goal") != null)
            achievementGoal = GameObject.Find("Goal").GetComponent<RectTransform>();

        if (playButton != null) { playButton.onClick.RemoveListener(OnPlay); playButton.onClick.AddListener(OnPlay); }
        if (levelButton != null) { levelButton.onClick.RemoveListener(OnLevels); levelButton.onClick.AddListener(OnLevels); }
        if (gameCenterButton != null) { gameCenterButton.onClick.RemoveListener(OnGameCenter); gameCenterButton.onClick.AddListener(OnGameCenter); }
        if (iapButton != null) { iapButton.onClick.RemoveListener(OnBuyIAP); iapButton.onClick.AddListener(OnBuyIAP); }
        if (restoreButton != null) { restoreButton.gameObject.SetActive(false); restoreButton.onClick.RemoveListener(OnRestore); restoreButton.onClick.AddListener(OnRestore); }
        if (creditsButton != null) { creditsButton.onClick.RemoveListener(OnCredits); creditsButton.onClick.AddListener(OnCredits); }
        """),
        ("Offset", """
        if (btn == null) return;
        RectTransform rect = btn.GetComponent<RectTransform>();
        if (rect == null) return;
        Vector2 position = rect.anchoredPosition;
        position.x += offset;
        rect.anchoredPosition = position;
        """),
        ("Update", """
        // Original menu animation/achievement polling is not yet reconstructed.
        """),
        ("OnPlay", """
        Save.Init();
        if (playButton != null) FMODUtils.Play(Sounds.uiBtnStart, false, playButton.transform);
        int nextLevel = Save.instance.GetNextLevel();
        LoadingScreen.instance.Load("level" + nextLevel.ToString());
        KPI.ClickStart();
        """),
        ("OnLevels", """
        if (levelButton != null) FMODUtils.Play(Sounds.uiBtnStart, false, levelButton.transform);
        LoadingScreen.instance.Load("LevelSelect");
        KPI.ClickLevelMenu();
        """),
        ("OnGameCenter", """
        if (gameCenterButton != null) FMODUtils.Play(Sounds.uiBtnGameCenter, false, gameCenterButton.transform);
        try { Social.ShowAchievementsUI(); } catch (System.Exception exception) { Debug.LogWarning(exception); }
        KPI.ScreenVisit(ScreenName.Achievements);
        """),
        ("OnCredits", """
        if (creditsButton != null) FMODUtils.Play(Sounds.uiBtnStart, false, creditsButton.transform);
        LoadingScreen.instance.Load("Credits");
        KPI.ScreenVisit(ScreenName.Credits);
        """),
        ("OnBuyIAP", """
        if (iapButton != null) FMODUtils.Play(Sounds.uiBtnValidation, false, iapButton.transform);
        if (IAP.instance != null) IAP.instance.BuyIAP();
        """),
        ("OnRestore", """
        if (restoreButton != null) FMODUtils.Play(Sounds.uiBtnScroll, false, restoreButton.transform);
        if (IAP.instance != null) IAP.instance.RestorePurchases();
        """),
    ]
    patch_file("Home.cs", home)

    sound = [
        ("Start", """
        image = GetComponent<Image>();
        button = GetComponent<Button>();
        if (button != null) { button.onClick.RemoveListener(Toggle); button.onClick.AddListener(Toggle); }
        UpdateSprite();
        """),
        ("Toggle", """
        Save.Init();
        if (type == ButtonType.Music) Save.instance.ToggleMuteMusic();
        else Save.instance.ToggleMuteSfx();
        UpdateSprite();
        """),
        ("UpdateSprite", """
        if (image == null) image = GetComponent<Image>();
        if (image == null || Save.instance == null) return;
        bool muted = type == ButtonType.Music
            ? Save.instance.IsMusicMuted()
            : Save.instance.IsSfxMuted();
        Sprite selected = muted ? offSprite : onSprite;
        if (selected != null) image.sprite = selected;
        """),
    ]
    patch_file("SoundButton.cs", sound)

    save_path = SOURCE / "Save.cs"
    save = save_path.read_text(encoding="utf-8", errors="replace")
    save = replace_property(
        save,
        "public static Save instance => null;",
        "public static Save instance { get { return s_intance; } }",
    )
    save_ops = [
        ("Save", """
        data = new Data();
        data.availablePlayers = new List<int> { 0 };
        data.levels = new List<LevelData>();
        for (int index = 1; index <= TOTAL_LEVEL; index++)
        {
            LevelData level = new LevelData(index);
            level.id = index;
            data.levels.Add(level);
        }
        muteSfx = UnityEngine.PlayerPrefs.GetInt("KingTongue_MuteSfx", 0) != 0;
        muteMusic = UnityEngine.PlayerPrefs.GetInt("KingTongue_MuteMusic", 0) != 0;
        preferredPlayer = UnityEngine.PlayerPrefs.GetInt("KingTongue_PreferredPlayer", 0);
        """),
        ("Init", """
        if (s_intance == null) s_intance = new Save();
        """),
        ("GetNextLevel", """
        if (data == null) return 1;
        return UnityEngine.Mathf.Clamp(data.levelCompletedCount + 1, 1, TOTAL_LEVEL);
        """),
        ("IsSfxMuted", """
        return muteSfx;
        """),
        ("IsMusicMuted", """
        return muteMusic;
        """),
        ("ToggleMuteSfx", """
        muteSfx = !muteSfx;
        needSerialize = true;
        UnityEngine.PlayerPrefs.SetInt("KingTongue_MuteSfx", muteSfx ? 1 : 0);
        UpdateSound();
        """),
        ("ToggleMuteMusic", """
        muteMusic = !muteMusic;
        needSerialize = true;
        UnityEngine.PlayerPrefs.SetInt("KingTongue_MuteMusic", muteMusic ? 1 : 0);
        UpdateSound();
        """),
        ("GetPreferredPlayer", """
        return preferredPlayer;
        """),
        ("SetPreferredPlayer", """
        this.preferredPlayer = preferredPlayer;
        needSerialize = true;
        UnityEngine.PlayerPrefs.SetInt("KingTongue_PreferredPlayer", preferredPlayer);
        """),
        ("IsPlayerAvailable", """
        return data != null && data.availablePlayers != null && data.availablePlayers.Contains(player);
        """),
        ("UpdateSound", """
        // FMOD VCA routing is restored separately from the menu/gameplay runtime.
        """),
    ]
    for method_name, body in save_ops:
        save = replace_method(save, method_name, body)
    if "using UnityEngine;" not in save:
        save = "using UnityEngine;\n" + save
    save_path.write_text(save, encoding="utf-8")
    PATCHED.append({"file": "Save.cs", "methods": [item[0] for item in save_ops]})

    loading_path = SOURCE / "LoadingScreen.cs"
    loading = loading_path.read_text(encoding="utf-8", errors="replace")
    loading = loading.replace("using UnityEngine;","using UnityEngine;\nusing UnityEngine.SceneManagement;",1)
    loading = replace_property(
        loading,
        "public static LoadingScreen instance => null;",
        """public static LoadingScreen instance
    {
        get
        {
            if (_instance == null) _instance = FindObjectOfType<LoadingScreen>();
            if (_instance == null)
            {
                GameObject host = new GameObject("LoadingScreen");
                _instance = host.AddComponent<LoadingScreen>();
            }
            return _instance;
        }
    }""",
    )
    for method_name, body in [
        ("Awake", """
        if (_instance != null && _instance != this) { Destroy(gameObject); return; }
        _instance = this;
        DontDestroyOnLoad(gameObject);
        """),
        ("Load", """
        if (string.IsNullOrEmpty(levelName) || loading) return false;
        loading = true;
        StartCoroutine(LoadCoroutine(levelName));
        return true;
        """),
        ("LoadCoroutine", """
        AsyncOperation operation = SceneManager.LoadSceneAsync(levelName);
        if (operation == null) { loading = false; yield break; }
        while (!operation.isDone) yield return null;
        loading = false;
        """),
    ]:
        loading = replace_method(loading, method_name, body)
    loading_path.write_text(loading, encoding="utf-8")
    PATCHED.append({"file": "LoadingScreen.cs", "methods": ["instance", "Awake", "Load", "LoadCoroutine"]})

    main_path = SOURCE / "KingTongueMain.cs"
    main = main_path.read_text(encoding="utf-8", errors="replace")
    for method_name, body in [
        ("Initialize", """
        if (initialized) return;
        initialized = true;
        defaultFixedDeltaTime = Time.fixedDeltaTime;
        defaultTimeScale = Time.timeScale;
        Application.targetFrameRate = 60;
        Save.Init();
        """),
        ("ResetTimeScale", """
        Time.timeScale = defaultTimeScale;
        Time.fixedDeltaTime = defaultFixedDeltaTime;
        """),
        ("Start", """
        Initialize();
        Save.Init();
        if (instanceCount > 0) { Destroy(gameObject); return; }
        instanceCount++;
        DontDestroyOnLoad(gameObject);
        UnityEngine.SceneManagement.Scene scene = UnityEngine.SceneManagement.SceneManager.GetActiveScene();
        FMOD.Studio.PLAYBACK_STATE playbackState;
        bool musicStopped = !menuMusic.isValid()
            || menuMusic.getPlaybackState(out playbackState) != FMOD.RESULT.OK
            || playbackState == FMOD.Studio.PLAYBACK_STATE.STOPPED;
        if (musicStopped)
        {
            if (scene.name == "Main")
                menuMusic = FMODUtils.Play(Sounds.musicMenu, false);
            else
                menuMusic = FMODUtils.Play(Sounds.musicMenu, false, "level", 1f);
        }
        """),
        ("StopMusic", """
        if (menuMusic.isValid())
        {
            menuMusic.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
            menuMusic.release();
        }
        """),
    ]:
        main = replace_method(main, method_name, body)
    time_scale_old = """public static float timeScale
	{
		get
		{
			return 0f;
		}
		set
		{
		}
	}"""
    time_scale_new = """public static float timeScale
	{
		get { return Time.timeScale; }
		set { Time.timeScale = value; }
	}"""
    if time_scale_old not in main:
        raise RuntimeError("KingTongueMain.timeScale property stub was not found")
    main = main.replace(time_scale_old, time_scale_new, 1)
    main_path.write_text(main, encoding="utf-8")
    PATCHED.append({"file": "KingTongueMain.cs", "methods": ["Initialize", "Start", "StopMusic", "ResetTimeScale", "timeScale"]})

    # Restore the FMOD event path attribute and event playback helpers. The
    # original enum values and event paths are preserved in Sounds.cs.
    path_attribute_path = SOURCE / "PathAttribute.cs"
    path_attribute = path_attribute_path.read_text(encoding="utf-8", errors="replace")
    path_attribute = replace_method(path_attribute, "PathAttribute", """
        this.path = path;
        """)
    path_attribute_path.write_text(path_attribute, encoding="utf-8")
    PATCHED.append({"file": "PathAttribute.cs", "methods": ["PathAttribute"]})

    sound_extensions_path = SOURCE / "SoundExtensions.cs"
    sound_extensions = sound_extensions_path.read_text(encoding="utf-8", errors="replace")
    sound_extensions = sound_extensions.replace("using Cpp2ILInjected;\n", "")
    sound_extensions = replace_method(sound_extensions, "GetPath", """
        System.Reflection.FieldInfo field = typeof(Sounds).GetField(sound.ToString());
        if (field == null) throw new System.ArgumentOutOfRangeException(nameof(sound));
        PathAttribute attribute = System.Attribute.GetCustomAttribute(field, typeof(PathAttribute)) as PathAttribute;
        if (attribute == null || string.IsNullOrEmpty(attribute.path))
            throw new System.InvalidOperationException("Missing FMOD event path for " + sound);
        return attribute.path;
        """)
    sound_extensions_path.write_text(sound_extensions, encoding="utf-8")
    PATCHED.append({"file": "SoundExtensions.cs", "methods": ["GetPath"]})

    emitter_path = SOURCE / "FMODOneShotEventEmitter.cs"
    emitter = emitter_path.read_text(encoding="utf-8", errors="replace")
    if "using FMODUnity;" not in emitter:
        emitter = emitter.replace("using FMOD.Studio;", "using FMOD.Studio;\nusing FMODUnity;", 1)
    for method_name, body in [
        ("Init", """
        this.evt = evt;
        if (evt.isValid())
        {
            evt.set3DAttributes(RuntimeUtils.To3DAttributes(transform.position));
            evt.start();
        }
        """),
        ("Update", """
        if (evt.isValid())
            evt.set3DAttributes(RuntimeUtils.To3DAttributes(transform.position));
        """),
        ("OnDestroy", """
        if (evt.isValid())
        {
            evt.stop(FMOD.Studio.STOP_MODE.ALLOWFADEOUT);
            evt.release();
        }
        """),
    ]:
        emitter = replace_method(emitter, method_name, body)
    emitter_path.write_text(emitter, encoding="utf-8")
    PATCHED.append({"file": "FMODOneShotEventEmitter.cs", "methods": ["Init", "Update", "OnDestroy"]})

    fmod_path = SOURCE / "FMODUtils.cs"
    fmod = fmod_path.read_text(encoding="utf-8", errors="replace")
    if "using FMODUnity;" not in fmod:
        fmod = fmod.replace("using FMOD.Studio;", "using FMOD.Studio;\nusing FMODUnity;", 1)
    fmod_bodies = [
        ("Play", """
        EventInstance instance = RuntimeManager.CreateInstance(SoundExtensions.GetPath(sound));
        if (parameters != null)
            foreach (KeyValuePair<string, float> parameter in parameters)
                instance.setParameterByName(parameter.Key, parameter.Value);
        if (transform != null && update3DAttributes)
        {
            FMODOneShotEventEmitter emitter = transform.GetComponent<FMODOneShotEventEmitter>();
            if (emitter == null) emitter = transform.gameObject.AddComponent<FMODOneShotEventEmitter>();
            emitter.Init(instance);
            return instance;
        }
        if (transform != null)
            instance.set3DAttributes(RuntimeUtils.To3DAttributes(transform.position));
        instance.start();
        instance.release();
        return instance;
        """),
        ("Play", """
        return Play(sound, update3DAttributes, null, transform);
        """),
        ("Play", """
        return Play(sound, update3DAttributes,
            new Dictionary<string, float> { { paramName, paramValue } }, transform);
        """),
        ("Play", """
        return Play(sound, update3DAttributes,
            new Dictionary<string, float> { { param1Name, param1Value }, { param2Name, param2Value } }, transform);
        """),
        ("Play", """
        return Play(sound, update3DAttributes,
            new Dictionary<string, float> { { param1Name, param1Value }, { param2Name, param2Value },
                                            { param3Name, param3Value } }, transform);
        """),
        ("Play", """
        return Play(sound, update3DAttributes,
            new Dictionary<string, float> { { param1Name, param1Value }, { param2Name, param2Value },
                                            { param3Name, param3Value }, { param4Name, param4Value } }, transform);
        """),
        ("Play", """
        return Play(sound, update3DAttributes,
            new Dictionary<string, float> { { param1Name, param1Value }, { param2Name, param2Value },
                                            { param3Name, param3Value }, { param4Name, param4Value },
                                            { param5Name, param5Value } }, transform);
        """),
    ]
    for occurrence, (method_name, body) in enumerate(fmod_bodies):
        fmod = replace_method(fmod, method_name, body, occurrence=occurrence)
    fmod_path.write_text(fmod, encoding="utf-8")
    PATCHED.append({"file": "FMODUtils.cs", "methods": ["Play overloads 0-5 parameters"]})

    backup_source = original_source.with_name(original_source.name + ".menu-patch-backup")
    if backup_source.exists():
        shutil.rmtree(backup_source)
    original_source.rename(backup_source)
    try:
        staging_source.rename(original_source)
    except Exception:
        backup_source.rename(original_source)
        raise
    shutil.rmtree(backup_source)

    report = {
        "status": "partial_menu_runtime_restored",
        "patched_scripts": PATCHED,
        "scope": [
            "Main menu button wiring",
            "Main, LevelSelect and Credits scene navigation",
            "Music/SFX mute toggles and PlayerPrefs persistence",
            "LoadingScreen scene transition fallback",
        ],
        "not_restored": [
            "Player and Shoot physics",
            "GameState waves and enemy spawning",
            "Mob behaviours and collision logic",
            "Original FMOD VCA/audio routing",
            "Level serialized wave values",
        ],
        "playable": False,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "menu-runtime-restoration.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
