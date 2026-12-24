#!/usr/bin/env python3
"""Promote the independent AssetRipper project as the primary Unity reconstruction."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

SOURCE = Path("diagnostics/assetripper-export/ExportedProject")
ROOT = Path("diagnostics/reconstructed-project")
TARGET = ROOT / "UnityProject"
BACKUP = ROOT / "UnityProject-UnityPy"


def count_files(root: Path, suffix: str) -> int:
    return sum(1 for path in root.rglob(f"*{suffix}") if path.is_file())


def main():
    if not SOURCE.is_dir():
        print("AssetRipper export unavailable; keeping the UnityPy reconstruction.")
        return
    version_file = SOURCE / "ProjectSettings/ProjectVersion.txt"
    required_scenes = [
        SOURCE / "Assets/Levels/Main.unity",
        SOURCE / "Assets/Levels/LevelSelect.unity",
        SOURCE / "Assets/Levels/Credits.unity",
        SOURCE / "Assets/Levels/level0.unity",
    ]
    missing = [str(path) for path in [version_file, *required_scenes] if not path.is_file()]
    if missing:
        raise SystemExit("AssetRipper project is incomplete; missing: " + ", ".join(missing))

    ROOT.mkdir(parents=True, exist_ok=True)
    if TARGET.exists():
        if BACKUP.exists():
            shutil.rmtree(BACKUP)
        TARGET.rename(BACKUP)
    shutil.copytree(SOURCE, TARGET)

    assets = TARGET / "Assets"
    metadata = assets / "RecoveredMetadata"
    metadata.mkdir(parents=True, exist_ok=True)
    diagnostics_to_copy = {
        "unity-monobehaviour-inventory.json": "MonoBehaviourInventory.json",
        "unity-monobehaviour-raw-manifest.json": "MonoBehaviourRawManifest.json",
        "il2cpp-serialized-field-layout.json": "IL2CPPSerializedFieldLayout.json",
        "assetripper-scene-script-inventory.json": "SceneScriptInventory.json",
        "animation-controller-manifest.json": "AnimatorControllerManifest.json",
        "animation-clip-manifest.json": "AnimationClipManifest.json",
        "il2cpp-game-api.json": "IL2CPPGameAPI.json",
        "native-gameplay-disassembly.json": "NativeGameplayDisassembly.json",
        "ghidra-gameplay-summary.json": "GhidraGameplaySummary.json",
        "main-menu-serialized-fields.json": "MainMenuSerializedFields.json",
        "menu-runtime-restoration.json": "MenuRuntimeRestoration.json",
        "fmod-bank-inventory.json": "FMODBankInventory.json",
        "fmod-bank-strings.txt": "FMODBankStrings.txt",
        "verified-gameplay-restoration.json": "VerifiedGameplayMethodRestoration.json",
    }
    for source_name, target_name in diagnostics_to_copy.items():
        source_path = Path("diagnostics") / source_name
        if source_path.is_file():
            shutil.copy2(source_path, metadata / target_name)

    scene_count = count_files(assets / "Levels", ".unity")
    prefab_count = count_files(assets, ".prefab")
    animation_count = count_files(assets, ".anim")
    controller_count = count_files(assets, ".controller")
    script_count = count_files(assets / "Scripts", ".cs")
    restoration_path = Path("diagnostics/verified-gameplay-restoration.json")
    restoration = json.loads(restoration_path.read_text(encoding="utf-8")) if restoration_path.is_file() else {}
    restored_method_count = int(restoration.get("restored_or_already_present_count", 0))
    status = {
        "format": "king-tongue-assetripper-primary-unity-project-v1",
        "source": str(SOURCE),
        "project_version": version_file.read_text(encoding="utf-8", errors="replace").strip(),
        "scene_count": scene_count,
        "prefab_count": prefab_count,
        "animation_clip_count": animation_count,
        "animator_controller_count": controller_count,
        "script_count": script_count,
        "verified_gameplay_methods_restored": restored_method_count,
        "main_menu_fields_restored": (Path("diagnostics/main-menu-serialized-fields.json").is_file()),
        "main_menu_runtime_patched": (Path("diagnostics/menu-runtime-restoration.json").is_file()),
        "unitypy_backup_preserved": BACKUP.is_dir(),
        "playable": False,
        "blocker": (
            f"{restored_method_count} evidence-gated gameplay method bodies have been restored. "
            "Most original IL2CPP gameplay methods, Unity runtime integrations, and serialized "
            "component links still require recovery and runtime validation; this project is not playable yet."
        ),
    }
    (metadata / "PrimaryProjectStatus.json").write_text(
        json.dumps(status, indent=2) + "\n", encoding="utf-8"
    )
    (TARGET / "RECONSTRUCTION_STATUS.md").write_text(
        "# King Tongue original Unity project reconstruction\n\n"
        f"- Unity version: {status['project_version']}\n"
        f"- Original scenes: {scene_count}\n"
        f"- Original prefabs: {prefab_count}\n"
        f"- Original animation clips: {animation_count}\n"
        f"- Original Animator Controllers: {controller_count}\n"
        f"- Recovered C# script files: {script_count}\n"
        f"- Evidence-verified gameplay methods restored: {restored_method_count}\n"
        "- Playable: **No — gameplay restoration is still in progress.**\n\n"
        f"{status['blocker']}\n\n"
        "This project uses AssetRipper's original scene, prefab, sprite, animation, and "
        "controller export. The earlier conservative UnityPy reconstruction is preserved "
        "separately as UnityProject-UnityPy for comparison.\n",
        encoding="utf-8",
    )
    print(json.dumps(status, indent=2))


if __name__ == "__main__":
    main()
