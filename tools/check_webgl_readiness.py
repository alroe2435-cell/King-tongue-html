#!/usr/bin/env python3
"""Gate WebGL builds on a reconstructed project with a real gameplay entry point."""
import json
from pathlib import Path

root = Path(".")
search_roots = [
    root / "UnityProject",
    root / "unity",
    root / "project",
    root / "original-unity-project",
    root / "diagnostics/reconstructed-project/UnityProject",
]
projects = []
for path in search_roots:
    if (path / "ProjectSettings/ProjectVersion.txt").is_file() and (path / "Assets").is_dir():
        projects.append(path)

playable = []
primary_project = None
for path in projects:
    build_settings = path / "ProjectSettings/EditorBuildSettings.asset"
    original_main = path / "Assets/Levels/Main.unity"
    original_level = path / "Assets/Levels/level0.unity"
    recovered_scene = path / "Assets/Scenes/KingTongueMain.unity"
    bootstrap = path / "Assets/Scripts/KingTongueBootstrap.cs"
    runtime_manifest = path / "Assets/RecoveredMetadata/GameplayRuntimeStatus.json"
    restoration_manifest = path / "Assets/RecoveredMetadata/VerifiedGameplayMethodRestoration.json"
    if build_settings.is_file() and (original_main.is_file() and original_level.is_file()):
        primary_project = path
        if runtime_manifest.is_file():
            runtime = json.loads(runtime_manifest.read_text(encoding="utf-8"))
            if runtime.get("status") == "verified" and runtime.get("core_methods_recovered") is True:
                playable.append(path)
    elif recovered_scene.is_file() and bootstrap.is_file() and build_settings.is_file():
        # Retain compatibility with a separately reconstructed bootstrap project,
        # but do not mistake a static scene or stub scripts for verified gameplay.
        if runtime_manifest.is_file():
            runtime = json.loads(runtime_manifest.read_text(encoding="utf-8"))
            if runtime.get("status") == "verified" and runtime.get("core_methods_recovered") is True:
                playable.append(path)

if playable:
    status = "ready_for_unity_builder"
elif projects:
    status = "blocked_missing_gameplay_runtime"
else:
    status = "blocked_missing_unity_project"

main_menu_fields_restored = bool(
    primary_project
    and (primary_project / "Assets/RecoveredMetadata/MainMenuSerializedFields.json").is_file()
)
main_menu_runtime_restored = bool(
    primary_project
    and (primary_project / "Assets/RecoveredMetadata/MenuRuntimeRestoration.json").is_file()
    and main_menu_fields_restored
)
restoration = {}
if primary_project:
    restoration_path = primary_project / "Assets/RecoveredMetadata/VerifiedGameplayMethodRestoration.json"
    if restoration_path.is_file():
        restoration = json.loads(restoration_path.read_text(encoding="utf-8"))
restored_method_count = int(restoration.get("restored_or_already_present_count", 0))
whole_game_audit_path = root / "diagnostics/whole-game-restoration-audit/whole-game-restoration-audit.json"
whole_game_audit = {}
if whole_game_audit_path.is_file():
    whole_game_audit = json.loads(whole_game_audit_path.read_text(encoding="utf-8"))
whole_game_coverage = whole_game_audit.get("method_coverage", {})
whole_game_domains = whole_game_audit.get("domains", [])
report = {
    "status": status,
    "unity_project_candidates": [str(path) for path in projects],
    "project_path": str(playable[0]) if playable else (str(primary_project) if primary_project else None),
    "primary_project_candidate": str(primary_project) if primary_project else None,
    "playable_project_candidates": [str(path) for path in playable],
    "main_menu_runtime_restored": main_menu_runtime_restored,
    "webgl_build_created": False,
    "whole_game_method_coverage": whole_game_coverage,
    "whole_game_domain_coverage": whole_game_domains,
    "blockers": [],
}
if whole_game_coverage and whole_game_coverage.get("pending_methods", 0):
    report["blockers"].append(
        "Whole-game audit: {} of {} core methods are restored; {} remain pending across domains: {}.".format(
            whole_game_coverage.get("restored_methods", 0),
            whole_game_coverage.get("total_core_methods", 0),
            whole_game_coverage.get("pending_methods", 0),
            ", ".join(whole_game_audit.get("pending_domains", [])),
        )
    )

if not projects:
    report["blockers"].append(
        "The latest successful forensics artifact did not provide a Unity Editor project."
    )
elif not playable:
    if primary_project:
        report["blockers"].extend([
            "The original AssetRipper Unity project and its real Main, LevelSelect, Credits, and gameplay level scenes are available.",
            (
                f"Only {restored_method_count} evidence-gated gameplay method bodies are restored; "
                "the remaining original IL2CPP gameplay methods and Unity runtime integrations "
                "are not yet recovered or validated."
                if restored_method_count else
                "The original IL2CPP MonoBehaviour method bodies and serialized component values are not yet restored; the recovered C# declarations still contain empty method stubs."
            ),
        ])
        if main_menu_fields_restored and not main_menu_runtime_restored:
            report["blockers"].append(
                "Original Main menu serialized references were recovered, but its navigation/settings runtime scripts are not restored; the menu is not playable yet."
            )
        if main_menu_runtime_restored:
            report["blockers"].append(
                "Main menu navigation and sound-button wiring have been partially reconstructed; this does not restore the actual Player, Shoot, GameState, Level, or Mob gameplay systems."
            )
    else:
        report["blockers"].append(
            "Only the conservative UnityPy reconstruction is available; the original AssetRipper scene and prefab project has not yet been promoted."
        )
    report["blockers"].append(
        "A verified GameplayRuntimeStatus.json is required before a WebGL build can be attempted. No placeholder gameplay code is treated as a playable port."
    )
else:
    report["blockers"].append(
        "A valid Unity license/activation secret must be configured in GitHub Actions."
    )

Path("diagnostics/webgl-readiness.json").parent.mkdir(parents=True, exist_ok=True)
Path("diagnostics/webgl-readiness.json").write_text(
    json.dumps(report, indent=2) + "\n", encoding="utf-8"
)
Path("diagnostics/webgl-readiness.md").write_text(
    "# Genuine Unity WebGL build readiness\n\n"
    f"- Status: **{status}**\n"
    f"- Unity project found: **{bool(projects)}**\n"
    f"- Playable project found: **{bool(playable)}**\n"
    f"- Main menu serialized fields restored: **{main_menu_fields_restored}**\n"
    f"- Main menu runtime restored: **{main_menu_runtime_restored}**\n"
    f"- Evidence-gated gameplay methods restored: **{restored_method_count}**\n"
    f"- Whole-game methods restored: **{whole_game_coverage.get('restored_methods', 0)}/{whole_game_coverage.get('total_core_methods', 0)}**\n"
    "- WebGL build created: **false**\n\n"
    "## Blockers\n"
    + "".join(f"- {item}\n" for item in report["blockers"]),
    encoding="utf-8",
)
print(Path("diagnostics/webgl-readiness.md").read_text())
