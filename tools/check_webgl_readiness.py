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
for path in projects:
    scene = path / "Assets/Scenes/KingTongueMain.unity"
    bootstrap = path / "Assets/Scripts/KingTongueBootstrap.cs"
    build_settings = path / "ProjectSettings/EditorBuildSettings.asset"
    if scene.is_file() and bootstrap.is_file() and build_settings.is_file():
        playable.append(path)

if playable:
    status = "ready_for_unity_builder"
elif projects:
    status = "blocked_missing_gameplay_runtime"
else:
    status = "blocked_missing_unity_project"

report = {
    "status": status,
    "unity_project_candidates": [str(path) for path in projects],
    "project_path": str(playable[0]) if playable else None,
    "playable_project_candidates": [str(path) for path in playable],
    "webgl_build_created": False,
    "blockers": [],
}
if not projects:
    report["blockers"].append(
        "The latest successful forensics artifact did not provide a Unity Editor project."
    )
elif not playable:
    report["blockers"].extend([
        "The reconstructed Unity project was successfully recovered, but it has no verified KingTongueMain gameplay scene or KingTongueBootstrap script.",
        "Original MonoBehaviour implementations and AnimatorController state machines still need evidence-based reconstruction; no placeholder gameplay code is generated.",
    ])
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
    "- WebGL build created: **false**\n\n"
    "## Blockers\n"
    + "".join(f"- {item}\n" for item in report["blockers"]),
    encoding="utf-8",
)
print(Path("diagnostics/webgl-readiness.md").read_text())
