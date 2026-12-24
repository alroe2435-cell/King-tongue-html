#!/usr/bin/env python3
"""Check that a real, playable Unity Editor project exists before WebGL building."""
import json
from pathlib import Path

root=Path(".")
search_roots=[root/"UnityProject",root/"unity",root/"project",root/"original-unity-project",
              root/"diagnostics/reconstructed-project/UnityProject"]
projects=[]
for p in search_roots:
    if (p/"ProjectSettings/ProjectVersion.txt").is_file() and (p/"Assets").is_dir():
        projects.append(p)
playable=[]
for p in projects:
    scene=p/"Assets/Scenes/KingTongueMain.unity"
    bootstrap=p/"Assets/Scripts/KingTongueBootstrap.cs"
    build_settings=p/"ProjectSettings/EditorBuildSettings.asset"
    if scene.is_file() and bootstrap.is_file() and build_settings.is_file():
        playable.append(p)
if playable:
    status="ready_for_unity_builder"
elif projects:
    status="blocked_missing_gameplay_runtime"
else:
    status="blocked_missing_unity_project"
report={
 "status":status,
 "unity_project_candidates":[str(p) for p in projects],
 "project_path":str(playable[0]) if playable else None,
 "playable_project_candidates":[str(p) for p in playable],
 "webgl_build_created":False,
 "blockers":[]
}
if not projects:
    report["blockers"].append("No recovered Unity Editor project with Assets/ and ProjectSettings/ProjectVersion.txt exists.")
elif not playable:
    report["blockers"].append("Recovered prefabs and source metadata exist, but a verified KingTongueMain scene, gameplay bootstrap script and EditorBuildSettings are still missing.")
report["blockers"].append("A valid Unity license/activation secret is required in GitHub Actions to run the Unity Editor build.")
Path("diagnostics/webgl-readiness.json").parent.mkdir(parents=True,exist_ok=True)
Path("diagnostics/webgl-readiness.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
Path("diagnostics/webgl-readiness.md").write_text(
 "# Genuine Unity WebGL build readiness\n\n"+
 f"- Status: **{status}**\n- WebGL build created: **false**\n\n## Blockers\n"+
 "".join(f"- {x}\n" for x in report["blockers"]),encoding="utf-8")
print(Path("diagnostics/webgl-readiness.md").read_text())
