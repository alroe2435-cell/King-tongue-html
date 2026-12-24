#!/usr/bin/env python3
"""Report whether the repository contains a genuine Unity project suitable for WebGL."""
import json
from pathlib import Path

root=Path(".")
candidates=[]
for p in (root/"UnityProject",root/"unity",root/"project",root/"original-unity-project"):
    if (p/"ProjectSettings"/"ProjectVersion.txt").is_file() and (p/"Assets").is_dir():
        candidates.append(p)
report={
 "status":"ready_for_unity_builder" if candidates else "blocked_missing_unity_project",
 "unity_project_candidates":[str(p) for p in candidates],
 "project_path":str(candidates[0]) if candidates else None,
 "project_version_files":[str(p/"ProjectSettings"/"ProjectVersion.txt") for p in candidates],
 "webgl_build_created":False,
 "blockers":[]}
if not candidates:
    report["blockers"].append("No recovered/original Unity Editor project with Assets/ and ProjectSettings/ProjectVersion.txt exists in this repository.")
report["blockers"].append("A valid Unity license/activation secret is required in GitHub Actions to run the Unity Editor build.")
Path("diagnostics/webgl-readiness.json").parent.mkdir(parents=True,exist_ok=True)
Path("diagnostics/webgl-readiness.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
Path("diagnostics/webgl-readiness.md").write_text(
 "# Genuine Unity WebGL build readiness\n\n"+
 f"- Status: **{report['status']}**\n- WebGL build created: **false**\n\n## Blockers\n"+
 "".join(f"- {x}\n" for x in report["blockers"]),encoding="utf-8")
print(Path("diagnostics/webgl-readiness.md").read_text())
