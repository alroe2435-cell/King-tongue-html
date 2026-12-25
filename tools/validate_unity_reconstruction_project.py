#!/usr/bin/env python3
"""Structural validation for generated Unity prefab and scene YAML references."""
import argparse, json, re
from pathlib import Path

PROJECT=Path("diagnostics/reconstructed-project/UnityProject")
ROOT=Path("diagnostics/reconstructed-project")
DOC=re.compile(r"^--- !u!\d+ &(\d+)\s*$",re.M)
FILE_REF=re.compile(r"\{fileID:\s*(\d+)(?![^}]*\bguid:)")
GUID_REF=re.compile(r"guid:\s*([0-9a-f]{32})")
BUILTIN={
    0, 10001, 10102, 10754, 10901, 10905, 10907, 10915, 10917,
    2100000, 2800000, 6200000, 9100000, 11400000, 11500000, 12800000,
    21300000, 708705254, 853051423, 1297475563, 1301386320,
    1367256648, 1392445389, 1573420865, 1980459831,
    9223372036854775807,
}
BUILTIN_GUIDS={
    "0000000000000000f000000000000000",
    "0000000000000000e000000000000000",
}

def required_scene_errors(assets, require_original_scenes):
    if not require_original_scenes:
        return []
    required = ("Levels/Main.unity", "Levels/LevelSelect.unity", "Levels/Credits.unity", "Levels/level0.unity")
    return [f"Original required scene is missing: Assets/{rel}"
            for rel in required if not (assets/rel).is_file()]


def case_insensitive_path_collisions(root):
    """Find paths that collide on case-insensitive filesystems."""
    groups = {}
    for path in root.rglob("*"):
        if path.is_file():
            key = path.relative_to(root).as_posix().casefold()
            groups.setdefault(key, []).append(path.relative_to(root).as_posix())
    return [sorted(paths) for paths in groups.values() if len(paths) > 1]


def duplicate_meta_guids(root):
    """Unity asset GUIDs must be unique across the project."""
    groups = {}
    for meta in root.rglob("*.meta"):
        match = re.search(r"^guid:\\s*([0-9a-f]{32})", meta.read_text(errors="replace"), re.M)
        if match:
            groups.setdefault(match.group(1), []).append(str(meta.relative_to(root)))
    return {guid: sorted(paths) for guid, paths in groups.items() if len(paths) > 1}


def inspect(path):
    text=path.read_text(encoding="utf-8",errors="replace")
    ids=[int(x) for x in DOC.findall(text)]
    idset=set(ids)
    duplicates=len(ids)-len(idset)
    refs=[int(x) for x in FILE_REF.findall(text)]
    missing=sorted({x for x in refs if x not in idset and x not in BUILTIN})
    return {"path":str(path.relative_to(PROJECT)),"document_count":len(ids),
            "duplicate_document_ids":duplicates,"unresolved_local_file_ids":missing,
            "guid_references":GUID_REF.findall(text)}

def main(argv=None):
    parser=argparse.ArgumentParser()
    parser.add_argument("--require-original-scenes", action="store_true")
    args=parser.parse_args(argv)
    assets=PROJECT/"Assets"
    prefabs=sorted(assets.rglob("*.prefab"))
    scenes=sorted(assets.rglob("*.unity"))
    sprite_meta=list(assets.rglob("*.png.meta"))
    known_guids=set()
    for meta in list(PROJECT.rglob("*.meta")):
        match=re.search(r"^guid:\s*([0-9a-f]{32})",meta.read_text(errors="replace"),re.M)
        if match: known_guids.add(match.group(1))
    path_collisions=case_insensitive_path_collisions(assets)
    duplicate_guids=duplicate_meta_guids(PROJECT)
    reports=[inspect(p) for p in prefabs+scenes]
    errors=[]
    for paths in path_collisions:
        errors.append(f"Case-insensitive asset path collision: {paths}")
    for guid, paths in duplicate_guids.items():
        errors.append(f"Duplicate Unity asset GUID {guid}: {paths}")
    for row in reports:
        if row["duplicate_document_ids"]:
            errors.append(f"{row['path']}: duplicate YAML document IDs")
        if row["unresolved_local_file_ids"]:
            errors.append(f"{row['path']}: unresolved fileIDs {row['unresolved_local_file_ids'][:12]}")
        missing_guids=sorted(set(row["guid_references"])-known_guids-BUILTIN_GUIDS)
        if missing_guids:
            errors.append(f"{row['path']}: missing GUID metadata {missing_guids[:8]}")
    version_file=PROJECT/"ProjectSettings/ProjectVersion.txt"
    build_file=PROJECT/"ProjectSettings/EditorBuildSettings.asset"
    if not version_file.is_file(): errors.append("ProjectSettings/ProjectVersion.txt is missing")
    if not build_file.is_file(): errors.append("ProjectSettings/EditorBuildSettings.asset is missing")
    errors.extend(required_scene_errors(assets, args.require_original_scenes))
    build_paths=re.findall(r"^\s+path:\s*(.+)$",build_file.read_text(errors="replace"),re.M) if build_file.exists() else []
    for rel in build_paths:
        if not (PROJECT/rel).is_file(): errors.append(f"Build Settings scene is missing: {rel}")
    scene_roots=[]
    for scene in scenes:
        text=scene.read_text(errors="replace")
        root_block=re.search(r"SceneRoots:\s*m_Roots:\s*(.*?)(?=\n--- !u!|\Z)",text,re.S)
        refs=[int(x) for x in re.findall(r"\{fileID:\s*(\d+)\}",root_block.group(1))] if root_block else []
        ids=set(int(x) for x in DOC.findall(text))
        missing=[x for x in refs if x not in ids]
        if missing: errors.append(f"{scene.name}: SceneRoots references missing transforms {missing[:8]}")
        scene_roots.append({"scene":scene.name,"root_count":len(refs)})
    status={
        "format":"king-tongue-unity-project-validation-v1",
        "prefab_count":len(prefabs),"scene_count":len(scenes),
        "sprite_meta_count":len(sprite_meta),"yaml_file_count":len(reports),
        "yaml_document_count":sum(x["document_count"] for x in reports),
        "case_insensitive_path_collision_count":len(path_collisions),
        "case_insensitive_path_collisions":path_collisions,
        "duplicate_meta_guid_count":len(duplicate_guids),
        "duplicate_meta_guids":duplicate_guids,
        "yaml_reference_errors":len(errors),"errors":errors,
        "scene_roots":scene_roots,
        "structurally_valid":not errors,
        "playable":False
    }
    (ROOT/"unity-project-validation.json").write_text(json.dumps(status,indent=2)+"\n")
    lines=["# Reconstructed Unity project structural validation","",
        f"- Prefabs: **{len(prefabs)}**",f"- Scenes: **{len(scenes)}**",
        f"- Original sprite metadata files: **{len(sprite_meta)}**",
        f"- YAML files checked: **{len(reports)}**",
        f"- YAML documents: **{status['yaml_document_count']}**",
        f"- Case-insensitive path collisions: **{len(path_collisions)}**",
        f"- Duplicate Unity GUIDs: **{len(duplicate_guids)}**",
        f"- Reference errors: **{len(errors)}**",
        f"- Structurally valid: **{status['structurally_valid']}**",
        "- Playable: **No**",""]
    lines += [f"- {x}" for x in errors]
    (ROOT/"unity-project-validation.md").write_text("\n".join(lines)+"\n")
    print("\n".join(lines))
    if errors: raise SystemExit(1)
if __name__=="__main__": main()
