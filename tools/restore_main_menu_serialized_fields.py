#!/usr/bin/env python3
"""Restore known Main-scene Home and SoundButton serialized references.

AssetRipper recovered the original scripts and scene objects but omitted some
MonoBehaviour custom fields. This restores only references that can be matched
unambiguously from the original object names, component types, and Sprite assets.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

PROJECT = Path("diagnostics/assetripper-export/ExportedProject")
SCENE = PROJECT / "Assets/Levels/Main.unity"
ASSETS = PROJECT / "Assets"
OUT = Path("diagnostics")
DOC_RE = re.compile(r"(?ms)^--- !u!(\d+) &(-?\d+)\n(.*?)(?=^--- !u!|\Z)")
GO_NAME_RE = re.compile(r"(?m)^  m_Name: (.*)$")
GO_REF_RE = re.compile(r"(?m)^  m_GameObject: \{fileID: (-?\d+)\}")
SCRIPT_RE = re.compile(r"(?m)^  m_Script: \{fileID: -?\d+, guid: ([0-9a-fA-F]+)")
BUTTON_GUID = None
HOME_GUID = "93be0e670c11f35c01ea15fb7fd1e6aa"
SOUND_GUID = "8c7c1556cc651e3fd385536ceacb636a"


def guid_for_meta(path: Path) -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    match = re.search(r"(?m)^guid: ([0-9a-fA-F]+)$", text)
    if not match:
        raise RuntimeError(f"GUID missing from {path}")
    return match.group(1)


def main():
    if not SCENE.is_file():
        raise SystemExit(f"Original Main scene missing: {SCENE}")
    text = SCENE.read_text(encoding="utf-8", errors="replace")
    docs = list(DOC_RE.finditer(text))
    game_objects = {}
    for match in docs:
        class_id, file_id, body = match.groups()
        if class_id == "1":
            name = GO_NAME_RE.search(body)
            game_objects[int(file_id)] = name.group(1).strip() if name else ""

    components = []
    for match in docs:
        class_id, file_id, body = match.groups()
        if class_id not in {"4", "224", "114"}:
            continue
        go = GO_REF_RE.search(body)
        if not go:
            continue
        go_id = int(go.group(1))
        script = SCRIPT_RE.search(body)
        components.append({
            "class_id": class_id,
            "file_id": int(file_id),
            "game_object_id": go_id,
            "game_object_name": game_objects.get(go_id, ""),
            "script_guid": script.group(1) if script else "",
            "body": body,
            "start": match.start(),
            "end": match.end(),
        })

    def find_component(go_name: str, predicate):
        matches = [item for item in components
                   if item["game_object_name"] == go_name and predicate(item)]
        if len(matches) != 1:
            raise RuntimeError(
                f"Expected one matching component for {go_name}; found {len(matches)}"
            )
        return matches[0]

    button_components = {}
    for name in ("Play", "Levels", "GameCenter", "IAP", "Restore", "Credits", "Music", "Sfx"):
        button_components[name] = find_component(
            name,
            lambda item: item["class_id"] == "114"
            and "m_OnClick:" in item["body"]
            and "m_Interactable:" in item["body"],
        )

    def rect_transform(go_name: str):
        return find_component(go_name, lambda item: item["class_id"] == "224")

    home = find_component("Canvas", lambda item: item["class_id"] == "114"
                          and item["script_guid"] == HOME_GUID)
    home_fields = {
        "playButton": button_components["Play"]["file_id"],
        "levelButton": button_components["Levels"]["file_id"],
        "gameCenterButton": button_components["GameCenter"]["file_id"],
        "iapButton": button_components["IAP"]["file_id"],
        "restoreButton": button_components["Restore"]["file_id"],
        "creditsButton": button_components["Credits"]["file_id"],
        "musicButton": button_components["Music"]["file_id"],
        "sfxButton": button_components["Sfx"]["file_id"],
        "kingTongue": rect_transform("KingTongue")["file_id"],
        "achievementGoal": rect_transform("Goal")["file_id"],
    }

    sprite_guids = {
        "music_on": guid_for_meta(ASSETS / "Sprite/music_on.asset.meta"),
        "music_off": guid_for_meta(ASSETS / "Sprite/music_off.asset.meta"),
        "sfx_on": guid_for_meta(ASSETS / "Sprite/sfx_on.asset.meta"),
        "sfx_off": guid_for_meta(ASSETS / "Sprite/sfx_off.asset.meta"),
    }
    sound_components = {
        name: find_component(name, lambda item: item["class_id"] == "114"
                             and item["script_guid"] == SOUND_GUID)
        for name in ("Music", "Sfx")
    }

    replacements = []
    home_match = next(m for m in docs if int(m.group(2)) == home["file_id"])
    home_body = home_match.group(3)
    if "playButton:" not in home_body:
        yaml_fields = "".join(
            f"  {field}: {{fileID: {file_id}}}\n"
            for field, file_id in home_fields.items()
        )
        replacements.append((home_match.start(), home_match.end(),
                             home_match.group(0).rstrip() + "\n" + yaml_fields))

    for name, component in sound_components.items():
        match = next(m for m in docs if int(m.group(2)) == component["file_id"])
        body = match.group(3)
        if "onSprite:" in body:
            continue
        prefix = "music" if name == "Music" else "sfx"
        enum_value = 1 if name == "Music" else 0
        fields = (
            f"  onSprite: {{fileID: 21300000, guid: {sprite_guids[prefix + '_on']}, type: 2}}\n"
            f"  offSprite: {{fileID: 21300000, guid: {sprite_guids[prefix + '_off']}, type: 2}}\n"
            f"  type: {enum_value}\n"
        )
        replacements.append((match.start(), match.end(), match.group(0).rstrip() + "\n" + fields))

    for start, end, replacement in sorted(replacements, reverse=True):
        text = text[:start] + replacement + text[end:]

    SCENE.write_text(text, encoding="utf-8")
    report = {
        "status": "success",
        "scene": str(SCENE),
        "home_component_file_id": home["file_id"],
        "restored_home_fields": home_fields,
        "restored_sound_buttons": {
            name: {"component_file_id": component["file_id"],
                   "on_sprite_guid": sprite_guids[("music" if name == "Music" else "sfx") + "_on"],
                   "off_sprite_guid": sprite_guids[("music" if name == "Music" else "sfx") + "_off"],
                   "type": 1 if name == "Music" else 0}
            for name, component in sound_components.items()
        },
        "confidence": "high: object names, component IDs, MonoScript GUIDs, and sprite asset GUIDs resolved from original AssetRipper export",
    }
    (OUT / "main-menu-serialized-fields.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
