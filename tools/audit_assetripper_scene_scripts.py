#!/usr/bin/env python3
"""Inventory original AssetRipper scene scripts and persistent Unity UI events."""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

PROJECT_ASSETS = Path("diagnostics/assetripper-export/ExportedProject/Assets")
LAYOUT = Path("diagnostics/il2cpp-serialized-field-layout.json")
OUT = Path("diagnostics")
DOC_RE = re.compile(r"(?ms)^--- !u!(\d+) &(-?\d+)\n(.*?)(?=^--- !u!|\Z)")
NAME_RE = re.compile(r"(?m)^  m_Name: (.*)$")
GAME_OBJECT_RE = re.compile(r"(?m)^  m_GameObject: \{fileID: (-?\d+)\}")
SCRIPT_RE = re.compile(r"(?m)^  m_Script: \{fileID: -?\d+, guid: ([0-9a-fA-F]+)")
TARGET_RE = re.compile(r"m_Target: \{fileID: (-?\d+)")
METHOD_RE = re.compile(r"m_MethodName: ([^\s]+)")


def inspect_file(path: Path, guid_map: dict[str, str]):
    text = path.read_text(encoding="utf-8", errors="replace")
    objects = {}
    components = {}
    script_rows = []
    for class_id, file_id, body in DOC_RE.findall(text):
        file_id = int(file_id)
        if class_id == "1":
            match = NAME_RE.search(body)
            objects[file_id] = match.group(1).strip() if match else ""
        elif class_id == "114":
            go_match = GAME_OBJECT_RE.search(body)
            script_match = SCRIPT_RE.search(body)
            go_id = int(go_match.group(1)) if go_match else 0
            guid = script_match.group(1) if script_match else ""
            script_name = guid_map.get(guid, "<unknown-script>") if guid else "<no-script>"
            row = {
                "component_file_id": file_id,
                "game_object_file_id": go_id,
                "game_object_name": "",
                "script_guid": guid,
                "script_name": script_name,
            }
            components[file_id] = row
            script_rows.append(row)

    for row in script_rows:
        row["game_object_name"] = objects.get(row["game_object_file_id"], "")

    ui_events = []
    for class_id, file_id, body in DOC_RE.findall(text):
        if class_id != "114" or "m_OnClick:" not in body:
            continue
        go_match = GAME_OBJECT_RE.search(body)
        button_go_id = int(go_match.group(1)) if go_match else 0
        button_name = objects.get(button_go_id, "")
        targets = [int(value) for value in TARGET_RE.findall(body)]
        methods = METHOD_RE.findall(body)
        for index, method in enumerate(methods):
            target_id = targets[index] if index < len(targets) else 0
            target = components.get(target_id, {})
            ui_events.append({
                "button_component_file_id": int(file_id),
                "button_game_object_file_id": button_go_id,
                "button_name": button_name,
                "target_component_file_id": target_id,
                "target_script": target.get("script_name", "<unresolved-target>"),
                "target_game_object_name": target.get("game_object_name", ""),
                "method": method,
            })

    return script_rows, ui_events


def main():
    if not PROJECT_ASSETS.is_dir():
        raise SystemExit(f"AssetRipper Assets folder missing: {PROJECT_ASSETS}")
    if not LAYOUT.is_file():
        raise SystemExit(f"IL2CPP field layout missing: {LAYOUT}")
    layout = json.loads(LAYOUT.read_text(encoding="utf-8"))
    guid_map = layout.get("script_guid_map", {})
    scripts = []
    events = []
    per_file = []
    counts = Counter()
    for path in sorted(list(PROJECT_ASSETS.rglob("*.unity")) + list(PROJECT_ASSETS.rglob("*.prefab"))):
        rows, calls = inspect_file(path, guid_map)
        rel = str(path.relative_to(PROJECT_ASSETS))
        for row in rows:
            row["asset_file"] = rel
            counts[row["script_name"]] += 1
            scripts.append(row)
        for call in calls:
            call["asset_file"] = rel
            events.append(call)
        per_file.append({"asset_file": rel, "mono_behaviour_count": len(rows),
                         "persistent_ui_event_count": len(calls)})

    result = {
        "format": "king-tongue-assetripper-scene-script-inventory-v1",
        "source": str(PROJECT_ASSETS),
        "mono_behaviour_component_count": len(scripts),
        "persistent_ui_event_count": len(events),
        "script_class_counts": dict(counts.most_common()),
        "assets": per_file,
        "components": scripts,
        "ui_events": events,
    }
    (OUT / "assetripper-scene-script-inventory.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "# Original AssetRipper scene-script inventory", "",
        f"- MonoBehaviour components: **{len(scripts)}**",
        f"- Persistent UI event calls: **{len(events)}**", "",
        "## Script classes by component count", "",
    ]
    lines.extend(f"- {name}: **{count}**" for name, count in counts.most_common(100))
    lines.extend(["", "## Persistent UI event calls", ""])
    lines.extend(
        f"- {item['asset_file']} · {item['button_name'] or item['button_game_object_file_id']} → "
        f"{item['target_script']}.{item['method']} "
        f"({item['target_game_object_name'] or item['target_component_file_id']})"
        for item in events
    )
    (OUT / "assetripper-scene-script-inventory.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    print("\n".join(lines[:160]))


if __name__ == "__main__":
    main()
