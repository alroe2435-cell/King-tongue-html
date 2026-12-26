#!/usr/bin/env python3
"""Verify original KingTongue Player/Shoot prefab wiring against exported scripts."""
from __future__ import annotations
import json
import re
from pathlib import Path

ROOT = Path("diagnostics")
ASSETS = ROOT / "assetripper-export/ExportedProject/Assets"
UNITY_ASSETS = ROOT / "reconstructed-project/UnityProject/Assets"
PLAYER_NAMES = ("KingTongue0", "KingTongue1", "KingTongue2", "KingTongue3")
EXPECTED_SPEEDS = {"KingTongue0": 100, "KingTongue1": 130, "KingTongue2": 150, "KingTongue3": 150}
EXPECTED_ELASTICITY = {"KingTongue0": 5, "KingTongue1": 10, "KingTongue2": 10, "KingTongue3": 10}

def guid_for(meta: Path) -> str:
    match = re.search(r"(?m)^guid:\s*([0-9a-fA-F]{32})\s*$", meta.read_text(errors="replace"))
    if not match:
        raise ValueError(f"Missing GUID in {meta}")
    return match.group(1).lower()

def docs(text: str):
    chunks = re.split(r"(?m)(?=^--- !u!\d+ &)", text)
    for chunk in chunks:
        header = re.match(r"(?m)^--- !u!(\d+) &(-?\d+)", chunk)
        if header:
            yield int(header.group(1)), int(header.group(2)), chunk

def field(block: str, name: str):
    match = re.search(r"(?m)^\s*" + re.escape(name) + r":\s*(.*?)\s*$", block)
    return match.group(1).strip() if match else None

def main():
    player_script = ASSETS / "Scripts/Assembly-CSharp/Player.cs"
    shoot_script = ASSETS / "Scripts/Assembly-CSharp/Shoot.cs"
    player_meta_candidates = list(ASSETS.rglob("Player.cs.meta"))
    shoot_meta_candidates = list(ASSETS.rglob("Shoot.cs.meta"))
    player_meta = next((p for p in player_meta_candidates if re.search(r"(?m)^guid:\s*[0-9a-fA-F]{32}", p.read_text(errors="replace"))), None)
    shoot_meta = next((p for p in shoot_meta_candidates if re.search(r"(?m)^guid:\s*[0-9a-fA-F]{32}", p.read_text(errors="replace"))), None)
    for p in (player_script, shoot_script):
        if not p.is_file():
            raise SystemExit(f"Required original source/metadata missing: {p}")
    if player_meta is None or shoot_meta is None:
        raise SystemExit("Original Player.cs.meta or Shoot.cs.meta GUID could not be located.")
    player_guid, shoot_guid = guid_for(player_meta), guid_for(shoot_meta)
    unity_player_meta = UNITY_ASSETS / "Scripts/Assembly-CSharp/Player.cs.meta"
    unity_shoot_meta = UNITY_ASSETS / "Scripts/Assembly-CSharp/Shoot.cs.meta"
    if not unity_player_meta.is_file() or guid_for(unity_player_meta) != player_guid:
        raise SystemExit("Reconstructed Unity project does not preserve original Player.cs GUID.")
    if not unity_shoot_meta.is_file() or guid_for(unity_shoot_meta) != shoot_guid:
        raise SystemExit("Reconstructed Unity project does not preserve original Shoot.cs GUID.")

    player_rows, shoot_rows = [], []
    failures = []
    for name in PLAYER_NAMES:
        player_prefab = ASSETS / f"Resources/prefabs/player/{name}.prefab"
        shoot_prefab = ASSETS / f"Resources/prefabs/player/{name}Shoot.prefab"
        if not player_prefab.is_file() or not shoot_prefab.is_file():
            failures.append(f"{name}: original Player or Shoot prefab missing")
            continue
        player_components = [b for cid, _, b in docs(player_prefab.read_text(errors="replace"))
                             if cid == 114 and re.search(r"(?m)^\s*m_Script: \{[^}]*guid: " + player_guid, b)]
        shoot_components = [b for cid, _, b in docs(shoot_prefab.read_text(errors="replace"))
                            if cid == 114 and re.search(r"(?m)^\s*m_Script: \{[^}]*guid: " + shoot_guid, b)]
        if len(player_components) != 1:
            failures.append(f"{name}: expected one Player component, found {len(player_components)}")
            continue
        if len(shoot_components) != 1:
            failures.append(f"{name}Shoot: expected one Shoot component, found {len(shoot_components)}")
            continue
        pblock, sblock = player_components[0], shoot_components[0]
        sprite, container, shoot_ref = (field(pblock, k) for k in ("spriteRenderer", "container", "shootPrefab"))
        if not sprite or "fileID: 0" in sprite:
            failures.append(f"{name}: spriteRenderer reference is null/missing")
        if not container or "fileID: 0" in container:
            failures.append(f"{name}: container reference is null/missing")
        expected_shoot_guid = re.search(r"guid:\s*([0-9a-fA-F]{32})", shoot_ref or "")
        expected_path = (ASSETS / "Resources/prefabs/player" / f"{name}Shoot.prefab").resolve()
        guid_map = {}
        for meta in ASSETS.rglob("*.meta"):
            try:
                guid_map[guid_for(meta)] = meta.with_suffix("").resolve()
            except (ValueError, OSError):
                continue
        if not expected_shoot_guid or guid_map.get(expected_shoot_guid.group(1).lower()) != expected_path:
            failures.append(f"{name}: shootPrefab does not resolve to its matching original Shoot prefab")
        speed = field(pblock, "maxSpeed")
        elasticity = field(sblock, "elasticity")
        shoot_speed = field(sblock, "shootSpeed")
        if speed is None or float(speed) != EXPECTED_SPEEDS[name]:
            failures.append(f"{name}: maxSpeed mismatch ({speed})")
        if elasticity is None or float(elasticity) != EXPECTED_ELASTICITY[name]:
            failures.append(f"{name}Shoot: elasticity mismatch ({elasticity})")
        if shoot_speed is None or float(shoot_speed) != 700:
            failures.append(f"{name}Shoot: shootSpeed mismatch ({shoot_speed})")
        player_rows.append({"player": name, "maxSpeed": speed, "spriteRenderer": sprite,
                            "container": container, "shootPrefabGuid": expected_shoot_guid.group(1).lower() if expected_shoot_guid else None})
        shoot_rows.append({"prefab": name + "Shoot", "shootSpeed": shoot_speed, "elasticity": elasticity,
                           "baseElasticity": field(sblock, "baseElasticity"), "smoothElasticity": field(sblock, "smoothElasticity")})
    report = {"format":"king-tongue-original-player-shoot-wiring-v1",
              "status":"verified" if not failures and len(player_rows)==4 and len(shoot_rows)==4 else "blocked",
              "player_script_guid":player_guid,"shoot_script_guid":shoot_guid,
              "player_prefabs":player_rows,"shoot_prefabs":shoot_rows,"failures":failures,
              "scope":"Serialized prefab wiring and original field values only; does not claim runtime behavior is verified."}
    out = ROOT / "player-runtime-audit/player-shoot-prefab-wiring.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2)+"\n")
    md = ["# Original Player/Shoot prefab wiring", "", f"- Status: **{report['status']}**",
          f"- Player prefabs verified: **{len(player_rows)}/4**",
          f"- Shoot prefabs verified: **{len(shoot_rows)}/4**", "",
          "| Player | maxSpeed | Shoot speed | Elasticity |", "|---|---:|---:|---:|"]
    for p, sh in zip(player_rows, shoot_rows):
        md.append(f"| {p['player']} | {p['maxSpeed']} | {sh['shootSpeed']} | {sh['elasticity']} |")
    if failures: md += ["", "## Failures", *[f"- {x}" for x in failures]]
    md += ["", "This verifies serialized source assets and preserved script GUIDs, not playable runtime behavior.", ""]
    (out.with_suffix(".md")).write_text("\n".join(md), encoding="utf-8")
    print("\n".join(md))
    if failures: raise SystemExit(1)

if __name__ == "__main__":
    main()
