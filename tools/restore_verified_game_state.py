#!/usr/bin/env python3
"""Restore simple GameState methods from exact original IL2CPP/Ghidra evidence."""
from __future__ import annotations
import argparse
import json
from pathlib import Path

try:
    from .restore_verified_save_progression import (
        evidence_row,
        find_class_body,
        method_body,
        read_json,
        read_json_value,
        replace_method,
    )
except ImportError:
    from restore_verified_save_progression import (
        evidence_row,
        find_class_body,
        method_body,
        read_json,
        read_json_value,
        replace_method,
    )

METHODS = {
    "LastOne": "0x8dc8f0",
    "GetLevelName": "0x8de7a4",
    "GetCurrentLevelName": "0x8de79c",
}


def restore_game_state(root: Path):
    native = read_json(root / "native-gameplay-disassembly/native-gameplay-disassembly.json")
    summary = read_json(root / "ghidra-gameplay/ghidra-gameplay-summary.json")
    literals = read_json_value(root / "il2cpp-dump/arm64-v8a/stringliteral.json")
    project = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
    path = project / "GameState.cs"
    if not path.is_file() or native.get("status") != "success" or not summary:
        print("GameState recovery skipped: project or verified native evidence unavailable.")
        return []
    literal_values = {row.get("value") for row in literals if isinstance(row, dict)}
    source = path.read_text(encoding="utf-8")
    span = find_class_body(source, "GameState")
    if not span:
        print("GameState recovery skipped: class body not found.")
        return []
    report = []

    def apply(method: str, body: str, fragments: tuple[str, ...], parameters: str, logic: str):
        evidence = evidence_row(root, summary, native, "GameState", METHODS[method])
        if not evidence or not all(fragment in evidence["text"] for fragment in fragments):
            return
        nonlocal source
        current_span = find_class_body(source, "GameState")
        if not current_span:
            return
        source, changed = replace_method(source, current_span, method, body)
        if changed:
            report.append({
                "class": "GameState",
                "method": method,
                "parameters": parameters,
                "rva": METHODS[method],
                "status": "restored_from_verified_native",
                "logic": logic,
            })

    apply(
        "LastOne",
        "return currentMobs.Count == 1;",
        ("param_1 + 0x28", "return iVar1 == 1"),
        "",
        "the current mob list contains exactly one mob",
    )
    if "Level {0} - {1}" in literal_values and "Infinite Level" in literal_values:
        apply(
            "GetLevelName",
            """
            if (level == 0)
            {
                return "Infinite Level";
            }
            int world = Save.GetWorldFor(level);
            int levelInWorld = level - (world - 1) * Save.LEVEL_COUNT_PER_WORLD;
            return string.Format("Level {0} - {1}", world, levelInWorld);
            """,
            ("param_1 == 0", "Save_public_static_int_GetWorldFor_int_level_8FB474", "FUN_011e19f8"),
            "int level",
            "level zero uses the original Infinite Level label; other levels use world and within-world numbering",
        )
    apply(
        "GetCurrentLevelName",
        "return GetLevelName(level);",
        ("param_1 + 0x38", "GameState_public_static_string_GetLevelName_int_level_8DE7A4"),
        "",
        "format the current GameState.level through the original level-name formatter",
    )

    if report:
        path.write_text(source, encoding="utf-8")
    output = root / "verified-game-state-restoration.json"
    output.write_text(json.dumps({
        "format": "king-tongue-verified-game-state-restoration-v1",
        "status": "evidence_gated",
        "restored_count": len(report),
        "methods": report,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"Verified GameState restorations: {len(report)}")
    for row in report:
        print(f"GameState.{row['method']} restored @ {row['rva']}")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="diagnostics")
    args = parser.parse_args()
    restore_game_state(Path(args.root))


if __name__ == "__main__":
    main()
