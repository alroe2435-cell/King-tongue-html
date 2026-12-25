#!/usr/bin/env python3
"""Reapply current evidence-gated restorations to the latest successful forensic artifact."""
from pathlib import Path
import json

from restore_verified_gameplay_methods import find_method, main as restore_main

ROOT = Path("diagnostics")
EXPORT = ROOT / "assetripper-export/ExportedProject/Assets/Scripts/Assembly-CSharp"


def empty_method(path: Path, name: str, parameters: str = "") -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    found = find_method(text, name, parameters)
    if not found:
        raise SystemExit(f"Could not locate {path.name}.{name}{parameters}.")
    _, opening, closing = found
    text = text[:opening + 1] + "\n" + text[closing:]
    path.write_text(text, encoding="utf-8")


def method_body(path: Path, name: str, parameters: str = "") -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    found = find_method(text, name, parameters)
    if not found:
        raise SystemExit(f"Could not verify {path.name}.{name}{parameters}.")
    _, opening, closing = found
    return text[opening + 1:closing]


def main():
    player = EXPORT / "Player.cs"
    game_state = EXPORT / "GameState.cs"
    if not player.is_file() or not game_state.is_file():
        raise SystemExit("The forensic artifact is missing original Player.cs or GameState.cs.")

    # OnQuit was once auto-selected because its C# body was marker-free, despite
    # invoking analytics. Reset it to the original stub before the safer policy runs.
    empty_method(game_state, "OnQuit")
    restore_main()

    fixed_update = method_body(player, "FixedUpdate")
    if "velocity.normalized" not in fixed_update or "normalizedVelocity * speedLimit" not in fixed_update:
        raise SystemExit("Player.FixedUpdate did not receive the expected native-reviewed velocity clamp.")
    if method_body(game_state, "OnQuit").strip():
        raise SystemExit("GameState.OnQuit should remain withheld for dedicated analytics review.")
    shoot = EXPORT / "Shoot.cs"
    first_point = method_body(shoot, "FirstPoint")
    if "CollectionExtensions.Any(middlePoints)" not in first_point or "return source.transform.position;" not in first_point:
        raise SystemExit("Shoot.FirstPoint did not receive the native-reviewed tether endpoint implementation.")

    print("PASS: Player.FixedUpdate restored from verified ARM64/field evidence.")
    print("PASS: Shoot.FirstPoint restored from verified tether field/native evidence.")
    print("PASS: GameState.OnQuit remains withheld pending analytics/native review.")
    report = json.loads((ROOT / "verified-gameplay-restoration.json").read_text(encoding="utf-8"))
    print("RESTORATION ERRORS:", json.dumps(report.get("errors", []), indent=2))
    shoot_source = ROOT / "decompiled-gameplay/Shoot.cs"
    source_text = shoot_source.read_text(encoding="utf-8", errors="replace")
    audit = json.loads((ROOT / "gameplay-source-audit/gameplay-source-audit.json").read_text(encoding="utf-8"))
    native = json.loads((ROOT / "ghidra-gameplay/ghidra-gameplay-summary.json").read_text(encoding="utf-8"))
    for method_name in ("FirstPoint", "LastPoint"):
        shoot_method = find_method(source_text, method_name, "")
        if shoot_method:
            _, opening, closing = shoot_method
            print(f"===== SHOOT.{method_name.upper()} RECOVERED C# =====")
            print(source_text[opening + 1:closing])
        api_rows = [row for row in audit.get("methods", []) if row.get("class") == "Shoot" and row.get("name") == method_name]
        if len(api_rows) == 1 and len(api_rows[0].get("api_rvas", [])) == 1:
            rva = str(api_rows[0]["api_rvas"][0])
            native_rows = [row for row in native.get("methods", []) if row.get("class") == "Shoot" and str(row.get("rva")) == rva]
            if len(native_rows) == 1:
                pseudocode = ROOT / "ghidra-gameplay" / native_rows[0]["output"]
                print(f"===== SHOOT.{method_name.upper()} ORIGINAL NATIVE PSEUDOCODE =====")
                print(pseudocode.read_text(encoding="utf-8", errors="replace"))
    print((ROOT / "verified-gameplay-restoration.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
