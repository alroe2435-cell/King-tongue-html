#!/usr/bin/env python3
"""Reapply current evidence-gated restorations to the latest successful forensic artifact."""
from pathlib import Path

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

    print("PASS: Player.FixedUpdate restored from verified ARM64/field evidence.")
    print("PASS: GameState.OnQuit remains withheld pending analytics/native review.")
    print((ROOT / "verified-gameplay-restoration.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
