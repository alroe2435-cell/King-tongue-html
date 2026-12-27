#!/usr/bin/env python3
"""Validate that a forensic artifact covers every IL2CPP method in the whole-game audit set."""
from __future__ import annotations

import json
from pathlib import Path

try:
    from tools.disassemble_gameplay_methods import FULL_AUDIT_CLASSES
    from tools.validate_forensic_artifact import validate as validate_player_artifact
except ModuleNotFoundError:
    from disassemble_gameplay_methods import FULL_AUDIT_CLASSES
    from validate_forensic_artifact import validate as validate_player_artifact


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def normalize_rva(value: object) -> str | None:
    try:
        return hex(int(str(value), 16))
    except (TypeError, ValueError):
        return None


def validate_whole_game_selection(root: Path) -> list[str]:
    api_path = root / "il2cpp-game-api.json"
    disassembly_path = root / "native-gameplay-disassembly" / "native-gameplay-disassembly.json"
    api = read_json(api_path)
    disassembly = read_json(disassembly_path)
    errors: list[str] = []

    if not api:
        return ["missing or invalid il2cpp-game-api.json"]
    if not disassembly:
        return ["missing or invalid native-gameplay-disassembly/native-gameplay-disassembly.json"]

    expected: set[tuple[str, str]] = set()
    for type_info in api.get("types", []):
        class_name = str(type_info.get("name", ""))
        if class_name not in FULL_AUDIT_CLASSES and class_name.split(".")[0] not in FULL_AUDIT_CLASSES:
            continue
        for method in type_info.get("methods", []):
            rva = normalize_rva(method.get("rva"))
            if rva:
                expected.add((class_name, rva))

    selected: set[tuple[str, str]] = set()
    for method in disassembly.get("methods", []):
        rva = normalize_rva(method.get("rva"))
        class_name = str(method.get("class", ""))
        if rva and class_name:
            selected.add((class_name, rva))

    missing = sorted(expected - selected)
    if missing:
        examples = ", ".join(f"{name}@{rva}" for name, rva in missing[:12])
        errors.append(
            f"whole-game native selection is incomplete: {len(missing)} of "
            f"{len(expected)} IL2CPP methods from the full audit classes are missing "
            f"from native disassembly (examples: {examples})"
        )

    selected_classes = {name for name, _ in selected}
    expected_classes = {name for name, _ in expected}
    missing_classes = sorted(expected_classes - selected_classes)
    if missing_classes:
        errors.append("whole-game native disassembly omits classes: " + ", ".join(missing_classes))

    if disassembly.get("status") != "success":
        errors.append("native gameplay disassembly status is " + str(disassembly.get("status")))

    return errors


def validate(root: Path) -> tuple[bool, list[str]]:
    ok, errors = validate_player_artifact(root)
    errors = list(errors)
    errors.extend(validate_whole_game_selection(root))
    return not errors, errors


def main() -> int:
    import argparse
    import sys

    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="diagnostics")
    args = parser.parse_args()
    ok, errors = validate(Path(args.root))
    if ok:
        print("Validated whole-game forensic artifact: all IL2CPP methods from the full audit class set are selected.")
        return 0
    print("Whole-game forensic artifact rejected:", file=sys.stderr)
    for error in errors:
        print("- " + error, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
