#!/usr/bin/env python3
"""Reject forensic artifacts whose Player native decompilation is incomplete."""
import argparse
import json
from pathlib import Path
import re
import sys

REQUIRED_PLAYER_METHODS = {
    "Awake", "FixedUpdate", "Update", "UpdateRotation",
    "StartHook", "StopHook", "LateUpdate",
}


def method_name(signature):
    left = str(signature or "").split("(", 1)[0].strip()
    return left.split()[-1] if left else ""


def validate(root):
    summary_path = root / "ghidra-gameplay" / "ghidra-gameplay-summary.json"
    if not summary_path.is_file():
        return False, ["missing ghidra-gameplay/ghidra-gameplay-summary.json"]
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, ["invalid Ghidra summary JSON: {}".format(exc)]
    errors = []
    decompiled_count = int(summary.get("decompiled_method_count", 0) or 0)
    selected_count = int(summary.get("selected_method_count", 0) or 0)
    if decompiled_count < 50:
        errors.append("only {}/{} Ghidra methods decompiled; require at least 50".format(
            decompiled_count, selected_count
        ))
    rows = [
        row for row in summary.get("methods", [])
        if row.get("class") == "Player"
    ]
    for required in sorted(REQUIRED_PLAYER_METHODS):
        matches = [row for row in rows if method_name(row.get("signature")) == required]
        if len(matches) != 1:
            errors.append("Player.{} has {} exact Ghidra rows; require one".format(
                required, len(matches)
            ))
            continue
        row = matches[0]
        if row.get("status") != "decompiled":
            errors.append("Player.{} Ghidra status is {}".format(
                required, row.get("status")
            ))
            continue
        if row.get("first_instruction_bytes_match") is not True:
            errors.append("Player.{} first instruction bytes are not verified".format(required))
        if row.get("instruction_count_matches") is not True:
            errors.append("Player.{} instruction count is not verified".format(required))
        output = row.get("output")
        if not output or not (root / "ghidra-gameplay" / output).is_file():
            errors.append("Player.{} native pseudocode output is missing".format(required))
    return not errors, errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="diagnostics")
    args = parser.parse_args()
    ok, errors = validate(Path(args.root))
    if ok:
        print("Validated forensic artifact: {} Ghidra methods and all critical Player pseudocode present.".format(
            json.loads((Path(args.root) / "ghidra-gameplay" / "ghidra-gameplay-summary.json").read_text(encoding="utf-8")).get("decompiled_method_count", 0)
        ))
        return 0
    print("Forensic artifact rejected:", file=sys.stderr)
    for error in errors:
        print("- " + error, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
