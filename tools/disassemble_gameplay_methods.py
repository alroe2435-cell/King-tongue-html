#!/usr/bin/env python3
"""Disassemble selected ARM64 methods using exact neighboring IL2CPP method RVAs."""
import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path

TARGETS = {
    # Original player controller: input, movement, punch/hook lifecycle and powers.
    "Player": [
        "Awake", "FixedUpdate", "Update(", "LateUpdate", "Start(", "Spawn", "Reset(",
        "LastPunch", "SlowMotion", "Ninja", "Paintball", "Love", "GetInteractivity",
        "IsDead", "StartMove", "UpdateInteractivity", "ActivatePower", "DoShockwave",
        "ApplyShockwave", "RandomPosition", "Kill", "Kick", "Punch", "Keke",
        "UpdateRotation", "StartHook", "StopHook", "StartPunch", "EndPunch",
        "ApparitionComplete", "AllowLastPunch", "StartBall", "EndBall", "FootStep",
        "OnCollisionEnter2D"
    ],
    # Tongue and hook constraint system.
    "Shoot": [
        "Awake", "Start(", "FixedUpdate", "ApplyHook", "MoveHook", "CheckMiddlePoints",
        "Init(", "IsConnectedTo", "IsHooked", "LastPoint", "FirstPoint",
        "StartHook", "StopHook", "Reset(", "OnDestroy", "CrossProduct"
    ],
    # Level progression, enemy waves, spawning and restart state machine.
    "GameState": [
        "Awake", "Start(", "Update(", "OnDestroy", "OnQuit", "GetCurrentLevelName",
        "Restart", "Spawn", "NextWave", "LevelComplete", "LevelFailed", "Fail"
    ],
    "Level": ["Awake", "Start(", "OnDestroy", "Load", "Spawn", "Complete", "Fail"],
    # Shared enemy base and the concrete enemy movement systems.
    "Mob": [
        "Awake", "Start(", "Update(", "FixedUpdate", "OnHooked", "OnCollision",
        "OnTrigger", "Freeze", "Unfreeze", "Explode"
    ],
    "WalkingMob": ["Awake", "Start(", "Update(", "FixedUpdate", "OnHooked", "OnCollision", "Move", "Reset("],
    "FlyingMob": ["Awake", "Start(", "Update(", "FixedUpdate", "OnHooked", "OnCollision", "Move", "Reset("],
    "TargetingMob": ["Awake", "Start(", "Update(", "FixedUpdate", "OnHooked", "OnCollision", "Move", "Reset("],
    "MobPortal": ["Awake", "Start(", "Update(", "Spawn", "OnTriggerEnter2D", "OnCollisionEnter2D"],
    "Portal": ["Awake", "Start(", "Update(", "OnTriggerEnter2D", "OnTriggerExit2D", "Activate", "Open", "Close"],
    # Environmental hazards and level mechanics.
    "Bumper": ["Awake", "Start(", "Update(", "OnCollisionEnter2D", "OnTriggerEnter2D"],
    "InfiniteSpike": ["Awake", "Start(", "Update(", "OnTriggerEnter2D"],
    "Banana": ["LateUpdate", "Init(", "Reset("],
    "Camera2D": ["Awake", "Start(", "LateUpdate", "SetAspectRatio", "FitPosition", "IsVisible", "SetOrthoSize", "Shake("],
    "KingTongueMain": ["Start(", "ResetTimeScale", "set_timeScale", "get_timeScale"],
}
MAX_FUNCTION_BYTES = 0x4000
EXTRA_RVAS = {0x8D6BBC, 0x8F2384, 0x903774, 0x90D6D8}  # exact call targets recovered from Player/Shoot native bodies
FULL_AUDIT_CLASSES = {
    "Player", "Shoot", "GameState", "Level", "Mob", "Camera2D", "Banana",
    "KingTongueMain", "Feedback", "WalkingMob", "FlyingMob", "TargetingMob",
    "MobPortal", "Portal", "Bumper", "InfiniteSpike",
    "Home", "SoundButton", "Save", "LoadingScreen", "PathAttribute", "SoundExtensions", "FMODOneShotEventEmitter", "FMODUtils", "SoundManager", "Settings", "LevelSelect", "Tutorial", "Victory",
    "LevelData", "WaveData", "WaveMobData", "GameplayTweaker",
    "Bananaballon", "Bananabunker", "Bananacopter", "BananaDino",
    "Bananagrenade", "Bananapichon", "Bananazooka", "Banazai",
    "Element", "Resetable", "FirePreview",
    "Score", "Timer", "Pause", "PowerFeedback", "MobScore", "KPI"
}


def method_rvas(api):
    """Return all distinct known method starts, not just the selected gameplay methods."""
    addresses = set()
    for type_info in api.get("types", []):
        for method in type_info.get("methods", []):
            value = method.get("rva")
            if not value:
                continue
            try:
                address = int(value, 16)
            except (TypeError, ValueError):
                continue
            if address > 0:
                addresses.add(address)
    return sorted(addresses)


def select_methods(api):
    selected = []
    extra_found = set()
    for type_info in api.get("types", []):
        class_name = type_info.get("name", "")
        for method in type_info.get("methods", []):
            signature = method.get("signature", "")
            rva_text = method.get("rva")
            if not rva_text:
                continue
            try:
                rva = int(rva_text, 16)
            except (TypeError, ValueError):
                continue
            reasons = []
            if class_name in FULL_AUDIT_CLASSES or class_name.split(".")[0] in FULL_AUDIT_CLASSES:
                reasons.append("full_core_system_audit")
            elif class_name in TARGETS and any(term in signature for term in TARGETS[class_name]):
                reasons.append("core_gameplay_target")
            if rva in EXTRA_RVAS:
                reasons.append("unresolved_call_target")
                extra_found.add(rva)
            if reasons:
                selected.append({
                    "class": class_name,
                    "rva": rva_text,
                    "signature": signature,
                    "selection_reasons": reasons,
                })
    missing_api_targets = sorted(EXTRA_RVAS - extra_found)
    for rva in missing_api_targets:
        selected.append({
            "class": "UnresolvedCallTarget",
            "rva": hex(rva),
            "signature": "unresolved_call_target_" + hex(rva),
            "selection_reasons": ["synthetic_unresolved_call_target"],
        })
    selected.sort(key=lambda item: int(item["rva"], 16))
    return selected, missing_api_targets


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", default="diagnostics/il2cpp-game-api.json")
    parser.add_argument("--binary", default="")
    parser.add_argument("--output", default="diagnostics/native-gameplay-disassembly")
    args = parser.parse_args()

    binary = Path(args.binary) if args.binary else None
    objdump = shutil.which("aarch64-linux-gnu-objdump") or shutil.which("llvm-objdump")
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    api = json.loads(Path(args.api).read_text(encoding="utf-8"))

    selected, unresolved_call_targets_not_found = select_methods(api)

    all_starts = method_rvas(api)
    rows = []
    if not binary or not binary.is_file():
        status = "blocked_missing_arm64_binary"
    elif not objdump:
        status = "blocked_missing_aarch64_objdump"
    else:
        for item in selected:
            start = int(item["rva"], 16)
            next_starts = [address for address in all_starts if address > start]
            next_start = next_starts[0] if next_starts else None
            if next_start is None:
                stop = start + MAX_FUNCTION_BYTES
                boundary = "safety_cap_no_next_known_method"
            elif next_start - start > MAX_FUNCTION_BYTES:
                stop = start + MAX_FUNCTION_BYTES
                boundary = "safety_cap_before_next_known_method"
            else:
                stop = next_start
                boundary = "next_known_il2cpp_method_rva"

            command = [
                objdump, "-d", f"--start-address=0x{start:x}",
                f"--stop-address=0x{stop:x}", str(binary),
            ]
            process = subprocess.run(
                command, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, check=False,
            )
            disassembly = process.stdout
            # GNU objdump may emit variable-width addresses. Count the
            # fixed-width ARM64 opcode column rather than assuming 8-digit RVAs.
            instruction_rows = re.findall(
                r"^\s*[0-9a-f]{6,16}:\s*[0-9a-f]{8}\s+\S+",
                disassembly,
                re.M | re.I,
            )
            instruction_count = len(instruction_rows)
            rows.append({
                **item,
                "start": hex(start),
                "stop": hex(stop),
                "byte_span": stop - start,
                "boundary_method": boundary,
                "returncode": process.returncode,
                "instruction_count": instruction_count,
                "disassembly": disassembly[-64000:],
            })
        status = "success" if any(row["instruction_count"] for row in rows) else "no_instructions_at_reported_rvas"

    result = {
        "format": "king-tongue-native-gameplay-disassembly-v2",
        "status": status,
        "binary": str(binary) if binary else None,
        "objdump": objdump,
        "known_method_start_count": len(all_starts),
        "max_function_bytes": MAX_FUNCTION_BYTES,
        "selected_method_count": len(selected),
        "unresolved_call_target_rvas": [hex(value) for value in sorted(EXTRA_RVAS)],
        "unresolved_call_targets_not_found": [hex(value) for value in unresolved_call_targets_not_found],
        "synthetic_unresolved_call_target_count": sum(1 for item in selected if "synthetic_unresolved_call_target" in item.get("selection_reasons", [])),
        "disassembled_method_count": len(rows),
        "instruction_count": sum(row.get("instruction_count", 0) for row in rows),
        "methods": rows,
    }
    (output_dir / "native-gameplay-disassembly.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )

    lines = [
        "# Original ARM64 gameplay method disassembly",
        "",
        f"- Status: **{status}**",
        f"- Selected methods: **{len(selected)}**",
        f"- All known method starts used for boundaries: **{len(all_starts)}**",
        f"- Instruction lines: **{result['instruction_count']}**",
        "",
    ]
    for row in rows:
        lines.extend([
            f"## {row['class']} — {row['signature']}",
            f"- RVA: {row['rva']}",
            f"- Range: {row['start']}–{row['stop']} ({row['byte_span']} bytes)",
            f"- Boundary: {row['boundary_method']}",
            f"- Instructions: {row['instruction_count']}",
            "",
            row["disassembly"].strip(),
            "",
        ])
    (output_dir / "native-gameplay-disassembly.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    print("\n".join(lines[:20]))


if __name__ == "__main__":
    main()
