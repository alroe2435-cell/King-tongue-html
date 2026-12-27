#!/usr/bin/env python3
"""Cross-system coverage audit for recovered original King Tongue gameplay methods."""
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path("diagnostics")
CORE_CLASSES = ("Player", "Shoot", "GameState", "Level", "Mob", "Camera2D", "Banana", "KingTongueMain", "Feedback", "WalkingMob", "FlyingMob", "TargetingMob", "MobPortal", "Portal", "Bumper", "InfiniteSpike", "Home", "SoundButton", "Save", "LoadingScreen", "PathAttribute", "SoundExtensions", "FMODOneShotEventEmitter", "FMODUtils", "SoundManager", "Settings", "LevelSelect", "Tutorial", "Victory", "LevelData", "WaveData", "WaveMobData", "GameplayTweaker", "Bananaballon", "Bananabunker", "Bananacopter", "BananaDino", "Bananagrenade", "Bananapichon", "Bananazooka", "Banazai", "Element", "Resetable", "FirePreview", "Score", "Timer", "Pause", "PowerFeedback", "MobScore", "KPI")


def load(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def signature_parts(signature):
    signature = str(signature or "")
    left = signature.split("(", 1)[0].strip()
    name = left.split()[-1] if left else ""
    match = re.search(r"\((.*)\)", signature)
    params = re.sub(r"\s+", " ", match.group(1).strip()) if match else ""
    return name, params


def unique_index(rows, key_fn):
    index = defaultdict(list)
    for row in rows:
        index[key_fn(row)].append(row)
    return index


def build_report(api, source_audit, native, ghidra, restoration):
    audit_index = unique_index(
        source_audit.get("methods", []),
        lambda row: (row.get("class"), row.get("name"), re.sub(r"\s+", " ", str(row.get("parameters", "")).strip())),
    )
    native_index = unique_index(
        native.get("methods", []),
        lambda row: (row.get("class"), str(row.get("rva"))),
    )
    ghidra_index = unique_index(
        ghidra.get("methods", []),
        lambda row: (row.get("class"), str(row.get("rva"))),
    )
    restored_index = unique_index(
        restoration.get("methods", []),
        lambda row: (row.get("class"), row.get("method"), re.sub(r"\s+", " ", str(row.get("parameters", "")).strip())),
    )

    methods = []
    for type_row in api.get("types", []):
        raw_type_name = str(type_row.get("name", ""))
        if raw_type_name.split(".")[0] in CORE_CLASSES:
            class_name = raw_type_name
        else:
            class_name = raw_type_name.split(".")[-1]
            if class_name not in CORE_CLASSES:
                continue
        for api_method in type_row.get("methods", []):
            signature = str(api_method.get("signature", ""))
            name, params = signature_parts(signature)
            rva = str(api_method.get("rva") or "")
            key = (class_name, name, params)
            audit_matches = audit_index.get(key, [])
            native_matches = native_index.get((class_name, rva), [])
            ghidra_matches = ghidra_index.get((class_name, rva), [])
            restoration_matches = restored_index.get(key, [])
            audit_row = audit_matches[0] if len(audit_matches) == 1 else {}
            native_row = native_matches[0] if len(native_matches) == 1 else {}
            ghidra_row = ghidra_matches[0] if len(ghidra_matches) == 1 else {}
            restoration_row = restoration_matches[0] if len(restoration_matches) == 1 else {}
            native_verified = (
                bool(native_row.get("instruction_count", 0))
                and ghidra_row.get("status") == "decompiled"
                and ghidra_row.get("first_instruction_bytes_match") is True
                and ghidra_row.get("instruction_count_matches") is True
            )
            methods.append({
                "class": class_name,
                "method": name,
                "parameters": params,
                "signature": signature,
                "rva": rva,
                "source_audit": audit_row.get("triage", "missing_or_ambiguous"),
                "native_instruction_count": native_row.get("instruction_count", 0),
                "ghidra_status": ghidra_row.get("status", "not_selected_or_missing"),
                "native_bytes_match": ghidra_row.get("first_instruction_bytes_match") is True,
                "instruction_count_matches": ghidra_row.get("instruction_count_matches") is True,
                "native_verified": native_verified,
                "restoration_status": restoration_row.get("status", "not_restored"),
            })

    methods.sort(key=lambda row: (row["class"], row["method"], row["parameters"], row["rva"]))
    per_class = []
    for class_name in sorted({row["class"] for row in methods}):
        rows = [row for row in methods if row["class"] == class_name]
        if not rows:
            continue
        per_class.append({
            "class": class_name,
            "method_count": len(rows),
            "source_clean_count": sum(row["source_audit"] == "no_decompiler_markers" for row in rows),
            "native_disassembly_count": sum(row["native_instruction_count"] > 0 for row in rows),
            "native_verified_count": sum(row["native_verified"] for row in rows),
            "restored_count": sum(row["restoration_status"] in {
                "restored_from_verified_source", "restored_from_native_reviewed_source", "already_restored"
            } for row in rows),
        })

    return {
        "format": "king-tongue-cross-system-gameplay-coverage-v1",
        "status": "diagnostic_only",
        "core_classes": list(CORE_CLASSES),
        "method_count": len(methods),
        "per_class": per_class,
        "methods": methods,
        "limitations": [
            "Native address and instruction matching establish method identity, not full managed semantics.",
            "Clean decompiler output is only a review candidate and is not proof of correctness.",
            "Restoration counts include only methods recorded by the evidence-gated restoration workflow.",
            "This report does not prove Unity runtime, input, physics, Animator, scene, or end-to-end gameplay behavior.",
        ],
    }


def main():
    api = load(ROOT / "il2cpp-game-api.json")
    source_audit = load(ROOT / "gameplay-source-audit/gameplay-source-audit.json")
    native = load(ROOT / "native-gameplay-disassembly/native-gameplay-disassembly.json")
    ghidra = load(ROOT / "ghidra-gameplay/ghidra-gameplay-summary.json")
    restoration = load(ROOT / "verified-gameplay-restoration.json")
    report = build_report(api, source_audit, native, ghidra, restoration)
    out = ROOT / "cross-system-gameplay-audit"
    out.mkdir(parents=True, exist_ok=True)
    (out / "cross-system-gameplay-audit.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Original King Tongue cross-system gameplay coverage", "",
        "- Status: diagnostic only; not a playable runtime",
        f"- Core gameplay methods indexed: **{report['method_count']}**", "",
        "| System | API methods | Clean C# | Native disassembly | Native verified | Restored |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in report["per_class"]:
        lines.append(
            f"| {row['class']} | {row['method_count']} | {row['source_clean_count']} | "
            f"{row['native_disassembly_count']} | {row['native_verified_count']} | {row['restored_count']} |"
        )
    lines += ["", "## Methods requiring recovery or review", "",
              "| System | Method | Parameters | RVA | C# audit | Ghidra | Restoration |",
              "|---|---|---|---|---|---|---|"]
    for row in report["methods"]:
        if row["restoration_status"] not in {
            "restored_from_verified_source", "restored_from_native_reviewed_source", "already_restored"
        }:
            lines.append(
                f"| {row['class']} | {row['method']} | {row['parameters']} | {row['rva']} | "
                f"{row['source_audit']} | {row['ghidra_status']} | {row['restoration_status']} |"
            )
    lines += ["", "## Interpretation", *[f"- {item}" for item in report["limitations"]], ""]
    (out / "cross-system-gameplay-audit.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
