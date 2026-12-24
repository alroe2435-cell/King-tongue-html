#!/usr/bin/env python3
"""Cross-check the two first WASM primitives against independent original-game evidence."""
from __future__ import annotations
import json
import re
from pathlib import Path

ROOT = Path("diagnostics")
SUMMARY = ROOT / "ghidra-gameplay/ghidra-gameplay-summary.json"
DUMP = ROOT / "il2cpp-dump/arm64-v8a/dump.cs"
SOURCE = ROOT / "decompiled-gameplay"
OUT = ROOT / "wasm-recovery"
OUT.mkdir(parents=True, exist_ok=True)

def class_body(text: str, name: str, field_name: str) -> str:
    matches = list(re.finditer(r"(?m)^public class " + re.escape(name) + r"\\b[^\\n]*", text))
    for match in matches:
        start = match.start()
        end = text.find("\\n// Namespace:", start + 1)
        body = text[start:end if end >= 0 else len(text)]
        if field_name in body:
            return body
    return ""

def method_body(text: str, name: str) -> str:
    match = re.search(r"(?m)^\s*public void " + re.escape(name) + r"\s*\([^\n]*\)\s*\{", text)
    if not match:
        return ""
    opening = text.find("{", match.start())
    depth = 0
    for index in range(opening, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[match.start():index + 1]
    return ""

def main() -> None:
    errors = []
    evidence = {}
    dump = DUMP.read_text(encoding="utf-8", errors="replace") if DUMP.is_file() else ""
    summary = json.loads(SUMMARY.read_text(encoding="utf-8")) if SUMMARY.is_file() else {}
    player_layout = class_body(dump, "Player", "allowLastPunch")
    camera_layout = class_body(dump, "Camera2D", "aspectRatio")
    player_source_path = SOURCE / "Player.cs"
    camera_source_path = SOURCE / "Camera2D.cs"
    player_source = player_source_path.read_text(encoding="utf-8", errors="replace") if player_source_path.is_file() else ""
    camera_source = camera_source_path.read_text(encoding="utf-8", errors="replace") if camera_source_path.is_file() else ""

    player_field = re.search(r"\ballowLastPunch\s*;\s*//\s*(0x[0-9A-Fa-f]+)", player_layout)
    camera_field = re.search(r"\baspectRatio\s*;\s*//\s*(0x[0-9A-Fa-f]+)", camera_layout)
    evidence["player_allowLastPunch_offset"] = player_field.group(1) if player_field else None
    evidence["camera_aspectRatio_offset"] = camera_field.group(1) if camera_field else None
    if not player_field or int(player_field.group(1), 16) != 0xB8:
        errors.append("Original IL2Cpp dump does not confirm Player.allowLastPunch at offset 0xB8.")
    if not camera_field or int(camera_field.group(1), 16) != 0x80:
        errors.append("Original IL2Cpp dump does not confirm Camera2D.aspectRatio at offset 0x80.")

    player_method = method_body(player_source, "AllowLastPunch")
    camera_method = method_body(camera_source, "SetOrthoSize")
    evidence["player_csharp_method"] = player_method
    evidence["camera_csharp_method"] = camera_method
    if "allowLastPunch = true;" not in player_method:
        errors.append("Recovered Player.AllowLastPunch C# body did not match the expected field assignment.")
    if "size / aspectRatio" not in camera_method or "orthographicSize" not in camera_method:
        errors.append("Recovered Camera2D.SetOrthoSize C# body did not match the expected aspect-ratio calculation.")

    methods = summary.get("methods", [])
    targets = {
        ("Player", "public void AllowLastPunch() { }"): ("param_1 + 0xb8",),
        ("Camera2D", "public void SetOrthoSize(float size) { }"): ("param_2 + 0x80",),
    }
    for key, required_fragments in targets.items():
        row = next((x for x in methods if (x.get("class"), x.get("signature")) == key), None)
        if not row:
            errors.append(f"Ghidra method evidence missing: {key[0]}.{key[1]}")
            continue
        c_path = SUMMARY.parent / str(row.get("output", ""))
        c_text = c_path.read_text(encoding="utf-8", errors="replace") if c_path.is_file() else ""
        evidence[f"{key[0]}_{key[1]}_ghidra_status"] = row.get("status")
        evidence[f"{key[0]}_{key[1]}_native_bytes_verified"] = bool(
            row.get("first_instruction_bytes_match") and row.get("instruction_count_matches")
        )
        if row.get("status") != "decompiled" or not evidence[f"{key[0]}_{key[1]}_native_bytes_verified"]:
            errors.append(f"Native Ghidra byte/instruction verification failed for {key[0]}.{key[1]}.")
        for fragment in required_fragments:
            if fragment not in c_text:
                errors.append(f"Ghidra output for {key[0]}.{key[1]} lacks expected field offset evidence: {fragment}.")

    report = {
        "format": "king-tongue-wasm-primitive-evidence-v1",
        "status": "verified" if not errors else "skipped_evidence_incomplete",
        "wasm_primitives": ["Player.AllowLastPunch", "Camera2D.SetOrthoSize"] if not errors else [],
        "evidence": evidence,
        "errors": errors,
        "note": "Verification covers method identity, recovered C# semantics, IL2CPP field offsets, and Ghidra native byte checks. It does not claim the complete Unity runtime has been ported.",
    }
    (OUT / "verified-wasm-primitives.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (OUT / "verified-wasm-primitives.md").write_text(
        "# Verified WASM primitive evidence\n\n"
        f"- Status: **{report['status']}**\n"
        "- Player.allowLastPunch field offset: **0xB8**\n"
        "- Camera2D.aspectRatio field offset: **0x80**\n"
        "- Primitive methods: **" + (", ".join(report["wasm_primitives"]) if report["wasm_primitives"] else "none") + "**\n\n"
        + ("\n".join(f"- {x}" for x in errors) if errors else "Both primitive implementations passed the independent evidence gate.") + "\n",
        encoding="utf-8",
    )
    print((OUT / "verified-wasm-primitives.md").read_text())
    if errors:
        print("WASM build will be skipped; evidence is incomplete.")

if __name__ == "__main__":
    main()
