#!/usr/bin/env python3
"""Verify portable WASM primitives against C#, IL2CPP field layouts, and Ghidra."""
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

PLAYER_METHODS = [
    {
        "name": "AllowLastPunch", "params": "", "signature": "public void AllowLastPunch() { }",
        "field": "allowLastPunch", "offset": 0xB8, "dump_pattern": r"\ballowLastPunch\s*;\s*//\s*(0x[0-9A-Fa-f]+)",
        "csharp": "allowLastPunch = true;", "native": "*(undefined1 *)(param_1 + 0xb8) = 1;",
        "primitive": "Player.AllowLastPunch",
    },
    {
        "name": "GetInteractivity", "params": "", "signature": "public bool GetInteractivity() { }",
        "field": "interactivity", "offset": 0x72, "dump_pattern": r"\binteractivity\s*;\s*//\s*(0x[0-9A-Fa-f]+)",
        "csharp": "return interactivity;", "native": "return *(undefined1 *)(param_1 + 0x72);",
        "primitive": "Player.GetInteractivity",
    },
    {
        "name": "IsDead", "params": "", "signature": "public bool IsDead() { }",
        "field": "dead", "offset": 0x88, "dump_pattern": r"\bdead\s*;\s*//\s*(0x[0-9A-Fa-f]+)",
        "csharp": "return dead;", "native": "return *(undefined1 *)(param_1 + 0x88);",
        "primitive": "Player.IsDead",
    },
    {
        "name": "StartMove", "params": "", "signature": "public void StartMove() { }",
        "field": "move", "offset": 0x70, "dump_pattern": r"\bmove\s*;\s*//\s*(0x[0-9A-Fa-f]+)",
        "csharp": "move = true;", "native": "*(undefined1 *)(param_1 + 0x70) = 1;",
        "primitive": "Player.StartMove",
    },
    {
        "name": "UpdateInteractivity", "params": "bool value", "signature": "public void UpdateInteractivity(bool value) { }",
        "field": "interactivity", "offset": 0x72, "dump_pattern": r"\binteractivity\s*;\s*//\s*(0x[0-9A-Fa-f]+)",
        "csharp": "interactivity = value;", "native": "*(byte *)(param_1 + 0x72) = param_2 & 1;",
        "primitive": "Player.UpdateInteractivity",
    },
    {
        "name": "EndPunch", "params": "", "signature": "public void EndPunch() { }",
        "field": "punching", "offset": 0x30, "dump_pattern": r"<punching>k__BackingField\s*;\s*//\s*(0x[0-9A-Fa-f]+)",
        "csharp": "punching__BackingField = false;", "native": "*(undefined1 *)(param_1 + 0x30) = 0;",
        "primitive": "Player.EndPunch",
    },
    {
        "name": "EndBall", "params": "", "signature": "public void EndBall() { }",
        "field": "ball", "offset": 0xB9, "dump_pattern": r"\bball\s*;\s*//\s*(0x[0-9A-Fa-f]+)",
        "csharp": "ball = false;", "native": "*(undefined1 *)(param_1 + 0xb9) = 0;",
        "primitive": "Player.EndBall",
    },
]

CAMERA_METHOD = {
    "name": "SetOrthoSize", "params": "float size", "signature": "public void SetOrthoSize(float size) { }",
    "field": "aspectRatio", "offset": 0x80,
    "dump_pattern": r"\baspectRatio\s*;\s*//\s*(0x[0-9A-Fa-f]+)",
    "csharp": "size / aspectRatio", "native": "param_2 + 0x80",
    "primitive": "Camera2D.SetOrthoSize",
}

METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:public|private|protected|internal)\s+"
    r"(?:(?:static|override|virtual|new|async|sealed|extern|unsafe)\s+)*"
    r"[\w.<>?\[\],]+\s+(?P<name>\w+)\s*\((?P<params>[^)\n]*)\)\s*\{"
)

def class_body(text: str, name: str) -> str:
    matches = list(re.finditer(r"(?m)^public class " + re.escape(name) + r"\b[^\n]*", text))
    for match in matches:
        start = match.start()
        end = text.find("\n// Namespace:", start + 1)
        return text[start:end if end >= 0 else len(text)]
    return ""

def method_body(text: str, name: str, params: str) -> str:
    for match in METHOD_RE.finditer(text):
        if match.group("name") != name or match.group("params").strip() != params.strip():
            continue
        opening = match.end() - 1
        depth = 0
        state = "code"
        index = opening
        while index < len(text):
            char = text[index]
            nxt = text[index + 1] if index + 1 < len(text) else ""
            if state == "line":
                if char == "\n": state = "code"
            elif state == "block":
                if char == "*" and nxt == "/": state = "code"; index += 1
            elif state == "string":
                if char == "\\": index += 1
                elif char == '"': state = "code"
            elif state == "verbatim":
                if char == '"' and nxt == '"': index += 1
                elif char == '"': state = "code"
            elif state == "char":
                if char == "\\": index += 1
                elif char == "'": state = "code"
            else:
                if char == "/" and nxt == "/": state = "line"; index += 1
                elif char == "/" and nxt == "*": state = "block"; index += 1
                elif char == "@" and nxt == '"': state = "verbatim"; index += 1
                elif char == '"': state = "string"
                elif char == "'": state = "char"
                elif char == "{": depth += 1
                elif char == "}":
                    depth -= 1
                    if depth == 0:
                        return text[match.start():index + 1]
            index += 1
    return ""

def main() -> None:
    errors = []
    evidence = {}
    dump = DUMP.read_text(encoding="utf-8", errors="replace") if DUMP.is_file() else ""
    summary = json.loads(SUMMARY.read_text(encoding="utf-8")) if SUMMARY.is_file() else {}
    player_layout = class_body(dump, "Player")
    camera_layout = class_body(dump, "Camera2D")
    player_source_path = SOURCE / "Player.cs"
    camera_source_path = SOURCE / "Camera2D.cs"
    player_source = player_source_path.read_text(encoding="utf-8", errors="replace") if player_source_path.is_file() else ""
    camera_source = camera_source_path.read_text(encoding="utf-8", errors="replace") if camera_source_path.is_file() else ""
    methods = summary.get("methods", [])

    verified = []
    for target in PLAYER_METHODS:
        field = re.search(target["dump_pattern"], player_layout)
        offset = int(field.group(1), 16) if field else None
        evidence[f"Player.{target['name']}_field_offset"] = hex(offset) if offset is not None else None
        if offset != target["offset"]:
            errors.append(f"IL2CPP dump does not confirm Player.{target['field']} at {hex(target['offset'])}.")
        body = method_body(player_source, target["name"], target["params"])
        evidence[f"Player.{target['name']}_csharp_method"] = body
        if target["csharp"] not in body:
            errors.append(f"Recovered C# body mismatch for Player.{target['name']}.")
        key = ("Player", target["signature"])
        row = next((item for item in methods if (item.get("class"), item.get("signature")) == key), None)
        if not row:
            errors.append(f"Ghidra method evidence missing: Player.{target['signature']}")
            continue
        c_path = SUMMARY.parent / str(row.get("output", ""))
        c_text = c_path.read_text(encoding="utf-8", errors="replace") if c_path.is_file() else ""
        native_ok = (
            row.get("status") == "decompiled"
            and bool(row.get("first_instruction_bytes_match"))
            and bool(row.get("instruction_count_matches"))
            and target["native"] in c_text
        )
        evidence[f"Player.{target['name']}_native_verified"] = native_ok
        evidence[f"Player.{target['name']}_native_rva"] = row.get("rva")
        if not native_ok:
            errors.append(f"Native Ghidra byte/instruction/field evidence failed for Player.{target['name']}.")
        if offset == target["offset"] and target["csharp"] in body and native_ok:
            verified.append(target["primitive"])

    field = re.search(CAMERA_METHOD["dump_pattern"], camera_layout)
    camera_offset = int(field.group(1), 16) if field else None
    evidence["Camera2D.aspectRatio_field_offset"] = hex(camera_offset) if camera_offset is not None else None
    if camera_offset != CAMERA_METHOD["offset"]:
        errors.append("IL2CPP dump does not confirm Camera2D.aspectRatio at offset 0x80.")
    camera_body = method_body(camera_source, CAMERA_METHOD["name"], CAMERA_METHOD["params"])
    evidence["Camera2D.SetOrthoSize_csharp_method"] = camera_body
    if CAMERA_METHOD["csharp"] not in camera_body or "orthographicSize" not in camera_body:
        errors.append("Recovered Camera2D.SetOrthoSize C# body did not match the expected aspect-ratio calculation.")
    camera_key = ("Camera2D", CAMERA_METHOD["signature"])
    camera_row = next((item for item in methods if (item.get("class"), item.get("signature")) == camera_key), None)
    if not camera_row:
        errors.append("Ghidra method evidence missing: Camera2D.SetOrthoSize.")
    else:
        c_path = SUMMARY.parent / str(camera_row.get("output", ""))
        c_text = c_path.read_text(encoding="utf-8", errors="replace") if c_path.is_file() else ""
        native_ok = (
            camera_row.get("status") == "decompiled"
            and bool(camera_row.get("first_instruction_bytes_match"))
            and bool(camera_row.get("instruction_count_matches"))
            and CAMERA_METHOD["native"] in c_text
        )
        evidence["Camera2D.SetOrthoSize_native_verified"] = native_ok
        evidence["Camera2D.SetOrthoSize_native_rva"] = camera_row.get("rva")
        if not native_ok:
            errors.append("Native Ghidra byte/instruction/field evidence failed for Camera2D.SetOrthoSize.")
        if camera_offset == CAMERA_METHOD["offset"] and CAMERA_METHOD["csharp"] in camera_body and "orthographicSize" in camera_body and native_ok:
            verified.append(CAMERA_METHOD["primitive"])

    report = {
        "format": "king-tongue-wasm-primitive-evidence-v2",
        "status": "verified" if len(verified) == len(PLAYER_METHODS) + 1 and not errors else "skipped_evidence_incomplete",
        "wasm_primitives": verified,
        "verified_primitive_count": len(verified),
        "evidence": evidence,
        "errors": errors,
        "note": "Each primitive is checked against the recovered C# body, original IL2CPP field offset, and exact Ghidra native method bytes/instruction count. Unity-dependent systems remain outside this portable core.",
    }
    (OUT / "verified-wasm-primitives.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    player_offsets = ", ".join(
        f"{item['field']}=0x{item['offset']:X}" for item in PLAYER_METHODS
    )
    lines = [
        "# Verified WASM primitive evidence", "",
        f"- Status: **{report['status']}**",
        f"- Verified primitives: **{len(verified)}/{len(PLAYER_METHODS) + 1}**",
        f"- Player field offsets: **{player_offsets}**",
        f"- Camera2D.aspectRatio field offset: **0x{CAMERA_METHOD['offset']:X}**",
        "- Primitive methods: **" + (", ".join(verified) if verified else "none") + "**", "",
    ]
    lines += [f"- {error}" for error in errors] if errors else ["All field-only Player and camera primitives passed independent evidence gates."]
    (OUT / "verified-wasm-primitives.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print((OUT / "verified-wasm-primitives.md").read_text())
    if errors:
        print("WASM build will be skipped; evidence is incomplete.")

if __name__ == "__main__":
    main()
