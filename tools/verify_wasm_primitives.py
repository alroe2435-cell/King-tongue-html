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
    # Match the exact class declaration, not a nested type such as
    # "Camera2D.ShakeData" that shares the same name prefix.
    pattern = r"(?m)^public class " + re.escape(name) + r"(?=\s*(?::|\{))[^\n]*"
    matches = list(re.finditer(pattern, text))
    for match in matches:
        start = match.start()
        end = text.find("\n// Namespace:", start + 1)
        return text[start:end if end >= 0 else len(text)]
    return ""


def validate_class_body_parser() -> None:
    # Regression guard: a nested class must not shadow the exact class.
    sample = (
        "// Namespace:\n"
        "public class Camera2D.ShakeData // TypeDefIndex: 1\n"
        "{\n public float timer; // 0x2C\n}\n"
        "// Namespace:\n"
        "public class Camera2D : MonoBehaviour // TypeDefIndex: 2\n"
        "{\n private float aspectRatio; // 0x80\n}\n"
    )
    layout = class_body(sample, "Camera2D")
    if "private float aspectRatio; // 0x80" not in layout or "public float timer" in layout:
        raise AssertionError("Exact class matching failed for a class with a nested type prefix.")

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
    validate_class_body_parser()
    errors = []
    warnings = []
    camera_errors = []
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
        warnings.append("Camera2D.aspectRatio offset is not confirmed; the standalone arithmetic helper is not an integrated Camera2D restoration.")
    camera_body = method_body(camera_source, CAMERA_METHOD["name"], CAMERA_METHOD["params"])
    evidence["Camera2D.SetOrthoSize_csharp_method"] = camera_body
    if CAMERA_METHOD["csharp"] not in camera_body or "orthographicSize" not in camera_body:
        camera_errors.append("Recovered Camera2D.SetOrthoSize C# body did not match the expected aspect-ratio calculation.")
    camera_key = ("Camera2D", CAMERA_METHOD["signature"])
    camera_row = next((item for item in methods if (item.get("class"), item.get("signature")) == camera_key), None)
    if not camera_row:
        camera_errors.append("Ghidra method evidence missing: Camera2D.SetOrthoSize.")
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
            camera_errors.append("Native Ghidra byte/instruction evidence failed for Camera2D.SetOrthoSize.")
 
    report = {
        "format": "king-tongue-wasm-primitive-evidence-v2",
        "status": "verified" if len(verified) == len(PLAYER_METHODS) and not errors else "skipped_evidence_incomplete",
        "wasm_primitives": verified,
        "verified_primitive_count": len(verified),
        "camera_math_helper": {
            "status": ("not_verified" if camera_errors else ("verified_formula_and_field_offset" if camera_offset == CAMERA_METHOD["offset"] else "verified_formula_field_offset_unverified")),
            "formula": "orthographicSize = logicalSize / aspectRatio",
            "native_rva": evidence.get("Camera2D.SetOrthoSize_native_rva"),
            "native_method_verified": evidence.get("Camera2D.SetOrthoSize_native_verified", False),
            "field_offset": evidence.get("Camera2D.aspectRatio_field_offset"),
            "required_field_offset": hex(CAMERA_METHOD["offset"]),
            "integration_ready": camera_offset == CAMERA_METHOD["offset"] and not camera_errors,
            "errors": camera_errors,
        },
        "evidence": evidence,
        "errors": errors,
        "warnings": warnings,
        "note": "The seven Player primitives are independently gated by recovered C#, IL2CPP field offsets, and exact Ghidra native method checks. The Camera2D C# formula, native method, and aspectRatio field offset are checked separately. The WASM camera arithmetic test does not instantiate Unity or prove full runtime integration; Unity-dependent gameplay systems remain outside this portable core.",
    }
    (OUT / "verified-wasm-primitives.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    player_offsets = ", ".join(
        f"{item['field']}=0x{item['offset']:X}" for item in PLAYER_METHODS
    )
    lines = [
        "# Verified WASM primitive evidence", "",
        f"- Status: **{report['status']}**",
        f"- Verified Player primitives: **{len(verified)}/{len(PLAYER_METHODS)}**",
        f"- Player field offsets: **{player_offsets}**",
        f"- Camera math helper: **{report['camera_math_helper']['status']}**",
        f"- Camera2D.aspectRatio field offset: **{evidence['Camera2D.aspectRatio_field_offset'] or 'unconfirmed'}** (required {hex(CAMERA_METHOD['offset'])})",
        "- Verified Player methods: **" + (", ".join(verified) if verified else "none") + "**", "",
    ]
    lines += [f"- Error: {error}" for error in errors]
    lines += [f"- Warning: {warning}" for warning in warnings]
    lines += [f"- Camera helper: {error}" for error in camera_errors]
    if not errors:
        lines.append("All seven Player field-only primitives passed their independent evidence gates.")
    lines.append("The camera formula is tested as a standalone arithmetic helper; the test does not instantiate Unity or validate the complete Camera2D runtime.")
    (OUT / "verified-wasm-primitives.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print((OUT / "verified-wasm-primitives.md").read_text())
    if errors:
        print("WASM build will be skipped; evidence is incomplete.")

if __name__ == "__main__":
    main()
