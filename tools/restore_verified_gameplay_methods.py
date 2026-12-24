#!/usr/bin/env python3
"""Restore only gameplay methods corroborated by clean C# and native Ghidra evidence."""
from __future__ import annotations
import json
import re
from pathlib import Path

ROOT = Path("diagnostics")
SOURCE_DIR = ROOT / "decompiled-gameplay"
TARGET_DIR = ROOT / "assetripper-export/ExportedProject/Assets/Scripts/Assembly-CSharp"
AUDIT_PATH = ROOT / "gameplay-source-audit/gameplay-source-audit.json"
NATIVE_PATH = ROOT / "ghidra-gameplay/ghidra-gameplay-summary.json"
OUT = ROOT / "verified-gameplay-restoration.json"

# Keep this whitelist intentionally narrow. Every entry must pass all evidence gates.
METHODS = [
    # Previously restored, evidence-verified methods.
    ("Player", "AllowLastPunch", ""),
    ("Shoot", "IsConnectedTo", "Transform t"),
    ("Shoot", "FixedUpdate", ""),
    # UnityEngine.Object overloaded null comparison is preserved in C#; do not replace with raw pointer equality.
    ("Shoot", "IsHooked", ""),
    ("Camera2D", "SetOrthoSize", "float size"),
    ("Banana", "Reset", ""),
    # Additional field-only Player methods. Each still passes the same
    # marker-free C#, native byte/instruction, exact-signature, and stub gates.
    ("Player", "GetInteractivity", ""),
    ("Player", "IsDead", ""),
    ("Player", "StartMove", ""),
    ("Player", "UpdateInteractivity", "bool value"),
    ("Player", "EndPunch", ""),
    ("Player", "EndBall", ""),
    ("Player", "ApparitionComplete", ""),
    # Small scene/game-state helpers with clean recovered C# and exact native checks.
    ("GameState", "GetCurrentLevelName", ""),
    ("Level", "OnDestroy", ""),
]
METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?P<signature>(?:(?:public|private|protected|internal)\s+)"
    r"(?:(?:static|override|virtual|new|async|sealed)\s+)*"
    r"[\w.<>?\[\],]+\s+(?P<name>\w+)\s*\((?P<params>[^)\n]*)\)\s*)\{"
)
UNSAFE_MARKERS = (
    "Cpp2ILHelpers.NoteDecompilerIssue",
    "Unmanaged memory load:",
    "Method not found @",
    "Indirect call:",
    "Not implemented instruction:",
    "Unknown result type",
)

def block_end(text: str, opening: int) -> int:
    depth = 0
    state = "code"
    i = opening
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if state == "line":
            if ch == "\n": state = "code"
        elif state == "block":
            if ch == "*" and nxt == "/": state = "code"; i += 1
        elif state == "string":
            if ch == "\\": i += 1
            elif ch == '"': state = "code"
        elif state == "verbatim":
            if ch == '"' and nxt == '"': i += 1
            elif ch == '"': state = "code"
        elif state == "char":
            if ch == "\\": i += 1
            elif ch == "'": state = "code"
        else:
            if ch == "/" and nxt == "/": state = "line"; i += 1
            elif ch == "/" and nxt == "*": state = "block"; i += 1
            elif ch == "@" and nxt == '"': state = "verbatim"; i += 1
            elif ch == '"': state = "string"
            elif ch == "'": state = "char"
            elif ch == "{": depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0: return i
        i += 1
    raise ValueError("Unclosed method body")

def find_method(text: str, name: str, params: str):
    for match in METHOD_RE.finditer(text):
        if match.group("name") != name:
            continue
        if match.group("params").strip() != params.strip():
            continue
        opening = match.end() - 1
        closing = block_end(text, opening)
        return match, opening, closing
    return None

def main() -> None:
    audit = json.loads(AUDIT_PATH.read_text(encoding="utf-8")) if AUDIT_PATH.is_file() else {}
    native = json.loads(NATIVE_PATH.read_text(encoding="utf-8")) if NATIVE_PATH.is_file() else {}
    audit_rows = {(x.get("class"), x.get("name")): x for x in audit.get("methods", [])}
    native_rows = native.get("methods", [])
    results = []
    errors = []

    for class_name, method_name, params in METHODS:
        key = (class_name, method_name)
        audit_row = audit_rows.get(key)
        if not audit_row or audit_row.get("triage") != "no_decompiler_markers":
            errors.append(f"{class_name}.{method_name}: source audit did not certify a marker-free candidate.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_source_audit"})
            continue

        native_row = next((
            x for x in native_rows
            if x.get("class") == class_name
            and method_name in str(x.get("signature", ""))
            and x.get("status") == "decompiled"
        ), None)
        if not native_row or not native_row.get("first_instruction_bytes_match") or not native_row.get("instruction_count_matches"):
            errors.append(f"{class_name}.{method_name}: original native byte/instruction verification is missing.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_native_verification"})
            continue

        ghidra_file = ROOT / "ghidra-gameplay" / str(native_row.get("output", ""))
        if not ghidra_file.is_file() or not ghidra_file.stat().st_size:
            errors.append(f"{class_name}.{method_name}: Ghidra pseudocode file is missing.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_ghidra_output"})
            continue

        source_path = SOURCE_DIR / f"{class_name}.cs"
        target_path = TARGET_DIR / f"{class_name}.cs"
        if not source_path.is_file() or not target_path.is_file():
            errors.append(f"{class_name}.{method_name}: source or AssetRipper target file is missing.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_file_missing"})
            continue

        source_text = source_path.read_text(encoding="utf-8", errors="replace")
        target_text = target_path.read_text(encoding="utf-8", errors="replace")
        source_method = find_method(source_text, method_name, params)
        target_method = find_method(target_text, method_name, params)
        if not source_method or not target_method:
            errors.append(f"{class_name}.{method_name}: exact source/target method signature was not found.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_signature_mismatch"})
            continue

        sm, so, sc = source_method
        tm, to, tc = target_method
        source_body = source_text[so + 1:sc]
        target_body = target_text[to + 1:tc]
        if any(marker in source_body for marker in UNSAFE_MARKERS):
            errors.append(f"{class_name}.{method_name}: decompiled body contains unresolved markers.")
            results.append({"class": class_name, "method": method_name, "status": "blocked_body_markers"})
            continue

        source_compact = re.sub(r"\s+", " ", source_body).strip()
        target_compact = re.sub(r"\s+", " ", target_body).strip()
        if source_compact == target_compact:
            status = "already_restored"
        elif target_compact in {"", "return false;", "return true;", "return 0;", "return null;", "return default;"}:
            target_text = target_text[:to + 1] + source_body + target_text[tc:]
            target_path.write_text(target_text, encoding="utf-8")
            status = "restored_from_verified_source"
        else:
            errors.append(f"{class_name}.{method_name}: target body is non-stub and was preserved.")
            status = "preserved_existing_body"

        results.append({
            "class": class_name, "method": method_name, "parameters": params,
            "status": status, "native_rva": native_row.get("rva"),
            "native_instruction_count": native_row.get("expected_instruction_count"),
            "first_instruction_bytes_match": native_row.get("first_instruction_bytes_match"),
            "instruction_count_matches": native_row.get("instruction_count_matches"),
            "source_file": str(source_path), "target_file": str(target_path),
            "ghidra_evidence": str(ghidra_file),
        })

    restored = sum(x.get("status") in {"restored_from_verified_source", "already_restored"} for x in results)
    report = {
        "format": "king-tongue-verified-gameplay-method-restoration-v1",
        "status": "success" if restored == len(METHODS) and not errors else "partial",
        "candidate_count": len(METHODS),
        "restored_or_already_present_count": restored,
        "errors": errors,
        "methods": results,
        "boundary": "Only methods with marker-free recovered C#, exact native method evidence, matching instruction checks, and a Ghidra pseudocode file are transplanted. This is not a complete gameplay runtime restoration.",
    }
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Verified gameplay method restoration", "",
        f"- Status: **{report['status']}**",
        f"- Methods restored or already present: **{restored}/{len(METHODS)}**", "",
        "| Method | Status | Native RVA | Instructions |",
        "|---|---|---|---:|",
    ]
    for row in results:
        lines.append(f"| {row['class']}.{row['method']} | {row['status']} | {row.get('native_rva', '')} | {row.get('native_instruction_count', '')} |")
    lines += ["", "Only evidence-gated method bodies are copied. All other stubs remain untouched.", ""]
    (ROOT / "verified-gameplay-restoration.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    if errors:
        print("Some methods were preserved or skipped; see the JSON report.")

if __name__ == "__main__":
    main()
