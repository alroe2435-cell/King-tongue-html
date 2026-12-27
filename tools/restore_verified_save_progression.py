#!/usr/bin/env python3
"""Restore Save progression logic only when original IL2CPP/Ghidra evidence matches."""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path

SAVE_METHODS = {
    "GetWorldFor": "0x8fb474",
    "GetAvailableWorldCount": "0x8fb7ec",
    "GetNextRewardMedalCount": "0x8fbbcc",
    "ResetData": "0x8f8b5c",
    ".ctor": "0x8f823c",
}
DATA_METHODS = {
    "get_levelCompletedCount": "0x8fc3a8",
    "get_medalCount": "0x8fbac8",
    "GetLevel": "0x8fb39c",
    ".ctor": "0x8f99e8",
}
LAMBDA_RVA = "0x8fd688"


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def block_end(text: str, opening: int) -> int:
    depth = 0
    state = "code"
    i = opening
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if state == "line_comment":
            if ch == "\n": state = "code"
        elif state == "block_comment":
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
            if ch == "/" and nxt == "/": state = "line_comment"; i += 1
            elif ch == "/" and nxt == "*": state = "block_comment"; i += 1
            elif ch == "@" and nxt == '"': state = "verbatim"; i += 1
            elif ch == '"': state = "string"
            elif ch == "'": state = "char"
            elif ch == "{": depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0: return i + 1
        i += 1
    return len(text)


def find_class_body(text: str, class_name: str, parent: str | None = None):
    if parent:
        parent_match = re.search(rf"(?m)^\s*(?:public|private|protected|internal)\s+(?:sealed\s+)?class\s+{re.escape(parent)}\b", text)
        if not parent_match: return None
        parent_open = text.find("{", parent_match.end())
        if parent_open < 0: return None
        parent_end = block_end(text, parent_open)
        parent_text = text[parent_open + 1:parent_end - 1]
        child_match = re.search(rf"(?m)^\s*(?:public|private|protected|internal)\s+(?:sealed\s+)?class\s+{re.escape(class_name)}\b", parent_text)
        if not child_match: return None
        child_open_rel = parent_text.find("{", child_match.end())
        if child_open_rel < 0: return None
        child_open = parent_open + 1 + child_open_rel
        child_end = block_end(text, child_open)
        return child_open + 1, child_end - 1
    match = re.search(rf"(?m)^\s*(?:public|private|protected|internal)\s+(?:sealed\s+)?class\s+{re.escape(class_name)}\b", text)
    if not match: return None
    opening = text.find("{", match.end())
    if opening < 0: return None
    end = block_end(text, opening)
    return opening + 1, end - 1


def method_body(text: str, class_span: tuple[int, int], name: str):
    start, end = class_span
    block = text[start:end]
    pattern = re.compile(
        rf"(?m)^[ \t]*(?P<signature>(?:(?:public|private|protected|internal)\s+)"
        rf"(?:(?:static|override|virtual|new|async|sealed)\s+)*"
        rf"[\w.<>?\[\],]+\s+{re.escape(name)}\s*\([^)\n]*\)\s*)\{{"
    )
    match = pattern.search(block)
    if not match: return None
    opening = start + match.end() - 1
    closing = block_end(text, opening)
    return opening, closing - 1


def evidence_row(root: Path, summary: dict, native: dict, class_name: str, rva: str):
    native_rows = [row for row in native.get("methods", [])
                   if row.get("class") == class_name and str(row.get("rva", "")).lower() == rva]
    ghidra_rows = [row for row in summary.get("methods", [])
                   if row.get("class") == class_name and str(row.get("rva", "")).lower() == rva]
    if len(native_rows) != 1 or len(ghidra_rows) != 1: return None
    n, g = native_rows[0], ghidra_rows[0]
    if not n.get("instruction_count") or g.get("status") != "decompiled": return None
    if g.get("first_instruction_bytes_match") is not True or g.get("instruction_count_matches") is not True:
        return None
    output = str(g.get("output", ""))
    path = root / "ghidra-gameplay" / output
    if not output or not path.is_file(): return None
    return {"native": n, "ghidra": g, "text": path.read_text(encoding="utf-8", errors="replace")}


def replace_method(text: str, span: tuple[int, int], name: str, body: str):
    found = method_body(text, span, name)
    if not found: return text, False
    opening, closing = found
    replacement = "{\n" + body.strip("\n") + "\n\t}"
    return text[:opening] + replacement + text[closing + 1:], True

def replace_save_method(text: str, name: str, body: str):
    span = find_class_body(text, "Save")
    return replace_method(text, span, name, body) if span else (text, False)


def restore_save_progression(root: Path):
    native = read_json(root / "native-gameplay-disassembly/native-gameplay-disassembly.json")
    summary = read_json(root / "ghidra-gameplay/ghidra-gameplay-summary.json")
    api = read_json(root / "il2cpp-game-api.json")
    project = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
    path = project / "Save.cs"
    if not path.is_file() or native.get("status") != "success" or not summary:
        print("Save progression recovery skipped: project or native evidence unavailable.")
        return []
    text = path.read_text(encoding="utf-8")
    save_span = find_class_body(text, "Save")
    data_span = find_class_body(text, "Data", "Save")
    if not save_span or not data_span:
        print("Save progression recovery skipped: original Save/Data class structure unavailable.")
        return []

    report = []
    def has(class_name, rva, fragments=()):
        row = evidence_row(root, summary, native, class_name, rva)
        return bool(row and all(fragment in row["text"] for fragment in fragments))

    # Exact formulas recovered from native Ghidra pseudocode.
    if has("Save", SAVE_METHODS["GetWorldFor"], ["(param_1 + -1) / 10 + 1"]):
        text, ok = replace_save_method(text, "GetWorldFor",
                                  "return (level - 1) / LEVEL_COUNT_PER_WORLD + 1;")
        if ok: report.append({"class":"Save","method":"GetWorldFor","rva":SAVE_METHODS["GetWorldFor"],"status":"restored_from_verified_native","logic":"(level - 1) / LEVEL_COUNT_PER_WORLD + 1"})

    if has("Save", SAVE_METHODS["GetAvailableWorldCount"], ["iVar1 = iVar1 / 10", "iVar1 = 3", "return iVar1 + 1"]):
        text, ok = replace_save_method(text, "GetAvailableWorldCount",
                                  "return Math.Min(data.levelCompletedCount / LEVEL_COUNT_PER_WORLD, TOTAL_WORLD - 1) + 1;")
        if ok: report.append({"class":"Save","method":"GetAvailableWorldCount","rva":SAVE_METHODS["GetAvailableWorldCount"],"status":"restored_from_verified_native","logic":"min(levelCompletedCount / 10, 3) + 1"})

    if has("Save", SAVE_METHODS["GetNextRewardMedalCount"], ["iVar1 / 10", "iVar1 = 0x78", "return iVar1"]):
        text, ok = replace_save_method(text, "GetNextRewardMedalCount",
                                  "return Math.Min((data.medalCount / MEDAL_COUNT_FOR_REWARD) * MEDAL_COUNT_FOR_REWARD + MEDAL_COUNT_FOR_REWARD, TOTAL_MEDAL);")
        if ok: report.append({"class":"Save","method":"GetNextRewardMedalCount","rva":SAVE_METHODS["GetNextRewardMedalCount"],"status":"restored_from_verified_native","logic":"next multiple of 10, capped at 120"})

    # The nested Data getter reads List<T>.Count at the original +0x18 field.
    if has("Save.Data", DATA_METHODS["get_levelCompletedCount"], ["param_1 + 0x18", "return"]):
        data_span = find_class_body(text, "Data", "Save")
        prop = re.search(r"(?m)^\s*public int levelCompletedCount\s*=>\s*[^;]+;", text[data_span[0]:data_span[1]]) if data_span else None
        if prop:
            s, e = data_span[0] + prop.start(), data_span[0] + prop.end()
            text = text[:s] + "public int levelCompletedCount => levels.Count;" + text[e:]
            report.append({"class":"Save.Data","method":"get_levelCompletedCount","rva":DATA_METHODS["get_levelCompletedCount"],"status":"restored_from_verified_native","logic":"levels.Count at original field offset 0x18"})

    # The original medal aggregate is LINQ Sum over LevelData.medalCount; its
    # compiler-generated selector returns scoreMedal + timeMedal + 1.
    lambda_evidence = evidence_row(root, summary, native, "Save.Data.<>c", LAMBDA_RVA)
    if (has("Save.Data", DATA_METHODS["get_medalCount"], ["return"]) and lambda_evidence
            and "param_1 + 0x14" in lambda_evidence["text"]
            and "param_1 + 0x15" in lambda_evidence["text"]):
        data_span = find_class_body(text, "Data", "Save")
        prop = re.search(r"(?m)^\s*public int medalCount\s*=>\s*[^;]+;", text[data_span[0]:data_span[1]]) if data_span else None
        if prop:
            s, e = data_span[0] + prop.start(), data_span[0] + prop.end()
            text = text[:s] + "public int medalCount => levels.Sum(level => level.medalCount);" + text[e:]
            report.append({"class":"Save.Data","method":"get_medalCount","rva":DATA_METHODS["get_medalCount"],"status":"restored_from_verified_native","logic":"levels.Sum(level => level.medalCount)"})

    # The original nested Data constructor allocates only empty player/level lists.
    ctor = evidence_row(root, summary, native, "Save.Data", DATA_METHODS[".ctor"])
    if ctor and "0x10" in ctor["text"] and "0x18" in ctor["text"]:
        data_span = find_class_body(text, "Data", "Save")
        if data_span and not re.search(r"(?m)^\s*public Data\s*\(", text[data_span[0]:data_span[1]]):
            insert_at = data_span[0]
            text = text[:insert_at] + "\n\t\tpublic Data()\n\t\t{\n\t\t\tavailablePlayers = new List<int>();\n\t\t\tlevels = new List<LevelData>();\n\t\t}\n\n" + text[insert_at:]
            report.append({"class":"Save.Data","method":".ctor","rva":DATA_METHODS[".ctor"],"status":"restored_from_verified_native","logic":"initialize empty availablePlayers and levels lists"})

    # The original Save constructor falls back to ResetData(0); it does not
    # pre-populate all 40 levels. Remove only the known non-original loop.
    save_ctor = evidence_row(root, summary, native, "Save", SAVE_METHODS[".ctor"])
    reset = evidence_row(root, summary, native, "Save", SAVE_METHODS["ResetData"])
    if (save_ctor and "Save_public_void_ResetData_int_levelCompletedCount_8F8B5C(param_1,0)" in save_ctor["text"]
            and reset and "Save_private_void_CheckIntegrity_8F8FFC" in reset["text"]
            and "Save_private_void_LocalSave_8F9AE8" in reset["text"]):
        loop = re.compile(
            r"(?s)\n\s*for \(int index = 1; index <= TOTAL_LEVEL; index\+\+\)\s*"
            r"\{\s*LevelData level = new LevelData\(index\);\s*"
            r"level\.id = index;\s*data\.levels\.Add\(level\);\s*\}"
        )
        text, count = loop.subn("", text, count=1)
        if count:
            report.append({"class":"Save","method":".ctor","rva":SAVE_METHODS[".ctor"],"status":"corrected_from_verified_native","logic":"remove non-original 40-level prepopulation; original empty save starts with no completed levels"})

    if "using System.Linq;" not in text:
        text = text.replace("using System.Collections.Generic;", "using System.Collections.Generic;\nusing System.Linq;", 1)

    if report:
        path.write_text(text, encoding="utf-8")
    output = root / "verified-save-progression-restoration.json"
    output.write_text(json.dumps({"format":"king-tongue-verified-save-progression-v1","status":"evidence_gated","restored_count":len(report),"methods":report}, indent=2)+"\n", encoding="utf-8")
    print(f"Verified Save progression corrections: {len(report)}")
    for row in report: print(f"{row['class']}.{row['method']} {row['status']} @ {row['rva']}")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="diagnostics")
    args = parser.parse_args()
    restore_save_progression(Path(args.root))


if __name__ == "__main__":
    main()
