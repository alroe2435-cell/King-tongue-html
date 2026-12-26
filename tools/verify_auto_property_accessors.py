#!/usr/bin/env python3
"""Verify auto-property accessors against IL2CPP fields, native code and target C# declarations."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

CLASSES = ("Player", "GameState")


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def class_block(text: str, class_name: str) -> str:
    match = re.search(
        rf"(?m)^\s*(?:public|internal|private)\s+(?:(?:sealed|abstract|static|partial)\s+)*class\s+{re.escape(class_name)}(?=\s*(?::|//|\{{))",
        text,
    )
    if not match:
        return ""
    start = text.find("{", match.end())
    if start < 0:
        return ""
    depth = 0
    for index in range(start, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:index]
    return ""


def parse_dump_class(text: str, class_name: str) -> tuple[dict, dict]:
    block = class_block(text, class_name)
    fields = {}
    field_pattern = re.compile(
        r"(?m)^\s*(?P<access>public|private|protected|internal)\s+"
        r"(?P<static>static\s+)?(?P<type>[\w.<>,?]+)\s+"
        r"<(?P<name>\w+)>k__BackingField;\s*//\s*(?P<offset>0x[0-9A-Fa-f]+)"
    )
    for match in field_pattern.finditer(block):
        fields[match.group("name")] = {
            "type": match.group("type"),
            "offset": match.group("offset"),
            "static": bool(match.group("static")),
            "access": match.group("access"),
        }

    methods = {}
    method_pattern = re.compile(
        r"(?m)^\s*// RVA:\s*(?P<rva>0x[0-9A-Fa-f]+)[^\n]*\n"
        r"\s*(?P<access>public|private|protected|internal)\s+"
        r"(?P<static>static\s+)?(?P<return>[\w.<>,?]+)\s+"
        r"(?P<method>(?:get|set)_\w+)\((?P<params>[^)]*)\)\s*\{\s*\}"
    )
    for match in method_pattern.finditer(block):
        methods[match.group("method")] = {
            "rva": match.group("rva").lower(),
            "access": match.group("access"),
            "static": bool(match.group("static")),
            "return": match.group("return"),
            "params": match.group("params").strip(),
        }
    return fields, methods


def parse_target_properties(text: str) -> dict:
    properties = {}
    pattern = re.compile(
        r"(?m)^\s*(?P<access>public|private|protected|internal)\s+"
        r"(?P<static>static\s+)?(?P<type>[\w.<>,?]+)\s+"
        r"(?P<name>\w+)\s*\{\s*get;\s*"
        r"(?:(?P<set_access>public|private|protected|internal)\s+)?set;\s*\}"
    )
    for match in pattern.finditer(text):
        properties[match.group("name")] = {
            "type": match.group("type"),
            "access": match.group("access"),
            "set_access": match.group("set_access") or match.group("access"),
            "static": bool(match.group("static")),
        }
    return properties


def _offset_number(value: str) -> int:
    return int(value, 16)


def has_direct_accessor_instruction(disassembly: str, kind: str, offset: str) -> bool:
    number = _offset_number(offset)
    offset_text = rf"(?:{number}|0x{number:x})"
    if kind == "get":
        pattern = rf"\b(?:ldr|ldrb|ldrh|ldrsw|ldur|ldurh)\s+\w+,\s*\[x0,\s*#{offset_text}\]"
    else:
        pattern = rf"\b(?:str|strb|strh|stur|sturh)\s+\w+,\s*\[x0,\s*#{offset_text}\]!? "
        pattern = pattern.rstrip()
    return re.search(pattern, disassembly) is not None


def _instruction_count(disassembly: str) -> int:
    return len(re.findall(r"(?m)^\s*[0-9a-fA-F]+:\s+[0-9a-fA-F]{8}\s+", disassembly))


def has_static_accessor_instruction(disassembly: str, kind: str, offset: str) -> bool:
    number = _offset_number(offset)
    offset_text = rf"(?:{number}|0x{number:x})"
    static_pointer = re.search(r"\\bldr\\s+x8,\\s*\\[x(?:0|8),\\s*#184\\]", disassembly)
    if not static_pointer:
        return False
    if kind == "get":
        if number == 0:
            pattern = r"\\b(?:ldr|ldrb|ldrh|ldrsw|ldur|ldurh)\\s+\\w+,\\s*\\[x8\\]"
        else:
            pattern = rf"\\b(?:ldr|ldrb|ldrh|ldrsw|ldur|ldurh)\\s+\\w+,\\s*\\[x8,\\s*#{offset_text}\\]"
    else:
        if number == 0:
            pattern = r"\\b(?:str|strb|strh|stur|sturh)\\s+\\w+,\\s*\\[x8\\]"
        else:
            pattern = rf"\\b(?:str|strb|strh|stur|sturh)\\s+\\w+,\\s*\\[x8,\\s*#{offset_text}\\]"
    return re.search(pattern, disassembly) is not None


def verify_auto_properties(
    dump_text: str,
    target_sources: dict[str, str],
    native_rows: list[dict],
    cross_rows: list[dict],
    class_names: tuple[str, ...] = CLASSES,
) -> list[dict]:
    native_by_key = {
        (str(row.get("class")), str(row.get("rva", "")).lower()): row
        for row in native_rows
    }
    cross_by_key = {
        (str(row.get("class")), str(row.get("method")), str(row.get("rva", "")).lower()): row
        for row in cross_rows
    }
    verified = []

    for class_name in class_names:
        fields, dump_methods = parse_dump_class(dump_text, class_name)
        target_text = target_sources.get(class_name, "")
        target_block = class_block(target_text, class_name)
        properties = parse_target_properties(target_block)

        for property_name, field in fields.items():
            target_property = properties.get(property_name)
            if not target_property or field["static"] != target_property["static"]:
                continue
            if re.sub(r"\s+", "", target_property["type"]) != re.sub(r"\s+", "", field["type"]):
                continue

            for accessor in ("get", "set"):
                method_name = f"{accessor}_{property_name}"
                method = dump_methods.get(method_name)
                if not method or method["static"] != field["static"]:
                    continue
                if method["access"] != (target_property["access"] if accessor == "get" else target_property["set_access"]):
                    continue
                if accessor == "get":
                    if re.sub(r"\s+", "", method["return"]) != re.sub(r"\s+", "", field["type"]):
                        continue
                else:
                    parameter_type = method["params"].rsplit(" ", 1)[0] if " " in method["params"] else method["params"]
                    if re.sub(r"\s+", "", parameter_type) != re.sub(r"\s+", "", field["type"]):
                        continue

                rva = method["rva"]
                native = native_by_key.get((class_name, rva))
                cross = cross_by_key.get((class_name, method_name, rva))
                if not native or not cross or cross.get("native_verified") is not True:
                    continue
                disassembly = str(native.get("disassembly", ""))
                if field["static"]:
                    if not has_static_accessor_instruction(disassembly, accessor, field["offset"]):
                        continue
                    instruction_count = _instruction_count(disassembly)
                    if instruction_count < 4 or instruction_count > 30:
                        continue
                else:
                    if not has_direct_accessor_instruction(disassembly, accessor, field["offset"]):
                        continue
                    instruction_count = _instruction_count(disassembly)
                    if instruction_count < 2 or instruction_count > 4:
                        continue
                if accessor == "get" and "ret" not in disassembly:
                    continue
                if accessor == "set" and not re.search(r"\b(?:ret|b)\s", disassembly):
                    continue

                verified.append({
                    "class": class_name,
                    "method": method_name,
                    "parameters": cross.get("parameters", ""),
                    "rva": rva,
                    "property": property_name,
                    "backing_field": f"<{property_name}>k__BackingField",
                    "field_type": field["type"],
                    "field_offset": field["offset"],
                    "accessor": accessor,
                    "status": "already_restored_auto_property",
                    "evidence": {
                        "target_property_is_auto": True,
                        "native_direct_field_access": True,
                        "original_field_layout_verified": True,
                        "static_property": field["static"],
                        "native_instruction_count": instruction_count,
                    },
                })
    return verified


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="diagnostics")
    args = parser.parse_args()
    root = Path(args.root)
    dump_path = root / "il2cpp-dump/arm64-v8a/dump.cs"
    native_path = root / "native-gameplay-disassembly/native-gameplay-disassembly.json"
    cross_path = root / "cross-system-gameplay-audit/cross-system-gameplay-audit.json"
    project_scripts = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"

    dump_text = dump_path.read_text(encoding="utf-8") if dump_path.is_file() else ""
    native = read_json(native_path)
    cross = read_json(cross_path)
    cross_methods = cross.get("methods", [])
    class_names = tuple(sorted({
        str(row.get("class"))
        for row in cross_methods
        if row.get("class") and (project_scripts / f"{row.get('class')}.cs").is_file()
    }))
    target_sources = {}
    for class_name in class_names:
        path = project_scripts / f"{class_name}.cs"
        if path.is_file():
            target_sources[class_name] = path.read_text(encoding="utf-8")
    methods = verify_auto_properties(
        dump_text,
        target_sources,
        native.get("methods", []),
        cross_methods,
        class_names,
    )
    report = {
        "format": "king-tongue-verified-auto-property-accessors-v1",
        "status": "evidence_verified",
        "classes_scanned": list(class_names),
        "verified_accessor_count": len(methods),
        "methods": methods,
    }
    output = root / "verified-auto-property-accessors.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Verified auto-property accessors: {len(methods)}")
    for row in methods:
        print(f"{row['class']}.{row['method']} @ {row['rva']} -> {row['backing_field']} {row['field_offset']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
