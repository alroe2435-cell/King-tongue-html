#!/usr/bin/env python3
"""Extract IL2CPP class field layouts from AssetRipper's recovered C# declarations.

This is metadata only: it does not claim that serialized MonoBehaviour values
have already been decoded. The layouts are inputs for the raw-data recovery pass.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

SOURCE = Path("diagnostics/assetripper-export/ExportedProject/Assets/Scripts/Assembly-CSharp")
OUT = Path("diagnostics")
OUT.mkdir(parents=True, exist_ok=True)

CLASS_RE = re.compile(r"\b(class|struct)\s+(@?[A-Za-z_][A-Za-z0-9_]*)\b[^;{]*\{")
NAMESPACE_RE = re.compile(r"\bnamespace\s+([A-Za-z_][A-Za-z0-9_.]*)")
ATTRIBUTE_RE = re.compile(r"\[[^\]]+\]")
MODIFIERS = {"public", "private", "protected", "internal", "static", "readonly",
             "const", "volatile", "new", "unsafe", "fixed", "event"}


def strip_line_comment(line: str) -> str:
    # AssetRipper-generated declarations are single-line; preserve quoted URLs
    # and string constants by only stripping a trailing // comment.
    quote = None
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote:
            escaped = True
            continue
        if char in ("'", '"'):
            if quote == char:
                quote = None
            elif quote is None:
                quote = char
            continue
        if char == "/" and index + 1 < len(line) and line[index + 1] == "/" and quote is None:
            return line[:index]
    return line


def brace_delta(line: str) -> int:
    line = strip_line_comment(line)
    line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
    line = re.sub(r"'(?:\\.|[^'\\])*'", "''", line)
    return line.count("{") - line.count("}")


def class_body(source: str, open_brace: int) -> str:
    depth = 1
    quote = None
    escaped = False
    line_comment = False
    block_comment = False
    for index in range(open_brace + 1, len(source)):
        char = source[index]
        nxt = source[index + 1] if index + 1 < len(source) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
            continue
        if block_comment:
            if char == "*" and nxt == "/":
                block_comment = False
            continue
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char == "/" and nxt == "/":
            line_comment = True
            continue
        if char == "/" and nxt == "*":
            block_comment = True
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[open_brace + 1:index]
    return ""


def parse_field(line: str, pending_attributes: list[str]):
    line = strip_line_comment(line).strip()
    if not line:
        return None
    inline_attributes = ATTRIBUTE_RE.findall(line)
    attributes = pending_attributes + inline_attributes
    line = ATTRIBUTE_RE.sub(" ", line).strip()
    if not line.endswith(";") or "(" in line or "=>" in line or "{" in line:
        return None
    if line.startswith(("return ", "throw ", "using ", "namespace ", "class ", "struct ", "enum ")):
        return None
    declaration = line[:-1].strip()
    if "=" in declaration:
        declaration = declaration.split("=", 1)[0].rstrip()
    parts = declaration.rsplit(None, 1)
    if len(parts) != 2:
        return None
    left, name = parts
    tokens = left.split()
    if not tokens or tokens[0] not in {"public", "private", "protected", "internal"}:
        return None
    modifiers = [token for token in tokens if token in MODIFIERS]
    if "static" in modifiers or "const" in modifiers or "readonly" in modifiers or "event" in modifiers:
        return None
    type_name = " ".join(token for token in tokens if token not in MODIFIERS)
    if not type_name or not re.fullmatch(r"[A-Za-z0-9_:.<>?,\[\]\s]+", type_name):
        return None
    serialize_attribute = any(
        "SerializeField" in attribute or "SerializeReference" in attribute
        for attribute in attributes
    )
    is_public = "public" in modifiers
    if not (is_public or serialize_attribute):
        return None
    if any("NonSerialized" in attribute for attribute in attributes):
        return None
    return {
        "name": name.lstrip("@"),
        "type": type_name.strip(),
        "visibility": tokens[0],
        "attributes": attributes,
        "serialized": True,
    }


def extract_file(path: Path):
    source = path.read_text(encoding="utf-8", errors="replace")
    namespace_match = NAMESPACE_RE.search(source)
    namespace = namespace_match.group(1) if namespace_match else ""
    meta_path = path.with_suffix(path.suffix + ".meta")
    guid = None
    if meta_path.is_file():
        meta_text = meta_path.read_text(encoding="utf-8", errors="replace")
        guid_match = re.search(r"(?m)^guid: ([0-9a-fA-F]+)$", meta_text)
        guid = guid_match.group(1) if guid_match else None
    result = []
    for match in CLASS_RE.finditer(source):
        kind, name = match.group(1), match.group(2).lstrip("@")
        open_brace = source.find("{", match.start())
        body = class_body(source, open_brace)
        fields = []
        pending_attributes = []
        depth = 0
        for line in body.splitlines():
            stripped = strip_line_comment(line).strip()
            if depth == 0:
                if stripped.startswith("["):
                    pending_attributes.extend(ATTRIBUTE_RE.findall(stripped))
                    if ";" not in stripped:
                        depth += brace_delta(line)
                        continue
                field = parse_field(line, pending_attributes)
                if field:
                    fields.append(field)
                if stripped and not stripped.startswith("["):
                    pending_attributes = []
            depth += brace_delta(line)
            if depth < 0:
                depth = 0
        if fields:
            result.append({
                "namespace": namespace,
                "name": name,
                "kind": kind,
                "source_file": str(path.relative_to(SOURCE)),
                "script_guid": guid,
                "serialized_field_count": len(fields),
                "fields": fields,
            })
    return result


def main():
    if not SOURCE.is_dir():
        raise SystemExit(f"AssetRipper Assembly-CSharp source directory missing: {SOURCE}")
    classes = []
    for path in sorted(SOURCE.rglob("*.cs")):
        classes.extend(extract_file(path))
    script_guid_map = {}
    for meta_path in SOURCE.rglob("*.cs.meta"):
        meta_text = meta_path.read_text(encoding="utf-8", errors="replace")
        guid_match = re.search(r"(?m)^guid: ([0-9a-fA-F]+)$", meta_text)
        if guid_match:
            script_guid_map[guid_match.group(1)] = meta_path.name[:-8]
    result = {
        "format": "king-tongue-il2cpp-serialized-field-layout-v1",
        "source": str(SOURCE),
        "class_count": len(classes),
        "serialized_field_count": sum(item["serialized_field_count"] for item in classes),
        "classes": classes,
        "script_guid_map": script_guid_map,
    }
    (OUT / "il2cpp-serialized-field-layout.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "# Recovered IL2CPP serialized field layouts", "",
        f"- Classes with serialized fields: **{result['class_count']}**",
        f"- Serialized fields: **{result['serialized_field_count']}**", "",
        "These are recovered field declarations, not decoded component values or executable method bodies.", "",
    ]
    for item in classes:
        lines.append(f"## {item['namespace'] + '.' if item['namespace'] else ''}{item['name']}")
        lines.extend(f"- {field['type']} {field['name']} ({field['visibility']})"
                     for field in item["fields"])
        lines.append("")
    (OUT / "il2cpp-serialized-field-layout.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    print("\n".join(lines[:120]))


if __name__ == "__main__":
    main()
