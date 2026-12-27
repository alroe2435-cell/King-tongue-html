#!/usr/bin/env python3
"""Restore expression-bodied gameplay overrides only when ARM64 proves a constant return."""
from __future__ import annotations
import argparse, json, re, struct
from pathlib import Path

PROPERTY_RE = re.compile(
    r"(?m)^\s*(?P<access>public|protected|private|internal)\s+"
    r"(?:(?:sealed|static|virtual|override|new)\s+)*"
    r"(?P<type>[\w.<>,?]+)\s+(?P<name>\w+)\s*=>\s*(?P<expr>[^;]+);"
)
CLASS_RE_TEMPLATE = r"(?m)^\s*(?:public|internal|private)\s+(?:(?:sealed|abstract|static|partial)\s+)*class\s+{name}(?=\s*(?::|//|\{{))"
INSTRUCTION_RE = re.compile(r"(?m)^\s*([0-9a-fA-F]+):\s+[0-9a-fA-F]{8}\s+([a-zA-Z0-9.]+)\s*(.*?)\s*$")


def read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def class_body(source: str, name: str):
    match = re.search(CLASS_RE_TEMPLATE.format(name=re.escape(name)), source)
    if not match: return None
    start = source.find("{", match.end())
    if start < 0: return None
    depth = 0
    for i in range(start, len(source)):
        if source[i] == "{": depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0: return start + 1, i, source[start + 1:i]
    return None


def parse_sounds_enum(dump: str) -> dict[int, str]:
    match = re.search(r"(?m)^public enum Sounds\b[^\n]*\n\{", dump)
    if not match: return {}
    start = match.end() - 1
    depth = 0
    for i in range(start, len(dump)):
        if dump[i] == "{": depth += 1
        elif dump[i] == "}":
            depth -= 1
            if depth == 0:
                block = dump[start + 1:i]
                return {int(m.group(2)): m.group(1) for m in re.finditer(
                    r"(?m)^\s*public const Sounds (\w+)\s*=\s*(-?\d+)\s*;", block
                )}
    return {}


def instruction_rows(text: str):
    return [(address, mnemonic, operands.split("//", 1)[0].strip())
            for address, mnemonic, operands in INSTRUCTION_RE.findall(text)]


def parse_immediate(text: str):
    lines = instruction_rows(text)
    if not lines or len(lines) > 4 or lines[-1][1] != "ret": return None
    if any(mn not in {"mov", "movz", "movn", "fmov", "ret"} for _, mn, _ in lines): return None
    for _, mnemonic, operands in lines:
        m = re.fullmatch(r"w0,\s*#(0x[0-9a-fA-F]+|\d+)", operands)
        if mnemonic in {"mov", "movz", "movn"} and m:
            value = int(m.group(1), 0)
            return (~value) & 0xffffffff if mnemonic == "movn" else value
    return None


def parse_float_return(text: str):
    lines = instruction_rows(text)
    if not lines or len(lines) > 4 or lines[-1][1] != "ret": return None
    if any(mn not in {"mov", "movz", "movn", "fmov", "ret"} for _, mn, _ in lines): return None
    for _, mnemonic, operands in lines:
        m = re.fullmatch(r"s0,\s*#([-+0-9.eE]+)", operands)
        if mnemonic == "fmov" and m:
            try: return float(m.group(1))
            except ValueError: pass
    bits = None
    for _, mnemonic, operands in lines:
        m = re.fullmatch(r"w(8),\s*#(0x[0-9a-fA-F]+|\d+)", operands)
        if mnemonic in {"mov", "movz", "movn"} and m:
            bits = int(m.group(2), 0)
            if mnemonic == "movn": bits = (~bits) & 0xffffffff
    if bits is not None and any(mn == "fmov" and op == "s0, w8" for _, mn, op in lines):
        value = struct.unpack("<f", struct.pack("<I", bits))[0]
        return value if value == value and abs(value) != float("inf") else None
    return None


def format_float(value: float) -> str:
    return (format(value, ".9g") if value else "0") + "f"


def parse_expression_value(expr: str, return_type: str, sounds: dict[int, str]):
    expr = expr.strip()
    if return_type == "Sounds":
        m = re.fullmatch(r"Sounds\.(\w+)", expr)
        if m: return {name: value for value, name in sounds.items()}.get(m.group(1))
    if return_type == "float":
        m = re.fullmatch(r"([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)f?", expr)
        return float(m.group(1)) if m else None
    if return_type == "bool":
        return True if expr == "true" else False if expr == "false" else None
    if return_type in {"int", "long", "short", "byte", "uint"}:
        return int(expr) if re.fullmatch(r"-?\d+", expr) else None
    return None


def restore_constant_overrides(root: Path):
    dump_path = root / "il2cpp-dump/arm64-v8a/dump.cs"
    native_path = root / "native-gameplay-disassembly/native-gameplay-disassembly.json"
    cross_path = root / "cross-system-gameplay-audit/cross-system-gameplay-audit.json"
    scripts = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
    dump = dump_path.read_text(encoding="utf-8") if dump_path.is_file() else ""
    native = read_json(native_path); cross = read_json(cross_path)
    if not dump or native.get("status") != "success": return []
    sounds = parse_sounds_enum(dump)
    native_by_key = {(str(r.get("class")), str(r.get("rva", "")).lower()): r
                     for r in native.get("methods", [])}
    verified = {(str(r.get("class")), str(r.get("method")), str(r.get("rva", "")).lower()): r
                for r in cross.get("methods", []) if r.get("native_verified") is True}
    changed = []
    for class_name in sorted({key[0] for key in verified}):
        path = scripts / f"{class_name}.cs"
        if not path.is_file(): continue
        source = path.read_text(encoding="utf-8")
        body = class_body(source, class_name)
        if not body: continue
        body_start, _, block = body
        edits = []
        for prop in PROPERTY_RE.finditer(block):
            name, typ, old_expr = prop.group("name"), prop.group("type"), prop.group("expr").strip()
            matches = [(key, row) for key, row in verified.items()
                       if key[0] == class_name and key[1] == f"get_{name}"]
            if len(matches) != 1: continue
            (_, _, _), cross_row = matches[0]
            native_row = native_by_key.get((class_name, str(cross_row.get("rva", "")).lower()))
            if not native_row: continue
            asm = str(native_row.get("disassembly", ""))
            replacement = None; actual = None
            if typ == "float":
                actual = parse_float_return(asm)
                expected = parse_expression_value(old_expr, typ, sounds)
                if actual is not None and (expected is None or abs(expected - actual) > 1e-6):
                    replacement = format_float(actual)
            elif typ == "Sounds":
                actual = parse_immediate(asm)
                if actual is not None and actual in sounds:
                    if parse_expression_value(old_expr, typ, sounds) != actual:
                        replacement = f"Sounds.{sounds[actual]}"
            elif typ == "bool":
                actual = parse_immediate(asm)
                if actual in (0, 1) and parse_expression_value(old_expr, typ, sounds) != bool(actual):
                    replacement = "true" if actual else "false"
            elif typ in {"int", "long", "short", "byte", "uint"}:
                actual = parse_immediate(asm)
                if actual is not None and parse_expression_value(old_expr, typ, sounds) != actual:
                    replacement = str(actual)
            if replacement:
                edits.append((prop.start("expr"), prop.end("expr"), replacement, {
                    "class": class_name, "method": f"get_{name}", "parameters": "",
                    "rva": cross_row.get("rva"), "return_type": typ,
                    "old_expression": old_expr, "new_expression": replacement,
                    "native_constant": actual,
                    "evidence": "exact ARM64 constant-return sequence plus IL2CPP signature",
                }))
        for start, end, replacement, record in reversed(edits):
            source = source[:body_start + start] + replacement + source[body_start + end:]
            changed.append(record)
        if edits: path.write_text(source, encoding="utf-8")
    report = {"format": "king-tongue-verified-constant-overrides-v1",
              "status": "evidence_verified", "updated_count": len(changed), "methods": changed}
    out = root / "verified-constant-overrides.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Verified constant override corrections: {len(changed)}")
    for row in changed:
        print(f"{row['class']}.{row['method']} {row['old_expression']} -> {row['new_expression']} @ {row['rva']}")
    return changed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="diagnostics")
    args = parser.parse_args()
    restore_constant_overrides(Path(args.root))


if __name__ == "__main__":
    main()
