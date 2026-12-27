#!/usr/bin/env python3
"""Audit recovered C# at file and method level.

Method-level results are triage hints only. A method without warning markers is
not automatically correct; native disassembly and serialized Unity data remain
independent evidence sources.
"""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path

CORE = [
    "KingTongueMain.cs", "GameState.cs", "Player.cs", "Shoot.cs",
    "Level.cs", "Mob.cs", "Camera2D.cs", "Banana.cs",
    "Feedback.cs", "WalkingMob.cs", "FlyingMob.cs", "TargetingMob.cs",
    "MobPortal.cs", "Portal.cs", "Bumper.cs", "InfiniteSpike.cs",
    "Home.cs", "SoundButton.cs", "Save.cs", "LoadingScreen.cs", "PathAttribute.cs", "SoundExtensions.cs", "FMODOneShotEventEmitter.cs", "FMODUtils.cs", "SoundManager.cs", "Settings.cs", "LevelSelect.cs", "Tutorial.cs", "Victory.cs",
    "LevelData.cs", "WaveData.cs", "WaveMobData.cs", "GameplayTweaker.cs",
    "Bananaballon.cs", "Bananabunker.cs", "Bananacopter.cs", "BananaDino.cs",
    "Bananagrenade.cs", "Bananapichon.cs", "Bananazooka.cs", "Banazai.cs",
    "Element.cs", "Resetable.cs", "FirePreview.cs",
    "Score.cs", "Timer.cs", "Pause.cs", "PowerFeedback.cs", "MobScore.cs", "KPI.cs"
]
PATTERNS = {
    "decompiler_issue_calls": r"Cpp2ILHelpers\.NoteDecompilerIssue\s*\(",
    "unmanaged_memory_loads": r"Unmanaged memory load:",
    "unresolved_methods": r"Method not found @",
    "unresolved_indirect_calls": r"Indirect call:",
    "unresolved_indirect_jumps": r"Indirect jump:",
    "unsupported_instructions": r"Not implemented instruction:",
    "unknown_il_types": r"Unknown result type",
    "not_supported_exceptions": r"NotSupportedException",
    "zero_placeholder_returns": r"return\s*\([^;]+\)0\s*;",
}
METHOD_RE = re.compile(
    r"(?m)^\s*(?P<signature>(?:public|private|protected|internal)\s+"
    r"(?:(?:static|virtual|override|async|new|sealed|extern|unsafe)\s+)*"
    r"[\w<>\[\],.?]+\s+(?P<name>\w+)\s*\((?P<params>[^;\n]*)\)\s*)"
    r"(?P<tail>\{|=>)"
)

def inspect(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    counts = {name: len(re.findall(pattern, text)) for name, pattern in PATTERNS.items()}
    marker_total = sum(counts.values())
    density = marker_total / max(len(lines), 1) * 1000
    if marker_total == 0:
        band = "review_first_no_markers"
    elif density < 5:
        band = "lower_marker_density"
    elif density < 20:
        band = "moderate_marker_density"
    else:
        band = "high_marker_density"
    return {
        "file": path.name,
        "bytes": path.stat().st_size,
        "lines": len(lines),
        "marker_counts": counts,
        "marker_total": marker_total,
        "markers_per_1000_lines": round(density, 2),
        "triage_band": band,
        "note": "Triage only; marker density is not a correctness or compilability score."
    }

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

def method_name(signature: str) -> str:
    match = re.search(r"([~\w]+)\s*\([^)]*\)\s*(?:\{|$)", signature.strip())
    return match.group(1) if match else ""

def method_parameters(signature: str) -> str:
    match = re.search(r"\b[~\w]+\s*\(([^)]*)\)", signature.strip())
    return normalize_parameters(match.group(1)) if match else ""

def normalize_parameters(parameters: str) -> str:
    return re.sub(r"\s+", " ", parameters.strip())

def build_api_method_index(api: dict) -> dict:
    """Index IL2CPP methods by exact class, name, and normalized parameter signature."""
    indexed = {}
    for type_row in api.get("types", []):
        class_name = str(type_row.get("name", "")).split(".")[-1]
        for item in type_row.get("methods", []):
            signature = str(item.get("signature", ""))
            name = method_name(signature)
            if not name:
                continue
            key = (class_name, name, method_parameters(signature))
            indexed.setdefault(key, []).append(item.get("rva"))
    return indexed

def read_methods(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8", errors="replace")
    rows = []
    for match in METHOD_RE.finditer(text):
        tail = match.group("tail")
        opening = match.end() - 1
        if tail == "{":
            end = block_end(text, opening)
        else:
            semicolon = text.find(";", opening)
            end = semicolon + 1 if semicolon >= 0 else match.end()
        body = text[match.start():end]
        counts = {name: len(re.findall(pattern, body)) for name, pattern in PATTERNS.items()}
        il_warnings = len(re.findall(r"(?m)^\s*//IL_[0-9A-Fa-f]+:", body))
        rows.append({
            "name": match.group("name"),
            "signature": match.group("signature").strip(),
            "parameters": match.group("params").strip(),
            "line": text.count("\n", 0, match.start()) + 1,
            "source_warning_counts": counts,
            "source_warning_total": sum(counts.values()) + il_warnings,
            "il_warning_comments": il_warnings,
            "source_bytes": len(body.encode("utf-8")),
            "triage": "no_decompiler_markers" if not any(counts.values()) and il_warnings == 0 else "requires_native_review",
        })
    return rows

def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default="diagnostics/decompiled-gameplay")
    ap.add_argument("--output", default="diagnostics/gameplay-source-audit")
    ap.add_argument("--api", default="diagnostics/il2cpp-game-api.json")
    ap.add_argument("--disassembly", default="diagnostics/native-gameplay-disassembly/native-gameplay-disassembly.json")
    args = ap.parse_args()
    source = Path(args.source)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    api = load_json(Path(args.api))
    disassembly = load_json(Path(args.disassembly))
    api_methods = build_api_method_index(api)
    native_methods = {}
    for item in disassembly.get("methods", []):
        name = method_name(str(item.get("signature", "")))
        if name:
            native_methods.setdefault((str(item.get("class", "")), name), []).append(item)
    rows = []
    method_rows = []
    missing = []
    for name in CORE:
        path = source / name
        if not path.is_file():
            missing.append(name)
            continue
        rows.append(inspect(path))
        class_name = path.stem
        for method in read_methods(path):
            api_candidates = api_methods.get(
                (class_name, method["name"], normalize_parameters(method["parameters"])), []
            )
            native_candidates = native_methods.get((class_name, method["name"]), [])
            method_rows.append({
                "class": class_name,
                **method,
                "api_rvas": sorted(set(x for x in api_candidates if x)),
                "native_disassembly": [
                    {
                        "rva": x.get("rva"),
                        "instruction_count": x.get("instruction_count"),
                        "byte_span": x.get("byte_span"),
                        "boundary_method": x.get("boundary_method"),
                    } for x in native_candidates
                ],
            })
    report = {
        "format": "king-tongue-decompiled-gameplay-audit-v3",
        "source_directory": str(source),
        "core_files_found": len(rows),
        "core_files_expected": len(CORE),
        "missing_core_files": missing,
        "files": rows,
        "method_count": len(method_rows),
        "methods_without_decompiler_markers": sum(x["triage"] == "no_decompiler_markers" for x in method_rows),
        "methods_with_native_disassembly_match": sum(bool(x["native_disassembly"]) for x in method_rows),
        "methods": method_rows,
        "interpretation": [
            "ILSpy output is reverse-engineered C# generated from IL2CPP recovery.",
            "Warning markers indicate uncertain or missing native semantics.",
            "No-warning methods are only candidates for review, not certified correct.",
            "A native disassembly match establishes address correspondence, not semantic correctness.",
            "Do not compile or port a method solely because a decompiler emitted C# text.",
            "Use original Unity serialized objects and native disassembly as independent evidence."
        ]
    }
    (output / "gameplay-source-audit.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    clean = [x for x in method_rows if x["triage"] == "no_decompiler_markers"]
    lines = [
        "# Decompiled gameplay source audit", "",
        f"- Core files found: **{len(rows)}/{len(CORE)}**",
        f"- Core methods indexed: **{len(method_rows)}**",
        f"- Methods without decompiler warning markers: **{len(clean)}**",
        f"- Methods matched to native disassembly: **{report['methods_with_native_disassembly_match']}**",
        "- A clean marker scan is not proof of semantic correctness or compilability.",
        "", "## Per-file triage", "",
        "| File | Lines | Warning markers | Markers / 1,000 lines | Triage |",
        "|---|---:|---:|---:|---|"
    ]
    for row in rows:
        lines.append(f"| {row['file']} | {row['lines']} | {row['marker_total']} | {row['markers_per_1000_lines']} | {row['triage_band']} |")
    lines += ["", "## Methods with no decompiler markers", "", "| Class | Method | Source line | Native RVA | Instructions |", "|---|---|---:|---|---:|"]
    for item in clean:
        native = item["native_disassembly"]
        rva = native[0].get("rva", "") if len(native) == 1 else ""
        instructions = native[0].get("instruction_count", "") if len(native) == 1 else ""
        lines.append(f"| {item['class']} | {item['name']} | {item['line']} | {rva} | {instructions} |")
    lines += ["", "## Interpretation", ""] + [f"- {item}" for item in report["interpretation"]]
    if missing:
        lines += ["", "## Missing expected files", ""] + [f"- {name}" for name in missing]
    (output / "gameplay-source-audit.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))

if __name__ == "__main__":
    main()
