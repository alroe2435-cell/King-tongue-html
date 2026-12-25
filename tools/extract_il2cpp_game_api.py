#!/usr/bin/env python3
"""Extract a structured gameplay API inventory from Il2CppDumper's dump.cs."""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path

TYPE_RE = re.compile(r"(?m)^([^\n]*?// TypeDefIndex: (\d+))\s*$")
RVA_RE = re.compile(r"// RVA: (0x[0-9A-Fa-f]+)")
CORE = {
    "GameState", "Player", "Shoot", "KingTongueMain", "Level", "LevelData",
    "WaveData", "WaveMobData", "Mob", "Banana", "Save", "Settings",
    "LevelSelect", "Tutorial", "Victory", "SoundManager", "Camera2D",
    "GameplayTweaker", "TargetingMob", "WalkingMob", "FlyingMob",
    "Feedback", "MobPortal", "Portal", "Bumper", "InfiniteSpike",
    "Home", "SoundButton", "Save", "LoadingScreen", "PathAttribute", "SoundExtensions", "FMODOneShotEventEmitter", "FMODUtils", "SoundManager", "Settings", "LevelSelect", "Tutorial", "Victory",
    "Bananaballon", "Bananabunker", "Bananacopter", "BananaDino",
    "Bananagrenade", "Bananapichon", "Bananazooka", "Banazai",
}
def type_name(decl: str) -> str:
    m = re.search(r"\b(?:class|struct|enum)\s+(.+?)\s*(?::|// TypeDefIndex)", decl)
    return m.group(1).strip() if m else "<unknown>"

def parse(path: Path):
    source = path.read_text(encoding="utf-8", errors="replace")
    matches = list(TYPE_RE.finditer(source))
    types = []
    for i, match in enumerate(matches):
        index = int(match.group(2))
        start = match.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(source)
        block = source[start:end]
        declaration = match.group(1).strip()
        name = type_name(declaration)
        if not (1702 <= index <= 2150 or name.split(".")[0] in CORE):
            continue
        fields, methods = [], []
        lines = block.splitlines()
        in_fields = False
        pending_rva = None
        for line in lines[1:]:
            stripped = line.strip()
            if stripped == "// Fields":
                in_fields = True
                continue
            if stripped in {"// Properties", "// Methods"}:
                in_fields = False
                continue
            if in_fields and stripped and not stripped.startswith("//"):
                if ";" in stripped and "(" not in stripped and not stripped.startswith("["):
                    fields.append(stripped)
            rva = RVA_RE.search(stripped)
            if rva:
                pending_rva = rva.group(1)
                continue
            if pending_rva and stripped and not stripped.startswith("//") and "(" in stripped:
                methods.append({"rva": pending_rva, "signature": stripped})
                pending_rva = None
        types.append({
            "type_def_index": index,
            "name": name,
            "declaration": declaration,
            "field_count": len(fields),
            "method_count": len(methods),
            "fields": fields,
            "methods": methods,
            "gameplay_core": name.split(".")[0] in CORE,
        })
    return types

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", required=True, type=Path)
    ap.add_argument("--json", required=True, type=Path)
    ap.add_argument("--markdown", required=True, type=Path)
    args = ap.parse_args()
    types = parse(args.dump)
    if not types:
        raise SystemExit("No Assembly-CSharp type definitions found in dump.cs")
    core = [t for t in types if t["gameplay_core"]]
    methods = sum(t["method_count"] for t in types)
    args.json.parent.mkdir(parents=True, exist_ok=True)
    args.json.write_text(json.dumps({
        "source": str(args.dump),
        "assembly": "Assembly-CSharp.dll",
        "type_def_index_range": [1702, 2150],
        "type_count": len(types),
        "method_signature_count": methods,
        "gameplay_core_type_count": len(core),
        "method_bodies": "Il2CppDumper metadata stubs; native method addresses are retained, executable CIL bodies are not recovered by this report.",
        "types": types,
    }, indent=2), encoding="utf-8")
    lines = [
        "# King Tongue - recovered IL2CPP gameplay API",
        "",
        "Generated from the original Android release's ARM64 Il2CppDumper output.",
        "This recovers managed type names, fields, method signatures and native RVAs. Empty method bodies in dump.cs are metadata stubs, not recovered gameplay logic.",
        "",
        "- Assembly: Assembly-CSharp.dll",
        f"- Type definitions indexed: **{len(types)}**",
        f"- Gameplay/core types identified: **{len(core)}**",
        f"- Method signatures with native RVAs: **{methods}**",
        "",
        "## Gameplay systems",
        "",
    ]
    for t in core:
        lines.append(f"### {t['name']} (TypeDefIndex {t['type_def_index']})")
        if t["fields"]:
            lines.append("Fields")
            lines.extend(f"- {f}" for f in t["fields"][:30])
        if t["methods"]:
            lines.append("Methods / native RVAs")
            lines.extend(f"- {m['rva']} - {m['signature']}" for m in t["methods"][:80])
        lines.append("")
    lines += [
        "## Full Assembly-CSharp type inventory",
        "",
        "| TypeDefIndex | Type | Fields | Methods |",
        "|---:|---|---:|---:|",
    ]
    lines.extend(
        f"| {t['type_def_index']} | {t['name']} | {t['field_count']} | {t['method_count']} |"
        for t in types
    )
    args.markdown.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Exported {len(types)} types, {len(core)} gameplay/core types and {methods} method signatures.")

if __name__ == "__main__":
    main()
