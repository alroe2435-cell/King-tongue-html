#!/usr/bin/env python3
"""Extract exact recovered Player C# bodies beside the matching native audit evidence."""
from pathlib import Path
from audit_decompiled_gameplay import METHOD_RE, block_end
from restore_verified_gameplay_methods import dump_class_body

SOURCE = Path("diagnostics/decompiled-gameplay/Player.cs")
SHOOT_SOURCE = Path("diagnostics/decompiled-gameplay/Shoot.cs")
DUMP = Path("diagnostics/il2cpp-dump/arm64-v8a/dump.cs")
OUTPUT = Path("diagnostics/player-runtime-audit/player-csharp-method-evidence.md")
CRITICAL = {
    "Awake", "Start", "FixedUpdate", "Update", "LateUpdate", "Spawn", "Reset",
    "UpdateRotation", "StartMove", "Punch", "StartPunch", "EndPunch",
    "StartHook", "StopHook", "ActivatePower", "OnCollisionEnter2D",
}
SHOOT_CRITICAL = {"FirstPoint", "LastPoint", "FixedUpdate", "IsHooked", "IsConnectedTo"}


def main():
    if not SOURCE.is_file():
        raise SystemExit("Recovered Cpp2IL Player.cs is missing.")
    text = SOURCE.read_text(encoding="utf-8", errors="replace")
    sections = ["# Recovered original Player C# method bodies", "",
                "These are Cpp2IL/ILSpy recovered bodies, not assumed correct source.",
                "Compare each body with the matching native ARM64/Ghidra evidence.", ""]
    found = set()
    for match in METHOD_RE.finditer(text):
        name = match.group("name")
        if name not in CRITICAL:
            continue
        opening = match.end() - 1
        end = block_end(text, opening) if match.group("tail") == "{" else match.end()
        body = text[match.start():end]
        line = text.count("\n", 0, match.start()) + 1
        signature = match.group("signature").strip()
        sections += [
            f"## Player.{name} (source line {line})", "",
            f"Signature: `{signature}`", "",
            "```csharp", body, "```", ""
        ]
        found.add(name)
    missing = sorted(CRITICAL - found)
    sections += ["## Player methods not found", ""] + ([f"- {name}" for name in missing] if missing else ["- None"])

    if not SHOOT_SOURCE.is_file():
        raise SystemExit("Recovered Cpp2IL Shoot.cs is missing.")
    shoot_text = SHOOT_SOURCE.read_text(encoding="utf-8", errors="replace")
    shoot_found = set()
    for match in METHOD_RE.finditer(shoot_text):
        name = match.group("name")
        if name not in SHOOT_CRITICAL:
            continue
        opening = match.end() - 1
        end = block_end(shoot_text, opening) if match.group("tail") == "{" else match.end()
        body = shoot_text[match.start():end]
        line = shoot_text.count("\n", 0, match.start()) + 1
        signature = match.group("signature").strip()
        sections += [
            f"## Shoot.{name} (source line {line})", "",
            f"Signature: `{signature}`", "",
            "```csharp", body, "```", ""
        ]
        shoot_found.add(name)
    shoot_missing = sorted(SHOOT_CRITICAL - shoot_found)
    sections += ["## Shoot methods not found", ""] + ([f"- {name}" for name in shoot_missing] if shoot_missing else ["- None"])

    if DUMP.is_file():
        dump_text = DUMP.read_text(encoding="utf-8", errors="replace")
        player_layout = dump_class_body(dump_text, "Player", "MonoBehaviour")
        sections += ["", "## Original IL2CPP Player field layout", ""]
        sections += ["```csharp", player_layout or "Player class layout not found.", "```"]
        shoot_layout = dump_class_body(dump_text, "Shoot", "MonoBehaviour")
        sections += ["", "## Original IL2CPP Shoot field layout", ""]
        sections += ["```csharp", shoot_layout or "Shoot class layout not found.", "```"]
    else:
        sections += ["", "## Original IL2CPP Player field layout", "", "dump.cs not found."]
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text("\n".join(sections) + "\n", encoding="utf-8")
    print(OUTPUT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
