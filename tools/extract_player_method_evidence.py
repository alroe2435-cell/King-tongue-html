#!/usr/bin/env python3
import json
import re
"""Extract exact recovered Player C# bodies beside the matching native audit evidence."""
from pathlib import Path
from audit_decompiled_gameplay import METHOD_RE, block_end
from restore_verified_gameplay_methods import dump_class_body

SOURCE = Path("diagnostics/decompiled-gameplay/Player.cs")
SHOOT_SOURCE = Path("diagnostics/decompiled-gameplay/Shoot.cs")
DUMP = Path("diagnostics/il2cpp-dump/arm64-v8a/dump.cs")
OUTPUT = Path("diagnostics/player-runtime-audit/player-csharp-method-evidence.md")
PLAYER_AUDIT = Path("diagnostics/player-runtime-audit/player-runtime-audit.json")
GHIDRA_SUMMARY = Path("diagnostics/ghidra-gameplay/ghidra-gameplay-summary.json")
GHIDRA_DIR = Path("diagnostics/ghidra-gameplay")
CRITICAL = {
    "Awake", "Start", "FixedUpdate", "Update", "LateUpdate", "Spawn", "Reset",
    "UpdateRotation", "StartMove", "Punch", "StartPunch", "EndPunch",
    "StartHook", "StopHook", "ActivatePower", "OnCollisionEnter2D",
}
SHOOT_CRITICAL = {"FirstPoint", "LastPoint", "FixedUpdate", "IsHooked", "IsConnectedTo"}


def build_dump_method_index(dump_text):
    """Index IL2CPP method RVAs to their owning type and declaration."""
    index = {}
    current_type = ""
    lines = dump_text.splitlines()
    type_pattern = re.compile(r"^\s*(?:public|internal|protected)\s+(?:abstract\s+|sealed\s+|static\s+)?(?:class|struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)")
    rva_pattern = re.compile(r"^\s*// RVA: 0x([0-9A-Fa-f]+)")
    for line_number, line in enumerate(lines):
        type_match = type_pattern.match(line)
        if type_match:
            current_type = type_match.group(1)
        rva_match = rva_pattern.match(line)
        if not rva_match:
            continue
        declaration = ""
        for candidate in lines[line_number + 1:line_number + 5]:
            candidate = candidate.strip()
            if candidate and not candidate.startswith("//") and "(" in candidate:
                declaration = candidate
                break
        if not declaration:
            continue
        name_match = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", declaration)
        if not name_match:
            continue
        rva = int(rva_match.group(1), 16)
        index.setdefault(rva, []).append({
            "type": current_type,
            "method": name_match.group(1),
            "declaration": declaration,
        })
    return index


def resolve_dump_target(target_hex, method_index):
    """Resolve a Ghidra FUN_x label against dump.cs without guessing ambiguous RVAs."""
    raw = int(target_hex, 16)
    # Ghidra labels use loaded addresses; dump.cs records RVAs. The
    # loaded image base is 0x100000, so prefer address - image base.
    candidates = [raw - 0x100000, raw, raw + 0x100000]
    seen = set()
    for candidate in candidates:
        if candidate < 0 or candidate in seen:
            continue
        seen.add(candidate)
        matches = method_index.get(candidate, [])
        if matches:
            return [{"rva": hex(candidate), **row} for row in matches]
    return []


def extract_controller_yaml_parameters(controller_path):
    """Read serialized AnimatorController parameters from AssetRipper YAML."""
    text = controller_path.read_text(encoding="utf-8", errors="replace")
    name_match = re.search(r"(?m)^\s*m_Name:\s*(.*?)\s*$", text)
    controller_name = name_match.group(1).strip().strip('"') if name_match else controller_path.stem
    start = text.find("m_AnimatorParameters:")
    if start < 0:
        return controller_name, []
    end = text.find("m_AnimatorLayers:", start)
    region = text[start:end if end >= 0 else len(text)]
    starts = list(re.finditer(r"(?m)^\s*-\s*m_Name:\s*(.*?)\s*$", region))
    parameters = []
    type_names = {"1": "Float", "3": "Int", "4": "Bool", "9": "Trigger"}
    for index, match in enumerate(starts):
        block_end = starts[index + 1].start() if index + 1 < len(starts) else len(region)
        block = region[match.end():block_end]
        type_match = re.search(r"(?m)^\s*m_Type:\s*(\d+)", block)
        raw_name = match.group(1).strip().strip('"')
        type_value = type_match.group(1) if type_match else "unknown"
        parameters.append({
            "name": raw_name,
            "type": type_names.get(type_value, type_value),
            "type_value": type_value,
        })
    return controller_name, parameters


def inspect_player_prefab_serialization(assets_root):
    """Trace serialized Player prefab references in original AssetRipper YAML."""
    player_meta = list(assets_root.rglob("Player.cs.meta"))
    shoot_meta = list(assets_root.rglob("Shoot.cs.meta"))

    def read_guid(paths):
        values = []
        for path in paths:
            match = re.search(r"(?m)^guid:\s*([0-9a-fA-F]{32})", path.read_text(encoding="utf-8", errors="replace"))
            if match:
                values.append((match.group(1).lower(), path))
        return values

    player_guids = read_guid(player_meta)
    shoot_guids = read_guid(shoot_meta)
    if not player_guids:
        return ["- Player.cs.meta GUID not found in AssetRipper export."]
    player_guid = player_guids[0][0]
    shoot_guid = shoot_guids[0][0] if shoot_guids else None

    guid_paths = {}
    for meta in assets_root.rglob("*.meta"):
        match = re.search(r"(?m)^guid:\s*([0-9a-fA-F]{32})", meta.read_text(encoding="utf-8", errors="replace"))
        if match:
            guid_paths[match.group(1).lower()] = str(meta.with_suffix("").relative_to(assets_root))

    rows = []
    yaml_files = sorted(list(assets_root.rglob("*.prefab")) + list(assets_root.rglob("*.unity")))
    player_components = []
    shoot_components = []
    doc_pattern = re.compile(r"(?m)^--- !u!(\d+) &(-?\d+)(?: stripped)?\s*$")
    for yaml_path in yaml_files:
        raw = yaml_path.read_text(encoding="utf-8", errors="replace")
        matches = list(doc_pattern.finditer(raw))
        docs = {}
        for index, match in enumerate(matches):
            end = matches[index + 1].start() if index + 1 < len(matches) else len(raw)
            docs[int(match.group(2))] = (int(match.group(1)), raw[match.end():end])
        game_objects = {}
        transforms = {}
        for file_id, (class_id, block) in docs.items():
            if class_id == 1:
                name = re.search(r"(?m)^\s*m_Name:\s*(.*?)\s*$", block)
                game_objects[file_id] = name.group(1).strip().strip('"') if name else "(unnamed)"
        for file_id, (class_id, block) in docs.items():
            if class_id not in (4, 224):
                continue
            owner = re.search(r"(?m)^\s*m_GameObject:\s*\{fileID:\s*(-?\d+)", block)
            if owner:
                transforms[file_id] = game_objects.get(int(owner.group(1)), "GameObject fileID {}".format(owner.group(1)))

        for file_id, (class_id, block) in docs.items():
            if class_id != 114:
                continue
            script = re.search(r"(?m)^\s*m_Script:\s*\{[^}]*guid:\s*([0-9a-fA-F]{32})", block)
            script_guid = script.group(1).lower() if script else None
            owner = re.search(r"(?m)^\s*m_GameObject:\s*\{fileID:\s*(-?\d+)", block)
            owner_id = int(owner.group(1)) if owner else 0
            owner_name = game_objects.get(owner_id, "GameObject fileID {}".format(owner_id))
            if script_guid == player_guid:
                player_components.append((yaml_path, file_id, owner_name, block, docs, transforms))
            elif shoot_guid and script_guid == shoot_guid:
                shoot_components.append((yaml_path, file_id, owner_name, block, docs, transforms, game_objects))

    rows += [
        "- Player script GUID: {}".format(player_guid),
        "- Shoot script GUID: {}".format(shoot_guid or "not found"),
        "- Original Player MonoBehaviour YAML components found: **{}**".format(len(player_components)),
        "- Original Shoot MonoBehaviour YAML components found: **{}**".format(len(shoot_components)),
    ]
    for yaml_path, file_id, owner_name, block, docs, transforms in player_components[:40]:
        rows.append("")
        rows.append("### {} — MonoBehaviour fileID {}, GameObject {}".format(
            yaml_path.relative_to(assets_root), file_id, owner_name
        ))
        fields_found = set()
        for field_name in ("spriteRenderer", "container", "shootPrefab", "animator", "sprite",
                           "trailRenderer", "r2D", "col2D", "maxSpeed", "move", "interactivity"):
            field = re.search(r"(?m)^\s*{}\s*:\s*(.*?)\s*$".format(re.escape(field_name)), block)
            if not field:
                continue
            fields_found.add(field_name)
            value = field.group(1).strip()
            file_match = re.search(r"fileID:\s*(-?\d+)", value)
            guid_match = re.search(r"guid:\s*([0-9a-fA-F]{32})", value)
            resolution = ""
            if guid_match:
                resolution = " -> {}".format(guid_paths.get(guid_match.group(1).lower(), "external/unresolved GUID"))
            elif file_match:
                ref_id = int(file_match.group(1))
                if ref_id == 0:
                    resolution = " -> null"
                elif ref_id in transforms:
                    resolution = " -> Transform of {}".format(transforms[ref_id])
                elif ref_id in game_objects:
                    resolution = " -> GameObject {}".format(game_objects[ref_id])
                elif ref_id in docs:
                    resolution = " -> local YAML document class {}".format(docs[ref_id][0])
                else:
                    resolution = " -> unresolved local fileID"
            rows.append("- {}: {}{}".format(field_name, value, resolution))
        if not fields_found:
            rows.append("- No custom Player serialized fields were present in this MonoBehaviour YAML document.")
    for yaml_path, file_id, owner_name, block, docs, transforms, game_objects in shoot_components[:80]:
        rows.append("")
        rows.append("### {} — Shoot MonoBehaviour fileID {}, GameObject {}".format(
            yaml_path.relative_to(assets_root), file_id, owner_name
        ))
        serialized_fields = re.findall(
            r"(?m)^  ([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*?)\s*$", block
        )
        found_fields = 0
        for field_name, value in serialized_fields:
            if field_name.startswith("m_") or field_name in {"serializedVersion"}:
                continue
            found_fields += 1
            file_match = re.search(r"fileID:\s*(-?\d+)", value)
            guid_match = re.search(r"guid:\s*([0-9a-fA-F]{32})", value)
            resolution = ""
            if guid_match:
                resolution = " -> {}".format(
                    guid_paths.get(guid_match.group(1).lower(), "external/unresolved GUID")
                )
            elif file_match:
                ref_id = int(file_match.group(1))
                if ref_id == 0:
                    resolution = " -> null"
                elif ref_id in transforms:
                    resolution = " -> Transform of {}".format(transforms[ref_id])
                elif ref_id in game_objects:
                    resolution = " -> GameObject {}".format(game_objects[ref_id])
                elif ref_id in docs:
                    resolution = " -> local YAML document class {}".format(docs[ref_id][0])
                else:
                    resolution = " -> unresolved local fileID"
            rows.append("- {}: {}{}".format(field_name, value, resolution))
        if not found_fields:
            rows.append("- No custom Shoot serialized fields were present in this MonoBehaviour YAML document.")
    rows.append("")
    return rows


def main():
    if not SOURCE.is_file():
        raise SystemExit("Recovered Cpp2IL Player.cs is missing.")
    text = SOURCE.read_text(encoding="utf-8", errors="replace")
    sections = ["# Recovered original Player C# method bodies", "",
                "These are Cpp2IL/ILSpy recovered bodies, not assumed correct source.",
                "Compare each body with the matching native ARM64/Ghidra evidence.", ""]
    dump_method_index = {}
    if DUMP.is_file():
        dump_method_index = build_dump_method_index(
            DUMP.read_text(encoding="utf-8", errors="replace")
        )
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

    # Pair each recovered managed body with its exact native Ghidra output
    # and static constant references. This keeps method semantics reviewable
    # without guessing from isolated snippets.
    if PLAYER_AUDIT.is_file() and GHIDRA_SUMMARY.is_file():
        import json
        audit = json.loads(PLAYER_AUDIT.read_text(encoding="utf-8"))
        ghidra = json.loads(GHIDRA_SUMMARY.read_text(encoding="utf-8"))
        ghidra_rows = ghidra.get("methods", [])
        sections += ["", "## Method-by-method native evidence", ""]
        for audit_row in audit.get("methods", []):
            name = audit_row.get("method", "")
            if name not in CRITICAL:
                continue
            matches = [
                row for row in ghidra_rows
                if row.get("class") == "Player"
                and row.get("rva") == audit_row.get("rva")
            ]
            if len(matches) != 1:
                sections += [f"### Player.{name}", "",
                             f"Native evidence match count: {len(matches)}", ""]
                continue
            native_row = matches[0]
            sections += [
                f"### Player.{name} — RVA {native_row.get('rva')}", "",
                f"- Ghidra status: {native_row.get('status')}",
                f"- First instruction bytes match: {native_row.get('first_instruction_bytes_match')}",
                f"- Instruction count matches: {native_row.get('instruction_count_matches')}",
                f"- Static strings: {native_row.get('static_string_references', [])}",
                f"- Static floats: {native_row.get('static_float_references', [])}", "",
            ]
            output_name = native_row.get("output")
            native_path = GHIDRA_DIR / str(output_name or "")
            if output_name and native_path.is_file():
                native_text = native_path.read_text(encoding="utf-8", errors="replace")
                sections += ["NATIVE PSEUDOCODE:", native_text, ""]
                targets = sorted(set(re.findall(r"(?:thunk_)?FUN_([0-9A-Fa-f]{6,})", native_text)))
                sections += ["#### Resolved native call targets", ""]
                for target in targets:
                    resolved = resolve_dump_target(target, dump_method_index) if DUMP.is_file() else []
                    if len(resolved) == 1:
                        item = resolved[0]
                        sections.append(
                            f"- FUN_{target} -> {item['type']}.{item['method']} "
                            f"({item['rva']}): {item['declaration']}"
                        )
                    elif len(resolved) > 1:
                        labels = ", ".join(f"{item['type']}.{item['method']} ({item['rva']})" for item in resolved)
                        sections.append(f"- FUN_{target} -> ambiguous: {labels}")
                    else:
                        sections.append(f"- FUN_{target} -> no unique dump.cs method match")
                sections.append("")
            else:
                sections += ["Native pseudocode file not found.", ""]
    # Include synthetic Ghidra functions selected from unresolved native
    # call targets; these can contain the missing body behind Shoot.LastPoint.
    if GHIDRA_SUMMARY.is_file():
        ghidra_data = json.loads(GHIDRA_SUMMARY.read_text(encoding="utf-8"))
        for native_row in ghidra_data.get("methods", []):
            if native_row.get("class") == "Player" and str(native_row.get("rva", "")).lower() == "0x8f2328":
                output_name = native_row.get("output")
                native_path = GHIDRA_DIR / str(output_name or "")
                sections += [
                    "", "## Player Awake delegate callback — RVA 0x8f2328", "",
                    "- Status: {}".format(native_row.get("status")),
                    "- Output: {}".format(output_name), "",
                ]
                if output_name and native_path.is_file():
                    sections += ["NATIVE PSEUDOCODE:", native_path.read_text(encoding="utf-8", errors="replace"), ""]
                else:
                    sections += ["Native pseudocode file not found.", ""]
                continue
            if native_row.get("class") != "UnresolvedCallTarget":
                continue
            if str(native_row.get("rva", "")).lower() not in {"0x90d6d8", "0x8d6bbc", "0x8f2384", "0x903774"}:
                continue
            output_name = native_row.get("output")
            native_path = GHIDRA_DIR / str(output_name or "")
            sections += [
                "", "## Synthetic native call target {}".format(native_row.get("rva")), "",
                "- Status: {}".format(native_row.get("status")),
                "- Output: {}".format(output_name), "",
            ]
            if output_name and native_path.is_file():
                sections += ["NATIVE PSEUDOCODE:", native_path.read_text(encoding="utf-8", errors="replace"), ""]
            else:
                sections += ["Native pseudocode file not found.", ""]

    # The retest artifact contains additional Player methods outside the
    # short controller audit, plus the serialized AnimatorController parameter
    # inventory needed to validate trigger/bool/float names.
    retest_packet_path = Path("diagnostics/retest/native-review-packet/native-review-packet.json")
    animator_parameters_path = Path("diagnostics/retest/native-review-packet/animator-controller-parameters.json")
    if animator_parameters_path.is_file():
        animator_parameters = json.loads(animator_parameters_path.read_text(encoding="utf-8"))
        sections += ["", "## Serialized original AnimatorController parameters", ""]
        for controller in animator_parameters:
            sections.append(
                "- {} (path ID {}): {}".format(
                    controller.get("name"), controller.get("path_id"),
                    controller.get("parameters", [])
                )
            )
    assetripper_assets = Path("diagnostics/assetripper-export/ExportedProject/Assets")
    if assetripper_assets.is_dir():
        sections += ["", "## Original Player prefab and serialized references", ""]
        sections += inspect_player_prefab_serialization(assetripper_assets)
        sections += ["", "## AssetRipper AnimatorController YAML parameters", ""]
        controller_files = sorted(assetripper_assets.rglob("*.controller"))
        for controller_path in controller_files:
            controller_name, parameters = extract_controller_yaml_parameters(controller_path)
            if parameters or controller_name.lower() in {"kt_state", "king", "player"}:
                sections.append(
                    "- {} ({}): {}".format(
                        controller_name,
                        controller_path.relative_to(assetripper_assets),
                        parameters
                    )
                )
        sections.append("")
    if retest_packet_path.is_file():
        packet = json.loads(retest_packet_path.read_text(encoding="utf-8"))
        extra_methods = {"StartBall", "FootStep", "Reset", "Spawn", "LateUpdate",
                         "Kick", "Keke", "LastPunch", "Love", "SlowMotion",
                         "ApparitionComplete", "EndBall", "StartMove",
                         "UpdateInteractivity", "IsDead", "GetInteractivity",
                         "<Awake>b__102_0"}
        extra_shoot_methods = {"LastPoint", "Init", "Grap", "MoveHook", "ApplyHook",
                               "CheckMiddlePoints", "LinecastAll", "GetAllPoints"}
        sections += ["", "## Additional native-backed Player and Shoot methods", ""]
        for item in packet:
            class_name = item.get("class")
            method_name = item.get("method")
            if not (
                (class_name == "Player" and method_name in extra_methods)
                or (class_name == "Shoot" and method_name in extra_shoot_methods)
            ):
                continue
            sections += [
                "### {}.{}({}) — RVA {}".format(
                    class_name, method_name, item.get("parameters", ""), item.get("rva")
                ), "",
                "- Source audit: {}".format(item.get("source_audit")),
                "- Native instructions: {}".format(item.get("instruction_count")),
                "- Static strings: {}".format(item.get("static_string_references", [])),
                "- Static floats: {}".format(item.get("static_float_references", [])),
                "- Unresolved call mappings: {}".format(item.get("unresolved_call_targets", [])),
                "",
                "RECOVERED C# BODY:",
                item.get("source_body", ""),
                "",
                "ORIGINAL GHIDRA PSEUDOCODE:",
                item.get("native_pseudocode", ""),
                "",
                "ORIGINAL ARM64 DISASSEMBLY:",
                item.get("native_disassembly", ""),
                "",
            ]
    if DUMP.is_file():
        dump_text = DUMP.read_text(encoding="utf-8", errors="replace")
        dump_method_index = build_dump_method_index(dump_text)
        sections += ["", "## Native helper address resolution", ""]
        for target in ("00a00008", "009dce7c", "00705844", "00ae48d0", "00ae4838", "007139f4"):
            resolved = resolve_dump_target(target, dump_method_index)
            sections.append("FUN_{} -> {}".format(target, resolved))
        player_layout = dump_class_body(dump_text, "Player", "MonoBehaviour")
        player_api_methods = sorted(
            (rva, row)
            for rva, rows in dump_method_index.items()
            for row in rows if row.get("type") == "Player"
        )
        sections += ["", "## Original Player method RVA index", ""]
        for rva, row in player_api_methods:
            sections.append("{} — {}".format(hex(rva), row.get("declaration")))
        sections.append("")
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
