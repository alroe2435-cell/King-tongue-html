#!/usr/bin/env python3
"""Reapply current evidence-gated restorations to the latest successful forensic artifact."""
from pathlib import Path
import json
import re

from restore_verified_gameplay_methods import dump_class_body, find_method, main as restore_main
from disassemble_gameplay_methods import FULL_AUDIT_CLASSES

ROOT = Path("diagnostics")
EXPORT = ROOT / "assetripper-export/ExportedProject/Assets/Scripts/Assembly-CSharp"


def empty_method(path: Path, name: str, parameters: str = "") -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    found = find_method(text, name, parameters)
    if not found:
        raise SystemExit(f"Could not locate {path.name}.{name}{parameters}.")
    _, opening, closing = found
    text = text[:opening + 1] + "\n" + text[closing:]
    path.write_text(text, encoding="utf-8")


def method_body(path: Path, name: str, parameters: str = "") -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    found = find_method(text, name, parameters)
    if not found:
        raise SystemExit(f"Could not verify {path.name}.{name}{parameters}.")
    _, opening, closing = found
    return text[opening + 1:closing]


def write_native_review_packet():
    audit_path = ROOT / "gameplay-source-audit/gameplay-source-audit.json"
    native_path = ROOT / "ghidra-gameplay/ghidra-gameplay-summary.json"
    source_dir = ROOT / "decompiled-gameplay"
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    native = json.loads(native_path.read_text(encoding="utf-8"))
    api_path = ROOT / "il2cpp-game-api.json"
    api = json.loads(api_path.read_text(encoding="utf-8"))
    api_by_rva = {}
    for type_row in api.get("types", []):
        for method_row in type_row.get("methods", []):
            raw_rva = str(method_row.get("rva") or "")
            if raw_rva:
                api_by_rva.setdefault(raw_rva.lower().replace("0x", "").lstrip("0"), []).append({
                    "class": str(type_row.get("name", "")).split(".")[-1],
                    "signature": method_row.get("signature", ""),
                    "rva": raw_rva,
                })
    for type_row in api.get("types", []):
        short_name = str(type_row.get("name", "")).split(".")[-1]
        if short_name in {"Feedback", "MobPortal", "Portal", "Bumper", "InfiniteSpike"}:
            print("API TYPE FIELDS {}: {}".format(
                short_name, " | ".join(type_row.get("fields", []))))
    animator_controllers = []
    animator_inventory_path = ROOT / "unity-monobehaviour-inventory.json"
    if animator_inventory_path.is_file():
        animator_inventory = json.loads(animator_inventory_path.read_text(encoding="utf-8"))
        animator_controllers = animator_inventory.get("animator_controllers", [])
        for controller in animator_controllers:
            parameters = controller.get("parameters", [])
            if parameters:
                print("ANIMATOR CONTROLLER {} path_id={} PARAMETERS {}".format(
                    controller.get("name"), controller.get("path_id"), parameters))
    disassembly_path = ROOT / "native-gameplay-disassembly/native-gameplay-disassembly.json"
    disassembly = json.loads(disassembly_path.read_text(encoding="utf-8")) if disassembly_path.is_file() else {}
    full_review_classes = FULL_AUDIT_CLASSES
    review_targets = {
        "Player": {"Awake", "Update", "LateUpdate", "UpdateRotation", "Punch", "Keke", "LastPunch", "StartPunch", "StartHook", "StopHook", "ActivatePower", "OnCollisionEnter2D"},
        "Shoot": {"LastPoint", "FirstPoint", "Update", "LateUpdate", "FixedUpdate", "IsHooked", "ApplyHook", "MoveHook", "CheckMiddlePoints", "Grap"},
        "GameState": {"Awake", "Start", "Next", "DoRestart", "Collect", "OnQuit"},
        "Level": {"Awake", "Start", "OnDestroy"},
        "Mob": {"Awake", "Start", "Update", "FixedUpdate", "SetProjectile", "OnCollisionEnter2D"},
        "Camera2D": {"Awake", "LateUpdate", "FitPosition", "SetAspectRatio", "Shake"},
        "Banana": {"Init", "LateUpdate", "Reset"},
    }
    rows = []
    for row in audit.get("methods", []):
        class_name, method_name = row.get("class"), row.get("name")
        rvas = sorted(set(str(value) for value in row.get("api_rvas", []) if value))
        normalized_own_rvas = {value.lower().replace("0x", "").lstrip("0") for value in rvas}
        if class_name not in full_review_classes and method_name not in review_targets.get(class_name, set()) and not normalized_own_rvas.intersection({"8d6bbc", "8f2384", "903774", "90d6d8"}):
            continue
        if len(rvas) != 1:
            continue
        matches = [item for item in native.get("methods", [])
                   if item.get("class") == class_name and str(item.get("rva")) == rvas[0]
                   and item.get("status") == "decompiled"
                   and item.get("first_instruction_bytes_match") is True
                   and item.get("instruction_count_matches") is True]
        if len(matches) != 1:
            continue
        disassembly_matches = [item for item in disassembly.get("methods", [])
                               if item.get("class") == class_name and str(item.get("rva")) == rvas[0]]
        source_path = source_dir / f"{class_name}.cs"
        source_text = source_path.read_text(encoding="utf-8", errors="replace") if source_path.is_file() else ""
        found = find_method(source_text, method_name, row.get("parameters", "")) if source_text else None
        source_body = ""
        source_body_status = "not_recovered_by_cpp2il"
        if found:
            _, opening, closing = found
            source_body = source_text[opening + 1:closing].strip()
            source_body_status = "recovered"
        ghidra_path = ROOT / "ghidra-gameplay" / str(matches[0].get("output", ""))
        if not ghidra_path.is_file():
            continue
        unresolved_call_targets = []
        for target_rva in re.findall(r"Method not found @([0-9A-Fa-f]+)", source_body):
            normalized = target_rva.lower().lstrip("0")
            unresolved_call_targets.append({
                "rva": "0x" + target_rva.upper(),
                "api_matches": api_by_rva.get(normalized, []),
            })
        rows.append({
            "class": class_name, "method": method_name,
            "parameters": row.get("parameters", ""), "rva": rvas[0],
            "source_audit": row.get("triage"),
            "source_body_status": source_body_status,
            "unresolved_call_targets": unresolved_call_targets,
            "instruction_count": matches[0].get("expected_instruction_count"),
            "static_string_references": matches[0].get("static_string_references", []),
            "static_float_references": matches[0].get("static_float_references", []),
            "native_disassembly": disassembly_matches[0].get("disassembly", "") if len(disassembly_matches) == 1 else "",
            "source_body": source_body,
            "native_pseudocode": ghidra_path.read_text(encoding="utf-8", errors="replace").strip(),
        })
    for native_row in native.get("methods", []):
        if native_row.get("class") != "UnresolvedCallTarget":
            continue
        target_rva = str(native_row.get("rva", ""))
        target_name = "CallTarget_" + target_rva.replace("0x", "").upper()
        ghidra_path = ROOT / "ghidra-gameplay" / str(native_row.get("output", ""))
        if not ghidra_path.is_file():
            continue
        disassembly_matches = [item for item in disassembly.get("methods", [])
                               if item.get("class") == "UnresolvedCallTarget"
                               and str(item.get("rva")) == target_rva]
        rows.append({
            "class": "UnresolvedCallTarget", "method": target_name, "parameters": "",
            "rva": target_rva, "source_audit": "synthetic_native_target",
            "instruction_count": native_row.get("expected_instruction_count"),
            "static_string_references": native_row.get("static_string_references", []),
            "static_float_references": native_row.get("static_float_references", []),
            "native_disassembly": disassembly_matches[0].get("disassembly", "") if len(disassembly_matches) == 1 else "",
            "source_body": "",
            "native_pseudocode": ghidra_path.read_text(encoding="utf-8", errors="replace").strip(),
            "unresolved_call_targets": [],
        })
    rows.sort(key=lambda item: (item["class"], item["method"], item["parameters"]))
    out = ROOT / "native-review-packet"
    out.mkdir(parents=True, exist_ok=True)
    (out / "native-review-packet.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    (out / "animator-controller-parameters.json").write_text(
        json.dumps(animator_controllers, indent=2) + "\n", encoding="utf-8")
    lines = ["# Native-backed gameplay review packet", "",
             f"- Methods included: **{len(rows)}**",
             f"- AnimatorControllers inspected: **{len(animator_controllers)}**",
             "- Entries require exact class/signature/RVA joins and matching native bytes/instruction counts.", "",
             "## Original AnimatorController parameters", ""]
    for controller in animator_controllers:
        if controller.get("parameters"):
            lines.append("- {}: {}".format(controller.get("name"), controller.get("parameters")))
    lines.append("")
    for item in rows:
        lines += [f"## {item['class']}.{item['method']}({item['parameters']})",
                  f"- RVA: {item['rva']}", f"- Source audit: {item['source_audit']}",
                  f"- Native instructions: {item['instruction_count']}",
                  "### Unresolved call-target API mapping",
                  *["    {} -> {}".format(call.get("rva"), call.get("api_matches"))
                    for call in item["unresolved_call_targets"]],
                  "### Resolved original IL2CPP strings",
                  *["    {} = {}".format(row.get("symbol"), row.get("string"))
                    for row in item["static_string_references"] if row.get("status") == "resolved"],
                  "### Resolved original native constants",
                  *["    {} = {}".format(row.get("symbol"), row.get("value"))
                    for row in item["static_float_references"] if row.get("status") == "resolved"],
                  "",
                  "### Recovered C# body", *["    " + line for line in item["source_body"].splitlines()], "",
                  "### Original ARM64 Ghidra pseudocode", *["    " + line for line in item["native_pseudocode"].splitlines()], "",
                  "### Original ARM64 disassembly", *["    " + line for line in item["native_disassembly"].splitlines()], ""]
    (out / "native-review-packet.md").write_text("\n".join(lines), encoding="utf-8")
    print("NATIVE REVIEW PACKET METHODS:", len(rows))
    for item in rows:
        print("REVIEW {}.{}({}) RVA={} source={} instructions={}".format(
            item["class"], item["method"], item["parameters"], item["rva"],
            item["source_audit"], item["instruction_count"]))
        for call in item["unresolved_call_targets"]:
            print("UNRESOLVED CALL MAP {}.{} {} -> {}".format(
                item["class"], item["method"], call.get("rva"), call.get("api_matches")))
        for string_row in item["static_string_references"]:
            if string_row.get("status") == "resolved":
                print("RESOLVED STRING {}.{} {} = {}".format(
                    item["class"], item["method"], string_row.get("symbol"), string_row.get("string")))
            elif item["class"] in {"Player", "Shoot", "Feedback", "Camera2D"}:
                print("STRING REF {}.{} {} status={} path={} pointer={} direct={}".format(
                    item["class"], item["method"], string_row.get("symbol"),
                    string_row.get("status"), string_row.get("resolution_path"),
                    string_row.get("pointer_value"), string_row.get("direct_status"),
                    string_row.get("pointer_target_status"), string_row.get("symbol_target_data_type"),
                    string_row.get("pointer_target_data_type")))
        for float_row in item["static_float_references"]:
            if float_row.get("status") == "resolved":
                print("RESOLVED FLOAT {}.{} {} = {}".format(
                    item["class"], item["method"], float_row.get("symbol"), float_row.get("value")))
            elif item["class"] in {"Player", "Shoot", "Camera2D"}:
                print("FLOAT REF {}.{} {} status={}".format(
                    item["class"], item["method"], float_row.get("symbol"), float_row.get("status")))
    for item in rows:
        if item["class"] == "UnresolvedCallTarget":
            print("===== SYNTHETIC NATIVE CALL TARGET {} =====".format(item["rva"]))
            print(item["native_pseudocode"][:7000])
            print(item["native_disassembly"][:9000])
    for item in rows:
        if item["class"] == "Player" and item["method"] in {"Update", "Awake", "UpdateRotation", "Punch", "Keke", "LastPunch", "StartPunch", "StartHook", "StopHook", "ActivatePower", "OnCollisionEnter2D"}:
            print("===== REVIEW CANDIDATE {}.{} ({}) C# =====".format(item["class"], item["method"], item["rva"]))
            source_limit = 18000 if item["method"] == "Update" else 10000
            native_limit = 28000 if item["method"] == "Update" else (14000 if item["method"] == "OnCollisionEnter2D" else 10000)
            print(item["source_body"][:source_limit])
            print("===== REVIEW CANDIDATE {}.{} ({}) NATIVE =====".format(item["class"], item["method"], item["rva"]))
            print(item["native_pseudocode"][:native_limit])
            if item["method"] in {"Update", "UpdateRotation", "Punch", "Keke", "LastPunch", "StartPunch", "StopHook", "StartHook", "OnCollisionEnter2D"}:
                print("===== ORIGINAL ARM64 DISASSEMBLY {}.{} =====".format(item["class"], item["method"]))
                disassembly_limit = 36000 if item["method"] == "Update" else 18000
                print(item["native_disassembly"][:disassembly_limit])
        if item["class"] == "Camera2D" and item["method"] == "SetAspectRatio":
            print("===== ORIGINAL ARM64 DISASSEMBLY Camera2D.SetAspectRatio =====")
            print(item["native_disassembly"][:6000])
    review_non_player = {
        ("Shoot", "LastPoint"), ("Shoot", "ApplyHook"), ("Shoot", "MoveHook"),
        ("Shoot", "CheckMiddlePoints"), ("Shoot", "Grap"),
        ("GameState", "DoRestart"), ("Level", "Start"),
        ("Mob", "Awake"), ("Mob", "OnCollisionEnter2D"), ("Camera2D", "Awake"),
        ("Camera2D", "SetAspectRatio"), ("Banana", "Init"), ("Banana", "LateUpdate"),
    }
    for item in rows:
        if (item["class"], item["method"]) in review_non_player:
            print("===== REVIEW CANDIDATE {}.{} ({}) C# =====".format(item["class"], item["method"], item["rva"]))
            print(item["source_body"][:3500] if item["source_body"] else "No exact recovered C# body; native evidence retained.")
            print("===== REVIEW CANDIDATE {}.{} ({}) NATIVE =====".format(item["class"], item["method"], item["rva"]))
            print(item["native_pseudocode"][:9000])
            if item["class"] == "Shoot":
                print("===== ORIGINAL ARM64 DISASSEMBLY Shoot.{} =====".format(item["method"]))
                print(item["native_disassembly"][:14000])
    dump_path = ROOT / "il2cpp-dump/arm64-v8a/dump.cs"
    dump = dump_path.read_text(encoding="utf-8", errors="replace") if dump_path.is_file() else ""
    class_bases = {
        "Player": "MonoBehaviour", "Shoot": "MonoBehaviour", "GameState": "MonoBehaviour",
        "Level": "MonoBehaviour", "Mob": "Element", "Camera2D": "MonoBehaviour", "Banana": "MonoBehaviour",
        "KingTongueMain": "MonoBehaviour", "Feedback": "MonoBehaviour",
        "WalkingMob": "Mob", "FlyingMob": "Mob", "TargetingMob": "Mob",
        "MobPortal": "MonoBehaviour", "Portal": "MonoBehaviour", "Bumper": "MonoBehaviour",
        "InfiniteSpike": "MonoBehaviour",
        "Home": "MonoBehaviour", "SoundButton": "MonoBehaviour", "Save": "MonoBehaviour",
        "LoadingScreen": "MonoBehaviour", "PathAttribute": "PropertyAttribute",
        "SoundExtensions": "object", "FMODOneShotEventEmitter": "MonoBehaviour",
        "FMODUtils": "object", "SoundManager": "MonoBehaviour", "Settings": "MonoBehaviour",
        "LevelSelect": "MonoBehaviour", "Tutorial": "MonoBehaviour", "Victory": "MonoBehaviour",
    }
    for class_name, fallback_base in class_bases.items():
        declaration = re.search(
            r"(?m)^(?:public|internal) (?:abstract |sealed |static |partial )*class " + re.escape(class_name) + r"\s*:\s*([^\n]+)",
            dump,
        )
        base_name = declaration.group(1).strip() if declaration else fallback_base
        class_text = dump_class_body(dump, class_name, base_name)
        fields = re.findall(r"(?m)^\s*(?:public|private|protected|internal)\s+.+?\s+([^\s;]+)\s*;\s*//\s*(0x[0-9A-Fa-f]+)", class_text)
        print("CLASS BASE {}: {}".format(class_name, base_name if declaration else "not found"))
        print("FIELD OFFSETS {}: ".format(class_name) + ", ".join("{}={}".format(name, offset) for name, offset in fields))

def main():
    player = EXPORT / "Player.cs"
    game_state = EXPORT / "GameState.cs"
    if not player.is_file() or not game_state.is_file():
        raise SystemExit("The forensic artifact is missing original Player.cs or GameState.cs.")

    # Rebuild from pristine decompiled source on every retest; OnQuit is
    # reapplied only through its explicit native-reviewed restoration spec.
    empty_method(game_state, "OnQuit")
    restore_main()
    write_native_review_packet()

    fixed_update = method_body(player, "FixedUpdate")
    if "velocity.normalized" not in fixed_update or "normalizedVelocity * speedLimit" not in fixed_update:
        raise SystemExit("Player.FixedUpdate did not receive the expected native-reviewed velocity clamp.")
    on_quit = method_body(game_state, "OnQuit").strip()
    if on_quit != "KPI.LevelQuit(level__BackingField, player, currentWave, maxStreak);":
        raise SystemExit("GameState.OnQuit did not receive the exact native-reviewed KPI.LevelQuit forwarding body.")
    home = EXPORT / "Home.cs"
    save = EXPORT / "Save.cs"
    on_play = re.sub(r"\s+", " ", method_body(home, "OnPlay")).strip()
    if ('"level" + save.GetNextLevel().ToString()' not in on_play
            or "if (save != null)" not in on_play
            or "if (loadingScreen != null)" not in on_play
            or "KPI.ClickStart();" not in on_play):
        raise SystemExit("Home.OnPlay did not receive the native-reviewed original level navigation and null guards.")
    next_level = re.sub(r"\s+", " ", method_body(save, "GetNextLevel")).strip()
    expected_next_level = "int nextLevel = data.levelCompletedCount + 1; if (nextLevel > 40) { return 0; } return nextLevel;"
    if next_level != expected_next_level:
        raise SystemExit("Save.GetNextLevel did not receive the exact original 40-level rollover logic.")
    fmod_utils = EXPORT / "FMODUtils.cs"
    fmod_play = method_body(
        fmod_utils,
        "Play",
        "Sounds sound, bool update3DAttributes, Dictionary<string, float> parameters, Transform transform",
    )
    if ("getParameter(" not in fmod_play or "setValue(" not in fmod_play
            or "Vector3.zero" not in fmod_play or "AddComponent" in fmod_play
            or "setParameterByName" in fmod_play):
        raise SystemExit("FMODUtils.Play does not match the native parameter/spatial-emitter lifecycle.")
    levels_body = method_body(home, "OnLevels")
    if ("if (levelButton == null)" not in levels_body
            or 'loadingScreen.Load("LevelSelect");' not in levels_body
            or "KPI.ClickLevelMenu();" not in levels_body
            or "if (loadingScreen == null)" not in levels_body):
        raise SystemExit("Home.OnLevels did not preserve the original LevelSelect load and native null guards.")
    credits_body = method_body(home, "OnCredits")
    if ("if (creditsButton == null)" not in credits_body
            or 'loadingScreen.Load("Credits");' not in credits_body
            or "KPI.ScreenVisit(ScreenName.Credits);" not in credits_body
            or "if (loadingScreen == null)" not in credits_body):
        raise SystemExit("Home.OnCredits did not preserve the original Credits load and native null guards.")
    shoot = EXPORT / "Shoot.cs"
    first_point = method_body(shoot, "FirstPoint")
    if "CollectionExtensions.Any(middlePoints)" not in first_point or "return source.transform.position;" not in first_point:
        raise SystemExit("Shoot.FirstPoint did not receive the native-reviewed tether endpoint implementation.")

    print("PASS: Player.FixedUpdate restored from verified ARM64/field evidence.")
    print("PASS: Shoot.FirstPoint restored from verified tether field/native evidence.")
    print("PASS: GameState.OnQuit forwards the four native-verified fields to KPI.LevelQuit.")
    print("PASS: Home.OnPlay restores the original next-level scene navigation.")
    print("PASS: Save.GetNextLevel restores the original 40-level progression rollover.")
    print("PASS: FMODUtils.Play matches the original parameter and spatial-emitter lifecycle.")
    print("PASS: Home.OnLevels and Home.OnCredits preserve original scene loads and null guards.")
    report = json.loads((ROOT / "verified-gameplay-restoration.json").read_text(encoding="utf-8"))
    print("RESTORATION ERRORS:", json.dumps(report.get("errors", []), indent=2))
    shoot_source = ROOT / "decompiled-gameplay/Shoot.cs"
    source_text = shoot_source.read_text(encoding="utf-8", errors="replace")
    audit = json.loads((ROOT / "gameplay-source-audit/gameplay-source-audit.json").read_text(encoding="utf-8"))
    native = json.loads((ROOT / "ghidra-gameplay/ghidra-gameplay-summary.json").read_text(encoding="utf-8"))
    for method_name in ("FirstPoint", "LastPoint"):
        shoot_method = find_method(source_text, method_name, "")
        if shoot_method:
            _, opening, closing = shoot_method
            print(f"===== SHOOT.{method_name.upper()} RECOVERED C# =====")
            print(source_text[opening + 1:closing])
        api_rows = [row for row in audit.get("methods", []) if row.get("class") == "Shoot" and row.get("name") == method_name]
        if len(api_rows) == 1 and len(api_rows[0].get("api_rvas", [])) == 1:
            rva = str(api_rows[0]["api_rvas"][0])
            native_rows = [row for row in native.get("methods", []) if row.get("class") == "Shoot" and str(row.get("rva")) == rva]
            if len(native_rows) == 1:
                pseudocode = ROOT / "ghidra-gameplay" / native_rows[0]["output"]
                print(f"===== SHOOT.{method_name.upper()} ORIGINAL NATIVE PSEUDOCODE =====")
                print(pseudocode.read_text(encoding="utf-8", errors="replace"))
    print((ROOT / "verified-gameplay-restoration.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
