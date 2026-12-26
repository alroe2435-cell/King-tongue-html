#!/usr/bin/env python3
"""Evidence-linked audit of the original King Tongue Player controller."""
import json
import re
from pathlib import Path

ROOT = Path("diagnostics")


def load(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def method_name(signature):
    left = signature.split("(", 1)[0].strip()
    return left.split()[-1] if left else ""


def method_parameters(signature):
    match = re.search(r"\((.*)\)", signature)
    return match.group(1).strip() if match else ""


def normalize_parameters(parameters):
    return re.sub(r"\s+", " ", (parameters or "").strip())


def collect_methods_by_short_type_name(types, short_name):
    """Collect deduplicated method rows from all exact short-name type matches."""
    matches = [
        item for item in types
        if str(item.get("name", "")).rsplit(".", 1)[-1] == short_name
    ]
    methods = []
    seen = set()
    for type_row in matches:
        for method in type_row.get("methods", []):
            key = (
                str(method.get("signature", "")),
                str(method.get("rva", "")),
            )
            if key in seen:
                continue
            seen.add(key)
            methods.append(method)
    return methods, [str(item.get("name", "")) for item in matches]


def exact_audit_row(rows, class_name, signature):
    name = method_name(signature)
    params = normalize_parameters(method_parameters(signature))
    matches = [
        row for row in rows
        if row.get("class") == class_name
        and row.get("name") == name
        and normalize_parameters(row.get("parameters", "")) == params
    ]
    return matches[0] if len(matches) == 1 else {}


def main():
    api = load(ROOT / "il2cpp-game-api.json")
    native = load(ROOT / "native-gameplay-disassembly/native-gameplay-disassembly.json")
    ghidra = load(ROOT / "ghidra-gameplay/ghidra-gameplay-summary.json")
    audit = load(ROOT / "gameplay-source-audit/gameplay-source-audit.json")
    player_methods, player_type_matches = collect_methods_by_short_type_name(
        api.get("types", []), "Player"
    )
    native_rows = native.get("methods", [])
    ghidra_rows = ghidra.get("methods", [])
    audit_rows = audit.get("methods", [])
    critical = {
        "Awake", "Start", "FixedUpdate", "Update", "LateUpdate", "Spawn", "Reset",
        "UpdateRotation", "StartMove", "Punch", "StartPunch", "EndPunch",
        "StartHook", "StopHook", "ActivatePower", "OnCollisionEnter2D"
    }
    rows = []
    for item in player_methods:
        signature = item.get("signature", "")
        name = method_name(signature)
        if name not in critical:
            continue
        rva = item.get("rva")
        n_matches = [x for x in native_rows if x.get("class") == "Player" and x.get("rva") == rva]
        g_matches = [x for x in ghidra_rows if x.get("class") == "Player" and x.get("rva") == rva]
        n = n_matches[0] if len(n_matches) == 1 else {}
        g = g_matches[0] if len(g_matches) == 1 else {}
        a = exact_audit_row(audit_rows, "Player", signature)
        rows.append({
            "method": name, "signature": signature, "parameters": method_parameters(signature), "rva": rva,
            "native_instructions": n.get("instruction_count", 0),
            "ghidra_status": g.get("status", "not_selected_or_missing"),
            "native_bytes_match": bool(g.get("first_instruction_bytes_match")),
            "instruction_count_matches": bool(g.get("instruction_count_matches")),
            "source_audit": a.get("triage", "not_audited"),
            "ghidra_output": g.get("output")
        })
    rows.sort(key=lambda x: (x["method"], x["rva"] or ""))
    native_count = sum(x["native_instructions"] > 0 for x in rows)
    ghidra_count = sum(x["ghidra_status"] == "decompiled" and x["native_bytes_match"] and x["instruction_count_matches"] for x in rows)
    clean_count = sum(x["source_audit"] == "no_decompiler_markers" for x in rows)
    target = ROOT / "assetripper-export/ExportedProject/Assets/Scripts/Assembly-CSharp/Player.cs"
    source = ROOT / "decompiled-gameplay/Player.cs"
    report = {
        "format": "king-tongue-original-player-runtime-audit-v2",
        "status": "diagnostic_only",
        "critical_method_count": len(rows),
        "native_disassembly_count": native_count,
        "ghidra_verified_count": ghidra_count,
        "clean_decompiled_source_count": clean_count,
        "assetripper_player_script_present": target.is_file(),
        "decompiled_player_source_present": source.is_file(),
        "player_type_resolution": (
            "unique_short_name_match" if len(player_type_matches) == 1 else
            "merged_duplicate_type_rows" if player_type_matches else
            "missing_type"
        ),
        "player_type_candidates": player_type_matches,
        "controller_runtime_verified": False,
        "methods": rows,
        "limitations": [
            "Native disassembly and matching Ghidra output do not prove complete managed semantics.",
            "Source audit rows are joined by exact method parameter signature; ambiguous overload matches are left unaudited.",
            "Player.StartMove is a state transition and does not establish the movement physics loop.",
            "This report does not restore missing method bodies or Unity lifecycle, input, Rigidbody2D, Animator, or scene wiring.",
            "No GameplayRuntimeStatus.json is created and the genuine WebGL readiness gate remains closed."
        ]
    }
    out = ROOT / "player-runtime-audit"
    out.mkdir(parents=True, exist_ok=True)
    (out / "player-runtime-audit.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Original King Tongue Player controller audit", "",
        "- Status: diagnostic only; not a playable controller",
        f"- Critical Player methods: {len(rows)}",
        f"- Methods with native ARM64 disassembly: {native_count}/{len(rows)}",
        f"- Methods with matching Ghidra output: {ghidra_count}/{len(rows)}",
        f"- Methods with clean recovered C#: {clean_count}/{len(rows)}",
        f"- AssetRipper Player.cs present: {target.is_file()}",
        f"- Decompiled Player source present: {source.is_file()}",
        f"- Player API type resolution: {report['player_type_resolution']}",
        f"- Player API type candidates: {len(player_type_matches)}",
        f"- Deduplicated Player API methods: {len(player_methods)}",
        "- Controller runtime verified: false", "",
        "| Method | Signature | RVA | ARM64 instructions | Ghidra | C# audit |",
        "|---|---|---|---:|---|---|"
    ]
    for x in rows:
        lines.append(f"| {x['method']} | {x['signature']} | {x['rva'] or ''} | {x['native_instructions']} | {x['ghidra_status']} | {x['source_audit']} |")
    lines += ["", "## Safety boundary", *[f"- {x}" for x in report["limitations"]], ""]
    (out / "player-runtime-audit.md").write_text("\n".join(lines), encoding="utf-8")
    snippets = ["# Original Player movement native pseudocode", ""]
    for x in rows:
        if not x.get("ghidra_output"):
            continue
        path = ROOT / "ghidra-gameplay" / x["ghidra_output"]
        if path.is_file():
            snippets += [f"## Player.{x['method']} ({x['rva']})", "", path.read_text(encoding="utf-8", errors="replace")[:10000], ""]
    (out / "player-movement-native-pseudocode.txt").write_text("\n".join(snippets), encoding="utf-8")
    print("\n".join(lines))
    print("Native pseudocode excerpts:", sum(1 for x in rows if x.get("ghidra_output") and (ROOT / "ghidra-gameplay" / x["ghidra_output"]).is_file()))


if __name__ == "__main__":
    main()
