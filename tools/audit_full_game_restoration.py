#!/usr/bin/env python3
"""Whole-game restoration coverage across gameplay, UI, progression, audio and assets.

This is an evidence inventory, not a runtime-readiness declaration. It never
promotes code or marks a game playable; it organizes the recovery queue across
all original game systems.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path("diagnostics")
RESTORED = {
    "restored_from_verified_source",
    "restored_from_native_reviewed_source",
    "already_restored",
    "already_restored_auto_property",
    "already_restored_constant_override",
    "restored_from_verified_native",
    "restored_core_from_verified_native",
    "corrected_from_verified_native",
}
DOMAINS = {
    "player_and_combat": {"Player"},
    "tongue_and_physics": {"Shoot"},
    "game_flow_and_levels": {"GameState", "Level", "KingTongueMain", "LevelData", "WaveData", "WaveMobData", "KPI"},
    "enemy_ai_and_spawning": {"Mob", "WalkingMob", "FlyingMob", "TargetingMob", "MobPortal", "Element", "Resetable", "FirePreview"},
    "world_objects_and_hazards": {"Portal", "Bumper", "InfiniteSpike", "Banana", "Bananaballon", "Bananabunker", "Bananacopter", "BananaDino", "Bananagrenade", "Bananapichon", "Bananazooka", "Banazai"},
    "camera_and_feedback": {"Camera2D", "Feedback", "MobScore"},
    "menus_ui_and_tutorial": {"Home", "SoundButton", "LoadingScreen", "LevelSelect", "Tutorial", "Victory", "Score", "Timer", "Pause", "PowerFeedback"},
    "save_and_progression": {"Save"},
    "audio_and_sound": {"SoundManager", "SoundExtensions", "FMODOneShotEventEmitter", "FMODUtils"},
    "settings_and_shared_support": {"Settings", "PathAttribute", "GameplayTweaker"},
}
DOMAIN_ORDER = list(DOMAINS)


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def count_files(root: Path, pattern: str) -> int:
    return sum(1 for _ in root.rglob(pattern)) if root.is_dir() else 0


def build_report(root: Path = ROOT) -> dict:
    cross = read_json(root / "cross-system-gameplay-audit/cross-system-gameplay-audit.json")
    restoration = read_json(root / "verified-gameplay-restoration.json")
    auto_properties = read_json(root / "verified-auto-property-accessors.json")
    constant_overrides = read_json(root / "verified-constant-overrides.json")
    save_progression = read_json(root / "verified-save-progression-restoration.json")
    game_state = read_json(root / "verified-game-state-restoration.json")
    scene_inventory = read_json(root / "assetripper-scene-script-inventory.json")
    methods = cross.get("methods", [])
    restored_rows = restoration.get("methods", [])
    restored_lookup = {
        (str(row.get("class")), str(row.get("method")), str(row.get("parameters", "")).strip()): row
        for row in restored_rows
    }
    auto_property_rows = auto_properties.get("methods", [])
    for row in auto_property_rows:
        key = (str(row.get("class")), str(row.get("method")), str(row.get("parameters", "")).strip())
        restored_lookup[key] = {"status": row.get("status", "already_restored_auto_property")}
    constant_override_rows = constant_overrides.get("methods", [])
    for row in constant_override_rows:
        key = (str(row.get("class")), str(row.get("method")), str(row.get("parameters", "")).strip())
        restored_lookup[key] = {"status": "already_restored_constant_override"}
    save_progression_rows = save_progression.get("methods", [])
    for row in save_progression_rows:
        key = (str(row.get("class")), str(row.get("method")), str(row.get("parameters", "")).strip())
        restored_lookup[key] = {"status": row.get("status", "restored_from_verified_native")}
    game_state_rows = game_state.get("methods", [])
    for row in game_state_rows:
        key = (str(row.get("class")), str(row.get("method")), str(row.get("parameters", "")).strip())
        restored_lookup[key] = {"status": row.get("status", "restored_from_verified_native")}

    domain_rows = []
    recovery_queue = []
    for domain in DOMAIN_ORDER:
        classes = DOMAINS[domain]
        rows = [row for row in methods if str(row.get("class", "")).split(".")[0] in classes]
        restored_count = 0
        native_count = 0
        clean_count = 0
        pending = []
        for row in rows:
            key = (str(row.get("class")), str(row.get("method")), str(row.get("parameters", "")).strip())
            restoration_row = restored_lookup.get(key, {})
            status = restoration_row.get("status", row.get("restoration_status", "not_restored"))
            is_restored = status in RESTORED
            native_verified = row.get("native_verified") is True
            source_clean = row.get("source_audit") == "no_decompiler_markers"
            restored_count += int(is_restored)
            native_count += int(native_verified)
            clean_count += int(source_clean)
            if not is_restored:
                item = {
                    "domain": domain,
                    "class": row.get("class"),
                    "method": row.get("method"),
                    "parameters": row.get("parameters", ""),
                    "rva": row.get("rva", ""),
                    "source_audit": row.get("source_audit", "missing_or_ambiguous"),
                    "native_verified": native_verified,
                    "restoration_status": status,
                }
                pending.append(item)
                recovery_queue.append(item)
        domain_rows.append({
            "domain": domain,
            "classes": sorted({str(row.get("class")) for row in rows}),
            "method_count": len(rows),
            "restored_count": restored_count,
            "native_verified_count": native_count,
            "source_clean_count": clean_count,
            "pending_count": len(rows) - restored_count,
            "coverage_percent": round(100 * restored_count / len(rows), 1) if rows else 0.0,
            "status": "complete_in_method_inventory" if rows and restored_count == len(rows) else ("evidence_available" if native_count else "needs_forensics"),
        })

    recovery_queue.sort(key=lambda row: (
        DOMAIN_ORDER.index(row["domain"]),
        not row["native_verified"],
        row["source_audit"] != "no_decompiler_markers",
        row["class"], row["method"], row["parameters"],
    ))

    assets = root / "assetripper-export/ExportedProject/Assets"
    unity_project = root / "reconstructed-project/UnityProject/Assets"
    asset_counts = {
        "scenes": count_files(assets, "*.unity"),
        "prefabs": count_files(assets, "*.prefab"),
        "animation_clips": count_files(assets, "*.anim"),
        "animator_controllers": count_files(assets, "*.controller"),
        "sprites": count_files(assets, "*.png") + count_files(assets, "*.jpg"),
        "audio_banks": count_files(assets, "*.bank"),
        "unity_project_scripts": count_files(unity_project, "*.cs"),
    }

    total_methods = sum(row["method_count"] for row in domain_rows)
    total_restored = sum(row["restored_count"] for row in domain_rows)
    total_native = sum(row["native_verified_count"] for row in domain_rows)
    pending_domains = [row["domain"] for row in domain_rows if row["pending_count"]]
    return {
        "format": "king-tongue-whole-game-restoration-audit-v1",
        "status": "diagnostic_only",
        "playable": False,
        "auto_property_accessor_count": len(auto_property_rows),
        "verified_constant_override_count": len(constant_override_rows),
        "verified_save_progression_method_count": len(save_progression_rows),
        "verified_game_state_method_count": len(game_state_rows),
        "method_coverage": {
            "total_core_methods": total_methods,
            "restored_methods": total_restored,
            "native_verified_methods": total_native,
            "pending_methods": total_methods - total_restored,
            "coverage_percent": round(100 * total_restored / total_methods, 1) if total_methods else 0.0,
        },
        "domains": domain_rows,
        "assets": asset_counts,
        "serialized_scene_script_components": scene_inventory.get("mono_behaviour_component_count", 0),
        "persistent_ui_event_calls": scene_inventory.get("persistent_ui_event_count", 0),
        "recovery_queue": recovery_queue,
        "blockers": [
            "Method restoration coverage is not equivalent to a working Unity runtime.",
            "Every domain with pending methods still needs source/native recovery or explicit runtime verification.",
            "Original scene, prefab, Animator, physics, audio, save and UI wiring must be validated in Unity.",
            "A real Unity WebGL build and browser smoke test are still required before a Playtest can be offered.",
        ],
        "pending_domains": pending_domains,
    }


def main() -> None:
    report = build_report()
    out = ROOT / "whole-game-restoration-audit"
    out.mkdir(parents=True, exist_ok=True)
    (out / "whole-game-restoration-audit.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "# Whole-game King Tongue restoration audit",
        "",
        "- Status: diagnostic only; not a playable build",
        f"- Core methods restored: **{report['method_coverage']['restored_methods']}/{report['method_coverage']['total_core_methods']}**",
        f"- Native-verified methods: **{report['method_coverage']['native_verified_methods']}**",
        f"- Verified auto-property accessors: **{report['auto_property_accessor_count']}**",
        f"- Verified constant override corrections: **{report['verified_constant_override_count']}**",
        f"- Pending methods: **{report['method_coverage']['pending_methods']}**",
        "",
        "| Game system | Methods | Restored | Native verified | Pending | Coverage |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in report["domains"]:
        lines.append(
            f"| {row['domain']} | {row['method_count']} | {row['restored_count']} | "
            f"{row['native_verified_count']} | {row['pending_count']} | {row['coverage_percent']}% |"
        )
    lines += ["", "## Original asset inventory", ""]
    lines += [f"- {name.replace('_', ' ')}: **{count}**" for name, count in report["assets"].items()]
    lines += [
        f"- Serialized scene-script components: **{report['serialized_scene_script_components']}**",
        f"- Persistent UI event calls: **{report['persistent_ui_event_calls']}**",
        "",
        "## Recovery queue (first 100)",
        "",
    ]
    lines += [
        f"- {row['domain']} · {row['class']}.{row['method']}({row['parameters']}) — "
        f"native verified: {row['native_verified']}; source: {row['source_audit']}"
        for row in report["recovery_queue"][:100]
    ]
    lines += ["", "## Readiness boundary", "", *[f"- {item}" for item in report["blockers"]], ""]
    (out / "whole-game-restoration-audit.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
