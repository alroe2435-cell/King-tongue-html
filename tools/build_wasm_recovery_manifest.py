#!/usr/bin/env python3
"""Build an evidence-linked manifest for lifting recovered King Tongue methods to WebAssembly.

This deliberately does NOT claim that Ghidra pseudocode or ARM64 machine code is
already portable WASM. It records the exact native evidence, method identity,
call references, and Unity-runtime dependencies needed for a safe port.
"""
from __future__ import annotations
import argparse
import json
import re
from collections import Counter
from pathlib import Path

FUN_RE = re.compile(r"\bFUN_([0-9a-fA-F]{6,16})\b")
SYSTEMS = {
    "Shoot": "tongue_and_hook_physics",
    "Player": "player_controller_and_abilities",
    "GameState": "wave_spawn_and_progression",
    "Level": "level_lifecycle_and_scene_setup",
    "Mob": "enemy_physics_and_collision",
    "Banana": "projectile_and_collectible_behaviour",
    "Camera2D": "camera_follow_and_framing",
    "KingTongueMain": "game_runtime_and_time_scale",
}

def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}

def parse_addr(value):
    try:
        return int(value, 16) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        return None

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", default="diagnostics/ghidra-gameplay/ghidra-gameplay-summary.json")
    ap.add_argument("--script", default="diagnostics/il2cpp-dump/arm64-v8a/script.json")
    ap.add_argument("--disassembly", default="diagnostics/native-gameplay-disassembly/native-gameplay-disassembly.json")
    ap.add_argument("--source", default="diagnostics/decompiled-gameplay")
    ap.add_argument("--output", default="diagnostics/wasm-recovery")
    args = ap.parse_args()

    summary_path = Path(args.summary)
    summary = read_json(summary_path)
    ghidra_dir = summary_path.parent
    script = read_json(Path(args.script))
    disassembly = read_json(Path(args.disassembly))
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    source_dir = Path(args.source)

    # Il2CppDumper records method addresses as ELF RVAs, while Ghidra's
    # FUN_ symbols use relocated program addresses. Map both forms so managed
    # call edges are not incorrectly classified as unresolved native helpers.
    image_base = next(
        (parse_addr(row.get("program_image_base")) for row in summary.get("methods", [])
         if row.get("program_image_base")),
        0,
    )
    address_names: dict[int, set[str]] = {}

    def add_method_address(value, name):
        address = parse_addr(value)
        if address is None:
            return
        address_names.setdefault(address, set()).add(str(name))
        if image_base:
            address_names.setdefault(address + image_base, set()).add(str(name))

    for row in script.get("ScriptMethod", []):
        add_method_address(row.get("Address"), row.get("Name", ""))
    for row in script.get("ScriptMetadataMethod", []):
        add_method_address(row.get("MethodAddress"), row.get("Name", ""))

    disassembly_by_key = {}
    for row in disassembly.get("methods", []):
        key = (str(row.get("class", "")).split(".")[-1], str(row.get("signature", "")))
        disassembly_by_key.setdefault(key, []).append(row)

    functions = []
    total_refs = 0
    exact_refs = 0
    for row in summary.get("methods", []):
        class_name = str(row.get("class", "")).split(".")[-1]
        signature = str(row.get("signature", ""))
        output_name = row.get("output")
        c_path = ghidra_dir / output_name if output_name else None
        c_text = c_path.read_text(encoding="utf-8", errors="replace") if c_path and c_path.is_file() else ""
        refs = sorted({int(x, 16) for x in FUN_RE.findall(c_text)})
        total_refs += len(refs)
        resolved = []
        unresolved = []
        for address in refs:
            names = sorted(x for x in address_names.get(address, set()) if x)
            if names:
                exact_refs += 1
                resolved.append({"address": hex(address), "names": names})
            else:
                unresolved.append(hex(address))
        dis_rows = disassembly_by_key.get((class_name, signature), [])
        source_present = (source_dir / f"{class_name}.cs").is_file()
        status = str(row.get("status", "unknown"))
        byte_verified = bool(row.get("first_instruction_bytes_match")) and bool(row.get("instruction_count_matches"))
        recovered = status == "decompiled" and bool(c_text)
        functions.append({
            "class": class_name, "method": signature, "system": SYSTEMS.get(class_name, "other"),
            "rva": row.get("rva"), "native_status": status, "ghidra_output": output_name,
            "ghidra_c_bytes": len(c_text.encode("utf-8")),
            "native_instruction_count": row.get("expected_instruction_count"),
            "ghidra_instruction_count": row.get("ghidra_instruction_count"),
            "first_instruction_bytes_match": row.get("first_instruction_bytes_match"),
            "instruction_count_matches": row.get("instruction_count_matches"),
            "native_bytes_verified": byte_verified, "decompiled_csharp_file_present": source_present,
            "il2cpp_disassembly_records": len(dis_rows), "call_reference_count": len(refs),
            "resolved_managed_call_references": resolved,
            "unresolved_native_or_runtime_references": unresolved,
            "recovered_native_pseudocode": recovered,
            "unity_runtime_bridge_required": True, "direct_wasm_ready": False,
            "next_action": (
                "identify Unity/IL2CPP runtime dependencies, recover object-field layouts, and implement a tested portable subsystem bridge"
                if recovered else "recover or validate the missing native method body before lifting"
            ),
        })

    counts = Counter(x["native_status"] for x in functions)
    verified = sum(bool(x["native_bytes_verified"]) for x in functions)
    recovered = sum(bool(x["recovered_native_pseudocode"]) for x in functions)
    report = {
        "format": "king-tongue-wasm-recovery-manifest-v1",
        "source_release": "King Tongue Android IL2CPP ARM64",
        "source_script_method_count": len(script.get("ScriptMethod", [])),
        "source_metadata_method_count": len(script.get("ScriptMetadataMethod", [])),
        "ghidra_program_image_base": hex(image_base) if image_base else None,
        "selected_native_method_count": len(functions),
        "native_pseudocode_recovered_count": recovered,
        "native_byte_verified_count": verified,
        "native_method_status_counts": dict(counts),
        "call_reference_count": total_refs,
        "exact_managed_call_reference_count": exact_refs,
        "direct_wasm_ready_count": 0,
        "important_boundary": "ARM64 instructions and Ghidra pseudocode are evidence for reconstruction, not directly executable WebAssembly. UnityEngine calls, IL2CPP object layouts, GC, coroutines, physics, animation and scene services need a compatible runtime or explicit portable replacements.",
        "functions": functions,
    }
    (output / "wasm-recovery-manifest.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# King Tongue — WebAssembly recovery manifest", "",
        "This report links each recovered gameplay method to its original ARM64 address, Ghidra pseudocode, IL2CPP metadata, and decompiled C# source.",
        "It does not treat pseudocode or ARM64 as already-compiled WebAssembly.", "",
        f"- Selected native methods: **{len(functions)}**",
        f"- Ghidra pseudocode recovered: **{recovered}**",
        f"- First-instruction bytes and instruction-count checks passed: **{verified}**",
        f"- Ghidra program image base used for call resolution: **{hex(image_base) if image_base else 'unknown'}**",
        f"- Managed call references resolved exactly: **{exact_refs}/{total_refs}**",
        "- Directly WebAssembly-ready methods: **0** (Unity runtime bridge and semantic validation still required)", "",
        "## Method inventory", "",
        "| System | Method | Native evidence | Bytes verified | C# source | WASM status |",
        "|---|---|---|---|---|---|",
    ]
    for item in functions:
        lines.append(
            f"| {item['system']} | `{item['class']}.{item['method']}` | {item['native_status']} | "
            f"{'yes' if item['native_bytes_verified'] else 'no'} | "
            f"{'yes' if item['decompiled_csharp_file_present'] else 'no'} | needs runtime lift |"
        )
    lines += [
        "", "## Required next stages", "",
        "1. Resolve IL2CPP metadata and native helper references for the selected methods.",
        "2. Recover exact field offsets and serialized component links for the objects touched by each method.",
        "3. Build portable C/C++ subsystems for the gameplay core, keeping Unity services behind a narrow adapter.",
        "4. Compile those portable subsystems with Emscripten to WASM and test them against recorded native traces.",
        "5. Integrate the verified modules with the reconstructed scenes, original sprites, animation clips, and audio.",
        "", "## Safety boundary", "",
        "Do not load or execute the original Android `libil2cpp.so` as if it were a WASM module. It is ARM64 Android native code and depends on Unity/Android runtime services.",
    ]
    (output / "wasm-recovery-manifest.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[:32]))

if __name__ == "__main__":
    main()
