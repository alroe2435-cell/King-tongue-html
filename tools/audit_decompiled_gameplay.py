#!/usr/bin/env python3
"""Audit the reliability of ILSpy/Cpp2IL-exported gameplay source.

This is a triage report, not a source repair or proof that the decompiled code
is compilable. Counts are evidence markers, not a semantic correctness score.
"""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path

CORE = [
    "KingTongueMain.cs", "GameState.cs", "Player.cs", "Shoot.cs",
    "Level.cs", "Mob.cs", "Camera2D.cs", "Banana.cs",
]
PATTERNS = {
    "decompiler_issue_calls": r"Cpp2ILHelpers\\.NoteDecompilerIssue\\s*\\(",
    "unmanaged_memory_loads": r"Unmanaged memory load:",
    "unresolved_methods": r"Method not found @",
    "unresolved_indirect_calls": r"Indirect call:",
    "unresolved_indirect_jumps": r"Indirect jump:",
    "unsupported_instructions": r"Not implemented instruction:",
    "unknown_il_types": r"Unknown result type",
    "not_supported_exceptions": r"NotSupportedException",
    "zero_placeholder_returns": r"return\\s*\\([^;]+\\)0\\s*;",
}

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

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default="diagnostics/decompiled-gameplay")
    ap.add_argument("--output", default="diagnostics/gameplay-source-audit")
    args = ap.parse_args()
    source = Path(args.source)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    rows = []
    missing = []
    for name in CORE:
        path = source / name
        if path.is_file():
            rows.append(inspect(path))
        else:
            missing.append(name)
    report = {
        "format": "king-tongue-decompiled-gameplay-audit-v1",
        "source_directory": str(source),
        "core_files_found": len(rows),
        "core_files_expected": len(CORE),
        "missing_core_files": missing,
        "files": rows,
        "interpretation": [
            "ILSpy output is reverse-engineered C# generated from IL2CPP recovery.",
            "Cpp2IL/ILSpy warning markers indicate uncertain or missing native semantics.",
            "Do not compile or port a method solely because a decompiler emitted C# text.",
            "Use the original Unity serialized objects and native disassembly as independent evidence.",
            "This report does not claim that any decompiled class is compile-ready."
        ]
    }
    (output / "gameplay-source-audit.json").write_text(
        json.dumps(report, indent=2) + "\\n", encoding="utf-8")
    lines = [
        "# Decompiled gameplay source audit", "",
        f"- Core files found: **{len(rows)}/{len(CORE)}**",
        "- Purpose: prioritize manual/native cross-checking, not certify source correctness.",
        "", "## Per-file triage", "",
        "| File | Lines | Warning markers | Markers / 1,000 lines | Triage |",
        "|---|---:|---:|---:|---|"
    ]
    for row in rows:
        lines.append(
            f"| {row['file']} | {row['lines']} | {row['marker_total']} | "
            f"{row['markers_per_1000_lines']} | {row['triage_band']} |")
    lines += ["", "## Marker totals", ""]
    totals = {}
    for row in rows:
        for key, value in row["marker_counts"].items():
            totals[key] = totals.get(key, 0) + value
    lines += [f"- {key}: **{value}**" for key, value in sorted(totals.items())]
    lines += ["", "## Interpretation", ""]
    lines += [f"- {item}" for item in report["interpretation"]]
    if missing:
        lines += ["", "## Missing expected files", ""] + [f"- {name}" for name in missing]
    (output / "gameplay-source-audit.md").write_text(
        "\\n".join(lines) + "\\n", encoding="utf-8")
    print("\\n".join(lines))

if __name__ == "__main__":
    main()
