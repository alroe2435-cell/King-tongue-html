#!/usr/bin/env python3
"""Preserve original FMOD StreamingAssets and extract readable bank identifiers."""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

APK_ROOT = Path("apk-root")
PROJECT = Path("diagnostics/assetripper-export/ExportedProject")
OUT = Path("diagnostics")
STREAMING_ASSETS_NAME = "StreamingAssets"
STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")


def main():
    if not APK_ROOT.is_dir():
        raise SystemExit(f"Original Android package tree missing: {APK_ROOT}")
    streaming_dirs = [p for p in APK_ROOT.rglob(STREAMING_ASSETS_NAME) if p.is_dir()]
    copied = []
    if streaming_dirs and PROJECT.is_dir():
        target = PROJECT / "Assets/StreamingAssets"
        target.mkdir(parents=True, exist_ok=True)
        for source in streaming_dirs:
            for child in source.iterdir():
                destination = target / child.name
                if child.is_dir():
                    if destination.exists():
                        shutil.rmtree(destination)
                    shutil.copytree(child, destination)
                else:
                    shutil.copy2(child, destination)
                copied.append({"source": str(child), "target": str(destination)})

    bank_files = [p for p in APK_ROOT.rglob("*")
                  if p.is_file() and (p.name.lower().endswith(".bank")
                                      or p.name.lower().endswith(".strings.bank"))]
    matches = set()
    file_reports = []
    for path in bank_files:
        data = path.read_bytes()
        strings = [item.decode("ascii", "ignore") for item in STRING_RE.findall(data)]
        relevant = [item for item in strings
                    if re.search(r"(?i)(vca:/|bus:/|event:/|parameter|music|sfx)", item)]
        for item in relevant:
            matches.add(item)
        file_reports.append({"path": str(path), "size": len(data),
                             "relevant_string_count": len(relevant)})

    report = {
        "format": "king-tongue-fmod-bank-inventory-v1",
        "streaming_assets_directories": [str(p) for p in streaming_dirs],
        "copied_streaming_assets": copied,
        "bank_file_count": len(bank_files),
        "bank_files": file_reports,
        "relevant_strings": sorted(matches),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "fmod-bank-inventory.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    (OUT / "fmod-bank-strings.txt").write_text(
        "\n".join(sorted(matches)) + ("\n" if matches else ""), encoding="utf-8"
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
