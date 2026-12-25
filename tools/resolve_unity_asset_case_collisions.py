#!/usr/bin/env python3
"""Resolve case-only Unity asset path collisions without changing asset bytes or GUIDs."""
import argparse
import hashlib
import json
from pathlib import Path


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collision_groups(root):
    groups = {}
    for path in root.rglob("*"):
        if path.is_file() and not path.name.endswith(".meta"):
            relative = path.relative_to(root).as_posix()
            groups.setdefault(relative.casefold(), []).append(path)
    return [sorted(paths, key=lambda item: item.relative_to(root).as_posix())
            for paths in groups.values() if len(paths) > 1]


def resolve_collisions(root):
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError(f"Unity Assets directory does not exist: {root}")
    changes = []
    for group in collision_groups(root):
        for source in group[1:]:
            relative = source.relative_to(root).as_posix()
            suffix = hashlib.sha256(relative.encode("utf-8")).hexdigest()[:10]
            target = source.with_name(f"{source.stem}__case_variant_{suffix}{source.suffix}")
            source_meta = Path(str(source) + ".meta")
            target_meta = Path(str(target) + ".meta")
            if target.exists() or (source_meta.exists() and target_meta.exists()):
                raise FileExistsError(f"Deterministic collision target already exists: {target}")
            asset_hash = sha256(source)
            meta_hash = sha256(source_meta) if source_meta.is_file() else None
            source.rename(target)
            if source_meta.is_file():
                source_meta.rename(target_meta)
            if sha256(target) != asset_hash:
                raise RuntimeError(f"Asset bytes changed during rename: {relative}")
            if meta_hash is not None and sha256(target_meta) != meta_hash:
                raise RuntimeError(f"Unity .meta bytes changed during rename: {relative}.meta")
            changes.append({
                "original_path": relative,
                "renamed_path": target.relative_to(root).as_posix(),
                "asset_sha256": asset_hash,
                "meta_preserved": meta_hash is not None,
                "meta_sha256": meta_hash,
            })
    remaining = collision_groups(root)
    if remaining:
        raise RuntimeError("Case-insensitive collisions remain: " + repr([
            [p.relative_to(root).as_posix() for p in group] for group in remaining
        ]))
    return changes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--assets", default="diagnostics/reconstructed-project/UnityProject/Assets")
    parser.add_argument("--report", default="diagnostics/reconstructed-project/asset-case-collision-resolution.json")
    args = parser.parse_args()
    changes = resolve_collisions(Path(args.assets))
    report = {
        "format": "king-tongue-unity-asset-case-collision-resolution-v1",
        "renamed_asset_count": len(changes),
        "changes": changes,
        "asset_bytes_preserved": True,
        "meta_bytes_and_guids_preserved": all(row["meta_preserved"] for row in changes),
        "remaining_case_collisions": 0,
    }
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
