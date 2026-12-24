#!/usr/bin/env python3
"""Build a conservative, traceable scene manifest from UnityPy's recovered object graph.

This is an extraction/validation artifact, not a Unity scene serializer or a playable port.
"""
from __future__ import annotations
import argparse, json
from collections import Counter, defaultdict
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="diagnostics/unity-hierarchy-physics.json")
    ap.add_argument("--output", default="diagnostics/scene-reconstruction")
    args = ap.parse_args()
    src = json.loads(Path(args.input).read_text(encoding="utf-8"))
    out = Path(args.output); out.mkdir(parents=True, exist_ok=True)
    records = src.get("objects", [])
    by_key = {}
    for r in records:
        if r.get("type") == "GameObject":
            key = f'{r.get("serialized_file_key")}:{r.get("path_id")}'
            by_key[key] = r
    scenes = []
    diagnostics = Counter()
    roots = []
    objects = []
    parent_edges = []
    for key, go in by_key.items():
        comps = go.get("component_details", [])
        transform = go.get("transform") or {}
        parent = go.get("parent_game_object")
        child_ids = [str(x.get("path_id")) for x in go.get("child_game_objects", [])]
        component_rows = []
        for c in comps:
            typ = c.get("type", "Unknown")
            diagnostics[typ] += 1
            row = {"type": typ, "path_id": c.get("path_id")}
            if typ in ("Transform", "RectTransform"):
                for field in ("local_position", "local_scale", "local_rotation"):
                    if field in c: row[field] = c[field]
            elif typ == "SpriteRenderer":
                row.update(sprite=c.get("sprite_asset"), sorting_layer=c.get("sorting_layer"),
                           sorting_order=c.get("sorting_order"), color=c.get("color"))
                if c.get("sprite") and not c.get("sprite_asset"):
                    diagnostics["unresolved_sprite_reference"] += 1
            elif typ == "Animator":
                row.update(controller=c.get("controller_asset"),
                           apply_root_motion=c.get("apply_root_motion"),
                           update_mode=c.get("update_mode"), culling_mode=c.get("culling_mode"))
                if c.get("controller") and not c.get("controller_asset"):
                    diagnostics["unresolved_animator_controller"] += 1
            elif typ == "Rigidbody2D":
                row.update(body_type=c.get("body_type"), mass=c.get("mass"),
                           gravity_scale=c.get("gravity_scale"), linear_damping=c.get("linear_damping"),
                           angular_damping=c.get("angular_damping"), simulated=c.get("simulated"),
                           constraints=c.get("constraints"))
            elif typ in ("BoxCollider2D", "CircleCollider2D"):
                row.update(enabled=c.get("enabled"), trigger=c.get("trigger"),
                           offset=c.get("offset"), size=c.get("size"), radius=c.get("radius"))
            elif typ == "HingeJoint2D":
                row.update(connected_body=c.get("connected_body"), anchor=c.get("anchor"),
                           connected_anchor=c.get("connected_anchor"), use_limits=c.get("use_limits"))
            component_rows.append(row)
        item = {
            "stable_id": key, "path_id": go.get("path_id"),
            "name": go.get("name", ""), "active": go.get("active", True),
            "layer": go.get("layer"), "tag": go.get("tag"),
            "parent": parent, "children": go.get("child_game_objects", []),
            "components": component_rows,
        }
        objects.append(item)
        if not parent: roots.append(key)
        else: parent_edges.append((key, str(parent.get("path_id"))))
    # Check cycles in the parent graph by path ID. The source file key is retained
    # in stable_id; path IDs are used here only for a conservative warning pass.
    parent_by_id = {str(o["path_id"]): str(o["parent"].get("path_id"))
                    for o in objects if o.get("parent") and o.get("path_id") is not None}
    cycle_nodes = set()
    for start in parent_by_id:
        seen, cur = set(), start
        while cur in parent_by_id:
            if cur in seen:
                cycle_nodes.update(seen); break
            seen.add(cur); cur = parent_by_id[cur]
    for o in objects:
        if str(o.get("path_id")) in cycle_nodes:
            diagnostics["possible_parent_cycle"] += 1
    objects.sort(key=lambda x: (x.get("name", ""), str(x["stable_id"])))
    manifest = {
        "format": "king-tongue-recovered-scene-manifest-v1",
        "source": "UnityPy serialized-object graph from original Android release",
        "scope_note": "Recovered metadata only; not a Unity .unity scene and not a playable WebGL build.",
        "source_object_count": src.get("mapped_object_count"),
        "game_object_count": len(objects),
        "root_count": len(roots),
        "roots": roots,
        "objects": objects,
        "component_counts": dict(diagnostics),
        "source_scene_graph_validation": src.get("scene_graph_validation", {}),
        "read_error_count": len(src.get("read_errors", [])),
    }
    (out / "scene-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    summary = [
        "# Recovered scene reconstruction manifest", "",
        f"- GameObjects: **{len(objects)}**",
        f"- Root objects: **{len(roots)}**",
        f"- Serialized source read errors: **{manifest['read_error_count']}**",
        "", "## Component and warning counts", ""
    ]
    summary += [f"- {k}: **{v}**" for k, v in diagnostics.most_common()]
    summary += ["", "## Source reference validation", ""]
    summary += [f"- {k}: **{v}**" for k, v in manifest["source_scene_graph_validation"].items()]
    summary += ["", "This is a conservative reconstruction manifest. It preserves source IDs and extracted component values; it does not invent missing assets, scenes, scripts, or runtime behavior."]
    (out / "scene-manifest.md").write_text("\n".join(summary) + "\n", encoding="utf-8")
    print("\n".join(summary))

if __name__ == "__main__":
    main()
