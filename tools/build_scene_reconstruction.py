#!/usr/bin/env python3
"""Export a traceable reconstruction bundle from recovered Unity serialized objects.

The output is metadata for reconstruction, not a native Unity scene or a playable port.
"""
from __future__ import annotations
import argparse, json
from collections import Counter, defaultdict
from pathlib import Path

def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8")) if path and Path(path).is_file() else {}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--input",default="diagnostics/unity-hierarchy-physics.json")
    ap.add_argument("--object-map",default="diagnostics/unity-object-map.json")
    ap.add_argument("--behaviours",default="diagnostics/unity-monobehaviour-inventory.json")
    ap.add_argument("--output",default="diagnostics/scene-reconstruction")
    args=ap.parse_args()
    src=load_json(args.input); object_map=load_json(args.object_map); behaviour_data=load_json(args.behaviours)
    behaviours_by_go=defaultdict(list)
    for behaviour in behaviour_data.get("behaviours",[]):
        owner=behaviour.get("game_object")
        if not owner: continue
        owner_key=(owner.get("serialized_file_key"),owner.get("path_id"))
        behaviours_by_go[owner_key].append({
            "path_id":behaviour.get("path_id"),
            "class_name":behaviour.get("class_name"),
            "script_asset":behaviour.get("script_asset"),
            "enabled":behaviour.get("enabled"),
            "object_name":behaviour.get("object_name"),
            "serialized_fields":behaviour.get("serialized_fields"),
            "typetree_error":behaviour.get("typetree_error")})
    out=Path(args.output); out.mkdir(parents=True,exist_ok=True)
    records=src.get("objects",[])
    by_key={(r.get("serialized_file_key"),r.get("path_id")):r for r in records}
    by_type=defaultdict(list)
    for r in records: by_type[r.get("type","Unknown")].append(r)
    clip_by_key={(r.get("serialized_file_key"),r.get("path_id")):r for r in records if r.get("type")=="AnimationClip"}
    diagnostics=Counter(); objects=[]; roots=[]
    for go in by_type["GameObject"]:
        key=(go.get("serialized_file_key"),go.get("path_id"))
        comps=[]
        for c in go.get("component_details",[]):
            typ=c.get("type","Unknown"); diagnostics["component:"+typ]+=1
            item={"type":typ,"path_id":c.get("path_id")}
            if typ in ("Transform","RectTransform"):
                item.update({k:c.get(k) for k in ("local_position","local_scale","local_rotation","anchor_min","anchor_max","anchored_position","size_delta","pivot","offset_min","offset_max")})
            elif typ=="SpriteRenderer":
                item.update(sprite=c.get("sprite_asset"),sorting_layer=c.get("sorting_layer"),
                            sorting_order=c.get("sorting_order"),color=c.get("color"),
                            flip_x=c.get("flip_x"),flip_y=c.get("flip_y"),draw_mode=c.get("draw_mode"),size=c.get("size"))
                if c.get("sprite") and not c.get("sprite_asset"): diagnostics["unresolved_sprite"]+=1
            elif typ=="Animator":
                item.update(controller=c.get("controller_asset"),apply_root_motion=c.get("apply_root_motion"),
                            update_mode=c.get("update_mode"),culling_mode=c.get("culling_mode"))
                if c.get("controller") and not c.get("controller_asset"): diagnostics["unresolved_animator_controller"]+=1
            elif typ=="Rigidbody2D":
                item.update({k:c.get(k) for k in ("body_type","mass","gravity_scale","linear_damping",
                            "angular_damping","simulated","constraints")})
            elif typ in ("BoxCollider2D","CircleCollider2D"):
                item.update({k:c.get(k) for k in ("enabled","trigger","offset","size","radius")})
            elif typ=="HingeJoint2D":
                item.update({k:c.get(k) for k in ("connected_body","anchor","connected_anchor","use_limits")})
                if c.get("connected_body") and not tuple(c["connected_body"]) in by_key:
                    diagnostics["unresolved_hinge_target"]+=1
            elif typ=="Camera":
                item.update({k:c.get(k) for k in ("orthographic","orthographic_size","near_clip","far_clip","depth","clear_flags","background_color","culling_mask","viewport_rect")})
            elif typ=="Canvas":
                item.update({k:c.get(k) for k in ("render_mode","pixel_perfect","plane_distance","sorting_layer_id","sorting_order","target_display")})
            elif typ=="CanvasRenderer":
                item.update(cull_transparent_mesh=c.get("cull_transparent_mesh"))
            comps.append(item)
        parent=go.get("parent_game_object")
        if parent is None: roots.append(key)
        children=go.get("child_game_objects",[])
        objects.append({"stable_id":f"{key[0]}:{key[1]}","path_id":go.get("path_id"),
                        "name":go.get("name",""),"active":go.get("active",True),
                        "layer":go.get("layer"),"tag":go.get("tag"),
                        "parent":parent,"children":children,"components":comps,
                        "mono_behaviours":behaviours_by_go.get(key,[])})
    # Serialized assets not attached to GameObjects are preserved separately.
    assets=[]
    for typ in ("Sprite","Texture2D","AnimationClip","Animator","AnimatorController",
                "AnimatorOverrideController","RuntimeAnimatorController","AudioClip"):
        for r in by_type[typ]:
            assets.append({"type":typ,"path_id":r.get("path_id"),
                           "serialized_file_key":r.get("serialized_file_key"),
                           "name":r.get("name",""),
                           "texture":r.get("texture"),"rect":r.get("rect"),"pivot":r.get("pivot"),
                           "border":r.get("border"),"pixels_per_unit":r.get("pixels_per_unit"),
                           "width":r.get("width"),"height":r.get("height"),
                           "clip_metadata":(
                               clip_by_key.get((r.get("serialized_file_key"),r.get("path_id")))
                               if typ=="AnimationClip" else None
                           )})
    objects.sort(key=lambda x:(x["name"],x["stable_id"]))
    manifest={"format":"king-tongue-recovered-scene-manifest-v2",
      "source":"Original Android Unity serialized data; IDs preserved from source",
      "scope_note":"Reconstruction metadata only. This is not a Unity .unity scene or playable WebGL build.",
      "game_object_count":len(objects),"root_count":len(roots),
      "objects":objects,"assets":assets,"component_and_warning_counts":dict(diagnostics),
      "source_validation":src.get("scene_graph_validation",{}),
      "serialized_object_count":src.get("mapped_object_count"),
      "source_read_error_count":len(src.get("read_errors",[])),
      "animation_clip_object_count":len(by_type["AnimationClip"]),
      "sprite_object_count":len(by_type["Sprite"]),
      "texture2d_object_count":len(by_type["Texture2D"]),
      "mono_behaviour_count":len(behaviour_data.get("behaviours",[])),
      "mono_script_count":len(behaviour_data.get("scripts",[])),
      "mono_behaviour_typetree_success_count":behaviour_data.get("typetree_success_count",0),
      "mono_behaviour_base_only_typetree_count":behaviour_data.get("base_only_typetree_count",0),
      "mono_behaviour_custom_field_count":behaviour_data.get("custom_field_behaviour_count",0),
      "mono_behaviour_custom_field_coverage_status":behaviour_data.get("custom_field_coverage_status","unknown"),
      "mono_behaviour_class_counts":behaviour_data.get("class_counts",{}),
      "mono_behaviour_read_error_count":len(behaviour_data.get("read_errors",[]))}
    (out/"scene-manifest.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
    lines=["# Recovered Unity reconstruction bundle","",
      f"- GameObjects: **{len(objects)}**",f"- Root objects: **{len(roots)}**",
      f"- Sprite objects: **{len(by_type['Sprite'])}**",f"- Texture2D objects: **{len(by_type['Texture2D'])}**",
      f"- AnimationClip objects: **{len(by_type['AnimationClip'])}**",
      f"- MonoBehaviour components: **{manifest['mono_behaviour_count']}**",
      f"- MonoScript assets: **{manifest['mono_script_count']}**",
      f"- MonoBehaviour typetrees read: **{manifest['mono_behaviour_typetree_success_count']}**",
      f"- Source read errors: **{manifest['source_read_error_count']}**","","## Source validation",""]
    lines += [f"- {k}: **{v}**" for k,v in manifest["source_validation"].items()]
    lines += ["","## Component and warning counts",""]+[f"- {k}: **{v}**" for k,v in diagnostics.most_common()]
    lines += ["","## Most common serialized gameplay scripts",""]
    lines += [f"- {k}: {v}" for k,v in Counter(manifest["mono_behaviour_class_counts"]).most_common(60)]
    lines += ["","Missing external references remain explicitly unresolved; no substitute assets or gameplay values are fabricated."]
    (out/"scene-manifest.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
    # A machine-readable physics inventory supports the next runtime implementation stage.
    physics=[{"object":o["stable_id"],"name":o["name"],"component":c}
             for o in objects for c in o["components"]
             if c["type"] in ("Rigidbody2D","BoxCollider2D","CircleCollider2D","HingeJoint2D")]
    (out/"physics-inventory.json").write_text(json.dumps(physics,indent=2),encoding="utf-8")
    print("\n".join(lines))

if __name__=="__main__": main()
