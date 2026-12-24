#!/usr/bin/env python3
"""Export MonoBehaviour serialized fields and MonoScript identities from original Unity data.

This is an evidence export for scene reconstruction. It does not reconstruct C#
implementations or claim that missing script source has been recovered.
"""
from __future__ import annotations
import json
from collections import Counter
from pathlib import Path
import UnityPy

SOURCE = Path("apk-root/assets/bin/Data/data.unity3d")
OUT = Path("diagnostics")
OUT.mkdir(parents=True, exist_ok=True)

def stable_file_key(assets_file):
    name = str(getattr(assets_file, "name", "") or "")
    path = str(getattr(assets_file, "path", "") or "")
    return name + "|" + path

def ptr_key(value):
    if value is None:
        return None
    try:
        value = getattr(value, "component", value)
        path_id = int(value.path_id)
        if not path_id:
            return None
        return (stable_file_key(value.assetsfile), path_id)
    except Exception:
        return None

def safe(value, depth=0):
    if depth > 10:
        return "<max-depth>"
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__bytes__": len(value)}
    if isinstance(value, (list, tuple)):
        values = [safe(v, depth + 1) for v in value[:250]]
        if len(value) > 250:
            values.append({"__truncated_items__": len(value) - 250})
        return values
    if isinstance(value, dict):
        return {str(k): safe(v, depth + 1) for k, v in list(value.items())[:500]}
    try:
        if hasattr(value, "path_id") and hasattr(value, "assetsfile"):
            return {"__pptr__": True, "path_id": int(value.path_id),
                    "file_id": int(getattr(value, "file_id", 0) or 0)}
    except Exception:
        pass
    fields = {}
    for name in ("x", "y", "z", "w", "r", "g", "b", "a"):
        try:
            if hasattr(value, name):
                fields[name] = safe(getattr(value, name), depth + 1)
        except Exception:
            pass
    if fields:
        return fields
    return str(value)[:500]

env = UnityPy.load(str(SOURCE))
import re
version_candidates = set()
def collect_version(value):
    if value is None: return
    text = str(value)
    for match in re.findall(r"\\b20\\d{2}\\.\\d+\\.\\d+[abfp]\\d+\\b", text):
        version_candidates.add(match)
for holder in [env] + [getattr(obj, "assets_file", None) for obj in env.objects[:20]]:
    if holder is None: continue
    for attr in ("unity_version", "version", "m_Version", "version_string"):
        try: collect_version(getattr(holder, attr, None))
        except Exception: pass
script_objects = {}
script_records = []
for obj in env.objects:
    if obj.type.name != "MonoScript":
        continue
    try:
        data = obj.read()
        record = {
            "path_id": int(obj.path_id),
            "serialized_file_key": stable_file_key(obj.assets_file),
            "class_name": getattr(data, "m_ClassName", "") or "",
            "namespace": getattr(data, "m_Namespace", "") or "",
            "assembly_name": getattr(data, "m_AssemblyName", "") or "",
            "execution_order": getattr(data, "m_ExecutionOrder", None),
            "is_editor_script": getattr(data, "m_IsEditorScript", None),
        }
        script_objects[(id(obj.assets_file), int(obj.path_id))] = record
        script_records.append(record)
    except Exception as exc:
        script_records.append({"path_id": int(obj.path_id), "read_error": str(exc)[:240]})

behaviours = []
errors = []
class_counts = Counter()
field_counts = Counter()
for obj in env.objects:
    if obj.type.name != "MonoBehaviour":
        continue
    try:
        data = obj.read()
        go_key = ptr_key(getattr(data, "m_GameObject", None))
        script_key = ptr_key(getattr(data, "m_Script", None))
        script = script_objects.get(script_key) if script_key else None
        try:
            tree = obj.read_typetree()
        except Exception as exc:
            tree = None
            typetree_error = str(exc)[:240]
        else:
            typetree_error = None
        fields = safe(tree) if tree is not None else {}
        if isinstance(fields, dict):
            fields.pop("m_GameObject", None)
            fields.pop("m_Script", None)
            fields.pop("m_ObjectHideFlags", None)
        class_name = (script or {}).get("class_name") or "<unresolved-script>"
        class_counts[class_name] += 1
        if isinstance(fields, dict):
            for name in fields:
                field_counts[name] += 1
        behaviours.append({
            "path_id": int(obj.path_id),
            "serialized_file_key": id(obj.assets_file),
            "game_object": ({"serialized_file_key": go_key[0], "path_id": go_key[1]} if go_key else None),
            "script": ({"serialized_file_key": script_key[0], "path_id": script_key[1]} if script_key else None),
            "script_asset": script,
            "class_name": class_name,
            "enabled": getattr(data, "m_Enabled", None),
            "object_name": getattr(data, "m_Name", "") or "",
            "serialized_fields": fields,
            "typetree_error": typetree_error,
        })
    except Exception as exc:
        errors.append({"path_id": int(obj.path_id), "error": str(exc)[:300]})

result = {
    "format": "king-tongue-monobehaviour-inventory-v1",
    "source": str(SOURCE),
    "unity_version_candidates": sorted(version_candidates),
    "mono_behaviour_count": len(behaviours),
    "mono_script_count": len(script_records),
    "resolved_script_count": sum(bool(x.get("script_asset")) for x in behaviours),
    "typetree_success_count": sum(x.get("typetree_error") is None for x in behaviours),
    "class_counts": dict(class_counts.most_common()),
    "field_name_counts": dict(field_counts.most_common()),
    "scripts": script_records,
    "behaviours": behaviours,
    "read_errors": errors[:500],
}
(OUT / "unity-monobehaviour-inventory.json").write_text(
    json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")
lines = [
    "# Original Unity MonoBehaviour inventory", "",
    f"- Unity version candidates: **{', '.join(sorted(version_candidates)) or 'not detected'}**",
    f"- MonoBehaviours: **{len(behaviours)}**",
    f"- MonoScripts: **{len(script_records)}**",
    f"- Script references resolved: **{result['resolved_script_count']}**",
    f"- Serialized typetrees read: **{result['typetree_success_count']}**",
    f"- Read errors: **{len(errors)}**", "",
    "## Most frequent script classes", "",
]
lines += [f"- {name}: **{count}**" for name, count in class_counts.most_common(100)]
lines += ["", "## Most frequent serialized field names", ""]
lines += [f"- {name}: **{count}**" for name, count in field_counts.most_common(80)]
lines += ["", "This is serialized component data only. It does not restore C# source implementations."]
(OUT / "unity-monobehaviour-inventory.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
