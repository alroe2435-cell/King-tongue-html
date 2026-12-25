#!/usr/bin/env python3
"""Export MonoBehaviour typetrees and MonoScript identities from original Unity data.

Uses raw Unity typetrees first: UnityPy's typed MonoBehaviour parser can fail on
version-specific fields even when the serialized typetree is readable.
"""
from __future__ import annotations
import json
import os
import re
import hashlib
from collections import Counter
from pathlib import Path
import UnityPy

SOURCE = Path("apk-root/assets/bin/Data/data.unity3d")
OUT = Path("diagnostics")
OUT.mkdir(parents=True, exist_ok=True)
RAW_OUT = OUT / "monobehaviour-raw"
RAW_OUT.mkdir(parents=True, exist_ok=True)

def stable_file_key(assets_file):
    name = str(getattr(assets_file, "name", "") or "")
    path = str(getattr(assets_file, "path", "") or "")
    return name + "|" + path

def pointer_key(pointer, owner_obj):
    if pointer is None:
        return None
    if isinstance(pointer, dict):
        path_id = pointer.get("m_PathID", pointer.get("path_id", 0))
        file_id = pointer.get("m_FileID", pointer.get("file_id", 0))
    else:
        path_id = getattr(pointer, "path_id", 0)
        file_id = getattr(pointer, "file_id", 0)
    try:
        path_id = int(path_id or 0)
        file_id = int(file_id or 0)
    except Exception:
        return None
    if not path_id:
        return None
    file_key = stable_file_key(owner_obj.assets_file)
    if file_id:
        file_key = resolve_external_file_key(owner_obj, file_id)
    return (file_key, path_id)

def extract_animator_parameters(tree):
    parameters = tree.get("m_AnimatorParameters", []) if isinstance(tree, dict) else []
    result = []
    for parameter in parameters or []:
        if isinstance(parameter, dict):
            getter = parameter.get
        else:
            getter = lambda name, default=None: getattr(parameter, name, default)
        result.append({
            "name": getter("m_Name", getter("name", "")) or "",
            "type": getter("m_Type", getter("type", None)),
            "default_float": getter("m_DefaultFloat", None),
            "default_int": getter("m_DefaultInt", None),
            "default_bool": getter("m_DefaultBool", None),
        })
    return result


def safe(value, depth=0):
    if depth > 12:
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
    return fields if fields else str(value)[:500]

env = UnityPy.load(str(SOURCE))

# Build unambiguous aliases for every serialized file loaded by UnityPy. A
# MonoBehaviour's m_Script PPtr often targets a different serialized file;
# comparing the external path string directly with stable_file_key() silently
# loses those links.
assets_file_aliases = {}
for loaded_obj in env.objects:
    assets_file = loaded_obj.assets_file
    stable_key = stable_file_key(assets_file)
    for attr in ("name", "path", "original_path", "file_path"):
        value = getattr(assets_file, attr, None)
        if not value:
            continue
        value = str(value).replace("\\\\", "/")
        aliases = {value, os.path.basename(value)}
        for alias in aliases:
            if alias:
                assets_file_aliases.setdefault(alias.casefold(), set()).add(stable_key)

def resolve_external_file_key(owner_obj, file_id):
    externals = getattr(owner_obj.assets_file, "externals", []) or []
    if not (0 < file_id <= len(externals)):
        return stable_file_key(owner_obj.assets_file)
    external = externals[file_id - 1]
    values = []
    if isinstance(external, str):
        values.append(external)
    else:
        for attr in ("path", "name", "original_path", "file_path"):
            value = getattr(external, attr, None)
            if value:
                values.append(str(value))
    for value in values:
        value = value.replace("\\\\", "/")
        for alias in (value, os.path.basename(value)):
            matches = assets_file_aliases.get(alias.casefold(), set())
            if len(matches) == 1:
                return next(iter(matches))
    return values[0] if values else stable_file_key(owner_obj.assets_file)
animator_controllers = []
animator_controller_errors = []
for obj in env.objects:
    if obj.type.name != "AnimatorController":
        continue
    try:
        tree = obj.read_typetree()
        animator_controllers.append({
            "path_id": int(obj.path_id),
            "serialized_file_key": stable_file_key(obj.assets_file),
            "name": str(tree.get("m_Name", "") or ""),
            "parameters": extract_animator_parameters(tree),
        })
    except Exception as exc:
        animator_controller_errors.append({
            "path_id": int(obj.path_id),
            "error": str(exc)[:300],
        })

version_candidates = set()
for holder in [env] + [getattr(obj, "assets_file", None) for obj in env.objects[:20]]:
    if holder is None:
        continue
    for attr in ("unity_version", "version", "m_Version", "version_string"):
        try:
            for match in re.findall(r"\b20\d{2}\.\d+\.\d+[abfp]\d+\b", str(getattr(holder, attr, "") or "")):
                version_candidates.add(match)
        except Exception:
            pass

script_objects = {}
script_records = []
for obj in env.objects:
    if obj.type.name != "MonoScript":
        continue
    try:
        tree = obj.read_typetree()
        record = {
            "path_id": int(obj.path_id),
            "serialized_file_key": stable_file_key(obj.assets_file),
            "class_name": tree.get("m_ClassName", "") or "",
            "namespace": tree.get("m_Namespace", "") or "",
            "assembly_name": tree.get("m_AssemblyName", "") or "",
            "execution_order": tree.get("m_ExecutionOrder"),
            "is_editor_script": tree.get("m_IsEditorScript"),
            "name": tree.get("m_Name", "") or "",
        }
        script_objects[(record["serialized_file_key"], record["path_id"])] = record
        script_records.append(record)
    except Exception as exc:
        script_records.append({"path_id": int(obj.path_id), "read_error": str(exc)[:240]})

behaviours = []
errors = []
raw_records = []
raw_errors = []
class_counts = Counter()
field_counts = Counter()
for obj in env.objects:
    if obj.type.name != "MonoBehaviour":
        continue

    # Preserve the exact serialized bytes even when UnityPy cannot interpret
    # the IL2CPP custom typetree. These bytes can be decoded later using the
    # recovered Assembly-CSharp field layouts and the resolved MonoScript ID.
    try:
        raw = obj.get_raw_data()
        file_key = stable_file_key(obj.assets_file)
        file_label = re.sub(r"[^A-Za-z0-9._-]+", "_",
                            str(getattr(obj.assets_file, "name", "") or "serialized"))
        file_token = hashlib.sha256(file_key.encode("utf-8")).hexdigest()[:10]
        raw_name = f"{file_label}_{file_token}_{int(obj.path_id)}.bin"
        raw_path = RAW_OUT / raw_name
        raw_path.write_bytes(raw)
        raw_records.append({
            "path_id": int(obj.path_id),
            "serialized_file_key": file_key,
            "raw_file": str(raw_path.relative_to(OUT)),
            "raw_size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        })
    except Exception as raw_exc:
        raw_errors.append({"path_id": int(obj.path_id), "error": str(raw_exc)[:300]})

    try:
        tree = obj.read_typetree()
        go_key = pointer_key(tree.get("m_GameObject"), obj)
        script_key = pointer_key(tree.get("m_Script"), obj)
        script = script_objects.get(script_key) if script_key else None
        fields = dict(tree)
        for key in ("m_GameObject", "m_Script", "m_ObjectHideFlags",
                    "m_CorrespondingSourceObject", "m_PrefabInstance", "m_PrefabAsset"):
            fields.pop(key, None)
        fields = safe(fields)
        class_name = (script or {}).get("class_name") or "<unresolved-script>"
        class_counts[class_name] += 1
        if isinstance(fields, dict):
            for name in fields:
                field_counts[name] += 1
        behaviours.append({
            "path_id": int(obj.path_id),
            "serialized_file_key": stable_file_key(obj.assets_file),
            "game_object": ({"serialized_file_key": go_key[0], "path_id": go_key[1]} if go_key else None),
            "script": ({"serialized_file_key": script_key[0], "path_id": script_key[1]} if script_key else None),
            "script_asset": script,
            "class_name": class_name,
            "enabled": tree.get("m_Enabled"),
            "object_name": tree.get("m_Name", "") or "",
            "serialized_fields": fields,
            "typetree_error": None,
        })
    except Exception as exc:
        # Some UnityPy versions can return the readable base fields while
        # tolerating trailing custom data. Keep that partial tree if available.
        try:
            tree = obj.read_typetree(check_read=False)
            go_key = pointer_key(tree.get("m_GameObject"), obj)
            script_key = pointer_key(tree.get("m_Script"), obj)
            script = script_objects.get(script_key) if script_key else None
            fields = dict(tree)
            for key in ("m_GameObject", "m_Script", "m_ObjectHideFlags",
                        "m_CorrespondingSourceObject", "m_PrefabInstance", "m_PrefabAsset"):
                fields.pop(key, None)
            fields = safe(fields)
            class_name = (script or {}).get("class_name") or "<unresolved-script>"
            class_counts[class_name] += 1
            if isinstance(fields, dict):
                for name in fields:
                    field_counts[name] += 1
            behaviours.append({
                "path_id": int(obj.path_id),
                "serialized_file_key": stable_file_key(obj.assets_file),
                "game_object": ({"serialized_file_key": go_key[0], "path_id": go_key[1]} if go_key else None),
                "script": ({"serialized_file_key": script_key[0], "path_id": script_key[1]} if script_key else None),
                "script_asset": script,
                "class_name": class_name,
                "enabled": tree.get("m_Enabled"),
                "object_name": tree.get("m_Name", "") or "",
                "serialized_fields": fields,
                "typetree_error": "partial_read_after: " + str(exc)[:200],
            })
        except Exception as partial_exc:
            errors.append({"path_id": int(obj.path_id),
                           "error": str(exc)[:200],
                           "partial_read_error": str(partial_exc)[:200]})

base_only_behaviours = sum(
    set((item.get("serialized_fields") or {}).keys()).issubset({"m_Enabled", "m_Name"})
    for item in behaviours
)
custom_field_behaviours = len(behaviours) - base_only_behaviours

result = {
    "format": "king-tongue-monobehaviour-inventory-v3-field-coverage",
    "source": str(SOURCE),
    "unity_version_candidates": sorted(version_candidates),
    "mono_behaviour_count": len(behaviours) + len(errors),
    "mono_script_count": len(script_records),
    "resolved_script_count": sum(bool(x.get("script_asset")) for x in behaviours),
    "typetree_success_count": len(behaviours),
    "base_only_typetree_count": base_only_behaviours,
    "custom_field_behaviour_count": custom_field_behaviours,
    "custom_field_coverage_status": (
        "custom_fields_present" if custom_field_behaviours else "base_fields_only"
    ),
    "class_counts": dict(class_counts.most_common()),
    "field_name_counts": dict(field_counts.most_common()),
    "scripts": script_records,
    "behaviours": behaviours,
    "read_errors": errors[:500],
    "raw_data_export_count": len(raw_records),
    "raw_data_export_error_count": len(raw_errors),
    "raw_data_manifest": "unity-monobehaviour-raw-manifest.json",
    "animator_controller_count": len(animator_controllers),
    "animator_controllers_with_parameters": sum(bool(item["parameters"]) for item in animator_controllers),
    "animator_controllers": animator_controllers,
    "animator_controller_errors": animator_controller_errors[:200],
}
(OUT / "unity-monobehaviour-inventory.json").write_text(
    json.dumps(result, indent=2, default=str) + "\n", encoding="utf-8")
raw_manifest = {
    "format": "king-tongue-monobehaviour-raw-data-v1",
    "source": str(SOURCE),
    "count": len(raw_records),
    "records": raw_records,
    "errors": raw_errors[:500],
}
(OUT / "unity-monobehaviour-raw-manifest.json").write_text(
    json.dumps(raw_manifest, indent=2) + "\n", encoding="utf-8")
lines = [
    "# Original Unity MonoBehaviour inventory", "",
    f"- Unity version candidates: **{', '.join(sorted(version_candidates)) or 'not detected'}**",
    f"- MonoBehaviours read: **{len(behaviours)}**",
    f"- MonoScripts read: **{len(script_records) - sum('read_error' in x for x in script_records)}**",
    f"- Script references resolved: **{result['resolved_script_count']}**",
    f"- Serialized typetrees read: **{result['typetree_success_count']}**",
    f"- Read errors: **{len(errors)}**", "",
    "## Most frequent script classes", "",
]
lines += [f"- {name}: **{count}**" for name, count in class_counts.most_common(100)]
lines += ["", "## Most frequent serialized field names", ""]
lines += [f"- {name}: **{count}**" for name, count in field_counts.most_common(80)]
lines += ["", "The current UnityPy typetrees expose only base MonoBehaviour fields for base-only records. Script identity resolution does not mean custom component fields were recovered. This does not restore C# source implementations."]
(OUT / "unity-monobehaviour-inventory.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
