#!/usr/bin/env python3
"""Create inspectable Unity prefab assets from recovered original Unity data.

This is a reconstruction package, not a playable port: missing MonoBehaviour
implementations, animator controllers and verified scene membership stay explicit.
"""
import hashlib, json, re, shutil
from collections import defaultdict
from pathlib import Path

ROOT=Path("diagnostics/reconstructed-project")
PROJECT=ROOT/"UnityProject"
MANIFEST=Path("diagnostics/scene-reconstruction/scene-manifest.json")
INVENTORY=Path("diagnostics/unity-monobehaviour-inventory.json")
SPRITES=ROOT/"Assets/OriginalArt/Sprites"

def guid(text): return hashlib.md5(text.encode()).hexdigest()
def safe_name(text): return re.sub(r"[^A-Za-z0-9_.-]+","_",text or "Object")[:70] or "Object"
def num(x,default=0):
    try: return float(x)
    except (ValueError,TypeError): return default
def iv(x,default=0):
    try: return int(x)
    except (ValueError,TypeError): return default
def xy(v,default=(0,0)):
    if not isinstance(v,dict): return default
    return (num(v.get("x"),default[0]),num(v.get("y"),default[1]))
def xyz(v,default=(0,0,0)):
    if not isinstance(v,dict): return default
    return (num(v.get("x"),default[0]),num(v.get("y"),default[1]),num(v.get("z"),default[2]))
def f(x): return f"{num(x):.8g}"
def doc(cid,fid,kind,lines):
    return f"--- !u!{cid} &{fid}\n{kind}:\n" + "\n".join(" "+x for x in lines) + "\n"
def base(go):
    return ["m_ObjectHideFlags: 0","m_CorrespondingSourceObject: {fileID: 0}",
            "m_PrefabInstance: {fileID: 0}","m_PrefabAsset: {fileID: 0}",
            f"m_GameObject: {{fileID: {go}}}"]

def main():
    m=json.loads(MANIFEST.read_text())
    inv=json.loads(INVENTORY.read_text()) if INVENTORY.exists() else {}
    versions=inv.get("unity_version_candidates",[])
    version=versions[0] if len(versions)==1 else None
    objs=m.get("objects",[])
    by_pid=defaultdict(list)
    for o in objs: by_pid[iv(o.get("path_id"))].append(o)
    def lookup(ref):
        if not ref: return None
        candidates=by_pid.get(iv(ref.get("path_id")),[])
        return next((x for x in candidates if x.get("name")==ref.get("name")),candidates[0] if candidates else None)
    roots=[o for o in objs if not o.get("parent")]
    pdir=PROJECT/"Assets/RecoveredPrefabs"; pdir.mkdir(parents=True,exist_ok=True)
    (PROJECT/"Assets/Scenes").mkdir(parents=True,exist_ok=True)
    (PROJECT/"Assets/RecoveredMetadata").mkdir(parents=True,exist_ok=True)
    src=SPRITES
    dst=PROJECT/"Assets/OriginalArt/Sprites"
    if dst.exists(): shutil.rmtree(dst)
    if src.exists(): shutil.copytree(src,dst)
    else: dst.mkdir(parents=True,exist_ok=True)
    sprite_guids={}
    for image in dst.glob("*.png"):
        ap=image.relative_to(PROJECT/"Assets").as_posix()
        g=guid("KingTongueOriginalSprite:"+ap); sprite_guids[image.name]=g
        meta=["fileFormatVersion: 2",f"guid: {g}","TextureImporter:","  internalIDToNameTable: []",
              "  externalObjects: {}","  serializedVersion: 12","  mipmaps:","    mipMapMode: 0",
              "    enableMipMap: 0","    sRGBTexture: 1","  isReadable: 1","  textureType: 8",
              "  textureShape: 1","  maxTextureSize: 2048","  textureSettings:","    serializedVersion: 2",
              "    filterMode: 1","    aniso: 1","    wrapU: 1","    wrapV: 1","  spriteMode: 1",
              "  spriteMeshType: 1","  alignment: 0","  spritePivot: {x: 0.5, y: 0.5}",
              "  spritePixelsToUnits: 100","  alphaUsage: 1","  alphaIsTransparency: 1",
              "  spriteSheet:","    serializedVersion: 2","    sprites: []","    outline: []",
              "    physicsShape: []","    bones: []","    spriteID: "+g[:32],"    internalID: 21300000",
              "  userData: ","  assetBundleName: ","  assetBundleVariant: "]
        image.with_suffix(".png.meta").write_text("\n".join(meta)+"\n")
    prefabs=[]; missing_sprites=0; missing_children=0; omitted=defaultdict(int); missing_hinges=0
    for ri,root in enumerate(roots):
        tree=[]; seen=set()
        def walk(node):
            sid=node["stable_id"]
            if sid in seen: return
            seen.add(sid); tree.append(node)
            for child_ref in node.get("children",[]):
                child=lookup(child_ref)
                if child: walk(child)
                else: nonlocal_missing[0]+=1
        nonlocal_missing=[0]; walk(root); missing_children+=nonlocal_missing[0]
        ids={}; nxt=100000
        for node in tree:
            ids[node["stable_id"]]={"go":nxt,"tf":nxt+1,"components":{}}
            nxt+=100
        rbmap={}
        for node in tree:
            rec=ids[node["stable_id"]]
            for c in node.get("components",[]):
                typ=c.get("type")
                if typ in ("SpriteRenderer","Rigidbody2D","BoxCollider2D","CircleCollider2D","HingeJoint2D","Camera","Canvas","CanvasRenderer"):
                    rec["components"][iv(c.get("path_id"))]=nxt
                    if typ=="Rigidbody2D":
                        filekey,_,_=node["stable_id"].rpartition(":")
                        rbmap[(filekey,iv(c.get("path_id")))]=nxt
                    nxt+=1
        docs=["%YAML 1.1","%TAG !u! tag:unity3d.com,2011:"]
        for order,node in enumerate(tree):
            rec=ids[node["stable_id"]]
            comps=node.get("components",[])
            tr=next((c for c in comps if c.get("type") in ("Transform","RectTransform")), {})
            parent=lookup(node.get("parent")) if node.get("parent") else None
            parent_tf=ids[parent["stable_id"]]["tf"] if parent and parent["stable_id"] in ids else 0
            child_tfs=[]
            for ref in node.get("children",[]):
                ch=lookup(ref)
                if ch and ch["stable_id"] in ids: child_tfs.append(ids[ch["stable_id"]]["tf"])
            refs=[rec["tf"]]+[rec["components"][iv(c.get("path_id"))] for c in comps
                               if iv(c.get("path_id")) in rec["components"]]
            go_lines=["m_ObjectHideFlags: 0","m_CorrespondingSourceObject: {fileID: 0}",
                "m_PrefabInstance: {fileID: 0}","m_PrefabAsset: {fileID: 0}","serializedVersion: 6","m_Component:"]
            go_lines += [f"  - component: {{fileID: {x}}}" for x in refs]
            go_lines += [f"m_Layer: {iv(node.get('layer'))}",f"m_Name: {str(node.get('name','Object')).replace(chr(10),' ')}",
                f"m_TagString: {node.get('tag') or 'Untagged'}","m_Icon: {fileID: 0}","m_NavMeshLayer: 0",
                "m_StaticEditorFlags: 0",f"m_IsActive: {1 if node.get('active',True) else 0}"]
            docs.append(doc(1,rec["go"],"GameObject",go_lines))
            pos=xyz(tr.get("local_position")); scale=xyz(tr.get("local_scale"),(1,1,1))
            rot=tr.get("local_rotation") or {"x":0,"y":0,"z":0,"w":1}
            rotline="{x: %s, y: %s, z: %s, w: %s}"%(f(rot.get("x")),f(rot.get("y")),f(rot.get("z")),f(rot.get("w",1)))
            tf_lines=base(rec["go"])+["serializedVersion: 2",f"m_LocalRotation: {rotline}",
                "m_LocalPosition: {x: %s, y: %s, z: %s}"%tuple(f(x) for x in pos),
                "m_LocalScale: {x: %s, y: %s, z: %s}"%tuple(f(x) for x in scale),
                "m_ConstrainProportionsScale: 0",
                "m_Children: ["+", ".join("{fileID: %d}"%x for x in child_tfs)+"]",
                f"m_Father: {{fileID: {parent_tf}}}",f"m_RootOrder: {order}","m_LocalEulerAnglesHint: {x: 0, y: 0, z: 0}"]
            if tr.get("type")=="RectTransform":
                amin=xy(tr.get("anchor_min")); amax=xy(tr.get("anchor_max"),(1,1))
                anchored=xy(tr.get("anchored_position")); size=xy(tr.get("size_delta"),(100,100))
                pivot=xy(tr.get("pivot"),(.5,.5)); offmin=xy(tr.get("offset_min")); offmax=xy(tr.get("offset_max"))
                tf_lines += ["m_AnchorMin: {x: %s, y: %s}"%(f(amin[0]),f(amin[1])),
                    "m_AnchorMax: {x: %s, y: %s}"%(f(amax[0]),f(amax[1])),
                    "m_AnchoredPosition: {x: %s, y: %s}"%(f(anchored[0]),f(anchored[1])),
                    "m_SizeDelta: {x: %s, y: %s}"%(f(size[0]),f(size[1])),
                    "m_Pivot: {x: %s, y: %s}"%(f(pivot[0]),f(pivot[1])),
                    "m_OffsetMin: {x: %s, y: %s}"%(f(offmin[0]),f(offmin[1])),
                    "m_OffsetMax: {x: %s, y: %s}"%(f(offmax[0]),f(offmax[1]))]
                docs.append(doc(224,rec["tf"],"RectTransform",tf_lines))
            else: docs.append(doc(4,rec["tf"],"Transform",tf_lines))
            for c in comps:
                typ=c.get("type"); cid=rec["components"].get(iv(c.get("path_id")))
                if cid is None:
                    if typ not in ("Transform","RectTransform"): omitted[typ]+=1
                    continue
                body=base(rec["go"])
                if typ=="SpriteRenderer":
                    sprite=c.get("sprite") or {}; file=Path(sprite.get("exported_file","")).name
                    sg=sprite_guids.get(file)
                    if sprite and sprite.get("exported_file") and not sg: missing_sprites+=1
                    color=c.get("color") or {"r":1,"g":1,"b":1,"a":1}
                    body += ["m_CastShadows: 0","m_ReceiveShadows: 0","m_DynamicOccludee: 1",
                        "m_StaticShadowCaster: 0","m_MotionVectors: 1","m_LightProbeUsage: 1",
                        "m_ReflectionProbeUsage: 1","m_RayTracingMode: 2","m_RenderingLayerMask: 1",
                        "m_Materials:","  - {fileID: 10754, guid: 0000000000000000f000000000000000, type: 0}",
                        "m_StaticBatchInfo: {firstSubMesh: 0, subMeshCount: 0}","m_StaticBatchRoot: {fileID: 0}",
                        "m_ProbeAnchor: {fileID: 0}","m_LightProbeVolumeOverride: {fileID: 0}",
                        "m_ScaleInLightmap: 1","m_ReceiveGI: 1","m_PreserveUVs: 0","m_IgnoreNormalsForChartDetection: 0",
                        "m_ImportantGI: 0","m_StitchSeams: 1","m_SelectedEditorRenderState: 0",
                        "m_MinimumChartSize: 4","m_AutoUVMaxDistance: 0.5","m_AutoUVMaxAngle: 89",
                        "m_LightmapParameters: {fileID: 0}",f"m_SortingLayerID: {iv(c.get('sorting_layer'))}",
                        f"m_SortingLayer: {iv(c.get('sorting_layer'))}",f"m_SortingOrder: {iv(c.get('sorting_order'))}",
                        "m_MaskInteraction: 0","m_AdditionalVertexStreams: {fileID: 0}",
                        (f"m_Sprite: {{fileID: 21300000, guid: {sg}, type: 3}}" if sg else "m_Sprite: {fileID: 0}"),
                        "m_Color: {r: %s, g: %s, b: %s, a: %s}"%(f(color.get("r",1)),f(color.get("g",1)),f(color.get("b",1)),f(color.get("a",1))),
                        f"m_FlipX: {1 if c.get('flip_x') else 0}",f"m_FlipY: {1 if c.get('flip_y') else 0}",f"m_DrawMode: {iv(c.get('draw_mode'))}",
                        "m_Size: {x: %s, y: %s}"%(f(xy(c.get("size"),(1,1))[0]),f(xy(c.get("size"),(1,1))[1])),"m_AdaptiveModeThreshold: 0.5","m_SpriteTileMode: 0",
                        "m_WasSpriteAssigned: 1","m_SpriteSortPoint: 0"]
                    docs.append(doc(212,cid,"SpriteRenderer",body))
                elif typ=="Rigidbody2D":
                    body += ["serializedVersion: 4",f"m_BodyType: {iv(c.get('body_type'))}",
                        f"m_Simulated: {1 if c.get('simulated',True) else 0}","m_UseFullKinematicContacts: 0",
                        "m_UseAutoMass: 0",f"m_Mass: {f(c.get('mass') if c.get('mass') is not None else 1)}",
                        f"m_LinearDamping: {f(c.get('linear_damping'))}",f"m_AngularDamping: {f(c.get('angular_damping'))}",
                        f"m_GravityScale: {f(c.get('gravity_scale') if c.get('gravity_scale') is not None else 1)}",
                        "m_Material: {fileID: 0}","m_IncludeLayers: {serializedVersion: 2, m_Bits: 0}",
                        "m_ExcludeLayers: {serializedVersion: 2, m_Bits: 0}","m_Interpolate: 0",
                        "m_SleepingMode: 1","m_CollisionDetection: 0",f"m_Constraints: {iv(c.get('constraints'))}"]
                    docs.append(doc(50,cid,"Rigidbody2D",body))
                elif typ in ("BoxCollider2D","CircleCollider2D"):
                    off=xy(c.get("offset"))
                    body += [f"m_Enabled: {1 if c.get('enabled',True) else 0}","m_Density: 1","m_Material: {fileID: 0}",
                        f"m_IsTrigger: {1 if c.get('trigger') else 0}","m_UsedByEffector: 0","m_UsedByComposite: 0",
                        "m_Offset: {x: %s, y: %s}"%(f(off[0]),f(off[1]))]
                    if typ=="BoxCollider2D":
                        size=xy(c.get("size"),(1,1))
                        body += ["m_SpriteTilingProperty: {border: {x: 0, y: 0, z: 0, w: 0}, pivot: {x: 0.5, y: 0.5}, oldSize: {x: 1, y: 1}, newSize: {x: 1, y: 1}, adaptiveTilingThreshold: 0.5, drawMode: 0, adaptiveTiling: 0}",
                            "m_AutoTiling: 0","m_Size: {x: %s, y: %s}"%(f(size[0]),f(size[1])),"m_EdgeRadius: 0"]
                        docs.append(doc(61,cid,"BoxCollider2D",body))
                    else:
                        body.append(f"m_Radius: {f(c.get('radius') if c.get('radius') is not None else .5)}")
                        docs.append(doc(58,cid,"CircleCollider2D",body))
                elif typ=="Camera":
                    bg=c.get("background_color") or {"r":0,"g":0,"b":0,"a":1}
                    vp=c.get("viewport_rect") or {"x":0,"y":0,"z":1,"w":1}
                    body += ["m_Enabled: 1","serializedVersion: 2",
                        f"m_ClearFlags: {iv(c.get('clear_flags'),2)}",
                        "m_BackGroundColor: {r: %s, g: %s, b: %s, a: %s}"%(f(bg.get("r",0)),f(bg.get("g",0)),f(bg.get("b",0)),f(bg.get("a",1))),
                        "m_projectionMatrixMode: 1","m_GateFitMode: 2","m_FOVAxisMode: 0",
                        "m_SensorSize: {x: 36, y: 24}","m_LensShift: {x: 0, y: 0}","m_FocalLength: 50",
                        "m_NormalizedViewPortRect: {x: %s, y: %s, width: %s, height: %s}"%(f(vp.get("x",0)),f(vp.get("y",0)),f(vp.get("z",1)),f(vp.get("w",1))),
                        f"m_NearClipPlane: {f(c.get('near_clip') if c.get('near_clip') is not None else .3)}",
                        f"m_FarClipPlane: {f(c.get('far_clip') if c.get('far_clip') is not None else 1000)}",
                        f"m_FieldOfView: 60","m_Orthographic: {1 if c.get('orthographic') else 0}",
                        f"m_OrthographicSize: {f(c.get('orthographic_size') if c.get('orthographic_size') is not None else 5)}",
                        f"m_Depth: {f(c.get('depth'))}","m_CullingMask: {serializedVersion: 2, m_Bits: 4294967295}",
                        "m_RenderingPath: -1","m_TargetTexture: {fileID: 0}",f"m_TargetDisplay: {iv(c.get('target_display'))}",
                        "m_TargetEye: 3","m_HDR: 1","m_AllowMSAA: 1","m_AllowDynamicResolution: 0",
                        "m_ForceIntoRT: 0","m_OcclusionCulling: 1","m_StereoConvergence: 10","m_StereoSeparation: 0.022"]
                    docs.append(doc(20,cid,"Camera",body))
                elif typ=="Canvas":
                    body += ["m_Enabled: 1","serializedVersion: 3",f"m_RenderMode: {iv(c.get('render_mode'))}",
                        "m_Camera: {fileID: 0}",f"m_PlaneDistance: {f(c.get('plane_distance') if c.get('plane_distance') is not None else 100)}",
                        f"m_PixelPerfect: {1 if c.get('pixel_perfect') else 0}","m_ReceivesEvents: 1",
                        "m_OverrideSorting: 0","m_OverridePixelPerfect: 0","m_SortingBucketNormalizedSize: 0",
                        "m_VertexColorAlwaysGammaSpace: 0","m_AdditionalShaderChannelsFlag: 25",
                        "m_UpdateRectTransformForStandalone: 1",f"m_SortingLayerID: {iv(c.get('sorting_layer_id'))}",
                        f"m_SortingOrder: {iv(c.get('sorting_order'))}",f"m_TargetDisplay: {iv(c.get('target_display'))}"]
                    docs.append(doc(223,cid,"Canvas",body))
                elif typ=="CanvasRenderer":
                    body += [f"m_CullTransparentMesh: {1 if c.get('cull_transparent_mesh',True) else 0}"]
                    docs.append(doc(222,cid,"CanvasRenderer",body))
                elif typ=="HingeJoint2D":
                    connected=c.get("connected_body"); connected_id=0
                    if isinstance(connected,list) and len(connected)==2:
                        connected_id=rbmap.get((str(connected[0]),iv(connected[1])),0)
                    if connected and not connected_id: missing_hinges+=1
                    an=xy(c.get("anchor")); ca=xy(c.get("connected_anchor"))
                    body += [f"m_ConnectedBody: {{fileID: {connected_id}}}","m_AutoConfigureConnectedAnchor: 1",
                        "m_Anchor: {x: %s, y: %s}"%(f(an[0]),f(an[1])),
                        "m_ConnectedAnchor: {x: %s, y: %s}"%(f(ca[0]),f(ca[1])),
                        f"m_UseLimits: {1 if c.get('use_limits') else 0}","m_UseMotor: 0","m_UseSpring: 0",
                        "m_BreakForce: 1e+37","m_BreakTorque: 1e+37","m_EnableCollision: 0","m_Enabled: 1"]
                    docs.append(doc(233,cid,"HingeJoint2D",body))
        filename=f"{ri:03d}_{iv(root.get('path_id'))}_{safe_name(root.get('name'))}.prefab"
        p=pdir/filename; p.write_text("\n".join(docs),encoding="utf-8")
        pg=guid("KingTongueRecoveredPrefab:"+filename)
        p.with_suffix(".prefab.meta").write_text(f"fileFormatVersion: 2\nguid: {pg}\nPrefabImporter:\n  externalObjects: {{}}\n  userData: \n  assetBundleName: \n  assetBundleVariant: \n")
        file_key,_,_=root["stable_id"].rpartition(":")
        prefabs.append({"file":str(p.relative_to(PROJECT)),"root":root.get("name"),"path_id":root.get("path_id"),
                        "source_file_key":file_key,"objects":len(tree)})
    # Scene files are grouped by original Unity serialized scene file (level0, level1, ...).
    level_groups=defaultdict(list)
    for item in prefabs:
        match=re.match(r"^(level\d+)\|",item.get("source_file_key",""))
        if match:
            level_groups[match.group(1)].append(item)
    scene_records=[]
    for scene_name,items in sorted(level_groups.items(),key=lambda x:int(x[0][5:])):
        docs=["%YAML 1.1","%TAG !u! tag:unity3d.com,2011:"]
        scene_root_transforms=[]
        for item_index,item in enumerate(items):
            prefab_path=PROJECT/item["file"]
            raw=prefab_path.read_text(encoding="utf-8")
            transform_match=re.search(r"--- !u!(?:4|224) &(\d+)",raw)
            if transform_match:
                scene_root_transforms.append(int(transform_match.group(1))+(item_index+1)*1000000)
            body="\n".join(raw.splitlines()[2:])
            local_ids={int(x) for x in re.findall(r"--- !u!\d+ &(\d+)",body)}
            offset=(item_index+1)*1000000
            id_map={x:x+offset for x in local_ids}
            body=re.sub(r"--- !u!(\d+) &(\d+)",
                lambda m:f"--- !u!{m.group(1)} &{id_map.get(int(m.group(2)),int(m.group(2)))}",body)
            body=re.sub(r"\{fileID: (\d+)\}",
                lambda m:"{fileID: %d}"%id_map.get(int(m.group(1)),int(m.group(1))),body)
            docs.append(body)
        scene_guid=guid("KingTongueRecoveredScene:"+scene_name)
        docs += [
            "--- !u!29 &1\nOcclusionCullingSettings:\n m_ObjectHideFlags: 0\n serializedVersion: 2\n m_OcclusionBakeSettings: {smallestOccluder: 5, smallestHole: 0.25, backfaceThreshold: 100}\n m_SceneGUID: "+scene_guid+"\n m_OcclusionCullingData: {fileID: 0}\n",
            "--- !u!104 &2\nRenderSettings:\n m_ObjectHideFlags: 0\n serializedVersion: 9\n m_Fog: 0\n m_AmbientSkyColor: {r: 0.2, g: 0.2, b: 0.2, a: 1}\n m_AmbientEquatorColor: {r: 0.1, g: 0.1, b: 0.1, a: 1}\n m_AmbientGroundColor: {r: 0.05, g: 0.05, b: 0.05, a: 1}\n m_AmbientIntensity: 1\n m_AmbientMode: 0\n m_SubtractiveShadowColor: {r: 0.42, g: 0.48, b: 0.63, a: 1}\n m_SkyboxMaterial: {fileID: 0}\n m_HaloStrength: 0.5\n m_FlareStrength: 1\n m_FlareFadeSpeed: 3\n m_HaloTexture: {fileID: 0}\n m_SpotCookie: {fileID: 10001, guid: 0000000000000000f000000000000000, type: 0}\n m_DefaultReflectionMode: 0\n m_DefaultReflectionResolution: 128\n m_ReflectionBounces: 1\n m_ReflectionIntensity: 1\n m_CustomReflection: {fileID: 0}\n m_Sun: {fileID: 0}\n m_IndirectSpecularColor: {r: 0.45, g: 0.5, b: 0.57, a: 1}\n m_UseRadianceAmbientProbe: 0\n",
            "--- !u!1660057539 &9223372036854775807\nSceneRoots:\n m_Roots:\n"+ "\n".join(" - {fileID: %d}"%x for x in scene_root_transforms)+"\n"
        ]
        scene_path=PROJECT/"Assets/Scenes"/(scene_name+".unity")
        scene_path.write_text("\n".join(docs)+"\n",encoding="utf-8")
        scene_path.with_suffix(".unity.meta").write_text(
            "fileFormatVersion: 2\nguid: "+scene_guid+"\nDefaultImporter:\n  externalObjects: {}\n  userData: \n  assetBundleName: \n  assetBundleVariant: \n",encoding="utf-8")
        scene_records.append({"name":scene_name,"path":str(scene_path.relative_to(PROJECT)),
                              "guid":scene_guid,"root_count":len(items),
                              "prefabs":[x["file"] for x in items]})
    if scene_records:
        (PROJECT/"ProjectSettings").mkdir(parents=True,exist_ok=True)
        build_lines=["%YAML 1.1","%TAG !u! tag:unity3d.com,2011:","--- !u!1045 &1","EditorBuildSettings:",
            " m_ObjectHideFlags: 0"," serializedVersion: 2"," m_Scenes:"]
        for scene in scene_records:
            build_lines += ["  - enabled: 1",f"    path: {scene['path']}",f"    guid: {scene['guid']}"]
        build_lines += [" m_configObjects: {}"]
        (PROJECT/"ProjectSettings/EditorBuildSettings.asset").write_text("\n".join(build_lines)+"\n",encoding="utf-8")

    shutil.copy2(MANIFEST,PROJECT/"Assets/RecoveredMetadata/SceneManifest.json")
    animation_controller_manifest=Path("diagnostics/scene-reconstruction/animation-controller-manifest.json")
    animation_clip_manifest=Path("diagnostics/scene-reconstruction/animation-clip-manifest.json")
    if animation_controller_manifest.exists():
        shutil.copy2(animation_controller_manifest,PROJECT/"Assets/RecoveredMetadata/AnimationControllerManifest.json")
    if animation_clip_manifest.exists():
        shutil.copy2(animation_clip_manifest,PROJECT/"Assets/RecoveredMetadata/AnimationClipManifest.json")
    if INVENTORY.exists(): shutil.copy2(INVENTORY,PROJECT/"Assets/RecoveredMetadata/MonoBehaviourInventory.json")
    animation_controller_count=0
    animation_clip_count=0
    if animation_controller_manifest.exists():
        animation_controller_count=iv(json.loads(animation_controller_manifest.read_text()).get("controller_count"))
    if animation_clip_manifest.exists():
        animation_clip_count=iv(json.loads(animation_clip_manifest.read_text()).get("clip_count"))
    if version:
        (PROJECT/"ProjectSettings").mkdir(parents=True,exist_ok=True)
        (PROJECT/"ProjectSettings/ProjectVersion.txt").write_text(f"m_EditorVersion: {version}\nm_EditorVersionWithRevision: {version}\n")
    status={"format":"king-tongue-unity-reconstruction-project-v1","unity_version":version,
        "unity_version_candidates":versions,"prefab_count":len(prefabs),
        "prefab_game_object_count":sum(x["objects"] for x in prefabs),"original_sprite_count":len(sprite_guids),
        "scene_count":len(scene_records),"scenes":scene_records,
        "animation_controller_count":animation_controller_count,
        "animation_clip_count":animation_clip_count,
        "missing_child_references":missing_children,"missing_sprite_assignments":missing_sprites,
        "missing_hinge_connections":missing_hinges,"omitted_component_counts":dict(omitted),
        "playable":False,"playability_blockers":[
            "Original MonoBehaviour C# implementations are not restored or attached.",
            "AnimatorController state machines and animation bindings are not reconstructed.",
            "level0-level43 scene grouping is reconstructed from serialized-file identities; original Editor scene files were not recovered for direct comparison.",
            "The original Main MonoBehaviour/bootstrap logic is not restored, so the generated scenes are not playable."],"prefabs":prefabs}
    (ROOT/"reconstruction-project-status.json").write_text(json.dumps(status,indent=2)+"\n")
    (PROJECT/"RECONSTRUCTION_STATUS.md").write_text(
        "# King Tongue Unity reconstruction project\n\n"
        "Inspectable recovered level scenes, prefab hierarchies, native 2D physics/UI components and original sprite art. Not a playable restoration.\n\n"
        f"- Unity version: {version or 'not uniquely identified'}\n- Prefabs: {len(prefabs)}\n- Recovered scenes: {len(scene_records)}\n"
        f"- Original sprite files: {len(sprite_guids)}\n"
        f"- Recovered Animator Controllers: {animation_controller_count}\n"
        f"- Recovered Animation Clips: {animation_clip_count}\n- Playable: No\n\n"
        "Original animation controller and clip metadata is preserved under Assets/RecoveredMetadata. "
        "Missing gameplay implementations are not fabricated.\n")
    print(json.dumps({k:v for k,v in status.items() if k!="prefabs"},indent=2))
if __name__=="__main__": main()
