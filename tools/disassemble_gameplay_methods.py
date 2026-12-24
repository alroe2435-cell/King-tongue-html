#!/usr/bin/env python3
"""Disassemble selected original ARM64 gameplay methods using Il2CppDumper RVAs."""
import argparse, json, re, shutil, subprocess
from pathlib import Path

TARGETS = {
    "Shoot": ["FixedUpdate", "ApplyHook", "MoveHook", "CheckMiddlePoints", "Init(", "IsConnectedTo", "LastPoint", "FirstPoint"],
    "Player": ["FixedUpdate", "Update(", "Start(", "Spawn", "Reset(", "LastPunch", "SlowMotion", "Ninja", "Paintball", "Love"],
    "GameState": ["Start(", "Restart", "Spawn", "NextWave", "LevelComplete", "Fail", "Update("],
    "Level": ["Awake", "Start(", "Load", "Spawn", "Complete", "Fail"],
    "Mob": ["OnHooked", "OnCollision", "OnTrigger", "Freeze", "Unfreeze", "Explode", "Awake"],
    "Banana": ["LateUpdate", "Init(", "Reset("],
    "Camera2D": ["LateUpdate", "SetAspectRatio", "FitPosition", "IsVisible", "SetOrthoSize", "Shake("],
    "KingTongueMain": ["Start(", "ResetTimeScale", "set_timeScale", "get_timeScale"],
}
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--api",default="diagnostics/il2cpp-game-api.json")
    ap.add_argument("--binary",default="")
    ap.add_argument("--output",default="diagnostics/native-gameplay-disassembly")
    args=ap.parse_args()
    binary=Path(args.binary) if args.binary else None
    objdump=shutil.which("aarch64-linux-gnu-objdump") or shutil.which("llvm-objdump")
    out=Path(args.output); out.mkdir(parents=True,exist_ok=True)
    api=json.loads(Path(args.api).read_text())
    selected=[]
    for t in api.get("types",[]):
        cls=t.get("name","")
        if cls not in TARGETS: continue
        for m in t.get("methods",[]):
            sig=m.get("signature","")
            if any(term in sig for term in TARGETS[cls]) and m.get("rva"):
                selected.append({"class":cls,"rva":m["rva"],"signature":sig})
    selected.sort(key=lambda x:int(x["rva"],16))
    rows=[]
    if not binary or not binary.is_file():
        status="blocked_missing_arm64_binary"
    elif not objdump:
        status="blocked_missing_aarch64_objdump"
    else:
        status="disassembling"
        for index,item in enumerate(selected):
            start=int(item["rva"],16)
            next_rva=int(selected[index+1]["rva"],16) if index+1<len(selected) else start+0x200
            stop=min(start+0x240, next_rva if next_rva>start else start+0x100)
            cmd=[objdump,"-d",f"--start-address=0x{start:x}",f"--stop-address=0x{stop:x}",str(binary)]
            proc=subprocess.run(cmd,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            output=proc.stdout
            instruction_count=len(re.findall(r"^\s*[0-9a-f]+:\s+[0-9a-f]{8}\s+",output,re.M))
            rows.append({**item,"start":hex(start),"stop":hex(stop),"returncode":proc.returncode,
                         "instruction_count":instruction_count,"disassembly":output[-12000:]})
        status="success" if any(x["instruction_count"] for x in rows) else "no_instructions_at_reported_rvas"
    result={"format":"king-tongue-native-gameplay-disassembly-v1","status":status,
            "binary":str(binary) if binary else None,"objdump":objdump,
            "selected_method_count":len(selected),"disassembled_method_count":len(rows),
            "instruction_count":sum(x.get("instruction_count",0) for x in rows),
            "methods":rows}
    (out/"native-gameplay-disassembly.json").write_text(json.dumps(result,indent=2)+"\n")
    md=["# Original ARM64 gameplay method disassembly","",f"- Status: **{status}**",
        f"- Selected methods: **{len(selected)}**",f"- Instruction lines: **{result['instruction_count']}**",""]
    for row in rows:
        md += [f"## {row['class']} — {row['signature']}",f"- RVA: {row['rva']}",
               f"- Instructions: {row['instruction_count']}","",row["disassembly"].strip(),""]
    (out/"native-gameplay-disassembly.md").write_text("\n".join(md)+"\n")
    print("\n".join(md[:20]))
if __name__=="__main__": main()
