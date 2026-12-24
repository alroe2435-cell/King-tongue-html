#@category KingTongue
# Export Ghidra decompiler output for selected original IL2CPP gameplay methods.
# Argument: diagnostics/native-gameplay-disassembly/native-gameplay-disassembly.json
# The JSON is produced by the verified ARM64 disassembly stage.

import json
import os
import re
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

args = getScriptArgs()
if len(args) < 1:
    raise Exception("Expected native gameplay disassembly JSON path")

input_path = args[0]
output_argument = args[1] if len(args) > 1 else "diagnostics/ghidra-gameplay"
if not os.path.isabs(input_path):
    input_path = os.path.abspath(input_path)
if not os.path.isfile(input_path):
    raise Exception("Missing native method map: " + input_path)

with open(input_path, "r") as handle:
    source = json.load(handle)

methods = source.get("methods", [])
if not methods:
    raise Exception("No selected native gameplay methods found")

out_dir = os.path.abspath(output_argument)
if not os.path.isdir(out_dir):
    os.makedirs(out_dir)

monitor = ConsoleTaskMonitor()
decompiler = DecompInterface()
decompiler.openProgram(currentProgram)

records = []
for row in methods:
    rva_text = str(row.get("rva", "0"))
    class_name = str(row.get("class", "Unknown"))
    signature = str(row.get("signature", "method"))
    try:
        address = toAddr(int(rva_text, 16))
    except Exception as exc:
        records.append({"class": class_name, "rva": rva_text, "status": "invalid_rva", "error": str(exc)})
        continue

    safe_name = re.sub(r"[^A-Za-z0-9_]+", "_", class_name + "_" + signature).strip("_")
    safe_name = (safe_name[:90] or "method") + "_" + rva_text.replace("0x", "")
    function = getFunctionAt(address)
    created = False
    if function is None:
        try:
            function = createFunction(address, safe_name)
            created = function is not None
        except Exception:
            function = None

    if function is None:
        records.append({"class": class_name, "signature": signature, "rva": rva_text,
                        "status": "function_not_found", "address": str(address)})
        continue

    try:
        result = decompiler.decompileFunction(function, 180, monitor)
        if result is None or not result.decompileCompleted():
            error = result.getErrorMessage() if result is not None else "No decompiler result"
            records.append({"class": class_name, "signature": signature, "rva": rva_text,
                            "status": "decompile_failed", "address": str(address),
                            "function_name": function.getName(), "created_function": created,
                            "error": str(error)[:1000]})
            continue

        c_text = result.getDecompiledFunction().getC()
        filename = safe_name + ".c"
        with open(os.path.join(out_dir, filename), "w") as output:
            output.write(c_text)
            output.write("\n")
        records.append({"class": class_name, "signature": signature, "rva": rva_text,
                        "status": "decompiled", "address": str(address),
                        "function_name": function.getName(), "created_function": created,
                        "output": filename, "c_bytes": len(c_text)})
    except Exception as exc:
        records.append({"class": class_name, "signature": signature, "rva": rva_text,
                        "status": "decompile_error", "address": str(address),
                        "error": str(exc)[:1000]})

decompiler.dispose()

summary = {
    "format": "king-tongue-ghidra-gameplay-decompilation-v1",
    "program": currentProgram.getName(),
    "selected_method_count": len(methods),
    "decompiled_method_count": sum(1 for item in records if item.get("status") == "decompiled"),
    "failed_method_count": sum(1 for item in records if item.get("status") != "decompiled"),
    "methods": records
}
with open(os.path.join(out_dir, "ghidra-gameplay-summary.json"), "w") as handle:
    json.dump(summary, handle, indent=2)

print("Ghidra gameplay decompilation: %d/%d methods" %
      (summary["decompiled_method_count"], summary["selected_method_count"]))
