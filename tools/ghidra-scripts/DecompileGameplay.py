#@category KingTongue
# Export Ghidra decompiler output for selected original IL2CPP gameplay methods.
# Argument: diagnostics/native-gameplay-disassembly/native-gameplay-disassembly.json
# The JSON is produced by the verified ARM64 disassembly stage.

import json
import os
import re
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from ghidra.program.model.address import AddressSet
from ghidra.program.model.symbol import SourceType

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
function_manager = currentProgram.getFunctionManager()
prepared = []
records = []

# Pass 1: create every selected function using the independently verified
# next-method RVA boundaries. Do not open DecompInterface until all DB edits
# are complete, otherwise the decompiler process may retain stale function
# bodies from the pre-adjustment auto-analysis snapshot.
for row in methods:
    rva_text = str(row.get("rva", "0"))
    class_name = str(row.get("class", "Unknown"))
    signature = str(row.get("signature", "method"))
    try:
        address = toAddr(int(rva_text, 16))
    except Exception as exc:
        records.append({"class": class_name, "signature": signature, "rva": rva_text,
                        "status": "invalid_rva", "error": str(exc)})
        continue

    safe_name = re.sub(r"[^A-Za-z0-9_]+", "_", class_name + "_" + signature).strip("_")
    safe_name = (safe_name[:90] or "method") + "_" + rva_text.replace("0x", "")
    byte_span = int(row.get("byte_span", 0) or 0)
    if byte_span < 4:
        records.append({"class": class_name, "signature": signature, "rva": rva_text,
                        "status": "invalid_method_span", "address": str(address),
                        "byte_span": byte_span})
        continue

    end_address = address.add(byte_span - 1)
    method_body = AddressSet(address, end_address)
    overlapping = function_manager.getFunctionsOverlapping(method_body)
    remove_entries = []
    while overlapping.hasNext():
        existing = overlapping.next()
        remove_entries.append(existing.getEntryPoint())
    for entry in remove_entries:
        function_manager.removeFunction(entry)

    try:
        function = function_manager.createFunction(
            safe_name, address, method_body, SourceType.USER_DEFINED
        )
        if function is None:
            raise Exception("FunctionManager returned null")
        prepared.append({
            "row": row,
            "class": class_name,
            "signature": signature,
            "rva": rva_text,
            "address": address,
            "function": function,
            "byte_span": byte_span,
            "safe_name": safe_name
        })
    except Exception as exc:
        records.append({"class": class_name, "signature": signature, "rva": rva_text,
                        "status": "bounded_function_create_failed", "address": str(address),
                        "byte_span": byte_span, "error": str(exc)[:1000]})

# Reopen the decompiler only after the program database contains all bounded
# function bodies. This ensures it sees the updated function definitions.
decompiler = DecompInterface()
decompiler.openProgram(currentProgram)

# Pass 2: decompile the updated function definitions.
for item in prepared:
    function = item["function"]
    byte_span = item["byte_span"]
    try:
        result = decompiler.decompileFunction(function, 180, monitor)
        if result is None or not result.decompileCompleted():
            error = result.getErrorMessage() if result is not None else "No decompiler result"
            records.append({"class": item["class"], "signature": item["signature"],
                            "rva": item["rva"], "status": "decompile_failed",
                            "address": str(item["address"]), "function_name": function.getName(),
                            "created_function": True, "byte_span": byte_span,
                            "function_body_bytes": function.getBody().getNumAddresses(),
                            "error": str(error)[:1000]})
            continue

        c_text = result.getDecompiledFunction().getC()
        filename = item["safe_name"] + ".c"
        with open(os.path.join(out_dir, filename), "w") as output:
            output.write(c_text)
            output.write("\\n")
        records.append({"class": item["class"], "signature": item["signature"],
                        "rva": item["rva"], "status": "decompiled",
                        "address": str(item["address"]), "function_name": function.getName(),
                        "created_function": True, "byte_span": byte_span,
                        "function_body_bytes": function.getBody().getNumAddresses(),
                        "output": filename, "c_bytes": len(c_text)})
    except Exception as exc:
        records.append({"class": item["class"], "signature": item["signature"],
                        "rva": item["rva"], "status": "decompile_error",
                        "address": str(item["address"]), "byte_span": byte_span,
                        "function_body_bytes": function.getBody().getNumAddresses(),
                        "error": str(exc)[:1000]})

decompiler.dispose()

summary = {
    "format": "king-tongue-ghidra-gameplay-decompilation-v2-bounded-fresh-interface",
    "program": currentProgram.getName(),
    "selected_method_count": len(methods),
    "prepared_function_count": len(prepared),
    "decompiled_method_count": sum(1 for item in records if item.get("status") == "decompiled"),
    "failed_method_count": sum(1 for item in records if item.get("status") != "decompiled"),
    "methods": records
}
with open(os.path.join(out_dir, "ghidra-gameplay-summary.json"), "w") as handle:
    json.dump(summary, handle, indent=2)

print("Ghidra gameplay decompilation: %d/%d methods" %
      (summary["decompiled_method_count"], summary["selected_method_count"]))
