#@category KingTongue
# Export Ghidra decompiler output for selected original IL2CPP gameplay methods.
# Argument: diagnostics/native-gameplay-disassembly/native-gameplay-disassembly.json
# The JSON is produced by the verified ARM64 disassembly stage.

import json
import os
import re
import struct
import time
from jpype import JArray, JByte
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

def original_instruction_bytes(row, minimum=24):
    text = str(row.get("disassembly", "") or "")
    result = []
    for match in re.finditer(r"^\s*[0-9a-fA-F]+:\s+([0-9a-fA-F]{8})\s+", text, re.MULTILINE):
        word = match.group(1)
        result.extend([int(word[index:index + 2], 16) for index in (6, 4, 2, 0)])
        if len(result) >= minimum:
            break
    return result[:minimum]


def decode_il2cpp_string_at(target_address, symbol, resolution_path):
    memory = currentProgram.getMemory()
    if not memory.contains(target_address):
        return {"symbol": str(symbol), "status": "target_unmapped",
                "resolution_path": resolution_path}
    length = memory.getInt(target_address.add(0x10))
    if length <= 0 or length > 512:
        return {"symbol": str(symbol), "status": "invalid_string_length",
                "resolution_path": resolution_path, "length": length}
    chars = []
    for index in range(length):
        low = memory.getByte(target_address.add(0x14 + index * 2)) & 0xff
        high = memory.getByte(target_address.add(0x15 + index * 2)) & 0xff
        codepoint = low | (high << 8)
        if codepoint < 32 and codepoint not in (9, 10, 13):
            return {"symbol": str(symbol), "status": "non_text_payload",
                    "resolution_path": resolution_path, "length": length}
        if codepoint > 127:
            try:
                chars.append(unichr(codepoint))
            except NameError:
                chars.append(chr(codepoint))
        else:
            chars.append(chr(codepoint))
    return {"symbol": str(symbol), "status": "resolved",
            "resolution_path": resolution_path, "string": "".join(chars),
            "length": length}


def resolve_il2cpp_static_string(pointer_symbol):
    """Resolve a Ghidra PTR_DAT label to an IL2CPP UTF-16 string object."""
    match = re.fullmatch(r"PTR_DAT_([0-9a-fA-F]+)", str(pointer_symbol))
    if not match:
        return {"symbol": str(pointer_symbol), "status": "invalid_symbol"}
    try:
        raw_address = int(match.group(1), 16)
        image_base = currentProgram.getImageBase().getOffset()
        address_space = currentProgram.getAddressFactory().getDefaultAddressSpace()
        memory = currentProgram.getMemory()
        symbol_candidates = [
            (raw_address, "symbol_target"),
            (image_base + raw_address, "image_base_plus_symbol_target"),
        ]
        seen_symbols = set()
        failures = []
        for symbol_value, symbol_path in symbol_candidates:
            if symbol_value in seen_symbols:
                continue
            seen_symbols.add(symbol_value)
            symbol_address = address_space.getAddress(symbol_value)
            if not memory.contains(symbol_address):
                failures.append({"address": hex(symbol_value), "path": symbol_path,
                                 "status": "address_unmapped"})
                continue
            direct = decode_il2cpp_string_at(symbol_address, pointer_symbol, symbol_path)
            if direct.get("status") == "resolved":
                direct["address"] = hex(symbol_value)
                return direct
            try:
                pointer_value = memory.getLong(symbol_address)
                if pointer_value < 0:
                    pointer_value = pointer_value & 0xffffffffffffffff
            except Exception as read_error:
                failures.append({"address": hex(symbol_value), "path": symbol_path,
                                 "status": "pointer_read_error",
                                 "error": str(read_error)[:200]})
                continue
            if not pointer_value:
                failures.append({"address": hex(symbol_value), "path": symbol_path,
                                 "status": "null_pointer"})
                continue
            pointer_candidates = [
                (pointer_value, "indirect_pointer"),
                (image_base + pointer_value, "image_base_plus_pointer"),
            ]
            seen_pointers = set()
            for candidate_value, pointer_path in pointer_candidates:
                if candidate_value in seen_pointers:
                    continue
                seen_pointers.add(candidate_value)
                candidate = address_space.getAddress(candidate_value)
                if not memory.contains(candidate):
                    failures.append({"address": hex(candidate_value), "path": pointer_path,
                                     "status": "address_unmapped"})
                    continue
                decoded = decode_il2cpp_string_at(candidate, pointer_symbol, pointer_path)
                if decoded.get("status") == "resolved":
                    decoded["pointer_value"] = hex(pointer_value)
                    decoded["symbol_address"] = hex(symbol_value)
                    return decoded
                failures.append({"address": hex(candidate_value), "path": pointer_path,
                                 "status": decoded.get("status", "decode_failed"),
                                 "length": decoded.get("length")})
        return {"symbol": str(pointer_symbol), "status": "unresolved",
                "candidate_failures": failures}
    except Exception as exc:
        return {"symbol": str(pointer_symbol), "status": "resolution_error",
                "error": str(exc)[:300]}

def resolve_static_strings(c_text):
    symbols = sorted(set(re.findall(r"PTR_DAT_[0-9a-fA-F]+", c_text)))
    return [resolve_il2cpp_static_string(symbol) for symbol in symbols]


def resolve_il2cpp_static_float(symbol):
    match = re.fullmatch(r"DAT_([0-9a-fA-F]+)", str(symbol))
    if not match:
        return {"symbol": str(symbol), "status": "invalid_symbol"}
    try:
        raw_address = int(match.group(1), 16)
        image_base = currentProgram.getImageBase().getOffset()
        address_space = currentProgram.getAddressFactory().getDefaultAddressSpace()
        memory = currentProgram.getMemory()
        candidates = [
            (raw_address, "symbol_address"),
            (image_base + raw_address, "image_base_plus_symbol_address"),
        ]
        seen = set()
        failures = []
        for candidate_value, resolution_path in candidates:
            if candidate_value in seen:
                continue
            seen.add(candidate_value)
            address = address_space.getAddress(candidate_value)
            if not memory.contains(address):
                failures.append({"address": hex(candidate_value), "status": "address_unmapped"})
                continue
            try:
                raw_bits = memory.getInt(address) & 0xffffffff
                value = struct.unpack("<f", struct.pack("<I", raw_bits))[0]
            except Exception as read_error:
                failures.append({"address": hex(candidate_value), "status": "read_error",
                                 "error": str(read_error)[:200]})
                continue
            if value != value or value == float("inf") or value == float("-inf"):
                failures.append({"address": hex(candidate_value), "status": "non_finite"})
                continue
            return {
                "symbol": str(symbol), "status": "resolved", "value": value,
                "raw_bits": hex(raw_bits), "address": hex(candidate_value),
                "resolution_path": resolution_path,
            }
        return {"symbol": str(symbol), "status": "unresolved",
                "candidate_failures": failures}
    except Exception as exc:
        return {"symbol": str(symbol), "status": "resolution_error", "error": str(exc)[:300]}


def resolve_static_floats(c_text):
    symbols = sorted(set(re.findall(r"DAT_[0-9a-fA-F]+", c_text)))
    return [resolve_il2cpp_static_float(symbol) for symbol in symbols]


def resolve_static_strings(c_text):
    symbols = sorted(set(re.findall(r"PTR_DAT_[0-9a-fA-F]+", c_text)))
    return [resolve_il2cpp_static_string(symbol) for symbol in symbols]


def locate_original_code(row):
    raw = original_instruction_bytes(row)
    if len(raw) < 8:
        return None, "insufficient_objdump_bytes"
    memory = currentProgram.getMemory()

    # IL2CPP method RVAs are relative to the ELF image base. Prefer the
    # exact relocated address when its bytes match objdump; this avoids
    # rejecting a real method merely because its short prologue occurs
    # elsewhere in executable sections as well.
    try:
        rva = int(str(row.get("rva", "0")), 16)
        candidate = currentProgram.getImageBase().add(rva)
        block = memory.getBlock(candidate)
        if block is not None and block.isInitialized() and block.isExecute():
            # ELF relocations can rewrite PC-relative immediates after import.
            # The IL2CPP RVA is exact; verify the stable two-instruction prologue
            # at that address before falling back to a whole-section byte scan.
            direct_check_length = min(8, len(raw))
            direct_bytes = [
                memory.getByte(candidate.add(index)) & 0xff
                for index in range(direct_check_length)
            ]
            if direct_bytes == raw[:direct_check_length]:
                return candidate, "verified_image_base_plus_rva_first8:" + block.getName()
    except Exception:
        pass

    pattern = JArray(JByte)([value if value < 128 else value - 256 for value in raw])
    matches = []
    for block in memory.getBlocks():
        if not block.isInitialized() or not block.isExecute():
            continue
        found = memory.findBytes(block.getStart(), block.getEnd(),
                                 pattern, None, True, monitor)
        if found is not None:
            matches.append((found, block.getName()))
    if len(matches) == 1:
        return matches[0][0], matches[0][1]
    if len(matches) > 1:
        return None, "ambiguous_byte_pattern:" + ",".join(str(item[0]) for item in matches[:8])
    return None, "original_bytes_not_found_in_executable_memory"


# Pass 1: locate each method by its exact original ARM64 instruction bytes,
# rather than assuming objdump RVAs equal Ghidra's loaded memory addresses.
for method_index, row in enumerate(methods, 1):
    print("[Ghidra] locating %d/%d: %s %s RVA=%s" % (
        method_index, len(methods), row.get("class", "Unknown"),
        row.get("signature", "method"), row.get("rva", "0")
    ), flush=True)
    rva_text = str(row.get("rva", "0"))
    class_name = str(row.get("class", "Unknown"))
    signature = str(row.get("signature", "method"))
    try:
        address, address_source = locate_original_code(row)
        if address is None:
            records.append({"class": class_name, "signature": signature, "rva": rva_text,
                            "status": "original_bytes_not_located", "address_diagnostic": address_source})
            continue
    except Exception as exc:
        records.append({"class": class_name, "signature": signature, "rva": rva_text,
                        "status": "byte_location_error", "error": str(exc)[:1000]})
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
            "address_source": address_source,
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
for method_index, item in enumerate(prepared, 1):
    function = item["function"]
    byte_span = item["byte_span"]
    row = item["row"]
    try:
        # Compare Ghidra's decoded instruction stream with the independently
        # verified objdump count and preserve a short exact-address preview.
        listing = currentProgram.getListing()
        instruction_iterator = listing.getInstructions(function.getBody(), True)
        ghidra_instruction_count = 0
        instruction_preview = []
        while instruction_iterator.hasNext():
            instruction = instruction_iterator.next()
            ghidra_instruction_count += 1
            if len(instruction_preview) < 16:
                operands = []
                for operand_index in range(instruction.getNumOperands()):
                    operands.append(instruction.getDefaultOperandRepresentation(operand_index))
                instruction_preview.append({
                    "address": str(instruction.getAddress()),
                    "mnemonic": instruction.getMnemonicString(),
                    "operands": operands
                })

        expected_instruction_count = int(row.get("instruction_count", 0) or 0)
        objdump_text = str(row.get("disassembly", "") or "")
        first_word_match = re.search(r"^\s*[0-9a-fA-F]+:\s+([0-9a-fA-F]{8})", objdump_text, re.MULTILINE)
        objdump_first_bytes = []
        if first_word_match:
            word = first_word_match.group(1)
            objdump_first_bytes = [int(word[index:index + 2], 16) for index in (6, 4, 2, 0)]
        memory = currentProgram.getMemory()
        ghidra_first_bytes = [
            memory.getByte(item["address"].add(index)) & 0xff
            for index in range(4)
        ]
        byte_match = bool(objdump_first_bytes) and objdump_first_bytes == ghidra_first_bytes
        memory_block = memory.getBlock(item["address"])
        memory_block_name = memory_block.getName() if memory_block is not None else None
        image_base = str(currentProgram.getImageBase())
        print("[Ghidra] decompiling %d/%d: %s %s RVA=%s" % (
            method_index, len(prepared), item["class"], item["signature"], item["rva"]
        ), flush=True)
        started_at = time.time()
        result = decompiler.decompileFunction(function, 90, monitor)
        print("[Ghidra] decompile finished in %.1fs: %s %s" % (
            time.time() - started_at, item["class"], item["signature"]
        ), flush=True)
        if result is None or not result.decompileCompleted():
            error = result.getErrorMessage() if result is not None else "No decompiler result"
            records.append({"class": item["class"], "signature": item["signature"],
                            "rva": item["rva"], "status": "decompile_failed",
                            "address": str(item["address"]),
                            "address_source": item["address_source"], "function_name": function.getName(),
                            "created_function": True, "byte_span": byte_span,
                            "function_body_bytes": function.getBody().getNumAddresses(),
                            "expected_instruction_count": expected_instruction_count,
                            "ghidra_instruction_count": ghidra_instruction_count,
                            "instruction_count_matches": ghidra_instruction_count == expected_instruction_count,
                            "objdump_first_instruction_bytes": objdump_first_bytes,
                            "ghidra_first_memory_bytes": ghidra_first_bytes,
                            "first_instruction_bytes_match": byte_match,
                            "program_image_base": image_base,
                            "memory_block_name": memory_block_name,
                            "ghidra_instruction_preview": instruction_preview,
                            "error": str(error)[:1000]})
            continue

        c_text = str(result.getDecompiledFunction().getC())
        # Emit original Player controller pseudocode into Actions logs for review.
        if item["class"] == "Player":
            player_method = re.search(r"\b(\w+)\s*\(", item["signature"])
            player_method_name = player_method.group(1) if player_method else ""
            if player_method_name in {
                "Awake", "Update", "FixedUpdate", "LateUpdate", "Spawn", "Reset",
                "UpdateRotation", "Punch", "StartPunch", "EndPunch", "StartHook",
                "StopHook", "ActivatePower", "OnCollisionEnter2D"
            }:
                print("[PLAYER_NATIVE_REVIEW_BEGIN] %s %s RVA=%s" % (
                    item["class"], item["signature"], item["rva"]
                ), flush=True)
                for native_line in c_text.splitlines():
                    print("[PLAYER_NATIVE_REVIEW] " + native_line, flush=True)
                print("[PLAYER_NATIVE_REVIEW_END] %s %s" % (
                    item["class"], player_method_name
                ), flush=True)
        static_strings = resolve_static_strings(c_text)
        static_floats = resolve_static_floats(c_text)
        for string_row in static_strings:
            if string_row.get("status") == "resolved":
                print("[Ghidra] IL2CPP static string %s = %s" % (
                    string_row.get("symbol"), string_row.get("string")
                ), flush=True)
        for float_row in static_floats:
            if float_row.get("status") == "resolved":
                print("[Ghidra] IL2CPP static float %s = %.9g" % (
                    float_row.get("symbol"), float_row.get("value")
                ), flush=True)
        filename = item["safe_name"] + ".c"
        with open(os.path.join(out_dir, filename), "w") as output:
            output.write(c_text)
            output.write("\n")
        records.append({"class": item["class"], "signature": item["signature"],
                        "rva": item["rva"], "status": "decompiled",
                        "address": str(item["address"]), "address_source": item["address_source"],
                            "function_name": function.getName(),
                        "created_function": True, "byte_span": byte_span,
                        "function_body_bytes": function.getBody().getNumAddresses(),
                        "expected_instruction_count": expected_instruction_count,
                        "ghidra_instruction_count": ghidra_instruction_count,
                        "instruction_count_matches": ghidra_instruction_count == expected_instruction_count,
                        "objdump_first_instruction_bytes": objdump_first_bytes,
                        "ghidra_first_memory_bytes": ghidra_first_bytes,
                        "first_instruction_bytes_match": byte_match,
                        "program_image_base": image_base,
                        "memory_block_name": memory_block_name,
                        "ghidra_instruction_preview": instruction_preview,
                        "static_string_references": static_strings,
                        "static_float_references": static_floats,
                        "output": filename, "c_bytes": len(c_text)})
    except Exception as exc:
        records.append({"class": item["class"], "signature": item["signature"],
                        "rva": item["rva"], "status": "decompile_error",
                        "address": str(item["address"]), "address_source": item["address_source"],
                        "byte_span": byte_span,
                        "function_body_bytes": function.getBody().getNumAddresses(),
                        "expected_instruction_count": expected_instruction_count,
                        "ghidra_instruction_count": ghidra_instruction_count,
                        "instruction_count_matches": ghidra_instruction_count == expected_instruction_count,
                        "objdump_first_instruction_bytes": objdump_first_bytes,
                        "ghidra_first_memory_bytes": ghidra_first_bytes,
                        "first_instruction_bytes_match": byte_match,
                        "program_image_base": image_base,
                        "memory_block_name": memory_block_name,
                        "ghidra_instruction_preview": instruction_preview,
                        "error": str(exc)[:1000]})

decompiler.dispose()

static_string_rows = []
static_float_rows = []
for method_row in records:
    static_string_rows.extend(method_row.get("static_string_references", []))
    static_float_rows.extend(method_row.get("static_float_references", []))
unique_static_strings = {}
unique_static_floats = {}
for string_row in static_string_rows:
    unique_static_strings[string_row.get("symbol", "")] = string_row
for float_row in static_float_rows:
    unique_static_floats[float_row.get("symbol", "")] = float_row

summary = {
    "format": "king-tongue-ghidra-gameplay-decompilation-v9-static-string-float-diagnostics",
    "program": currentProgram.getName(),
    "selected_method_count": len(methods),
    "prepared_function_count": len(prepared),
    "decompiled_method_count": sum(1 for item in records if item.get("status") == "decompiled"),
    "failed_method_count": sum(1 for item in records if item.get("status") != "decompiled"),
    "static_string_reference_count": len(unique_static_strings),
    "resolved_static_string_count": sum(1 for item in unique_static_strings.values() if item.get("status") == "resolved"),
    "static_string_references": list(unique_static_strings.values()),
    "static_float_reference_count": len(unique_static_floats),
    "resolved_static_float_count": sum(1 for item in unique_static_floats.values() if item.get("status") == "resolved"),
    "static_float_references": list(unique_static_floats.values()),
    "static_string_resolution_status_counts": {
        status: sum(1 for item in unique_static_strings.values() if item.get("status") == status)
        for status in sorted(set(item.get("status", "unknown") for item in unique_static_strings.values()))
    },
    "static_float_resolution_status_counts": {
        status: sum(1 for item in unique_static_floats.values() if item.get("status") == status)
        for status in sorted(set(item.get("status", "unknown") for item in unique_static_floats.values()))
    },
    "methods": records
}
with open(os.path.join(out_dir, "ghidra-gameplay-summary.json"), "w") as handle:
    json.dump(summary, handle, indent=2)

print("Ghidra gameplay decompilation: %d/%d methods" %
      (summary["decompiled_method_count"], summary["selected_method_count"]))
