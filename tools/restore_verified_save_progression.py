#!/usr/bin/env python3
"""Restore Save progression logic only when original IL2CPP/Ghidra evidence matches."""
from __future__ import annotations
import argparse
import json
import re
from pathlib import Path

SAVE_METHODS = {
    "GetWorldFor": "0x8fb474",
    "GetAvailableWorldCount": "0x8fb7ec",
    "GetNextRewardMedalCount": "0x8fbbcc",
    "ResetData": "0x8f8b5c",
    ".ctor": "0x8f823c",
    "CheckIntegrity": "0x8f8ffc",
    "GetMedalCountForWorld": "0x8f95b4",
    "IsLevelAvailable": "0x8fb830",
    "HasExtraIllustration": "0x8f6f9c",
    "HasGameUid": "0x8fae00",
    "GetGameUid": "0x8fae44",
    "SetGameUid": "0x8fae88",
    "DeleteGameUid": "0x8faf24",
}
DATA_METHODS = {
    "get_levelCompletedCount": "0x8fc3a8",
    "get_medalCount": "0x8fbac8",
    "GetLevel": "0x8fb39c",
    "MergeWith": "0x8fa994",
    ".ctor": "0x8f99e8",
}
LAMBDA_RVA = "0x8fd688"
GET_LEVEL_LAMBDA_RVA = "0x8fd6ac"


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}

def read_json_value(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def block_end(text: str, opening: int) -> int:
    depth = 0
    state = "code"
    i = opening
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if state == "line_comment":
            if ch == "\n": state = "code"
        elif state == "block_comment":
            if ch == "*" and nxt == "/": state = "code"; i += 1
        elif state == "string":
            if ch == "\\": i += 1
            elif ch == '"': state = "code"
        elif state == "verbatim":
            if ch == '"' and nxt == '"': i += 1
            elif ch == '"': state = "code"
        elif state == "char":
            if ch == "\\": i += 1
            elif ch == "'": state = "code"
        else:
            if ch == "/" and nxt == "/": state = "line_comment"; i += 1
            elif ch == "/" and nxt == "*": state = "block_comment"; i += 1
            elif ch == "@" and nxt == '"': state = "verbatim"; i += 1
            elif ch == '"': state = "string"
            elif ch == "'": state = "char"
            elif ch == "{": depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0: return i + 1
        i += 1
    return len(text)


def find_class_body(text: str, class_name: str, parent: str | None = None):
    if parent:
        parent_match = re.search(rf"(?m)^\s*(?:public|private|protected|internal)\s+(?:sealed\s+)?class\s+{re.escape(parent)}\b", text)
        if not parent_match: return None
        parent_open = text.find("{", parent_match.end())
        if parent_open < 0: return None
        parent_end = block_end(text, parent_open)
        parent_text = text[parent_open + 1:parent_end - 1]
        child_match = re.search(rf"(?m)^\s*(?:public|private|protected|internal)\s+(?:sealed\s+)?class\s+{re.escape(class_name)}\b", parent_text)
        if not child_match: return None
        child_open_rel = parent_text.find("{", child_match.end())
        if child_open_rel < 0: return None
        child_open = parent_open + 1 + child_open_rel
        child_end = block_end(text, child_open)
        return child_open + 1, child_end - 1
    match = re.search(rf"(?m)^\s*(?:public|private|protected|internal)\s+(?:sealed\s+)?class\s+{re.escape(class_name)}\b", text)
    if not match: return None
    opening = text.find("{", match.end())
    if opening < 0: return None
    end = block_end(text, opening)
    return opening + 1, end - 1


def method_body(text: str, class_span: tuple[int, int], name: str):
    start, end = class_span
    block = text[start:end]
    pattern = re.compile(
        rf"(?m)^[ \t]*(?P<signature>(?:(?:public|private|protected|internal)\s+)"
        rf"(?:(?:static|override|virtual|new|async|sealed)\s+)*"
        rf"[\w.<>?\[\],]+\s+{re.escape(name)}\s*\([^)\n]*\)\s*)\{{"
    )
    match = pattern.search(block)
    if not match: return None
    opening = start + match.end() - 1
    closing = block_end(text, opening)
    return opening, closing - 1


def evidence_row(root: Path, summary: dict, native: dict, class_name: str, rva: str):
    native_rows = [row for row in native.get("methods", [])
                   if row.get("class") == class_name and str(row.get("rva", "")).lower() == rva]
    ghidra_rows = [row for row in summary.get("methods", [])
                   if row.get("class") == class_name and str(row.get("rva", "")).lower() == rva]
    if len(native_rows) != 1 or len(ghidra_rows) != 1: return None
    n, g = native_rows[0], ghidra_rows[0]
    if not n.get("instruction_count") or g.get("status") != "decompiled": return None
    if g.get("first_instruction_bytes_match") is not True or g.get("instruction_count_matches") is not True:
        return None
    output = str(g.get("output", ""))
    path = root / "ghidra-gameplay" / output
    if not output or not path.is_file(): return None
    return {"native": n, "ghidra": g, "text": path.read_text(encoding="utf-8", errors="replace")}


def replace_method(text: str, span: tuple[int, int], name: str, body: str):
    found = method_body(text, span, name)
    if not found: return text, False
    opening, closing = found
    replacement = "{\n" + body.strip("\n") + "\n\t}"
    return text[:opening] + replacement + text[closing + 1:], True

def replace_save_method(text: str, name: str, body: str):
    span = find_class_body(text, "Save")
    return replace_method(text, span, name, body) if span else (text, False)

def replace_class_method(text: str, class_name: str, name: str, body: str):
    span = find_class_body(text, class_name)
    return replace_method(text, span, name, body) if span else (text, False)

def replace_constructor(text: str, class_name: str, body: str):
    span = find_class_body(text, class_name)
    if not span: return text, False
    start, end = span
    block = text[start:end]
    match = re.search(rf"(?m)^[ \t]*(?:public|private|protected|internal)\s+{re.escape(class_name)}\s*\([^)]*\)\s*\{{", block)
    if not match: return text, False
    opening = start + match.end() - 1
    closing = block_end(text, opening) - 1
    replacement = "{\n" + body.strip("\n") + "\n\t}"
    return text[:opening] + replacement + text[closing + 1:], True


def replace_expression_property(text: str, span: tuple[int, int], name: str, expression: str):
    start, end = span
    block = text[start:end]
    match = re.search(rf"(?m)^\s*public int {re.escape(name)}\s*=>\s*[^;]+;", block)
    if not match: return text, False
    left, right = start + match.start(), start + match.end()
    return text[:left] + f"public int {name} => {expression};" + text[right:], True


def restore_save_progression(root: Path):
    native = read_json(root / "native-gameplay-disassembly/native-gameplay-disassembly.json")
    summary = read_json(root / "ghidra-gameplay/ghidra-gameplay-summary.json")
    api = read_json(root / "il2cpp-game-api.json")
    string_literals = read_json_value(root / "il2cpp-dump/arm64-v8a/stringliteral.json")
    project = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp"
    path = project / "Save.cs"
    if not path.is_file() or native.get("status") != "success" or not summary:
        print("Save progression recovery skipped: project or native evidence unavailable.")
        return []
    text = path.read_text(encoding="utf-8")
    save_span = find_class_body(text, "Save")
    data_span = find_class_body(text, "Data", "Save")
    if not save_span or not data_span:
        print("Save progression recovery skipped: original Save/Data class structure unavailable.")
        return []

    report = []
    save_ctor = evidence_row(root, summary, native, "Save", SAVE_METHODS[".ctor"])
    reset = evidence_row(root, summary, native, "Save", SAVE_METHODS["ResetData"])
    def has(class_name, rva, fragments=()):
        row = evidence_row(root, summary, native, class_name, rva)
        return bool(row and all(fragment in row["text"] for fragment in fragments))

    # Save progression guards and PlayerPrefs UID operations.
    if has("Save", SAVE_METHODS["CheckIntegrity"], ["0x28", "0x20", "Save_public_bool_IsPlayerAvailable_int_player_8F941C", "Save_private_void_SetPlayerAvailable_int_player_8F947C"]):
        integrity_body = """
        bool changed = false;
        if (data.levelCompletedCount == TOTAL_LEVEL && !data.isInfiniteLevelAvailable)
        {
            data.isInfiniteLevelAvailable = true;
            changed = true;
        }
        for (int player = 1; player < TOTAL_WORLD; player++)
        {
            int requiredLevelCount = player * LEVEL_COUNT_PER_WORLD;
            if (data.levelCompletedCount < requiredLevelCount)
            {
                break;
            }
            if (!IsPlayerAvailable(player))
            {
                SetPlayerAvailable(player);
                changed = true;
            }
        }
        return changed;
        """
        text, ok = replace_save_method(text, "CheckIntegrity", integrity_body)
        if ok:
            report.append({"class":"Save","method":"CheckIntegrity","parameters":"","rva":SAVE_METHODS["CheckIntegrity"],"status":"restored_from_verified_native","logic":"unlock infinite mode at 40 completions and players 1-3 at 10/20/30 completions"})

    if has("Save", SAVE_METHODS["GetMedalCountForWorld"], ["param_1 + 0x10", "param_2", "lStack_38 + 0x10", "lStack_38 + 0x14", "lStack_38 + 0x15"]):
        medal_world_body = """
        int medalCount = 0;
        foreach (LevelData level in data.levels)
        {
            if (GetWorldFor(level.id) == world)
            {
                medalCount += level.medalCount;
            }
        }
        return medalCount;
        """
        text, ok = replace_save_method(text, "GetMedalCountForWorld", medal_world_body)
        if ok:
            report.append({"class":"Save","method":"GetMedalCountForWorld","parameters":"int world","rva":SAVE_METHODS["GetMedalCountForWorld"],"status":"restored_from_verified_native","logic":"sum each level's medalCount where GetWorldFor(level.id) equals world"})

    if has("Save", SAVE_METHODS["IsLevelAvailable"], ["param_2 == 0", "param_1 + 0x10", "param_2 + -1"]):
        level_available_body = """
        if (level == 0)
        {
            return data.isInfiniteLevelAvailable;
        }
        return level - 1 <= data.levelCompletedCount;
        """
        text, ok = replace_save_method(text, "IsLevelAvailable", level_available_body)
        if ok:
            report.append({"class":"Save","method":"IsLevelAvailable","parameters":"int level","rva":SAVE_METHODS["IsLevelAvailable"],"status":"restored_from_verified_native","logic":"level 0 uses infinite-level unlock; other levels require level-1 <= completed count"})

    if has("Save", SAVE_METHODS["HasExtraIllustration"], ["param_2 * 0x1e", "param_2 + 0x14", "param_2 + 10", "param_2 + 0x1e"]):
        illustration_body = """
        int requiredMedalCount = player * MEDAL_COUNT_PER_WORLD;
        switch (lastType)
        {
            case LastType.Kick:
                requiredMedalCount += 20;
                break;
            case LastType.Punch:
                requiredMedalCount += 10;
                break;
            case LastType.Keke:
                requiredMedalCount += 30;
                break;
        }
        return requiredMedalCount <= data.medalCount;
        """
        text, ok = replace_save_method(text, "HasExtraIllustration", illustration_body)
        if ok:
            report.append({"class":"Save","method":"HasExtraIllustration","parameters":"int player, LastType lastType","rva":SAVE_METHODS["HasExtraIllustration"],"status":"restored_from_verified_native","logic":"player tier times 30 plus Kick/Punch/Keke threshold 20/10/30"})

    # The literal key is taken from the original IL2CPP string-literal table;
    # all four native wrappers reference the same PlayerPrefs key object.
    has_uid = evidence_row(root, summary, native, "Save", SAVE_METHODS["HasGameUid"])
    get_uid = evidence_row(root, summary, native, "Save", SAVE_METHODS["GetGameUid"])
    set_uid = evidence_row(root, summary, native, "Save", SAVE_METHODS["SetGameUid"])
    delete_uid = evidence_row(root, summary, native, "Save", SAVE_METHODS["DeleteGameUid"])
    has_game_uid_literal = any(row.get("value") == "gameUid" for row in string_literals if isinstance(row, dict))
    if has_game_uid_literal and has_uid and get_uid and set_uid and delete_uid:
        for name, body, rva, parameters, logic in [
            ("HasGameUid", 'return UnityEngine.PlayerPrefs.HasKey("gameUid");', SAVE_METHODS["HasGameUid"], "", "PlayerPrefs.HasKey with original gameUid literal"),
            ("GetGameUid", 'return UnityEngine.PlayerPrefs.GetString("gameUid");', SAVE_METHODS["GetGameUid"], "", "PlayerPrefs.GetString with original gameUid literal"),
            ("SetGameUid", 'UnityEngine.PlayerPrefs.SetString("gameUid", gameUid);\nUnityEngine.PlayerPrefs.Save();', SAVE_METHODS["SetGameUid"], "string gameUid", "PlayerPrefs.SetString and Save"),
        ]:
            text, ok = replace_save_method(text, name, body)
            if ok:
                report.append({"class":"Save","method":name,"parameters":parameters,"rva":rva,"status":"restored_from_verified_native","logic":logic})
        delete_body = """
        if (iCloudGameUidReceived && iCloudGameUid == GetGameUid())
        {
            iCloudGameUid = null;
        }
        UnityEngine.PlayerPrefs.DeleteKey("gameUid");
        UnityEngine.PlayerPrefs.Save();
        """
        text, ok = replace_save_method(text, "DeleteGameUid", delete_body)
        if ok:
            report.append({"class":"Save","method":"DeleteGameUid","parameters":"","rva":SAVE_METHODS["DeleteGameUid"],"status":"restored_from_verified_native","logic":"clear matching in-memory iCloud UID, delete original PlayerPrefs key, then save"})

    # Exact formulas recovered from native Ghidra pseudocode.
    if has("Save", SAVE_METHODS["GetWorldFor"], ["(param_1 + -1) / 10 + 1"]):
        text, ok = replace_save_method(text, "GetWorldFor",
                                  "return (level - 1) / LEVEL_COUNT_PER_WORLD + 1;")
        if ok: report.append({"class":"Save","method":"GetWorldFor","parameters":"int level","rva":SAVE_METHODS["GetWorldFor"],"status":"restored_from_verified_native","logic":"(level - 1) / LEVEL_COUNT_PER_WORLD + 1"})

    if has("Save", SAVE_METHODS["GetAvailableWorldCount"], ["iVar1 = iVar1 / 10", "iVar1 = 3", "return iVar1 + 1"]):
        text, ok = replace_save_method(text, "GetAvailableWorldCount",
                                  "return Math.Min(data.levelCompletedCount / LEVEL_COUNT_PER_WORLD, TOTAL_WORLD - 1) + 1;")
        if ok: report.append({"class":"Save","method":"GetAvailableWorldCount","rva":SAVE_METHODS["GetAvailableWorldCount"],"status":"restored_from_verified_native","logic":"min(levelCompletedCount / 10, 3) + 1"})

    if has("Save", SAVE_METHODS["GetNextRewardMedalCount"], ["iVar1 / 10", "iVar1 = 0x78", "return iVar1"]):
        text, ok = replace_save_method(text, "GetNextRewardMedalCount",
                                  "return Math.Min((data.medalCount / MEDAL_COUNT_FOR_REWARD) * MEDAL_COUNT_FOR_REWARD + MEDAL_COUNT_FOR_REWARD, TOTAL_MEDAL);")
        if ok: report.append({"class":"Save","method":"GetNextRewardMedalCount","rva":SAVE_METHODS["GetNextRewardMedalCount"],"status":"restored_from_verified_native","logic":"next multiple of 10, capped at 120"})

    # The nested Data getter reads List<T>.Count at the original +0x18 field.
    if has("Save.Data", DATA_METHODS["get_levelCompletedCount"], ["param_1 + 0x18", "return"]):
        data_span = find_class_body(text, "Data", "Save")
        if data_span:
            text, ok = replace_expression_property(text, data_span, "levelCompletedCount", "levels.Count")
            if ok:
                report.append({"class":"Save.Data","method":"get_levelCompletedCount","parameters":"","rva":DATA_METHODS["get_levelCompletedCount"],"status":"restored_from_verified_native","logic":"levels.Count at original field offset 0x18"})

    # The original medal aggregate is LINQ Sum over LevelData.medalCount; its
    # compiler-generated selector returns scoreMedal + timeMedal + 1.
    lambda_evidence = evidence_row(root, summary, native, "Save.Data.<>c", LAMBDA_RVA)
    if (has("Save.Data", DATA_METHODS["get_medalCount"], ["return"]) and lambda_evidence
            and "param_2 + 0x14" in lambda_evidence["text"]
            and "param_2 + 0x15" in lambda_evidence["text"]):
        data_span = find_class_body(text, "Data", "Save")
        if data_span:
            text, ok = replace_expression_property(text, data_span, "medalCount", "levels.Sum(level => level.medalCount)")
            if ok:
                report.append({"class":"Save.Data","method":"get_medalCount","parameters":"","rva":DATA_METHODS["get_medalCount"],"status":"restored_from_verified_native","logic":"levels.Sum(level => level.medalCount)"})

    # Data.GetLevel is List<LevelData>.Find with a compiler-generated id predicate.
    get_level = evidence_row(root, summary, native, "Save.Data", DATA_METHODS["GetLevel"])
    get_level_lambda = evidence_row(root, summary, native, "Save.Data.<>c__DisplayClass5_0", GET_LEVEL_LAMBDA_RVA)
    if get_level and get_level_lambda and "0x18" in get_level["text"] and "0x10" in get_level_lambda["text"]:
        data_span = find_class_body(text, "Data", "Save")
        method_span = method_body(text, data_span, "GetLevel") if data_span else None
        if method_span:
            opening, closing = method_span
            replacement = "{\n\t\t\treturn levels.Find(level => level.id == id);\n\t\t}"
            text = text[:opening] + replacement + text[closing + 1:]
            report.append({"class":"Save.Data","method":"GetLevel","parameters":"int id","rva":DATA_METHODS["GetLevel"],"status":"restored_from_verified_native","logic":"levels.Find(level => level.id == id)"})

    # Data.MergeWith unions player unlocks, merges each level, and takes the
    # monotonic maximum for infinite-level progress and score fields.
    data_merge = evidence_row(root, summary, native, "Save.Data", DATA_METHODS["MergeWith"])
    merge_asm = str(data_merge["native"].get("disassembly", "")) if data_merge else ""
    merge_ghidra_fragments = [
        "0x20", "0x21", "0x24", "0x28",
        "Save_Data_public_LevelData_GetLevel_int_id_8FB39C",
        "LevelData_public_bool_MergeWith_LevelData_level_8FD588",
    ]
    if data_merge and all(fragment in data_merge["text"] for fragment in merge_ghidra_fragments) and "0x8fb39c" in merge_asm and "0x8fd588" in merge_asm:
        merge_body = """
        bool changed = false;
        foreach (int player in data.availablePlayers)
        {
            if (!availablePlayers.Contains(player))
            {
                availablePlayers.Add(player);
                changed = true;
            }
        }
        foreach (LevelData level in data.levels)
        {
            LevelData existingLevel = GetLevel(level.id);
            if (existingLevel != null)
            {
                if (existingLevel.MergeWith(level))
                {
                    changed = true;
                }
            }
            else
            {
                levels.Add(level);
                changed = true;
            }
        }
        if (data.isInfiniteLevelAvailable && !isInfiniteLevelAvailable)
        {
            isInfiniteLevelAvailable = true;
            changed = true;
        }
        if (data.infiniteLevelPlayed && !infiniteLevelPlayed)
        {
            infiniteLevelPlayed = true;
            changed = true;
        }
        if (data.infiniteLevelHighScore > infiniteLevelHighScore)
        {
            infiniteLevelHighScore = data.infiniteLevelHighScore;
            changed = true;
        }
        if (data.infiniteLevelHighestWave > infiniteLevelHighestWave)
        {
            infiniteLevelHighestWave = data.infiniteLevelHighestWave;
            changed = true;
        }
        return changed;
        """
        data_span = find_class_body(text, "Data", "Save")
        method_span = method_body(text, data_span, "MergeWith") if data_span else None
        if method_span:
            opening, closing = method_span
            replacement = "{\n" + merge_body.strip("\n") + "\n\t\t}"
            text = text[:opening] + replacement + text[closing + 1:]
            report.append({"class":"Save.Data","method":"MergeWith","parameters":"Save.Data data","rva":DATA_METHODS["MergeWith"],"status":"restored_from_verified_native","logic":"union available players, merge level records, OR unlock flags, and keep maximum infinite-level score/wave"})

    # The original nested Data constructor allocates only empty player/level lists.
    ctor = evidence_row(root, summary, native, "Save.Data", DATA_METHODS[".ctor"])
    if ctor and "0x10" in ctor["text"] and "0x18" in ctor["text"]:
        data_span = find_class_body(text, "Data", "Save")
        if data_span and not re.search(r"(?m)^\s*public Data\s*\(", text[data_span[0]:data_span[1]]):
            insert_at = data_span[0]
            text = text[:insert_at] + "\n\t\tpublic Data()\n\t\t{\n\t\t\tavailablePlayers = new List<int>();\n\t\t\tlevels = new List<LevelData>();\n\t\t}\n\n" + text[insert_at:]
            report.append({"class":"Save.Data","method":".ctor","rva":DATA_METHODS[".ctor"],"status":"restored_from_verified_native","logic":"initialize empty availablePlayers and levels lists"})

    # ResetData's native body clears pending queues, resets preferredPlayer,
    # creates an empty Data object, then creates only the requested test levels.
    data_span = find_class_body(text, "Data", "Save")
    data_ctor_ready = bool(data_span and re.search(r"(?m)^\s*public Data\s*\(", text[data_span[0]:data_span[1]]))
    if (reset and data_ctor_ready
            and "FUN_019c0568" in reset["text"]
            and "FUN_019c04e0" in reset["text"]
            and "Save_private_bool_CheckIntegrity_8F8FFC" in reset["text"]
            and "Save_private_void_LocalSave_8F9AE8" in reset["text"]):
        reset_body = """
        if (levelsToSubmitScore != null && levelsToSubmitScore.Count > 0)
        {
            needSerialize = true;
            levelsToSubmitScore.Clear();
        }
        if (levelsToSubmitTime != null && levelsToSubmitTime.Count > 0)
        {
            needSerialize = true;
            levelsToSubmitTime.Clear();
        }
        if (achievmentsToSubmit != null && achievmentsToSubmit.Count > 0)
        {
            needSerialize = true;
            achievmentsToSubmit.Clear();
        }
        if (preferredPlayer != 0)
        {
            preferredPlayer = 0;
            needSerialize = true;
        }
        data = new Data();
        SetPlayerAvailable(0);
        for (int index = 1; index <= levelCompletedCount; index++)
        {
            LevelData level = new LevelData(index);
            level.hasScoreMedal = UnityEngine.Random.value > 0.5f;
            level.hasTimeMedal = UnityEngine.Random.value > 0.5f;
            level.bestTime = UnityEngine.Random.Range(5, 150);
            level.highScore = UnityEngine.Random.Range(100, 1000000);
            data.levels.Add(level);
        }
        CheckIntegrity();
        LocalSave();
        """
        text, ok = replace_save_method(text, "ResetData", reset_body)
        if ok:
            report.append({"class":"Save","method":"ResetData","parameters":"int levelCompletedCount","rva":SAVE_METHODS["ResetData"],"status":"restored_from_verified_native","logic":"clear submission queues; rebuild Data with requested randomized test-level records; validate and local-save"})

    # The original Save constructor falls back to ResetData(0); it does not
    # pre-populate all 40 levels. Remove only the known non-original loop.
    if save_ctor and reset:
        loop = re.compile(
            r"(?s)\n\s*for \(int index = 1; index <= TOTAL_LEVEL; index\+\+\)\s*"
            r"\{\s*LevelData level = new LevelData\(index\);\s*"
            r"level\.id = index;\s*data\.levels\.Add\(level\);\s*\}"
        )
        text, count = loop.subn("", text, count=1)
        if count:
            report.append({"class":"Save","method":".ctor","rva":SAVE_METHODS[".ctor"],"status":"corrected_from_verified_native","logic":"remove non-original 40-level prepopulation; original empty save starts with no completed levels"})

    # LevelData's own medal and merge rules are independently verified against
    # the original field offsets and native method bodies.
    level_path = project / "LevelData.cs"
    if level_path.is_file():
        level_text = level_path.read_text(encoding="utf-8")
        if has("LevelData", "0x8fc3f0", ["param_1 + 0x14", "param_1 + 0x15", "+ 1"]):
            span = find_class_body(level_text, "LevelData")
            if span:
                level_text, ok = replace_expression_property(level_text, span, "medalCount",
                    "(hasScoreMedal ? 1 : 0) + (hasTimeMedal ? 1 : 0) + 1")
                if ok:
                    report.append({"class":"LevelData","method":"get_medalCount","parameters":"","rva":"0x8fc3f0","status":"restored_from_verified_native","logic":"score medal + time medal + base medal"})
        if has("LevelData", "0x8f9ac0", ["param_1 + 0x10", "param_2"]):
            level_text, ok = replace_constructor(level_text, "LevelData", "this.id = id;")
            if ok:
                report.append({"class":"LevelData","method":".ctor","parameters":"int id","rva":"0x8f9ac0","status":"restored_from_verified_native","logic":"assign constructor id to original field offset 0x10"})
        merge_evidence = evidence_row(root, summary, native, "LevelData", "0x8fd588")
        if merge_evidence and all(token in merge_evidence["text"] for token in ["0x14", "0x15", "0x18", "0x1c"]):
            merge_body = """
            bool changed = false;
            if (level.hasScoreMedal && !hasScoreMedal)
            {
                hasScoreMedal = true;
                changed = true;
            }
            if (level.hasTimeMedal && !hasTimeMedal)
            {
                hasTimeMedal = true;
                changed = true;
            }
            if (highScore < level.highScore)
            {
                highScore = level.highScore;
                changed = true;
            }
            if (level.bestTime < bestTime)
            {
                bestTime = level.bestTime;
                changed = true;
            }
            return changed;
            """
            level_text, ok = replace_class_method(level_text, "LevelData", "MergeWith", merge_body)
            if ok:
                report.append({"class":"LevelData","method":"MergeWith","parameters":"LevelData level","rva":"0x8fd588","status":"restored_from_verified_native","logic":"merge medals monotonically, keep max high score and min best time"})
        if any(row.get("class") == "LevelData" for row in report):
            level_path.write_text(level_text, encoding="utf-8")

    if "using System.Linq;" not in text:
        text = text.replace("using System.Collections.Generic;", "using System.Collections.Generic;\nusing System.Linq;", 1)

    if report:
        path.write_text(text, encoding="utf-8")
    output = root / "verified-save-progression-restoration.json"
    output.write_text(json.dumps({"format":"king-tongue-verified-save-progression-v1","status":"evidence_gated","restored_count":len(report),"methods":report}, indent=2)+"\n", encoding="utf-8")
    print(f"Verified Save progression corrections: {len(report)}")
    for row in report: print(f"{row['class']}.{row['method']} {row['status']} @ {row['rva']}")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default="diagnostics")
    args = parser.parse_args()
    restore_save_progression(Path(args.root))


if __name__ == "__main__":
    main()
