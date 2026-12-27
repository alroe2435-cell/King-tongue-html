import json
import tempfile
import unittest
from pathlib import Path

from tools.validate_whole_game_forensic_artifact import validate_whole_game_selection


class WholeGameForensicArtifactTests(unittest.TestCase):
    def make_artifact(self, root: Path, include_fire_preview: bool):
        (root / "native-gameplay-disassembly").mkdir(parents=True)
        api = {
            "types": [
                {"name": "Player", "methods": [{"rva": "0x1000"}]},
                {"name": "FirePreview", "methods": [{"rva": "0x2000"}]},
                {"name": "Unrelated", "methods": [{"rva": "0x3000"}]},
            ]
        }
        methods = [{"class": "Player", "rva": "0x1000"}]
        if include_fire_preview:
            methods.append({"class": "FirePreview", "rva": "0x2000"})
        disassembly = {"status": "success", "methods": methods}
        (root / "il2cpp-game-api.json").write_text(json.dumps(api), encoding="utf-8")
        (root / "native-gameplay-disassembly/native-gameplay-disassembly.json").write_text(
            json.dumps(disassembly), encoding="utf-8"
        )

    def test_requires_every_audited_class_method(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.make_artifact(root, include_fire_preview=False)
            errors = validate_whole_game_selection(root)
        self.assertTrue(any("FirePreview@0x2000" in error for error in errors))

    def test_accepts_complete_audited_class_selection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.make_artifact(root, include_fire_preview=True)
            errors = validate_whole_game_selection(root)
        self.assertEqual(errors, [])


    def test_requires_nested_methods_of_audited_game_systems(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.make_artifact(root, include_fire_preview=True)
            path = root / "native-gameplay-disassembly/native-gameplay-disassembly.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            data["types"] = json.loads((root / "il2cpp-game-api.json").read_text(encoding="utf-8"))["types"]
            api_path = root / "il2cpp-game-api.json"
            api = json.loads(api_path.read_text(encoding="utf-8"))
            api["types"].append({"name": "Save.Data", "methods": [{"rva": "0x4000"}]})
            api_path.write_text(json.dumps(api), encoding="utf-8")
            data["methods"].append({"class": "Save.Data", "rva": "0x4000"})
            path.write_text(json.dumps(data), encoding="utf-8")
            errors = validate_whole_game_selection(root)
        self.assertEqual(errors, [])



if __name__ == "__main__":
    unittest.main()
