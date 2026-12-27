import json
import tempfile
import unittest
from pathlib import Path

from tools.restore_verified_constant_overrides import (
    parse_immediate,
    parse_float_return,
    parse_sounds_enum,
    restore_constant_overrides,
)


class VerifiedConstantOverrideTests(unittest.TestCase):
    def test_decodes_arm64_float_immediate_register_sequence(self):
        asm = (
            "00001000: 52a84688 mov w8, #0x42340000 // #1110704128\n"
            "00001004: 1e270100 fmov s0, w8\n"
            "00001008: d65f03c0 ret\n"
        )
        self.assertEqual(parse_float_return(asm), 45.0)

    def test_decodes_arm64_direct_float_immediate(self):
        asm = (
            "00001000: 1e209000 fmov s0, #2.500000000000000000e+00\n"
            "00001004: d65f03c0 ret\n"
        )
        self.assertEqual(parse_float_return(asm), 2.5)

    def test_decodes_enum_return_and_original_enum_name(self):
        asm = "00001000: 52801040 mov w0, #0x82 // #130\n00001004: d65f03c0 ret\n"
        self.assertEqual(parse_immediate(asm), 130)
        self.assertEqual(parse_sounds_enum(
            "public enum Sounds // TypeDefIndex: 1\n{\n public const Sounds uiPlaceHolder = 0;\n public const Sounds bananaHit = 130;\n}\n"
        ), {0: "uiPlaceHolder", 130: "bananaHit"})

    def test_does_not_treat_complex_method_as_constant(self):
        asm = (
            "00001000: f9400008 ldr x8, [x0]\n"
            "00001004: b4000048 cbz x8, 1010\n"
            "00001008: d65f03c0 ret\n"
        )
        self.assertIsNone(parse_float_return(asm))
        self.assertIsNone(parse_immediate(asm))

    def test_updates_only_values_proven_by_original_native_code(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dump = root / "il2cpp-dump/arm64-v8a/dump.cs"
            native = root / "native-gameplay-disassembly/native-gameplay-disassembly.json"
            cross = root / "cross-system-gameplay-audit/cross-system-gameplay-audit.json"
            source = root / "reconstructed-project/UnityProject/Assets/Scripts/Assembly-CSharp/Sample.cs"
            for path in (dump, native, cross, source):
                path.parent.mkdir(parents=True, exist_ok=True)
            dump.write_text(
                "public enum Sounds // TypeDefIndex: 1\n{\n"
                " public const Sounds uiPlaceHolder = 0;\n"
                " public const Sounds sampleHit = 130;\n}\n",
                encoding="utf-8",
            )
            source.write_text(
                "public class Sample : MonoBehaviour\n{\n"
                " protected override float speed => 0f;\n"
                " protected override Sounds hitSnd => Sounds.uiPlaceHolder;\n"
                " protected override float dynamicValue => Calculate();\n"
                "}\n",
                encoding="utf-8",
            )
            native.write_text(json.dumps({
                "status": "success",
                "methods": [
                    {"class": "Sample", "rva": "0x1000", "disassembly":
                     "00001000: 1e209000 fmov s0, #2.500000000000000000e+00\n00001004: d65f03c0 ret\n"},
                    {"class": "Sample", "rva": "0x1008", "disassembly":
                     "00001008: 52801040 mov w0, #0x82 // #130\n0000100c: d65f03c0 ret\n"},
                ],
            }), encoding="utf-8")
            cross.write_text(json.dumps({"methods": [
                {"class": "Sample", "method": "get_speed", "parameters": "", "rva": "0x1000", "native_verified": True},
                {"class": "Sample", "method": "get_hitSnd", "parameters": "", "rva": "0x1008", "native_verified": True},
            ]}), encoding="utf-8")

            changed = restore_constant_overrides(root)
            result = source.read_text(encoding="utf-8")
            self.assertEqual(len(changed), 2)
            self.assertIn("speed => 2.5f;", result)
            self.assertIn("hitSnd => Sounds.sampleHit;", result)
            self.assertIn("dynamicValue => Calculate();", result)
            report = json.loads((root / "verified-constant-overrides.json").read_text(encoding="utf-8"))
            self.assertEqual(report["updated_count"], 2)


if __name__ == "__main__":
    unittest.main()
