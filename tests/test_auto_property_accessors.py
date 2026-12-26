import unittest

from tools.verify_auto_property_accessors import verify_auto_properties


DUMP = """
public class Sample.<>c // TypeDefIndex: 2
{
    // nested compiler-generated type must not shadow Sample
}

public class Sample : MonoBehaviour // TypeDefIndex: 1
{
    [CompilerGenerated]
    private bool <enabled>k__BackingField; // 0x20

    // RVA: 0x1000 Offset: 0x1000 VA: 0x1000
    public bool get_enabled() { }

    // RVA: 0x1008 Offset: 0x1008 VA: 0x1008
    public void set_enabled(bool value) { }
}
"""

TARGET = "public class Sample : MonoBehaviour {\n    public bool enabled { get; set; }\n}\n"

NATIVE = [
    {
        "class": "Sample",
        "rva": "0x1000",
        "disassembly": (
            "00001000: 39408000 ldrb w0, [x0, #32]\n"
            "00001004: d65f03c0 ret\n"
        ),
    },
    {
        "class": "Sample",
        "rva": "0x1008",
        "disassembly": (
            "00001008: 12000028 and w8, w1, #0x1\n"
            "0000100c: 39008008 strb w8, [x0, #32]\n"
            "00001010: d65f03c0 ret\n"
        ),
    },
]

CROSS = [
    {"class": "Sample", "method": "get_enabled", "parameters": "", "rva": "0x1000", "native_verified": True},
    {"class": "Sample", "method": "set_enabled", "parameters": "bool value", "rva": "0x1008", "native_verified": True},
]


class AutoPropertyAccessorTests(unittest.TestCase):
    def test_verifies_auto_property_getter_and_setter(self):
        methods = verify_auto_properties(DUMP, {"Sample": TARGET}, NATIVE, CROSS, ("Sample",))
        self.assertEqual({row["method"] for row in methods}, {"get_enabled", "set_enabled"})
        self.assertTrue(all(row["status"] == "already_restored_auto_property" for row in methods))

    def test_rejects_native_accessor_with_wrong_field_offset(self):
        native = [dict(row) for row in NATIVE]
        native[0]["disassembly"] = native[0]["disassembly"].replace("#32", "#40")
        methods = verify_auto_properties(DUMP, {"Sample": TARGET}, native, CROSS, ("Sample",))
        self.assertEqual({row["method"] for row in methods}, {"set_enabled"})

    def test_verifies_static_auto_property_through_static_fields_pointer(self):
        dump = """
public class Sample : MonoBehaviour // TypeDefIndex: 1
{
    private static bool <enabled>k__BackingField; // 0x0

    // RVA: 0x2000 Offset: 0x2000 VA: 0x2000
    public static bool get_enabled() { }

    // RVA: 0x2008 Offset: 0x2008 VA: 0x2008
    public static void set_enabled(bool value) { }
}
"""
        target = "public class Sample : MonoBehaviour { public static bool enabled { get; set; } }"
        native = [
            {
                "class": "Sample",
                "rva": "0x2000",
                "disassembly": (
                    "00002000: f9405c08 ldr x8, [x0, #184]\\n"
                    "00002004: 39400100 ldrb w0, [x8]\\n"
                    "00002008: d65f03c0 ret\\n"
                ),
            },
            {
                "class": "Sample",
                "rva": "0x2008",
                "disassembly": (
                    "00002008: f9405c08 ldr x8, [x0, #184]\\n"
                    "0000200c: 39000101 strb w1, [x8]\\n"
                    "00002010: d65f03c0 ret\\n"
                ),
            },
        ]
        cross = [
            {"class": "Sample", "method": "get_enabled", "parameters": "", "rva": "0x2000", "native_verified": True},
            {"class": "Sample", "method": "set_enabled", "parameters": "bool value", "rva": "0x2008", "native_verified": True},
        ]
        methods = verify_auto_properties(dump, {"Sample": target}, native, cross, ("Sample",))
        self.assertEqual({row["method"] for row in methods}, {"get_enabled", "set_enabled"})
        self.assertTrue(all(row["evidence"]["static_property"] for row in methods))


    def test_rejects_non_auto_target_property(self):
        methods = verify_auto_properties(
            DUMP,
            {"Sample": "public class Sample : MonoBehaviour { public bool enabled => false; }\n"},
            NATIVE,
            CROSS,
            ("Sample",),
        )
        self.assertEqual(methods, [])


if __name__ == "__main__":
    unittest.main()
