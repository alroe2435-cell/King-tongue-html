import tempfile
import unittest
from pathlib import Path

from tools.extract_il2cpp_game_api import parse


class GameplayTypeExtractionTests(unittest.TestCase):
    def test_includes_core_gameplay_types_outside_default_index_window(self):
        dump = """public sealed class Feedback : MonoBehaviour // TypeDefIndex: 2501
{
 // Fields
 private static Feedback instance; // 0x0
 // Methods
 // RVA: 0x8D6BBC
 public void Trigger(Vector2 point) { }
}
public class UnrelatedCosmetic : MonoBehaviour // TypeDefIndex: 2502
{
 // Methods
 // RVA: 0x700000
 public void Blink() { }
}
"""
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "dump.cs"
            path.write_text(dump)
            types = parse(path)
        names = {row["name"] for row in types}
        self.assertIn("Feedback", names)
        self.assertNotIn("UnrelatedCosmetic", names)
        feedback = next(row for row in types if row["name"] == "Feedback")
        self.assertEqual(feedback["method_count"], 1)
        self.assertTrue(any("instance" in field for field in feedback["fields"]))


if __name__ == "__main__":
    unittest.main()
