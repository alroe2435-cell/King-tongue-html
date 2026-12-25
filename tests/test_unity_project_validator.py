import tempfile
import unittest
from pathlib import Path

from tools.validate_unity_reconstruction_project import required_scene_errors


class RequiredOriginalSceneTests(unittest.TestCase):
    def test_generic_reconstruction_does_not_require_original_scene_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            assets = Path(temp) / "Assets"
            assets.mkdir()
            self.assertEqual(required_scene_errors(assets, False), [])

    def test_original_project_requires_all_four_game_scenes(self):
        with tempfile.TemporaryDirectory() as temp:
            assets = Path(temp) / "Assets"
            (assets / "Levels").mkdir(parents=True)
            (assets / "Levels" / "Main.unity").write_text("scene")
            errors = required_scene_errors(assets, True)
            self.assertEqual(len(errors), 3)
            self.assertTrue(any("LevelSelect.unity" in error for error in errors))
            self.assertTrue(any("Credits.unity" in error for error in errors))
            self.assertTrue(any("level0.unity" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
