import tempfile
import unittest
from pathlib import Path

from tools.validate_unity_reconstruction_project import (
    required_scene_errors, case_insensitive_path_collisions, duplicate_meta_guids,
)
from tools.resolve_unity_asset_case_collisions import resolve_collisions, collision_groups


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



class UnityAssetIdentityTests(unittest.TestCase):
    def test_detects_case_insensitive_asset_path_collisions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "AnimationClip").mkdir()
            (root / "animationclip").mkdir()
            (root / "AnimationClip" / "idle.anim").write_text("upper")
            (root / "animationclip" / "idle.anim").write_text("lower")
            collisions = case_insensitive_path_collisions(root)
            self.assertEqual(len(collisions), 1)
            self.assertEqual(
                {path.casefold() for path in collisions[0]},
                {"animationclip/idle.anim"},
            )

    def test_does_not_flag_distinct_case_sensitive_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Assets").mkdir()
            (root / "Assets" / "Player.cs").write_text("a")
            (root / "Assets" / "Player.prefab").write_text("b")
            self.assertEqual(case_insensitive_path_collisions(root), [])

    def test_detects_duplicate_unity_meta_guids(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "A.meta").write_text("fileFormatVersion: 2\nguid: 0123456789abcdef0123456789abcdef\n")
            (root / "B.meta").write_text("fileFormatVersion: 2\nguid: 0123456789abcdef0123456789abcdef\n")
            duplicates = duplicate_meta_guids(root)
            self.assertEqual(list(duplicates), ["0123456789abcdef0123456789abcdef"])
            self.assertEqual(len(duplicates["0123456789abcdef0123456789abcdef"]), 2)

    def test_unique_unity_meta_guids_pass(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "A.meta").write_text("guid: 0123456789abcdef0123456789abcdef\n")
            (root / "B.meta").write_text("guid: fedcba9876543210fedcba9876543210\n")
            self.assertEqual(duplicate_meta_guids(root), {})



class UnityAssetCollisionResolutionTests(unittest.TestCase):
    def test_renames_case_conflicts_and_preserves_asset_and_meta_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "Assets"
            folder = root / "AnimationClip"
            folder.mkdir(parents=True)
            upper = folder / "Idle.anim"
            lower = folder / "idle.anim"
            upper.write_bytes(b"upper-animation")
            lower.write_bytes(b"lower-animation")
            upper_meta = Path(str(upper) + ".meta")
            lower_meta = Path(str(lower) + ".meta")
            upper_meta.write_text("guid: 0123456789abcdef0123456789abcdef\\n")
            lower_meta.write_text("guid: fedcba9876543210fedcba9876543210\\n")
            before = {
                "upper": upper.read_bytes(),
                "lower": lower.read_bytes(),
                "upper_meta": upper_meta.read_bytes(),
                "lower_meta": lower_meta.read_bytes(),
            }

            changes = resolve_collisions(root)

            self.assertEqual(len(changes), 1)
            self.assertEqual(upper.read_bytes(), before["upper"])
            renamed = root / changes[0]["renamed_path"]
            renamed_meta = Path(str(renamed) + ".meta")
            self.assertEqual(renamed.read_bytes(), before["lower"])
            self.assertEqual(upper_meta.read_bytes(), before["upper_meta"])
            self.assertEqual(renamed_meta.read_bytes(), before["lower_meta"])
            self.assertEqual(collision_groups(root), [])
            self.assertEqual(resolve_collisions(root), [])

if __name__ == "__main__":
    unittest.main()
