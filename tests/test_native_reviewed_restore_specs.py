import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.restore_verified_gameplay_methods import (
    MANUAL_NATIVE_RESTORATIONS,
    METHODS,
    verify_manual_native_candidate,
    resolve_manual_body_template,
    approved_non_stub_replacement,
    is_stub_body,
    find_method,
)


class NativeReviewedShootTests(unittest.TestCase):
    def test_float_stub_bodies_are_replaceable(self):
        self.assertTrue(is_stub_body("return 0f;"))
        self.assertTrue(is_stub_body("\n\treturn 0.0f;\n"))
        self.assertTrue(is_stub_body("return null;"))
        self.assertFalse(is_stub_body("return vector1.x * vector2.y;"))

    def test_method_parser_accepts_unsafe_recovered_signatures(self):
        parsed = find_method(
            "public unsafe void ResetStreakParameter() { musicLevelState.setValue(0f); }",
            "ResetStreakParameter",
            "",
        )
        self.assertIsNotNone(parsed)

    def test_level_instantiate_overload_forwards_zero_position(self):
        key = ("Level", "Instantiate", "string prefabPath, bool changeParent")
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "  8edbac:\t12000042 \tand\tw2, w2, #0x1\n  8edbb0:\t1e2703e0 \tfmov\ts0, wzr\n  8edbb4:\t1e2703e1 \tfmov\ts1, wzr\n  8edbb8:\t1e2703e2 \tfmov\ts2, wzr\n  8edbbc:\t14000001 \tb\t8edbc0"
        self.assertEqual(
            spec["body"].strip(),
            "return Instantiate(prefabPath, (Vector3)0, changeParent);",
        )
        self.assertEqual(
            verify_manual_native_candidate(spec, source, native, disassembly),
            [],
        )

    def test_level_instantiate_rejects_wrong_forwarding_target(self):
        key = ("Level", "Instantiate", "string prefabPath, bool changeParent")
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "call to a different method"
        disassembly = "  8edbac:\t12000042 \tand\tw2, w2, #0x1\n  8edbb0:\t1e2703e0 \tfmov\ts0, wzr\n  8edbb4:\t1e2703e1 \tfmov\ts1, wzr\n  8edbb8:\t1e2703e2 \tfmov\ts2, wzr\n  8edbbc:\t14000001 \tb\t8edbc0"
        failures = verify_manual_native_candidate(spec, source, native, disassembly)
        self.assertTrue(any("Ghidra native output is missing" in item for item in failures))

    def test_game_state_reset_streak_parameter_uses_verified_fmod_field(self):
        key = ("GameState", "ResetStreakParameter", "")
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "  8dc31c:\t91024000 \tadd\tx0, x0, #0x90\n  8dc320:\t1e2703e0 \tfmov\ts0, wzr\n  8dc324:\taa1f03e1 \tmov\tx1, xzr\n  8dc328:\t17ff6ad7 \tb\t8b6e84"
        dump = "\n".join(spec["dump_fragments"])

        self.assertEqual(spec["body"].strip(), "musicLevelState.setValue(0f);")
        with tempfile.TemporaryDirectory() as directory:
            dump_path = Path(directory) / "dump.cs"
            dump_path.write_text(dump, encoding="utf-8")
            with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                self.assertEqual(
                    verify_manual_native_candidate(spec, source, native, disassembly),
                    [],
                )

    def test_game_state_reset_streak_rejects_wrong_native_offset(self):
        key = ("GameState", "ResetStreakParameter", "")
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "  8dc31c:\t91024000 \tadd\tx0, x0, #0x90\n  8dc320:\t1e2703e0 \tfmov\ts0, wzr\n  8dc324:\taa1f03e1 \tmov\tx1, xzr\n  8dc328:\t17ff6ad7 \tb\t8b6e84".replace("#0x90", "#0x88")
        dump = "\n".join(spec["dump_fragments"])

        with tempfile.TemporaryDirectory() as directory:
            dump_path = Path(directory) / "dump.cs"
            dump_path.write_text(dump, encoding="utf-8")
            with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                failures = verify_manual_native_candidate(spec, source, native, disassembly)
        self.assertTrue(any("disassembly is missing" in item for item in failures))

    def test_cross_product_requires_and_matches_native_evidence(self):
        key = ("Shoot", "CrossProduct", "Vector2 vector1, Vector2 vector2")
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])

        self.assertEqual(
            spec["body"].strip(),
            "return vector1.x * vector2.y - vector1.y * vector2.x;",
        )
        self.assertEqual(
            verify_manual_native_candidate(spec, source, native, disassembly),
            [],
        )

    def test_cross_product_rejects_missing_native_instruction(self):
        key = ("Shoot", "CrossProduct", "Vector2 vector1, Vector2 vector2")
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "fmul\ts0, s0, s3"

        failures = verify_manual_native_candidate(spec, source, native, disassembly)
        self.assertTrue(any("disassembly is missing" in item for item in failures))

    def test_get_all_points_preserves_original_chain_order(self):
        key = ("Shoot", "GetAllPoints", "")
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])

        self.assertEqual(
            [line.strip() for line in spec["body"].strip().splitlines()],
            [
                "List<Vector3> points = new List<Vector3>();",
                "points.Add(transform.position);",
                "points.AddRange(middlePoints);",
                "points.Add(source.transform.position);",
                "return points;",
            ],
        )
        spec_for_test = dict(spec)
        spec_for_test["field_offsets"] = {}
        self.assertEqual(
            verify_manual_native_candidate(spec_for_test, source, native, disassembly),
            [],
        )

    def test_grap_initializes_tongue_from_source_and_normalizes_target(self):
        key = ("Shoot", "Grap", "Vector2 target")
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])

        body = [line.strip() for line in spec["body"].strip().splitlines()]
        self.assertIn("transform.position = sourcePosition;", body)
        self.assertIn("previousSourcePosition = sourcePosition;", body)
        self.assertIn("direction = (target - sourcePosition2D).normalized;", body)
        self.assertIn("gameObject.SetActive(true);", body)
        spec_for_test = dict(spec)
        spec_for_test["field_offsets"] = {}
        self.assertEqual(
            verify_manual_native_candidate(spec_for_test, source, native, disassembly),
            [],
        )

    def test_project_point_on_line_clamps_to_original_segment(self):
        key = ("Shoot", "ProjectPointOnLine", "Vector2 lineA, Vector2 lineB, Vector2 point")
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])

        body = [line.strip() for line in spec["body"].strip().splitlines()]
        self.assertIn("float projection = Vector2.Dot(point - lineA, direction);", body)
        self.assertIn("if (projection >= segmentLength)", body)
        self.assertIn("return lineA + direction * projection;", body)
        self.assertEqual(
            verify_manual_native_candidate(spec, source, native, disassembly),
            [],
        )

    def test_get_total_distance_uses_planar_path_segments(self):
        key = ("Shoot", "GetTotalDistance", "")
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])

        body = [line.strip() for line in spec["body"].strip().splitlines()]
        self.assertIn("Vector2 planarDelta = VectorExtensions.To2D(delta);", body)
        self.assertIn("totalDistance += planarDelta.magnitude;", body)
        self.assertEqual(
            verify_manual_native_candidate(spec, source, native, disassembly),
            [],
        )


    def test_cross_system_fmod_lifecycle_restorations_match_native_evidence(self):
        cases = [
            ("Bananaballon", "OnDestroy", ""),
            ("Bananacopter", "OnDestroy", ""),
            ("Bananapichon", "OnDestroy", ""),
            ("Banazai", "OnDestroy", ""),
            ("Mob", "OnDestroy", ""),
            ("Pause", "OnDestroy", ""),
            ("Tutorial", "OnDisable", ""),
        ]
        for key in cases:
            with self.subTest(method=key):
                self.assertIn(key, METHODS)
                spec = MANUAL_NATIVE_RESTORATIONS[key]
                source = "\\n".join(spec["source_fragments"])
                native = "\\n".join(spec["native_fragments"])
                disassembly = "\\n".join(spec["native_disassembly_fragments"])
                dump = "\n".join(spec["dump_fragments"])
                related = ["\n".join(spec["related_native_fragments"])] if spec.get("related_native_fragments") else []
                self.assertIn(".stop(FMOD.Studio.STOP_MODE.", spec["body"])
                self.assertIn(".release();", spec["body"])
                if key[0] in {"Bananaballon", "Bananacopter", "Bananapichon", "Banazai"}:
                    self.assertIn("base.OnDestroy();", spec["body"])
                with tempfile.TemporaryDirectory() as directory:
                    dump_path = Path(directory) / "dump.cs"
                    dump_path.write_text(dump, encoding="utf-8")
                    with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                        self.assertEqual(
                            verify_manual_native_candidate(spec, source, native, disassembly, related),
                            [],
                        )
                        broken_native = native.replace(spec["native_fragments"][-1], "wrong_native_call", 1)
                        failures = verify_manual_native_candidate(
                            spec, source, broken_native, disassembly, related
                        )
                self.assertTrue(any("Ghidra native output is missing" in item for item in failures))


    def test_spike_audio_and_menu_analytics_match_native_evidence(self):
        cases = [
            ("InfiniteSpike", "OnDestroy", ""),
            ("KPI", "ClickStart", ""),
            ("KPI", "ClickLevelMenu", ""),
        ]
        for key in cases:
            with self.subTest(method=key):
                self.assertIn(key, METHODS)
                spec = MANUAL_NATIVE_RESTORATIONS[key]
                source = "\n".join(spec["source_fragments"])
                native = "\n".join(spec["native_fragments"])
                disassembly = "\n".join(spec["native_disassembly_fragments"])
                dump = "\n".join(spec["dump_fragments"])
                with tempfile.TemporaryDirectory() as directory:
                    dump_path = Path(directory) / "dump.cs"
                    dump_path.write_text(dump, encoding="utf-8")
                    with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                        self.assertEqual(
                            verify_manual_native_candidate(spec, source, native, disassembly),
                            [],
                        )
                        broken = native.replace(spec["native_fragments"][-1], "wrong_native_call", 1)
                        failures = verify_manual_native_candidate(spec, source, broken, disassembly)
                self.assertTrue(any("Ghidra native output is missing" in item for item in failures))


    def test_walking_mob_fire_complete_dispatches_false_to_firing_setter(self):
        key = ("WalkingMob", "FireComplete", "")
        self.assertIn(key, METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])
        dump = "\n".join(spec["dump_fragments"])
        self.assertEqual(spec["body"].strip(), "firing = false;")
        with tempfile.TemporaryDirectory() as directory:
            dump_path = Path(directory) / "dump.cs"
            dump_path.write_text(dump, encoding="utf-8")
            with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                self.assertEqual(
                    verify_manual_native_candidate(spec, source, native, disassembly),
                    [],
                )
                failures = verify_manual_native_candidate(
                    spec, source, native, disassembly.replace("mov\tw1, wzr", "mov\tw1, #0x1")
                )
        self.assertTrue(any("disassembly is missing" in item for item in failures))


    def test_walking_apparition_and_victory_audio_cleanup_evidence(self):
        cases = [
            ("WalkingMob", "ApparitionComplete", ""),
            ("Victory", "OnDisable", ""),
        ]
        for key in cases:
            with self.subTest(method=key):
                self.assertIn(key, METHODS)
                spec = MANUAL_NATIVE_RESTORATIONS[key]
                source = "\n".join(spec["source_fragments"])
                native = "\n".join(spec["native_fragments"])
                disassembly = "\n".join(spec["native_disassembly_fragments"])
                dump = "\n".join(spec["dump_fragments"])
                if key[0] == "WalkingMob":
                    self.assertEqual(
                        [line.strip() for line in spec["body"].strip().splitlines()],
                        ["base.ApparitionComplete();", "falling = true;"],
                    )
                else:
                    self.assertEqual(spec["body"].count(".stop("), 3)
                    self.assertEqual(spec["body"].count(".release();"), 3)
                with tempfile.TemporaryDirectory() as directory:
                    dump_path = Path(directory) / "dump.cs"
                    dump_path.write_text(dump, encoding="utf-8")
                    with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                        self.assertEqual(
                            verify_manual_native_candidate(spec, source, native, disassembly),
                            [],
                        )
                        failures = verify_manual_native_candidate(
                            spec, source, native,
                            disassembly.replace(spec["native_disassembly_fragments"][1],
                                                "wrong_instruction"),
                        )
                self.assertTrue(any("disassembly is missing" in item for item in failures))


    def test_bumper_animator_binding_and_spike_trigger_use_original_assets(self):
        for key in [("Bumper", "Awake", ""), ("InfiniteSpike", "Activate", "")]:
            with self.subTest(method=key):
                self.assertIn(key, METHODS)
                spec = MANUAL_NATIVE_RESTORATIONS[key]
                source = "\n".join(spec["source_fragments"])
                native = "\n".join(spec["native_fragments"])
                disassembly = "\n".join(spec["native_disassembly_fragments"])
                dump = "\n".join(spec["dump_fragments"])
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    dump_path = root / "dump.cs"
                    dump_path.write_text(dump, encoding="utf-8")
                    asset_root = root / "assetripper-export/ExportedProject/Assets"
                    for relative_path, fragments in spec.get("asset_fragments", {}).items():
                        asset_path = asset_root / relative_path
                        asset_path.parent.mkdir(parents=True, exist_ok=True)
                        asset_path.write_text("\n".join(fragments), encoding="utf-8")
                    with patch("tools.restore_verified_gameplay_methods.ROOT", root):
                        with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                            self.assertEqual(
                                verify_manual_native_candidate(spec, source, native, disassembly),
                                [],
                            )
                            broken = native.replace(spec["native_fragments"][-1], "wrong_native_call", 1)
                            failures = verify_manual_native_candidate(spec, source, broken, disassembly)
                self.assertTrue(any("Ghidra native output is missing" in item for item in failures))


    def test_bumper_layer_selection_and_spike_reset_match_original_assets(self):
        cases = [
            ("Bumper", "UpdateLayer", ""),
            ("InfiniteSpike", "Reset", ""),
        ]
        for key in cases:
            with self.subTest(method=key):
                self.assertIn(key, METHODS)
                spec = MANUAL_NATIVE_RESTORATIONS[key]
                source = "\n".join(spec["source_fragments"])
                native = "\n".join(spec["native_fragments"])
                disassembly = "\n".join(spec["native_disassembly_fragments"])
                dump = "\n".join(spec["dump_fragments"])
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    dump_path = root / "dump.cs"
                    dump_path.write_text(dump, encoding="utf-8")
                    project_root = root / "assetripper-export/ExportedProject"
                    for relative_path, fragments in spec.get("asset_fragments", {}).items():
                        path = project_root / "Assets" / relative_path
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text("\n".join(fragments), encoding="utf-8")
                    for relative_path, fragments in spec.get("project_fragments", {}).items():
                        path = project_root / relative_path
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_text("\n".join(fragments), encoding="utf-8")
                    with patch("tools.restore_verified_gameplay_methods.ROOT", root):
                        with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                            self.assertEqual(
                                verify_manual_native_candidate(spec, source, native, disassembly),
                                [],
                            )
                            broken = native.replace(spec["native_fragments"][-1], "wrong_native_call", 1)
                            failures = verify_manual_native_candidate(spec, source, broken, disassembly)
                self.assertTrue(any("Ghidra native output is missing" in item for item in failures))


    def test_sound_manager_fmod_lifecycle_and_mix_controls_match_native(self):
        cases = [
            ("SoundManager", "Start", ""),
            ("SoundManager", "IsPlaying", "EventInstance fmodEvent"),
            ("SoundManager", "SetUiMix", "bool ui"),
            ("SoundManager", "SetLastPunchMix", "bool lastPunch"),
            ("SoundManager", "SetPowerNinjaMix", "bool power"),
            ("SoundManager", "SetPowerPaintballMix", "bool power"),
            ("SoundManager", "SetPowerLoveMix", "bool power"),
        ]
        for key in cases:
            with self.subTest(method=key):
                self.assertIn(key, METHODS)
                spec = MANUAL_NATIVE_RESTORATIONS[key]
                source = "\n".join(spec["source_fragments"])
                native = "\n".join(spec["native_fragments"])
                disassembly = "\n".join(spec["native_disassembly_fragments"])
                dump = "\n".join(spec["dump_fragments"])
                if key[1] == "IsPlaying":
                    self.assertIn("PLAYBACK_STATE.STOPPED", spec["body"])
                    self.assertIn("public const PLAYBACK_STATE STARTING = 3;", dump)
                if key[1] == "Start":
                    self.assertIn("RuntimeManager.CreateInstance(lastPuncMixEvent);", spec["body"])
                    self.assertIn("uisMix = RuntimeManager.CreateInstance(lastPuncMixEvent);", spec["body"])
                with tempfile.TemporaryDirectory() as directory:
                    dump_path = Path(directory) / "dump.cs"
                    dump_path.write_text(dump, encoding="utf-8")
                    with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                        self.assertEqual(
                            verify_manual_native_candidate(spec, source, native, disassembly),
                            [],
                        )
                        broken = native.replace(spec["native_fragments"][-1], "wrong_native_call", 1)
                        failures = verify_manual_native_candidate(spec, source, broken, disassembly)
                self.assertTrue(any("Ghidra native output is missing" in item for item in failures))


    def test_one_shot_fmod_emitter_spatial_lifecycle_matches_native(self):
        cases = [
            ("FMODOneShotEventEmitter", "Init", "EventInstance evt"),
            ("FMODOneShotEventEmitter", "Update", ""),
        ]
        for key in cases:
            with self.subTest(method=key):
                self.assertIn(key, METHODS)
                spec = MANUAL_NATIVE_RESTORATIONS[key]
                source = "\n".join(spec["source_fragments"])
                native = "\n".join(spec["native_fragments"])
                disassembly = "\n".join(spec["native_disassembly_fragments"])
                dump = "\n".join(spec["dump_fragments"])
                if key[1] == "Update":
                    self.assertIn("public const PLAYBACK_STATE STOPPED = 2;", dump)
                    self.assertIn("UnityEngine.Object.Destroy(this);", spec["body"])
                with tempfile.TemporaryDirectory() as directory:
                    dump_path = Path(directory) / "dump.cs"
                    dump_path.write_text(dump, encoding="utf-8")
                    with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                        self.assertEqual(
                            verify_manual_native_candidate(spec, source, native, disassembly),
                            [],
                        )
                        broken = native.replace(spec["native_fragments"][-1], "wrong_native_call", 1)
                        failures = verify_manual_native_candidate(spec, source, broken, disassembly)
                self.assertTrue(any("Ghidra native output is missing" in item for item in failures))


    def test_victory_medal_sprite_restores_original_ui_component_state(self):
        key = ("Victory", "SetMedalSprite", "Image emptyMedal")
        self.assertIn(key, METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])
        dump = "\n".join(spec["dump_fragments"])
        self.assertIn("emptyMedal.color = Color.white;", spec["body"])
        self.assertIn("behaviour.enabled = true;", spec["body"])
        with tempfile.TemporaryDirectory() as directory:
            dump_path = Path(directory) / "dump.cs"
            dump_path.write_text(dump, encoding="utf-8")
            with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                self.assertEqual(
                    verify_manual_native_candidate(spec, source, native, disassembly),
                    [],
                )
                broken = native.replace(spec["native_fragments"][-1], "wrong_native_call", 1)
                failures = verify_manual_native_candidate(spec, source, broken, disassembly)
        self.assertTrue(any("Ghidra native output is missing" in item for item in failures))


    def test_game_state_on_quit_forwards_original_fields_to_kpi(self):
        key = ("GameState", "OnQuit", "")
        self.assertIn(key, METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        self.assertEqual(
            spec["body"].strip(),
            "KPI.LevelQuit(level__BackingField, player, currentWave, maxStreak);",
        )
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])
        dump = "\n".join(spec["dump_fragments"])
        self.assertIn("KPI.LevelQuit(level__BackingField, player, currentWave, maxStreak);", source)
        self.assertIn("b\t8dc474", disassembly)
        self.assertIn("public static void LevelQuit(int level, int character, int wave, int longestStreak) { }", dump)
        with tempfile.TemporaryDirectory() as directory:
            dump_path = Path(directory) / "dump.cs"
            dump_path.write_text(dump, encoding="utf-8")
            with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                self.assertEqual(
                    verify_manual_native_candidate(spec, source, native, disassembly),
                    [],
                )
                broken = disassembly.replace("b\t8dc474", "b\t8dc470", 1)
                failures = verify_manual_native_candidate(spec, source, native, broken)
        self.assertTrue(any("Original ARM64 disassembly is missing" in item for item in failures))


    def test_camera_aspect_ratio_uses_exact_native_float_divisor(self):
        key = ("Camera2D", "SetAspectRatio", "")
        self.assertIn(key, METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])
        dump = "\n".join(spec["dump_fragments"])
        ghidra_row = {
            "static_float_references": [
                {
                    "symbol": "DAT_01bc9e44",
                    "status": "resolved",
                    "value": 1.3333333730697632,
                }
            ]
        }
        resolved, errors = resolve_manual_body_template(spec, ghidra_row)
        self.assertEqual(errors, [])
        self.assertEqual(resolved.strip(), spec["body"].strip())
        self.assertIn("1.33333337f", resolved)
        with tempfile.TemporaryDirectory() as directory:
            dump_path = Path(directory) / "dump.cs"
            dump_path.write_text(dump, encoding="utf-8")
            with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                self.assertEqual(
                    verify_manual_native_candidate(spec, source, native, disassembly),
                    [],
                )
                broken = disassembly.replace("fdiv\ts0, s0, s1", "fadd\ts0, s0, s1", 1)
                failures = verify_manual_native_candidate(spec, source, native, broken)
        self.assertTrue(any("Original ARM64 disassembly is missing" in item for item in failures))


    def test_home_on_play_loads_next_original_level_scene(self):
        key = ("Home", "OnPlay", "")
        self.assertIn(key, METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        self.assertIn('"level" + save.GetNextLevel().ToString()', spec["body"])
        self.assertTrue(
            approved_non_stub_replacement(
                "Save.Init(); if (playButton != null) FMODUtils.Play(Sounds.uiBtnStart, false, playButton.transform); int nextLevel = Save.instance.GetNextLevel(); LoadingScreen.instance.Load(\"level\" + nextLevel.ToString()); KPI.ClickStart();",
                spec,
            )
        )
        self.assertFalse(approved_non_stub_replacement("KPI.ClickStart();", spec))
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])
        dump = "\n".join(spec["dump_fragments"])
        related_native = ["PTR_DAT_0246ed10 FUN_011dfa04"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dump_path = root / "dump.cs"
            dump_path.write_text(dump, encoding="utf-8")
            source_dir = root / "decompiled-gameplay"
            source_dir.mkdir()
            (source_dir / "Level.cs").write_text(
                'Cpp2ILHelpers.NoteDecompilerIssue("Unmanaged memory load: [236ED10]");\n'
                "if (!text.StartsWith((string)value))\n"
                "string s = text2.Substring(5);\n",
                encoding="utf-8",
            )
            build_settings = root / "assetripper-export/ExportedProject/ProjectSettings/EditorBuildSettings.asset"
            build_settings.parent.mkdir(parents=True)
            build_settings.write_text(
                "path: Assets/Levels/level0.unity\npath: Assets/Levels/level40.unity\n",
                encoding="utf-8",
            )
            with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path), \
                 patch("tools.restore_verified_gameplay_methods.SOURCE_DIR", source_dir), \
                 patch("tools.restore_verified_gameplay_methods.ROOT", root):
                self.assertEqual(
                    verify_manual_native_candidate(
                        spec, source, native, disassembly, related_native
                    ),
                    [],
                )


    def test_save_get_next_level_matches_original_40_level_rollover(self):
        key = ("Save", "GetNextLevel", "")
        self.assertIn(key, METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        self.assertEqual(
            " ".join(spec["body"].split()),
            "int nextLevel = data.levelCompletedCount + 1; if (nextLevel > 40) { return 0; } return nextLevel;",
        )
        self.assertTrue(
            approved_non_stub_replacement(
                "if (data == null) return 1; return UnityEngine.Mathf.Clamp(data.levelCompletedCount + 1, 1, TOTAL_LEVEL);",
                spec,
            )
        )
        self.assertFalse(approved_non_stub_replacement("return 40;", spec))
        source = "\n".join(spec["source_fragments"])
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])
        dump = "\n".join(spec["dump_fragments"])
        related_native = [
            "if (*(long *)(param_1 + 0x18) == 0) return *(undefined4 *)(*(long *)(param_1 + 0x18) + 0x18);"
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dump_path = root / "dump.cs"
            dump_path.write_text(dump, encoding="utf-8")
            source_dir = root / "decompiled-gameplay"
            source_dir.mkdir()
            (source_dir / "Save.cs").write_text(
                "public int levelCompletedCount\n"
                "{\n"
                "    get\n"
                "    {\n"
                "        List<LevelData> list = levels;\n"
                "        return list._size;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path), \
                 patch("tools.restore_verified_gameplay_methods.SOURCE_DIR", source_dir), \
                 patch("tools.restore_verified_gameplay_methods.ROOT", root):
                self.assertEqual(
                    verify_manual_native_candidate(
                        spec, source, native, disassembly, related_native
                    ),
                    [],
                )


    def test_fmod_utils_core_play_matches_original_parameter_and_spatial_lifecycle(self):
        key = (
            "FMODUtils",
            "Play",
            "Sounds sound, bool update3DAttributes, Dictionary<string, float> parameters, Transform transform",
        )
        self.assertIn(key, METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[key]
        self.assertNotIn("AddComponent", spec["body"])
        self.assertIn("Vector3.zero", spec["body"])
        target_body = (
            "EventInstance instance = RuntimeManager.CreateInstance(SoundExtensions.GetPath(sound)); "
            "if (parameters != null) foreach (KeyValuePair<string, float> parameter in parameters) "
            "instance.setParameterByName(parameter.Key, parameter.Value); "
            "if (transform != null && update3DAttributes) { "
            "FMODOneShotEventEmitter emitter = transform.GetComponent<FMODOneShotEventEmitter>(); "
            "if (emitter == null) emitter = transform.gameObject.AddComponent<FMODOneShotEventEmitter>(); "
            "emitter.Init(instance); return instance; } "
            "if (transform != null) instance.set3DAttributes(RuntimeUtils.To3DAttributes(transform.position)); "
            "instance.start(); instance.release(); return instance;"
        )
        self.assertTrue(approved_non_stub_replacement(target_body, spec))
        self.assertFalse(approved_non_stub_replacement("return default(EventInstance);", spec))
        source = "\n".join(spec["source_fragments"])
        self.assertIn("eventInstance2.getParameter(name, out instance);", source)
        self.assertNotIn("eventInstance.getParameter(name, out instance);", source)
        native = "\n".join(spec["native_fragments"])
        disassembly = "\n".join(spec["native_disassembly_fragments"])
        dump = "\n".join(spec["dump_fragments"])
        related_native = ["FUN_009b5b10 FUN_009b55cc"]
        with tempfile.TemporaryDirectory() as directory:
            dump_path = Path(directory) / "dump.cs"
            dump_path.write_text(dump, encoding="utf-8")
            with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path):
                self.assertEqual(
                    verify_manual_native_candidate(
                        spec, source, native, disassembly, related_native
                    ),
                    [],
                )
                broken = native.replace("FUN_009b5e50", "wrong_native_release", 1)
                failures = verify_manual_native_candidate(
                    spec, source, broken, disassembly, related_native
                )
        self.assertTrue(any("Ghidra native output is missing" in item for item in failures))


    def test_home_levels_and_credits_navigation_keep_native_null_guards(self):
        cases = [
            (
                ("Home", "OnLevels", ""),
                "LevelSelect",
                "levelButton",
                "if (levelButton != null) FMODUtils.Play(Sounds.uiBtnStart, false, levelButton.transform); LoadingScreen.instance.Load(\"LevelSelect\"); KPI.ClickLevelMenu();",
                "KPI.ClickLevelMenu();",
                "9082e4",
            ),
            (
                ("Home", "OnCredits", ""),
                "Credits",
                "creditsButton",
                "if (creditsButton != null) FMODUtils.Play(Sounds.uiBtnStart, false, creditsButton.transform); LoadingScreen.instance.Load(\"Credits\"); KPI.ScreenVisit(ScreenName.Credits);",
                "KPI.ScreenVisit(ScreenName.Credits);",
                "9083ac",
            ),
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dump_path = root / "dump.cs"
            source_dir = root / "decompiled-gameplay"
            source_dir.mkdir()
            build_settings = root / "assetripper-export/ExportedProject/ProjectSettings/EditorBuildSettings.asset"
            build_settings.parent.mkdir(parents=True)
            build_settings.write_text(
                "path: Assets/Levels/LevelSelect.unity\npath: Assets/Levels/Credits.unity\n",
                encoding="utf-8",
            )
            for key, scene, button, old_body, analytics, _ in cases:
                with self.subTest(method=key):
                    self.assertIn(key, METHODS)
                    spec = MANUAL_NATIVE_RESTORATIONS[key]
                    self.assertIn(f"if ({button} == null)", spec["body"])
                    self.assertIn(f'loadingScreen.Load("{scene}");', spec["body"])
                    self.assertIn(analytics, spec["body"])
                    self.assertTrue(approved_non_stub_replacement(old_body, spec))
                    self.assertFalse(approved_non_stub_replacement("return;", spec))
                    source = "\n".join(spec["source_fragments"])
                    native = "\n".join(spec["native_fragments"])
                    disassembly = "\n".join(spec["native_disassembly_fragments"])
                    dump = "\n".join(spec["dump_fragments"])
                    dump_path.write_text(dump, encoding="utf-8")
                    with patch("tools.restore_verified_gameplay_methods.DUMP_PATH", dump_path), \
                         patch("tools.restore_verified_gameplay_methods.ROOT", root):
                        self.assertEqual(
                            verify_manual_native_candidate(spec, source, native, disassembly),
                            [],
                        )


if __name__ == "__main__":
    unittest.main()
