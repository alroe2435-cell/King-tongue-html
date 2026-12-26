import unittest

from tools.restore_verified_gameplay_methods import METHODS, MANUAL_NATIVE_RESTORATIONS, dump_class_body, evidence_gated_candidates, resolve_animator_parameter_fallback, resolve_manual_body_template, source_body_requires_manual_review, verify_manual_native_candidate
from tools.audit_decompiled_gameplay import build_api_method_index, method_parameters, normalize_parameters
from tools.audit_player_runtime import exact_audit_row, collect_methods_by_short_type_name


class ExactSignatureMappingTests(unittest.TestCase):
    def test_native_constant_gameplay_methods_are_registered_and_gated(self):
        expected = {
            ("Player", "StopHook", ""),
            ("Player", "Punch", "float angle"),
            ("Player", "StartHook", "Vector2 point"),
            ("Player", "Awake", ""),
            ("Player", "Update", ""),
            ("Camera2D", "SetAspectRatio", ""),
        }
        self.assertTrue(expected.issubset(set(METHODS)))
        self.assertTrue(expected.issubset(set(MANUAL_NATIVE_RESTORATIONS)))
        for key in expected:
            spec = MANUAL_NATIVE_RESTORATIONS[key]
            self.assertTrue(spec.get("required_static_strings") or spec.get("required_static_floats"))

    def test_manual_body_template_requires_and_substitutes_native_string_and_float_constants(self):
        spec = {
            "body_template": 'animator.SetTrigger({{trigger}}); speed = {{speed}};',
            "required_static_strings": {"PTR_DAT_00001000": "trigger"},
            "required_static_floats": {"DAT_00002000": "speed"},
        }
        ghidra_row = {
            "static_string_references": [
                {"symbol": "PTR_DAT_00001000", "status": "resolved", "string": "Punch"}
            ],
            "static_float_references": [
                {"symbol": "DAT_00002000", "status": "resolved", "value": 0.75}
            ],
        }
        body, failures = resolve_manual_body_template(spec, ghidra_row)
        self.assertEqual(failures, [])
        self.assertEqual(body, 'animator.SetTrigger("Punch"); speed = 0.75f;')

    def test_manual_body_template_blocks_unresolved_native_constants(self):
        spec = {
            "body_template": 'animator.SetTrigger({{trigger}});',
            "required_static_strings": {"PTR_DAT_00001000": "trigger"},
        }
        body, failures = resolve_manual_body_template(spec, {})
        self.assertEqual(body, 'animator.SetTrigger({{trigger}});')
        self.assertEqual(len(failures), 1)

    def test_dump_class_body_recognizes_sealed_feedback_singleton(self):
        dump = """public sealed class Feedback : MonoBehaviour
{
    private static Feedback instance; // 0x0
}
// Namespace: """
        body = dump_class_body(dump, "Feedback", "MonoBehaviour")
        self.assertIn("private static Feedback instance", body)

    def test_extracts_parameters_from_api_signature(self):
        self.assertEqual(
            method_parameters("public void MoveController(float deltaTime, Vector2 direction)"),
            "float deltaTime, Vector2 direction",
        )

    def test_normalizes_whitespace_without_merging_overloads(self):
        first = normalize_parameters("float deltaTime")
        second = normalize_parameters("Vector2 direction")
        self.assertNotEqual(first, second)
        self.assertEqual(normalize_parameters(" float   deltaTime "), "float deltaTime")

    def test_api_index_keeps_same_name_overloads_separate(self):
        api = {"types": [{
            "name": "Game.Player",
            "methods": [
                {"signature": "public void Move(float deltaTime)", "rva": "0x1000"},
                {"signature": "public void Move(Vector2 direction)", "rva": "0x2000"},
            ],
        }]}
        indexed = build_api_method_index(api)
        self.assertEqual(indexed[("Player", "Move", "float deltaTime")], ["0x1000"])
        self.assertEqual(indexed[("Player", "Move", "Vector2 direction")], ["0x2000"])


class PlayerAuditSignatureTests(unittest.TestCase):
    def test_player_api_methods_merge_duplicate_short_name_type_rows(self):
        methods, names = collect_methods_by_short_type_name([
            {"name": "Player", "methods": [
                {"signature": "public void Update()", "rva": "0x1000"},
                {"signature": "public void FixedUpdate()", "rva": "0x2000"},
            ]},
            {"name": "Player", "methods": [
                {"signature": "public void Update()", "rva": "0x1000"},
                {"signature": "public void Punch(float angle)", "rva": "0x3000"},
            ]},
            {"name": "Shoot", "methods": [{"signature": "public void Update()", "rva": "0x4000"}]},
        ], "Player")
        self.assertEqual(names, ["Player", "Player"])
        self.assertEqual({row["rva"] for row in methods}, {"0x1000", "0x2000", "0x3000"})
        self.assertEqual(len(methods), 3)

    def test_missing_player_api_type_returns_empty(self):
        methods, names = collect_methods_by_short_type_name([], "Player")
        self.assertEqual(methods, [])
        self.assertEqual(names, [])

    def test_exact_signature_selects_correct_overload(self):
        rows = [
            {"class": "Player", "name": "Move", "parameters": "float deltaTime", "triage": "no_decompiler_markers"},
            {"class": "Player", "name": "Move", "parameters": "Vector2 direction", "triage": "requires_native_review"},
        ]
        result = exact_audit_row(rows, "Player", "public void Move(Vector2 direction)")
        self.assertEqual(result["triage"], "requires_native_review")

    def test_ambiguous_exact_rows_are_not_certified(self):
        rows = [
            {"class": "Player", "name": "Move", "parameters": "float deltaTime", "triage": "no_decompiler_markers"},
            {"class": "Player", "name": "Move", "parameters": "float deltaTime", "triage": "requires_native_review"},
        ]
        self.assertEqual(exact_audit_row(rows, "Player", "public void Move(float deltaTime)"), {})


class EvidenceGatedCandidateTests(unittest.TestCase):
    def candidate(self, **overrides):
        row = {
            "class": "Player",
            "name": "MoveController",
            "parameters": "float deltaTime",
            "triage": "no_decompiler_markers",
            "api_rvas": ["0x123456"],
        }
        row.update(overrides)
        return row

    def native(self, **overrides):
        row = {
            "class": "Player",
            "rva": "0x123456",
            "status": "decompiled",
            "first_instruction_bytes_match": True,
            "instruction_count_matches": True,
            "output": "Player_MoveController.c",
        }
        row.update(overrides)
        return row

    def test_dynamic_candidates_cover_additional_original_gameplay_classes(self):
        for class_name in ("Feedback", "WalkingMob", "FlyingMob", "TargetingMob",
                           "MobPortal", "Portal", "Bumper", "InfiniteSpike",
                           "Home", "SoundButton", "Save", "LoadingScreen", "PathAttribute",
                           "SoundExtensions", "FMODOneShotEventEmitter", "FMODUtils",
                           "SoundManager", "Settings", "LevelSelect", "Tutorial", "Victory"):
            candidate = self.candidate(**{
                "class": class_name,
                "name": "RecoveredAction",
                "parameters": "",
            })
            result = evidence_gated_candidates(
                {"methods": [candidate]},
                {"methods": [self.native(**{"class": class_name})]},
            )
            self.assertEqual(result, [(class_name, "RecoveredAction", "", "0x123456")])

    def test_accepts_other_original_assembly_csharp_class_with_exact_native_evidence(self):
        candidate = self.candidate(**{
            "class": "TongueProjectile",
            "name": "OnCollisionEnter2D",
            "parameters": "Collision2D collision",
        })
        native = self.native(**{
            "class": "TongueProjectile",
            "rva": "0x123456",
        })
        result = evidence_gated_candidates(
            {"methods": [candidate]},
            {"methods": [native]},
        )
        self.assertEqual(
            result,
            [("TongueProjectile", "OnCollisionEnter2D", "Collision2D collision", "0x123456")],
        )

    def test_accepts_unique_clean_native_verified_method(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate()]},
            {"methods": [self.native()]},
        )
        self.assertEqual(result, [("Player", "MoveController", "float deltaTime", "0x123456")])

    def test_rejects_method_with_decompiler_markers(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate(triage="requires_native_review")]},
            {"methods": [self.native()]},
        )
        self.assertEqual(result, [])

    def test_rejects_ambiguous_api_rvas(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate(api_rvas=["0x123456", "0x123457"])]},
            {"methods": [self.native()]},
        )
        self.assertEqual(result, [])

    def test_rejects_native_byte_mismatch(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate()]},
            {"methods": [self.native(first_instruction_bytes_match=False)]},
        )
        self.assertEqual(result, [])

    def test_rejects_native_instruction_mismatch(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate()]},
            {"methods": [self.native(instruction_count_matches=False)]},
        )
        self.assertEqual(result, [])

    def test_explicit_method_overload_is_not_suppressed_by_another_signature(self):
        candidate = self.candidate(**{
            "class": "Player",
            "name": "StartMove",
            "parameters": "float deltaTime",
        })
        result = evidence_gated_candidates(
            {"methods": [candidate]},
            {"methods": [self.native()]},
        )
        self.assertEqual(result, [("Player", "StartMove", "float deltaTime", "0x123456")])

    def test_rejects_explicit_whitelist_duplicates(self):
        explicit_class, explicit_name, explicit_params = METHODS[0]
        result = evidence_gated_candidates(
            {"methods": [self.candidate(
                **{"class": explicit_class, "name": explicit_name, "parameters": explicit_params}
            )]},
            {"methods": [self.native(**{"class": explicit_class})]},
        )
        self.assertEqual(result, [])

    def test_rejects_duplicate_native_matches(self):
        result = evidence_gated_candidates(
            {"methods": [self.candidate()]},
            {"methods": [self.native(), self.native()]},
        )
        self.assertEqual(result, [])

    def test_requires_manual_review_for_game_state_quit_analytics(self):
        candidate = self.candidate(**{
            "class": "GameState",
            "name": "OnQuit",
            "parameters": "",
        })
        native = self.native(**{"class": "GameState"})
        result = evidence_gated_candidates(
            {"methods": [candidate]},
            {"methods": [native]},
        )
        self.assertEqual(result, [])

    def test_player_fixed_update_has_native_reviewed_restoration_spec(self):
        self.assertIn(("Player", "FixedUpdate", ""), METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[("Player", "FixedUpdate", "")]
        self.assertEqual(spec["field_offsets"]["Player"]["maxSpeed"], "0x3C")
        self.assertEqual(spec["field_offsets"]["Player"]["<r2D>k__BackingField"], "0xE8")
        self.assertIn("FUN_01a1c904", spec["native_fragments"])

    def test_player_update_rotation_has_native_euler_flip_and_sprite_fields(self):
        self.assertIn(("Player", "UpdateRotation", ""), METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[("Player", "UpdateRotation", "")]
        self.assertEqual(spec["field_offsets"]["Player"]["currentRotation"], "0x9C")
        self.assertEqual(spec["field_offsets"]["Player"]["spriteRenderer"], "0x60")
        self.assertIn("FUN_019b9cc4", spec["native_fragments"])
        self.assertIn("PTR_DAT_02491998", spec["native_fragments"])
        self.assertIn("FUN_019dbff8", spec["native_fragments"])

    def test_player_start_punch_has_native_rotation_and_field_evidence(self):
        self.assertIn(("Player", "StartPunch", ""), METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[("Player", "StartPunch", "")]
        self.assertEqual(spec["field_offsets"]["Player"]["<punching>k__BackingField"], "0x30")
        self.assertEqual(spec["field_offsets"]["Player"]["currentRotation"], "0x9C")
        self.assertEqual(spec["field_offsets"]["Player"]["punchAngle"], "0xAC")
        self.assertIn("Player_private_void_UpdateRotation_8F10A8(param_1)", spec["native_fragments"])
    def test_shoot_awake_has_verified_line_renderer_and_point_list_setup(self):
        self.assertIn(("Shoot", "Awake", ""), METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[("Shoot", "Awake", "")]
        self.assertEqual(spec["field_offsets"]["Shoot"], {
            "lineRenderer": "0x50",
            "middlePoints": "0x58",
        })
        self.assertIn("Shoot_public_void_Stop_8F6ED4(param_1)", spec["native_fragments"])
        self.assertIn("Shoot_private_void_Init_9001E8(param_1)", spec["native_fragments"])

    def test_shoot_source_init_has_verified_source_and_rigidbody_fields(self):
        self.assertIn(("Shoot", "Init", "GameObject source"), METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[("Shoot", "Init", "GameObject source")]
        self.assertEqual(spec["field_offsets"]["Shoot"], {
            "source": "0x30",
            "sourceRigidbody": "0x38",
        })
        self.assertTrue(any("FUN_00acb5ac" in item for item in spec["native_fragments"]))
        self.assertIn("this.source = source;", spec["body"])

    def test_shoot_init_has_verified_native_hook_state_reset(self):
        self.assertIn(("Shoot", "Init", ""), METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[("Shoot", "Init", "")]
        expected = {
            "lineRenderer": "0x50",
            "direction": "0x40",
            "connectedTransform": "0x70",
            "connectedTransformRigidbody": "0x78",
            "middlePoints": "0x58",
            "currentSmoothElasticity": "0x98",
        }
        self.assertEqual(spec["field_offsets"]["Shoot"], expected)
        self.assertIn("FUN_019cdc9c", spec["native_fragments"])
        self.assertIn("middlePoints.Clear();", spec["body"])

    def test_shoot_stop_has_verified_native_reference_cleanup(self):
        self.assertIn(("Shoot", "Stop", ""), METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[("Shoot", "Stop", "")]
        self.assertEqual(spec["field_offsets"]["Shoot"]["connectedTransform"], "0x70")
        self.assertEqual(spec["field_offsets"]["Shoot"]["connectedTransformRigidbody"], "0x78")
        self.assertIn("thunk_FUN_008762bc", spec["native_fragments"])
        self.assertIn("gameObject.SetActive(value: false);", spec["source_fragments"])

    def test_shoot_first_point_has_verified_source_and_field_evidence(self):
        self.assertIn(("Shoot", "FirstPoint", ""), METHODS)
        spec = MANUAL_NATIVE_RESTORATIONS[("Shoot", "FirstPoint", "")]
        self.assertEqual(spec["field_offsets"]["Shoot"]["source"], "0x30")
        self.assertEqual(spec["field_offsets"]["Shoot"]["middlePoints"], "0x58")
        self.assertIn("FUN_00be32ac", spec["native_fragments"])
        self.assertIn("FUN_019db8c8", spec["native_fragments"])
        self.assertNotIn("new NullReferenceException()", spec["source_fragments"])

    def test_manual_candidate_requires_source_and_native_fragments(self):
        spec = {
            "source_fragments": ["Vector2 velocity", "maxSpeed"],
            "native_fragments": ["FUN_01a1c904"],
            "field_offsets": {},
        }
        self.assertEqual(
            verify_manual_native_candidate(spec, "Vector2 velocity; maxSpeed;", "FUN_01a1c904"),
            [],
        )
        self.assertTrue(
            verify_manual_native_candidate(spec, "Vector2 velocity;", "FUN_01a1c904")
        )

    def test_unresolved_cpp2il_body_requires_native_review_exception(self):
        body = 'Cpp2ILHelpers.NoteDecompilerIssue("Unmanaged memory load: [1AC9E30]");'
        self.assertTrue(source_body_requires_manual_review(body, None))
        self.assertFalse(source_body_requires_manual_review(
            body, MANUAL_NATIVE_RESTORATIONS[("Player", "FixedUpdate", "")]
        ))



class OriginalAnimatorParameterFallbackTests(unittest.TestCase):
    def controller_index(self):
        return {
            name: [
                {"name": "Punch", "type": "Trigger"},
                {"name": "Shoot", "type": "Trigger"},
                {"name": "Connected", "type": "Bool"},
            ]
            for name in ("kt_state", "ht_state", "pt_state", "qt_state")
        }

    def test_resolves_exact_original_trigger_parameter_across_all_player_controllers(self):
        value, error = resolve_animator_parameter_fallback({
            "name": "Punch",
            "type": "Trigger",
            "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"],
        }, self.controller_index())
        self.assertEqual(value, "Punch")
        self.assertIsNone(error)

    def test_resolves_original_hook_trigger_and_connected_bool(self):
        controllers = self.controller_index()
        shoot, shoot_error = resolve_animator_parameter_fallback({
            "name": "Shoot", "type": "Trigger",
            "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"],
        }, controllers)
        connected, connected_error = resolve_animator_parameter_fallback({
            "name": "Connected", "type": "Bool",
            "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"],
        }, controllers)
        self.assertEqual((shoot, shoot_error), ("Shoot", None))
        self.assertEqual((connected, connected_error), ("Connected", None))

    def test_fallback_requires_parameter_on_every_original_player_controller(self):
        controllers = self.controller_index()
        controllers["pt_state"] = [{"name": "Punch", "type": "Bool"}]
        value, error = resolve_animator_parameter_fallback({
            "name": "Punch", "type": "Trigger",
            "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"],
        }, controllers)
        self.assertIsNone(value)
        self.assertIn("pt_state", error)

    def test_manual_body_uses_verified_controller_parameter_when_pointer_string_is_unresolved(self):
        spec = {
            "body_template": 'animator.SetTrigger({{trigger}});',
            "required_static_strings": {"PTR_DAT_00001000": "trigger"},
            "animator_parameter_fallbacks": {
                "trigger": {
                    "name": "Punch", "type": "Trigger",
                    "controllers": ["kt_state", "ht_state", "pt_state", "qt_state"],
                }
            },
        }
        body, failures = resolve_manual_body_template(spec, {
            "static_string_references": [{
                "symbol": "PTR_DAT_00001000", "status": "resolution_error"
            }]
        }, self.controller_index())
        self.assertEqual(failures, [])
        self.assertEqual(body, 'animator.SetTrigger("Punch");')


class NativeConstantSafetyTests(unittest.TestCase):
    def test_rejects_empty_and_whitespace_only_native_animator_strings(self):
        spec = {
            "body_template": "animator.SetTrigger({{trigger}});",
            "required_static_strings": {"PTR_DAT_00001000": "trigger"},
        }
        for value in ("", "   "):
            with self.subTest(value=value):
                body, failures = resolve_manual_body_template(spec, {
                    "static_string_references": [{
                        "symbol": "PTR_DAT_00001000", "status": "resolved", "string": value,
                    }],
                })
                self.assertEqual(len(failures), 1)
                self.assertIn("{{trigger}}", body)

    def test_rejects_native_animator_strings_with_embedded_nul(self):
        spec = {
            "body_template": "animator.SetTrigger({{trigger}});",
            "required_static_strings": {"PTR_DAT_00001000": "trigger"},
        }
        body, failures = resolve_manual_body_template(spec, {
            "static_string_references": [{
                "symbol": "PTR_DAT_00001000", "status": "resolved", "string": "Punch\\x00Garbage",
            }],
        })
        self.assertEqual(len(failures), 1)
        self.assertIn("{{trigger}}", body)

    def test_rejects_non_finite_native_float_constants(self):
        spec = {
            "body_template": "speed = {{speed}};",
            "required_static_floats": {"DAT_00002000": "speed"},
        }
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                body, failures = resolve_manual_body_template(spec, {
                    "static_float_references": [{
                        "symbol": "DAT_00002000", "status": "resolved", "value": value,
                    }],
                })
                self.assertEqual(len(failures), 1)
                self.assertIn("{{speed}}", body)

    def test_shoot_last_point_requires_original_arm64_list_and_transform_paths(self):
        spec = dict(MANUAL_NATIVE_RESTORATIONS[("Shoot", "LastPoint", "")])
        spec["field_offsets"] = {}
        source_body = 'Cpp2ILHelpers.NoteDecompilerIssue("Method not found @90D6D8"); Vector3 result = default; return result;'
        native_disassembly = "\n".join([
            "900030: f9402e60 ldr x0, [x19, #88]",
            "900038: 94078c9d bl ae32ac",
            "900058: 14078d99 b ae36bc",
            "900064: 943f535a bl 18d4dcc",
            "900078: 143f6e14 b 18db8c8",
        ])
        native_text = "UnresolvedCallTarget_unresolved_call_target_0x90d6d8_90d6d8 DAT_02614c34"
        for fragment in spec["native_disassembly_fragments"]:
            self.assertIn(fragment, native_disassembly)
        failures = verify_manual_native_candidate(
            spec, source_body, native_text, native_disassembly
        )
        self.assertEqual(failures, [])

    def test_player_awake_requires_related_connected_callback_native_body(self):
        spec = {
            "source_fragments": ["shoot2.OnConnected += value;"],
            "native_fragments": [],
            "related_native_fragments": [
                "PTR_DAT_024786b8", "FUN_019b423c", "param_1 + 0x78"
            ],
            "field_offsets": {},
        }
        failures = verify_manual_native_candidate(
            spec,
            "shoot2.OnConnected += value;",
            "",
            "",
            ["FUN_019b423c(*(long *)(param_1 + 0x78), *(undefined8 *)PTR_DAT_024786b8, 1, 0);"],
        )
        self.assertEqual(failures, [])

    def test_player_awake_rejects_missing_connected_callback_evidence(self):
        spec = {
            "source_fragments": ["shoot2.OnConnected += value;"],
            "native_fragments": [],
            "related_native_fragments": [
                "PTR_DAT_024786b8", "FUN_019b423c", "param_1 + 0x78"
            ],
            "field_offsets": {},
        }
        failures = verify_manual_native_candidate(
            spec, "shoot2.OnConnected += value;", "", "", []
        )
        self.assertTrue(any("Related native callback" in failure for failure in failures))

    def test_shoot_last_point_rejects_missing_native_list_path(self):
        spec = dict(MANUAL_NATIVE_RESTORATIONS[("Shoot", "LastPoint", "")])
        spec["field_offsets"] = {}
        source_body = 'Cpp2ILHelpers.NoteDecompilerIssue("Method not found @90D6D8"); Vector3 result = default; return result;'
        failures = verify_manual_native_candidate(
            spec, source_body, "", "900030: ldr x0, [x19, #88]"
        )
        self.assertTrue(any("ARM64 disassembly" in failure for failure in failures))

    def test_rejects_boolean_as_native_float_constant(self):
        spec = {
            "body_template": "speed = {{speed}};",
            "required_static_floats": {"DAT_00002000": "speed"},
        }
        body, failures = resolve_manual_body_template(spec, {
            "static_float_references": [{
                "symbol": "DAT_00002000", "status": "resolved", "value": True,
            }],
        })
        self.assertEqual(len(failures), 1)
        self.assertIn("{{speed}}", body)

if __name__ == "__main__":
    unittest.main()
