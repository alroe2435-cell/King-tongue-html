import unittest

from tools.restore_verified_gameplay_methods import (
    MANUAL_NATIVE_RESTORATIONS,
    verify_manual_native_candidate,
    is_stub_body,
)


class NativeReviewedShootTests(unittest.TestCase):
    def test_float_stub_bodies_are_replaceable(self):
        self.assertTrue(is_stub_body("return 0f;"))
        self.assertTrue(is_stub_body("\n\treturn 0.0f;\n"))
        self.assertTrue(is_stub_body("return null;"))
        self.assertFalse(is_stub_body("return vector1.x * vector2.y;"))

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
        source = "\\n".join(spec["source_fragments"])
        native = "\\n".join(spec["native_fragments"])
        disassembly = "\\n".join(spec["native_disassembly_fragments"])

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
        source = "\\n".join(spec["source_fragments"])
        native = "\\n".join(spec["native_fragments"])
        disassembly = "\\n".join(spec["native_disassembly_fragments"])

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


if __name__ == "__main__":
    unittest.main()
