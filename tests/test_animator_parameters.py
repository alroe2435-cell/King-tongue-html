import unittest

from tools.animator_parameters import extract_animator_parameters


class AnimatorParameterExtractionTests(unittest.TestCase):
    def test_extracts_original_parameter_names_types_and_defaults(self):
        tree = {
            "m_AnimatorParameters": [
                {"m_Name": "Punch", "m_Type": 9, "m_DefaultFloat": 0.0,
                 "m_DefaultInt": 0, "m_DefaultBool": False},
                {"m_Name": "Hooked", "m_Type": 4, "m_DefaultBool": True},
            ]
        }
        self.assertEqual(extract_animator_parameters(tree), [
            {"name": "Punch", "type": 9, "default_float": 0.0,
             "default_int": 0, "default_bool": False},
            {"name": "Hooked", "type": 4, "default_float": None,
             "default_int": None, "default_bool": True},
        ])

    def test_missing_parameter_list_is_empty(self):
        self.assertEqual(extract_animator_parameters({}), [])


if __name__ == "__main__":
    unittest.main()
