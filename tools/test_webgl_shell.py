#!/usr/bin/env python3
"""Static checks for the modular browser host; not a gameplay test."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"


class WebGLShellTests(unittest.TestCase):
    def test_shell_uses_modules_not_retired_prototype(self):
        html = (WEB / "index.html").read_text(encoding="utf-8")
        self.assertIn('type="module" src="./js/main.js"', html)
        self.assertNotIn('src="./game.js"', html)

    def test_local_html_references_exist(self):
        html = (WEB / "index.html").read_text(encoding="utf-8")
        refs = re.findall(r'(?:src|href)="(\./[^"]+)"', html)
        for ref in refs:
            self.assertTrue((WEB / ref[2:]).is_file(), ref)

    def test_module_imports_resolve(self):
        for path in (WEB / "js").glob("*.js"):
            source = path.read_text(encoding="utf-8")
            for ref in re.findall(r'from\s+["\'](\./[^"\']+)["\']', source):
                self.assertTrue((path.parent / ref[2:]).is_file(), f"{path.name}: {ref}")

    def test_loader_requires_real_unity_runtime(self):
        loader = (WEB / "js/unity-loader.js").read_text(encoding="utf-8")
        for required in ("createUnityInstance", ".loader.js", ".framework.js", ".wasm"):
            self.assertIn(required, loader)
        self.assertNotIn("game.js", loader)


if __name__ == "__main__":
    unittest.main()
