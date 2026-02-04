#!/usr/bin/env python3
"""Tests for uvaudit."""

import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import uvaudit


class TestTomlParser(unittest.TestCase):
    """Test the TOML parser."""

    def test_basic_table(self):
        data = uvaudit._parse_toml('[project]\nname = "foo"\nversion = "1.0"')
        self.assertEqual(data["project"]["name"], "foo")
        self.assertEqual(data["project"]["version"], "1.0")

    def test_nested_table(self):
        data = uvaudit._parse_toml('[tool.uv]\npackage = true')
        self.assertEqual(data["tool"]["uv"]["package"], True)

    def test_array(self):
        data = uvaudit._parse_toml('[project]\ndependencies = ["requests", "flask"]')
        self.assertEqual(data["project"]["dependencies"], ["requests", "flask"])

    def test_inline_table(self):
        data = uvaudit._parse_toml('[project]\nlicense = {text = "MIT"}')
        self.assertEqual(data["project"]["license"]["text"], "MIT")

    def test_boolean(self):
        data = uvaudit._parse_toml('[tool.uv]\nmanaged = false\npackage = true')
        self.assertFalse(data["tool"]["uv"]["managed"])
        self.assertTrue(data["tool"]["uv"]["package"])

    def test_integer(self):
        data = uvaudit._parse_toml('x = 42')
        self.assertEqual(data["x"], 42)


class TestProjectLoading(unittest.TestCase):
    """Test project loading."""

    def _create_project(self, pyproject_content: str, extras: dict = None) -> str:
        """Create a temporary project directory."""
        tmpdir = tempfile.mkdtemp()
        with open(os.path.join(tmpdir, "pyproject.toml"), "w") as f:
            f.write(pyproject_content)
        if extras:
            for name, content in extras.items():
                path = os.path.join(tmpdir, name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                if content is not None:
                    with open(path, "w") as f:
                        f.write(content)
        return tmpdir

    def test_no_pyproject(self):
        tmpdir = tempfile.mkdtemp()
        proj = uvaudit.load_project(tmpdir)
        self.assertTrue(any(f.rule == "UV00" for f in proj.findings))
        os.rmdir(tmpdir)

    def test_basic_project(self):
        tmpdir = self._create_project('''
[project]
name = "example"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["requests>=2.0"]

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"
''')
        proj = uvaudit.load_project(tmpdir)
        self.assertEqual(proj.project_config["name"], "example")
        self.assertTrue(proj.build_system)

    def test_uv_config(self):
        tmpdir = self._create_project('''
[project]
name = "example"
version = "0.1.0"

[tool.uv]
managed = false
dev-dependencies = ["ruff"]
''')
        proj = uvaudit.load_project(tmpdir)
        self.assertFalse(proj.uv_config.get("managed"))
        self.assertIn("ruff", proj.uv_config.get("dev-dependencies", []))


class TestAuditRules(unittest.TestCase):
    """Test individual audit rules."""

    def _audit(self, pyproject_content: str, extras: dict = None) -> list[uvaudit.Finding]:
        tmpdir = tempfile.mkdtemp()
        with open(os.path.join(tmpdir, "pyproject.toml"), "w") as f:
            f.write(pyproject_content)
        if extras:
            for name, content in extras.items():
                path = os.path.join(tmpdir, name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                if content is not None:
                    with open(path, "w") as f:
                        f.write(content if content else "")
        proj = uvaudit.load_project(tmpdir)
        return uvaudit.audit_project(proj)

    def test_uv01_deprecated_dev_deps(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"

[tool.uv]
dev-dependencies = ["ruff"]
''', extras={"uv.lock": ""})
        uv01 = [f for f in findings if f.rule == "UV01"]
        self.assertTrue(len(uv01) > 0, "Should detect deprecated dev-dependencies")

    def test_uv03_stale_lock(self):
        tmpdir = tempfile.mkdtemp()
        # Create uv.lock first
        lock_path = os.path.join(tmpdir, "uv.lock")
        with open(lock_path, "w") as f:
            f.write("version = 1\n")
        time.sleep(0.1)
        # Then create pyproject.toml (newer)
        with open(os.path.join(tmpdir, "pyproject.toml"), "w") as f:
            f.write('[project]\nname = "x"\nversion = "0.1.0"\nrequires-python = ">=3.12"\n')

        proj = uvaudit.load_project(tmpdir)
        findings = uvaudit.audit_project(proj)
        uv03 = [f for f in findings if f.rule == "UV03"]
        self.assertTrue(len(uv03) > 0, "Should detect stale lockfile")

    def test_uv04_missing_requires_python(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
''')
        uv04 = [f for f in findings if f.rule == "UV04"]
        self.assertTrue(len(uv04) > 0, "Should detect missing requires-python")

    def test_uv04_not_flagged_when_present(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"
''', extras={"uv.lock": ""})
        uv04 = [f for f in findings if f.rule == "UV04"]
        self.assertEqual(len(uv04), 0, "Should not flag when requires-python is present")

    def test_uv06_http_index(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"

[[tool.uv.index]]
name = "internal"
url = "http://pypi.internal.com/simple"
''', extras={"uv.lock": ""})
        uv06 = [f for f in findings if f.rule == "UV06"]
        self.assertTrue(len(uv06) > 0, "Should detect HTTP index")

    def test_uv06_localhost_ok(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"

[[tool.uv.index]]
name = "local"
url = "http://localhost:8080/simple"
''', extras={"uv.lock": ""})
        uv06 = [f for f in findings if f.rule == "UV06"]
        self.assertEqual(len(uv06), 0, "Should not flag localhost HTTP")

    def test_uv07_unpinned_git(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"

[tool.uv.sources]
mylib = {git = "https://github.com/org/mylib"}
''', extras={"uv.lock": ""})
        uv07 = [f for f in findings if f.rule == "UV07"]
        self.assertTrue(len(uv07) > 0, "Should detect unpinned git source")

    def test_uv07_pinned_git_ok(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"

[tool.uv.sources]
mylib = {git = "https://github.com/org/mylib", tag = "v1.0.0"}
''', extras={"uv.lock": ""})
        uv07 = [f for f in findings if f.rule == "UV07"]
        self.assertEqual(len(uv07), 0, "Should not flag pinned git source")

    def test_uv10_package_false_with_build(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.uv]
package = false
''', extras={"uv.lock": ""})
        uv10 = [f for f in findings if f.rule == "UV10"]
        self.assertTrue(len(uv10) > 0)

    def test_uv11_package_true_no_build(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"

[tool.uv]
package = true
''', extras={"uv.lock": ""})
        uv11 = [f for f in findings if f.rule == "UV11"]
        self.assertTrue(len(uv11) > 0)

    def test_uv13_no_lockfile(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"
''')
        uv13 = [f for f in findings if f.rule == "UV13"]
        self.assertTrue(len(uv13) > 0, "Should detect missing uv.lock")

    def test_uv13_not_flagged_with_lock(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"
''', extras={"uv.lock": "version = 1\n"})
        uv13 = [f for f in findings if f.rule == "UV13"]
        self.assertEqual(len(uv13), 0)

    def test_uv16_override_deps(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"

[tool.uv]
override-dependencies = ["numpy==1.24"]
''', extras={"uv.lock": ""})
        uv16 = [f for f in findings if f.rule == "UV16"]
        self.assertTrue(len(uv16) > 0)

    def test_uv19_managed_false(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"

[tool.uv]
managed = false
''', extras={"uv.lock": ""})
        uv19 = [f for f in findings if f.rule == "UV19"]
        self.assertTrue(len(uv19) > 0)

    def test_uv20_unpinned_dep(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["requests"]
''', extras={"uv.lock": ""})
        uv20 = [f for f in findings if f.rule == "UV20"]
        unpinned = [f for f in uv20 if "Unpinned" in f.title]
        self.assertTrue(len(unpinned) > 0, "Should detect unpinned dependency")

    def test_uv20_pinned_dep_ok(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["requests>=2.0"]
''', extras={"uv.lock": ""})
        uv20 = [f for f in findings if f.rule == "UV20" and "Unpinned" in f.title]
        self.assertEqual(len(uv20), 0)

    def test_uv20_build_tool_in_deps(self):
        findings = self._audit('''
[project]
name = "x"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["setuptools", "flask>=2.0"]
''', extras={"uv.lock": ""})
        build = [f for f in findings if f.rule == "UV20" and "Build tool" in f.title]
        self.assertTrue(len(build) > 0, "Should detect build tool in runtime deps")

    def test_clean_project(self):
        """A well-configured project should get a good grade."""
        findings = self._audit('''
[project]
name = "example"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["flask>=3.0", "sqlalchemy>=2.0"]

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[dependency-groups]
dev = ["ruff", "pytest"]
''', extras={"uv.lock": "version = 1\n"})
        grade, score = uvaudit.calculate_grade(findings)
        self.assertIn(grade, ["A", "B"], f"Clean project should get A or B, got {grade} (findings: {[f.rule for f in findings]})")


class TestScoring(unittest.TestCase):
    """Test grading."""

    def test_no_findings(self):
        grade, score = uvaudit.calculate_grade([])
        self.assertEqual(grade, "A")

    def test_critical(self):
        findings = [uvaudit.Finding(severity="critical", rule="T", title="t", detail="d")]
        grade, _ = uvaudit.calculate_grade(findings)
        self.assertEqual(grade, "D")

    def test_many_mediums(self):
        findings = [uvaudit.Finding(severity="medium", rule="T", title="t", detail="d")] * 6
        grade, score = uvaudit.calculate_grade(findings)
        self.assertEqual(score, 18)
        self.assertEqual(grade, "D")


class TestOutputFormats(unittest.TestCase):
    """Test output formatting."""

    def test_json_output(self):
        proj = uvaudit.UvProject(path="/test")
        findings = [uvaudit.Finding(severity="medium", rule="UV01", title="test", detail="test")]
        output = uvaudit.format_json_output(findings, proj)
        data = json.loads(output)
        self.assertEqual(data["total_findings"], 1)
        self.assertIn("grade", data)

    def test_text_output(self):
        findings = [uvaudit.Finding(severity="medium", rule="UV01", title="test", detail="test")]
        output = uvaudit.format_text(findings, no_color=True)
        self.assertIn("uvaudit", output)
        self.assertIn("UV01", output)


if __name__ == "__main__":
    unittest.main()
