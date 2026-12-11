import os
import unittest

from scanner import parse_requirements_txt


FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "requirements_mixed.txt")


class TestRequirementsParser(unittest.TestCase):
    def parse(self):
        return parse_requirements_txt(FIXTURE, "requirements.txt")

    def test_parses_normal_and_preserves_constraints(self):
        findings = self.parse()
        deps = {(f["algorithm"], f["key_size"]) for f in findings if f["asset_type"] == "Dependency"}
        self.assertIn(("requests", "==2.31.0"), deps)
        self.assertIn(("flask", ">=2.0,<3.0"), deps)
        self.assertIn(("uvicorn", "~=0.20.0"), deps)
        self.assertIn(("Django", "!=3.0"), deps)

    def test_editable_install_emits_diagnostic_and_name_when_known(self):
        findings = self.parse()
        # editable with egg name should be partially interpreted
        editable = [f for f in findings if f["asset_type"] == "Dependency" and f["algorithm"] == "mypkg"]
        self.assertTrue(editable, "expected editable install with egg name to be parsed as dependency")
        self.assertTrue(any("Editable install" in f["notes"] for f in editable))
        diags = [f for f in findings if f["asset_type"] == "DependencyDiagnostic" and "editable" in f["notes"].lower()]
        self.assertTrue(diags, "expected diagnostic for editable install")

    def test_editable_without_name_is_diagnostic_only(self):
        findings = self.parse()
        diags = [f for f in findings if f["asset_type"] == "DependencyDiagnostic" and "package name not declared" in f["notes"]]
        self.assertTrue(diags)

    def test_include_directive_diagnostic(self):
        findings = self.parse()
        diags = [f for f in findings if f["asset_type"] == "DependencyDiagnostic" and "include/constraint directive" in f["notes"].lower()]
        # -r other.txt and -c constraints.txt
        self.assertGreaterEqual(len(diags), 2)

    def test_url_vcs_reference_partially_interpreted(self):
        findings = self.parse()
        deps = [f for f in findings if f["asset_type"] == "Dependency" and f["algorithm"] == "somepkg"]
        self.assertTrue(deps)
        self.assertTrue(any("Direct URL/VCS reference" in f["notes"] for f in deps))
        self.assertTrue(any("@ https://example.com/somepkg-1.0.zip" in f["key_size"] for f in deps))
        # vcs
        vcs = [f for f in findings if f["asset_type"] == "Dependency" and f["algorithm"] == "mypackage"]
        self.assertTrue(vcs)
        self.assertTrue(any("Direct URL/VCS reference" in f["notes"] for f in vcs))

    def test_bare_url_without_name_is_diagnostic(self):
        findings = self.parse()
        diags = [f for f in findings if f["asset_type"] == "DependencyDiagnostic" and "without package name" in f["notes"]]
        self.assertTrue(diags)

    def test_marker_preserved(self):
        findings = self.parse()
        marked = [f for f in findings if f["asset_type"] == "Dependency" and f["algorithm"] == "pywin32"]
        self.assertTrue(marked)
        self.assertTrue(any("Environment marker" in f["notes"] and "sys_platform" in f["notes"] for f in marked))
        self.assertEqual(marked[0]["key_size"], "==306")

    def test_malformed_specifier_diagnostic(self):
        findings = self.parse()
        diags = [f for f in findings if f["asset_type"] == "DependencyDiagnostic" and "malformed" in f["notes"].lower()]
        # badpkg=== , pkg==, =broken, just garbage line "!!!"
        malformed_notes = "\n".join(d["notes"] for d in diags)
        self.assertIn("badpkg", malformed_notes.lower())
        self.assertIn("pkg==", malformed_notes.lower())
        # !!! line
        self.assertTrue(any("!!!" in d["notes"] or "malformed" in d["notes"].lower() for d in diags))

    def test_dependency_presence_does_not_set_vulnerable_true(self):
        findings = self.parse()
        for f in findings:
            self.assertFalse(f.get("vulnerable"), f"finding should not be vulnerable: {f}")

    def test_unspecified_version_not_invented(self):
        findings = self.parse()
        plain = [f for f in findings if f["asset_type"] == "Dependency" and f["algorithm"] == "plainpkg"]
        self.assertTrue(plain)
        self.assertEqual(plain[0]["key_size"], "unspecified")
        self.assertTrue(any("No version constraint declared" in f["notes"] for f in plain))
        # also a diagnostic emitted
        diags = [f for f in findings if f["asset_type"] == "DependencyDiagnostic" and "No version constraint declared" in f["notes"] and "plainpkg" in f["notes"]]
        self.assertTrue(diags)

    def test_comment_and_blank_lines_ignored(self):
        findings = self.parse()
        # no dependency named after comment text
        names = [f["algorithm"] for f in findings if f["asset_type"] == "Dependency"]
        self.assertNotIn("this is a comment", [n.lower() for n in names])
        # only expected deps present (not empty strings)
        self.assertTrue(all(n for n in names))


if __name__ == "__main__":
    unittest.main()
