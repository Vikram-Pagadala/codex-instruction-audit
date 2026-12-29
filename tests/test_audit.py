import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from audit import scan, safe_fallbacks, sarif_report

ROOT = Path(__file__).resolve().parents[1]


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def put(self, name, body):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf8")
        return path

    def test_nested_override(self):
        self.put("AGENTS.md", "root")
        self.put("sub/AGENTS.md", "old")
        self.put("sub/AGENTS.override.md", "new")
        r = scan(self.root)
        self.assertEqual([i["path"] for i in r["scopes"][1]["instruction_files"]],
                         ["AGENTS.md", "sub/AGENTS.override.md"])
        self.assertEqual([i["code"] for i in r["findings"]], ["shadowed_instruction"])

    def test_first_nonempty_then_fallback(self):
        self.put("AGENTS.override.md", "  \n")
        self.put("AGENTS.md", "")
        self.put("TEAM.md", "rules")
        r = scan(self.root, fallbacks=["TEAM.md"])
        self.assertEqual(r["scopes"][0]["instruction_files"][0]["path"], "TEAM.md")

    def test_budget_counts_bytes_not_characters(self):
        self.put("AGENTS.md", "éé")
        self.put("x/AGENTS.md", "aaa")
        report = scan(self.root, budget=5)
        entries = report["scopes"][1]["instruction_files"]
        self.assertEqual([e["estimated_available_bytes"] for e in entries], [4, 1])
        self.assertEqual(report["findings"][0]["code"], "budget_exceeded")

    def test_exact_opposites_not_source_text(self):
        self.put("AGENTS.md", "- ALWAYS check status.\n")
        self.put("sub/AGENTS.md", "- never   check status\n")
        report = scan(self.root)
        self.assertEqual(report["findings"][0]["code"], "opposite_directive")
        self.assertNotIn("check status", json.dumps(report))

    def test_sibling_scopes_not_compared(self):
        self.put("AGENTS.md", "# Common")
        self.put("x/AGENTS.md", "- Always run X")
        self.put("y/AGENTS.md", "- Never run X")
        self.assertFalse(scan(self.root)["findings"])

    def test_fenced_example_excluded(self):
        self.put("AGENTS.md", "- Always run X\n")
        self.put("x/AGENTS.md", "```md\n- Never run X\n```")
        self.assertFalse(scan(self.root)["findings"])

    def test_coverage_custom_scope(self):
        self.put("AGENTS.md", "# Common")
        (self.root / "sub" / "nested").mkdir(parents=True)
        r = scan(self.root, scopes=["sub/nested"])
        self.assertTrue(r["scopes"][-1]["covered"])

    def test_no_root_guidance(self):
        r = scan(self.root)
        self.assertFalse(r["scopes"][0]["covered"])
        self.assertEqual(r["findings"][0]["code"], "no_root_instruction")

    def test_symlink_is_never_read(self):
        with tempfile.TemporaryDirectory() as outside:
            secret = Path(outside) / "secret"
            secret.write_text("sensitive content")
            (self.root / "AGENTS.md").symlink_to(secret)
            r = scan(self.root)
            self.assertEqual(r["files"][0]["status"], "skipped")
            self.assertNotIn("sensitive", json.dumps(r))
            (self.root / "other").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                scan(self.root, scopes=["other"])

    def test_hidden_and_vendor_skipped(self):
        self.put(".git/AGENTS.md", "ignored")
        self.put("vendor/AGENTS.md", "ignored")
        self.put("AGENTS.md", "ok")
        self.assertEqual(len(scan(self.root)["files"]), 1)

    def test_extra_exclusions_only_match_literal_directory_names(self):
        self.put("AGENTS.md", "root")
        self.put("generated/AGENTS.md", "generated")
        self.put("sub/generated/AGENTS.md", "nested generated")
        self.put("sub/AGENTS.md", "sub")
        self.put("vendor/AGENTS.md", "default excluded")
        self.put("generated-copy/AGENTS.md", "not excluded")
        baseline = scan(self.root)
        self.assertEqual(len(baseline["files"]), 5)
        report = scan(self.root, exclude_dirs=["generated", "gen*"])
        self.assertEqual([item["path"] for item in report["files"]],
                         ["AGENTS.md", "generated-copy/AGENTS.md", "sub/AGENTS.md"])
        for scope in ["generated", "sub/generated"]:
            with self.assertRaises(ValueError):
                scan(self.root, scopes=[scope], exclude_dirs=["generated"])
        # A caller's explicit root is never made invisible by its basename.
        self.assertEqual(len(scan(self.root, exclude_dirs=[self.root.name])["files"]), 5)

    def test_extra_exclusions_invalid_names(self):
        for name in ["", ".", "..", "sub/generated", "sub\\generated", "nul\x00name"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                scan(self.root, exclude_dirs=[name])

    def test_cli_extra_exclusions(self):
        self.put("AGENTS.md", "root")
        self.put("generated/AGENTS.md", "generated")
        self.put("sub/third-party/AGENTS.md", "third-party")
        cmd = [sys.executable, str(ROOT / "audit.py"), str(self.root), "--json"]
        result = subprocess.run(cmd + ["--exclude-dir", "generated",
                                       "--exclude-dir", "third-party"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(json.loads(result.stdout)["files"]), 1)
        result = subprocess.run(cmd + ["--exclude-dir", "../outside"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("excluded directory name", result.stderr)

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            safe_fallbacks(["../outside"])
        with self.assertRaises(ValueError):
            scan(self.root, scopes=["../outside"])
        with self.assertRaises(ValueError):
            scan(self.root, budget=0)

    def test_invalid_utf8(self):
        (self.root / "AGENTS.md").write_bytes(b"\xff")
        self.assertEqual(scan(self.root)["findings"][0]["code"], "unreadable_instruction")

    def test_sarif_repeated_findings_and_locations(self):
        self.put("AGENTS.md", "- Always check status.")
        self.put("folder #1/AGENTS.md", "- Never check status.")
        self.put("other/AGENTS.md", "- Never check status.")
        report = sarif_report(scan(self.root))
        self.assertEqual(report["version"], "2.1.0")
        run = report["runs"][0]
        self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]],
                         ["opposite_directive"])
        self.assertEqual(len(run["results"]), 2)
        first = run["results"][0]
        self.assertEqual(first["ruleId"], "opposite_directive")
        self.assertEqual(first["level"], "warning")
        physical = first["locations"][0]["physicalLocation"]
        self.assertEqual(physical["artifactLocation"]["uri"], "folder%20%231/AGENTS.md")
        self.assertEqual(physical["region"], {"startLine": 1, "endLine": 1})
        self.assertEqual(first["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         "AGENTS.md")
        self.assertNotIn("check status", json.dumps(report))
        self.assertNotIn(str(self.root), json.dumps(report))

    def test_sarif_file_and_unknown_locations(self):
        self.put("sub/AGENTS.md", "")
        run = sarif_report(scan(self.root))["runs"][0]
        by_id = {r["ruleId"]: r for r in run["results"]}
        self.assertNotIn("locations", by_id["no_root_instruction"])
        physical = by_id["empty_instruction"]["locations"][0]["physicalLocation"]
        self.assertEqual(physical["artifactLocation"]["uri"], "sub/AGENTS.md")
        self.assertNotIn("region", physical)

    @unittest.skipUnless(os.name == "posix", "POSIX supports undecodable filename bytes")
    def test_cli_sarif_lossless_filename_bytes(self):
        self.put("AGENTS.md", "ok")
        name = os.fsdecode(b"invalid_\xff")
        self.put(name + "/AGENTS.md", "")
        cmd = [sys.executable, str(ROOT / "audit.py"), str(self.root)]
        plain = subprocess.run(cmd + ["--json"], capture_output=True, text=True)
        self.assertEqual(plain.returncode, 1)
        self.assertEqual(json.loads(plain.stdout)["findings"][0]["path"],
                         name + "/AGENTS.md")
        result = subprocess.run(cmd + ["--sarif"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        finding = json.loads(result.stdout)["runs"][0]["results"][0]
        self.assertEqual(finding["ruleId"], "empty_instruction")
        uri = finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "invalid_%FF/AGENTS.md")

    def test_cli_sarif_with_excluded_directories(self):
        self.put("AGENTS.md", "ok")
        self.put("generated/AGENTS.md", "")
        self.put("other/AGENTS.md", "")
        cmd = [sys.executable, str(ROOT / "audit.py"), str(self.root), "--sarif"]
        all_findings = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(all_findings.returncode, 1)
        self.assertEqual(len(json.loads(all_findings.stdout)["runs"][0]["results"]), 2)
        filtered = subprocess.run(cmd + ["--exclude-dir", "generated"],
                                  capture_output=True, text=True)
        self.assertEqual(filtered.returncode, 1)
        findings = json.loads(filtered.stdout)["runs"][0]["results"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["locations"][0]["physicalLocation"]
                         ["artifactLocation"]["uri"], "other/AGENTS.md")

    def test_cli_sarif_keeps_exit_codes(self):
        self.put("AGENTS.md", "ok")
        cmd = [sys.executable, str(ROOT / "audit.py"), str(self.root)]
        result = subprocess.run(cmd + ["--sarif"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)["runs"][0]["results"], [])
        self.put("AGENTS.md", "")
        result = subprocess.run(cmd + ["--sarif"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertTrue(json.loads(result.stdout)["runs"][0]["results"])
        for args in [["--sarif", "--json"], ["--sarif", "--budget", "0"]]:
            invalid = subprocess.run(cmd + args, capture_output=True, text=True)
            self.assertEqual(invalid.returncode, 2)
            self.assertEqual(invalid.stdout, "")

    def test_cli_fixture(self):
        p = subprocess.run([sys.executable, str(ROOT / "audit.py"),
                            str(ROOT / "examples/sample-project"), "--json"],
                           capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(len(json.loads(p.stdout)["findings"]), 2)

    def test_cli_ok_and_invalid(self):
        self.put("AGENTS.md", "root")
        for args, code in [([], 0), (["--budget", "0"], 2)]:
            result = subprocess.run([sys.executable, str(ROOT / "audit.py"), str(self.root), *args],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, code)


if __name__ == "__main__":
    unittest.main()
