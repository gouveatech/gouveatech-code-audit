import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


RUNNER = Path(__file__).resolve().parents[1] / "integrations" / "github" / "run_audit.py"


class ActionRunnerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.result_file = self.root / "outputs"

    def invoke(self, **overrides):
        env = dict(os.environ, GITHUB_WORKSPACE=str(self.workspace), RUNNER_TEMP=str(self.root),
                   GITHUB_OUTPUT=str(self.result_file), AUDIT_DIRECTORY=".", AUDIT_CONFIG="",
                   AUDIT_FAIL_ON="high", AUDIT_LANG="en", AUDIT_REPRODUCIBLE="true", AUDIT_GIT_RANGE="")
        result = subprocess.run([sys.executable, "-I", "-B", str(RUNNER)], cwd=self.workspace,
                                env={**env, **overrides}, capture_output=True, text=True, check=True)
        self.assertEqual(result.stderr, "")
        values = dict(line.split("=", 1) for line in self.result_file.read_text().splitlines())
        return int(values["exit-code"]), values["report-directory"], result.stdout

    def test_reports_only_available_outside_workspace_and_no_source_in_logs(self):
        source = self.workspace / "syntax.php"
        content = ("<?php\n$privateMarker" + chr(0x200B) + " = 1;\n").encode()
        source.write_bytes(content)
        code, directory, log = self.invoke()
        self.assertEqual(code, 1)
        self.assertNotIn("privateMarker", log)
        self.assertFalse(Path(directory).is_relative_to(self.workspace))
        doc = json.loads((Path(directory) / "source.json").read_bytes())
        self.assertEqual(doc["exit_code"], 1)
        self.assertEqual(list(self.workspace.iterdir()), [source])
        self.assertEqual(source.read_bytes(), content)

    def test_invalid_config_does_not_echo_source(self):
        (self.workspace / ".gtaudit.json").write_text('{"fail_on":"privateMarker"}')
        code, directory, log = self.invoke()
        self.assertEqual(code, 2)
        self.assertNotIn("privateMarker", log)
        self.assertEqual(list(Path(directory).iterdir()), [])

    def test_report_generation_failure(self):
        occupied = self.root / "occupied"
        occupied.touch()
        self.assertEqual(self.invoke(RUNNER_TEMP=str(occupied))[:2], (2, ""))
        self.assertEqual(self.invoke(RUNNER_TEMP=str(self.workspace))[:2], (2, ""))

    def test_directory_must_be_inside_workspace(self):
        self.assertEqual(self.invoke(AUDIT_DIRECTORY="..")[0], 2)

    @unittest.skipIf(os.name == "nt", "Windows symlink creation needs developer privileges")
    def test_source_symlink_cannot_leave_audit_directory(self):
        outside = self.root / "outside.php"
        outside.write_text("<?php\n")
        (self.workspace / "link.php").symlink_to(outside)
        self.assertEqual(self.invoke()[0], 2)
