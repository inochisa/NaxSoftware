"""Explicit calls between stages, never a production workflow orchestrator."""
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from tools.campaigns import execute
from tools.reporting import parse
from tools.analysis import wp_epoch_compare as compare
from tools.audits import files, shdlt_validation
from tools.shared.input_files import read

DATA = Path(__file__).parent / "data"


class HandoffTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for path in (DATA / "handoff").iterdir():
            if path.is_file():
                shutil.copyfile(path, self.root / path.name)
        self.plan = read(self.root / "plan.yaml")
        self.control = self.root / "control.json"
        self.control.write_text('{"jobs": 1}')

    def test_explicit_stages_and_separate_integrity(self):
        with patch.object(parse, "parse_plan", side_effect=AssertionError("implicit parsing")), patch("hashlib.sha256", side_effect=AssertionError("implicit hash")):
            state = execute.execute(self.plan["execution"], self.root, self.root / "state", control=self.control)
        self.assertEqual(state["status"], "completed")
        self.assertFalse((self.root / "wp.json").exists())
        with patch("subprocess.Popen", side_effect=AssertionError("execution")), patch("hashlib.sha256", side_effect=AssertionError("hash")):
            parse.parse_plan(self.plan["parsing"], self.root)
            with patch.object(parse, "parse_plan", side_effect=AssertionError("reparse")):
                result = compare.analyze(self.plan["comparison"], self.root, self.root / "comparison")
            cases = read(DATA / "audits/lifecycles.yaml")["traces"]
            self.assertEqual(len(shdlt_validation.audit_traces(DATA / "audits", cases)), len(cases))
        self.assertEqual(result["formal_pair_count"], 5)
        example = read(Path(__file__).parents[1] / "experiments/pair-comparison.yaml")
        for source in example["sources"]:
            source["report"] = f"{source['id']}.json"
        self.assertEqual(compare.analyze(example, self.root, self.root / "example")["formal_pair_count"], 5)
        self.assertFalse((self.root / "hashes.json").exists())
        with patch("subprocess.Popen", side_effect=AssertionError("execution")), patch.object(parse, "parse_plan", side_effect=AssertionError("parsing")), patch.object(compare, "analyze", side_effect=AssertionError("analysis")):
            files.generate(self.root / "plan.yaml", self.root)
            self.assertEqual(files.verify(self.root / "hashes.json", self.root)["status"], "PASS")
            (self.root / "wp.json").write_text("changed")
            self.assertEqual(files.verify(self.root / "hashes.json", self.root)["status"], "FAIL")
        self.assertEqual((self.root / "wp.json").read_text(), "changed")

    def test_bad_console_requires_human_no_downstream(self):
        (self.root / "wp.txt").write_text("truncated console\n")
        state = execute.execute(self.plan["execution"], self.root, self.root / "state", control=self.control)
        self.assertEqual(state["status"], "completed")  # Exit zero is not firmware PASS.
        with patch("subprocess.Popen", side_effect=AssertionError("retry")), patch.object(compare, "analyze", side_effect=AssertionError("analysis")), patch.object(files, "generate", side_effect=AssertionError("hash")):
            with self.assertRaises(ValueError):
                parse.parse_plan(self.plan["parsing"], self.root)
        self.assertFalse((self.root / "wp.json").exists())
        self.assertFalse((self.root / "comparison").exists())


if __name__ == "__main__":
    unittest.main()
