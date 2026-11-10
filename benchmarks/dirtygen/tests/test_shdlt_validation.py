"""Real lifecycle errors, independent of historical campaigns or git state."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from tools.audits import shdlt_validation as audit
from tools.shared.input_files import read

DATA = Path(__file__).parent / "data/audits"


class LifecycleTests(unittest.TestCase):
    def test_different_selected_traces_use_the_same_checker(self):
        cases = read(DATA / "lifecycles.yaml")["traces"]
        for selected in (cases[:1], cases):
            with patch("subprocess.Popen", side_effect=AssertionError("execution")), \
                    patch("hashlib.sha256", side_effect=AssertionError("integrity")):
                rows = audit.audit_traces(DATA, selected)
            self.assertEqual(len(rows), len(selected))
            for row, case in zip(rows, selected):
                for field, value in case["expected"].items():
                    self.assertEqual(row[field], value)

    def test_open_duplicate_and_malformed_lifecycles_fail(self):
        lines = (DATA / "committed.trace").read_text().splitlines()
        for broken in ([lines[0]], [lines[0], lines[0], lines[1]],
                       [lines[0], lines[1], lines[1]], ["rv mmu physical-store malformed"]):
            with self.subTest(broken=broken), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "bad.trace").write_text("\n".join(broken) + "\n")
                with self.assertRaises(audit.AuditError):
                    audit.audit_traces(root, [{"trace": "bad.trace"}])

    def test_expected_counts_are_optional_not_a_fixed_winner(self):
        self.assertEqual(audit.audit_traces(DATA, [{"trace": "loser-error.trace"}])[0]["superseded"], 1)
        with self.assertRaises(audit.AuditError):
            audit.audit_traces(DATA, [{"trace": "loser-error.trace", "expected": {"committed": 9}}])

    def test_cli_only_publishes_selected_results_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "result.json"
            argv = ["--inputs", str(DATA / "lifecycles.yaml"), "--root", str(DATA), "--output", str(output)]
            self.assertEqual(audit.main(argv), 0)
            self.assertEqual(json.loads(output.read_text())["scope"], "PHYSICAL_LIFECYCLE_ONLY")
            with self.assertRaises(SystemExit):
                audit.main(argv)
