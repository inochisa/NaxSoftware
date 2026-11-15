import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.shared.report_output import analyze_output, write_report
from tools.reporting.parse import parse_plan
from tools.analysis import perf_compare
from tools.audits import files


class ReportOutputTest(unittest.TestCase):
    def test_analysis_cli_default_refuses_and_overwrite_preserves_old_directory(self):
        data = Path(__file__).parent / 'data/analysis'
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'comparison'
            args = ['--inputs', str(data / 'perf.yaml'), '--root', str(data), '--output', str(output)]
            self.assertEqual(perf_compare.main(args), 0)
            (output / 'stale.csv').write_text('old optional report')
            self.assertEqual(perf_compare.main(args), 1)
            self.assertEqual(perf_compare.main(args + ['--overwrite']), 0)
            self.assertFalse((output / 'stale.csv').exists())
            backup, = output.parent.glob('comparison.previous-*')
            self.assertEqual((backup / 'stale.csv').read_text(), 'old optional report')

    def test_failed_analysis_keeps_previous_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'comparison'
            output.mkdir()
            (output / 'old').write_text('evidence')
            def fail(plan, root, staged):
                staged.mkdir()
                (staged / 'partial').write_text('incomplete')
                raise ValueError('bad source')
            with self.assertRaises(ValueError):
                analyze_output(fail, {}, Path(temporary), output, overwrite=True)
            self.assertEqual((output / 'old').read_text(), 'evidence')
            self.assertEqual(list(output.parent.iterdir()), [output])

    def test_parse_validates_all_sources_before_replacement(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / 'report.json'
            output.write_text('{"old": true}\n')
            plan = {'sources': [{'id': 'one', 'output': 'report.json', 'console': 'one.log'},
                                {'id': 'two', 'output': 'second.json', 'console': 'two.log'}]}
            with patch('tools.reporting.parse.parse_source', side_effect=[{'new': 1}, ValueError('bad source')]):
                with self.assertRaises(ValueError):
                    parse_plan(plan, root, overwrite=True)
            self.assertEqual(json.loads(output.read_text()), {'old': True})
            with patch('tools.reporting.parse.parse_source', return_value={'new': 1}):
                parse_plan(plan, root, overwrite=True)
            self.assertEqual(json.loads(output.read_text()), {'new': 1})

    def test_inventory_failure_preserves_previous_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plan = root / 'files.yaml'
            plan.write_text('files:\n  inputs: [data]\n  manifest: hashes.json\n')
            target = root / 'hashes.json'
            target.write_text('old snapshot')
            with self.assertRaises(FileNotFoundError):
                files.generate(plan, root, overwrite=True)
            self.assertEqual(target.read_text(), 'old snapshot')
            (root / 'data').write_text('new input')
            files.generate(plan, root, overwrite=True)
            self.assertEqual(files.verify(target, root)['status'], 'PASS')

    def test_file_overwrite_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / 'console.log'
            target.write_text('raw')
            report = root / 'report.json'
            report.symlink_to(target)
            with self.assertRaises(ValueError):
                write_report(report, {}, overwrite=True)
            self.assertEqual(target.read_text(), 'raw')
