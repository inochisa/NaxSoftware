"""Keep the delivered plan inventory and its user-facing counts together."""
from pathlib import Path
import io
import re
import json
import tempfile
import unittest
from unittest.mock import patch

from tools.campaigns.execute import tasks
from tools.shared.input_files import read, path_bindings
from tools.reporting.parse import parse_other
from tests.test_perf_report import valid_log
from tests.test_perf_mc_report import valid_report, render_report
from tests.test_buffer_boundary_report import valid_console
from tools.inputs import elf_bindings


class PlanDocumentationTest(unittest.TestCase):
    def test_buffer_plans_bind_relocated_guest_pc(self):
        base = Path(__file__).resolve().parents[1] / 'experiments/plans'
        for family in ('buffer-boundary', 'buffer-pressure'):
            with self.subTest(family=family), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                plan = read(base / family / 'elf-bindings.yaml')
                plan['documents'][0]['output'] = 'parsing.json'
                with patch.object(elf_bindings, 'symbols', return_value={
                        'boundary_mc_store': 0x80001108, 'boundary_mc_guest_start': 0x80001000}):
                    elf_bindings.bind(plan, root)
                sources = json.loads((root / 'parsing.json').read_text())['parsing']['sources']
                for source in sources:
                    expected = source['expected']
                    self.assertEqual(expected['store_pc'], 0x108)
                    console = valid_console(expected['hart_count'], expected['profile'])
                    parse_other(io.StringIO(console), source['protocol'], expected)
                    with self.assertRaises(ValueError):
                        parse_other(io.StringIO(console), source['protocol'],
                                    dict(expected, store_pc=0x80001108))

    def test_random_epoch_plans_use_wire_backend_names(self):
        base = Path(__file__).resolve().parents[1] / 'experiments/plans'
        for path in base.glob('h1-random-*/parsing.yaml'):
            for source in read(path)['parsing']['sources']:
                if source['protocol'] == 'SHDLT_DIRTYGEN_H1_RANDOM_EPOCH_V1':
                    with self.subTest(plan=path.parent.name, source=source['id']):
                        self.assertIn(source['expected']['backend'], ('WP_DIRTY', 'SHDLT'))

    def test_perf_plan_parameters_match_wire_parser(self):
        base = Path(__file__).resolve().parents[1] / 'experiments/plans'
        for family in ('perf-single', 'perf-mc-architecture', 'perf-mc-gate'):
            for source in read(base / family / 'parsing.yaml')['parsing']['sources']:
                expected = source['expected']
                with self.subTest(family=family, source=source['id']):
                    if family == 'perf-single':
                        console = valid_log('isolated', 'isolated', expected['config_id'])
                    else:
                        console = render_report(valid_report(
                            expected['hart_count'],
                            expected['workload'].upper().replace('-', '_'),
                            expected['baseline']))
                    parse_other(io.StringIO(console), source['protocol'], expected)

    def test_primary_manual_starts_server_before_run_and_closes_afterwards(self):
        bench = Path(__file__).resolve().parents[1]
        text = (bench / 'experiments/plans/README.md').read_text()
        start = text.index('python3 -m tools.campaigns.servers start')
        status = text.index('python3 -m tools.campaigns.servers status')
        run = text.index('python3 -m tools.campaigns.execute --stage run')
        stop = text.index('python3 -m tools.campaigns.servers stop')
        self.assertLess(start, status)
        self.assertLess(status, run)
        self.assertLess(run, stop)
        self.assertIn('任一步失败就停止', text)
        self.assertIn('重新start并确认READY', text)
        self.assertNotIn('runClasspath', text)
        self.assertNotIn('Test[2.13.12].compile', text)

    def test_catalog_and_family_readmes_match_explicit_tasks(self):
        base = Path(__file__).resolve().parents[1] / "experiments/plans"
        for entry in read(base / "catalog.yaml")["plans"]:
            directory = Path(entry["plan_dir"])
            with self.subTest(family=entry["name"]):
                build_plan = read(directory / "build.yaml")["execution"]
                run_plan = read(directory / "execution.yaml")["execution"]
                builds = tasks(build_plan)
                runs = tasks(run_plan)
                for task in runs:
                    expected = (["python3", "-m", "tools.campaigns.servers"] if (directory / "servers.yaml").exists()
                                else ["bash", path_bindings(base / "paths.yaml")["mill"], "--no-server"])
                    self.assertEqual(task["argv"][:3], expected)
                self.assertNotIn("jobs", build_plan)
                self.assertNotIn("jobs", run_plan)
                self.assertEqual(build_plan["stage"], "build")
                self.assertEqual(run_plan["stage"], "run")
                self.assertIn(str(Path(entry["run_root"]) / "artifacts"), build_plan["restart_paths"])
                self.assertNotIn(str(Path(entry["run_root"]) / "artifacts"), run_plan["restart_paths"])
                for plan in (build_plan, run_plan):
                    self.assertNotIn("blocks", plan)
                    self.assertEqual(tasks(plan), plan["tasks"])
                outputs = [task["output"] for task in builds]
                self.assertEqual(len(outputs), len(set(outputs)))
                self.assertEqual(len(builds), entry["builds"])
                self.assertEqual(len(runs), entry["processes"])
                text = (directory / "README.md").read_text()
                self.assertIn(f"构建ELF：{len(builds)}；仿真进程：{len(runs)}", text)
                for dependency in entry["dependencies"]:
                    self.assertTrue((base / dependency / "README.md").is_file())

    def test_current_document_links_and_module_setup(self):
        bench = Path(__file__).resolve().parents[1]
        docs = [bench / "README.md", bench / "experiments/README.md",
                bench / "experiments/MC_RANDOM_ACCESS.md",
                bench / "experiments/MANUAL_VALIDATION.md",
                *sorted((bench / "experiments/plans").rglob("*.md"))]
        for path in docs:
            text = path.read_text()
            with self.subTest(document=path):
                self.assertNotIn("export PYTHONPATH", text)
                for target in re.findall(r"\]\(([^)]+)\)", text):
                    if "://" not in target and not target.startswith("#"):
                        self.assertTrue((path.parent / target.split("#")[0]).exists(), target)


if __name__ == "__main__":
    unittest.main()
