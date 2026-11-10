"""Keep the delivered plan inventory and its user-facing counts together."""
from pathlib import Path
import re
import unittest

from tools.campaigns.execute import tasks
from tools.shared.input_files import read, path_bindings


class PlanDocumentationTest(unittest.TestCase):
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
                    self.assertEqual(task["argv"][:3], ["bash", path_bindings(base / "paths.yaml")["mill"], "--no-server"])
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
