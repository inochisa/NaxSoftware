"""Named plan paths follow the data file, not the invoking shell."""
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from tools.shared.input_files import read, path_bindings
from tools.campaigns.execute import execute, tasks


class PlanPathsTest(unittest.TestCase):
    def test_relocated_plan_and_changed_output_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old = root / "old"
            old.mkdir()
            (old / "paths.yaml").write_text(
                "paths:\n  workspace: .\n  runs: ${workspace}/output\n")
            (old / "plan.yaml").write_text(
                "paths_file: paths.yaml\nexecution:\n  stage: run\n  blocks:\n"
                "  - id: block\n    groups:\n    - id: pair\n      tasks:\n"
                "      - id: noop\n        argv: [/bin/pwd]\n"
                "        cwd: ${workspace}\n        env: {DEST: '${runs}'}\n"
                "        timeout_seconds: 10\n        output: ${runs}/task\n")
            moved = root / "moved"
            shutil.move(old, moved)
            (moved / "paths.yaml").write_text(
                "paths:\n  workspace: .\n  runs: ${workspace}/another-output\n")
            previous = Path.cwd()
            try:
                os.chdir(root)
                plan = read(moved / "plan.yaml")["execution"]
                task = tasks(plan)[0]
                self.assertEqual(task["cwd"], str(moved))
                self.assertEqual(task["env"]["DEST"], str(moved / "another-output"))
                control = moved / "control.json"
                control.write_text('{"jobs": 1}')
                state = execute(plan, moved, moved / "state", control=control)
                self.assertEqual(state["status"], "completed")
                self.assertTrue((moved / "another-output/task/execution.json").is_file())
                self.assertFalse((moved / "output").exists())
            finally:
                os.chdir(previous)

    def test_undefined_binding_fails_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "paths.yaml").write_text("paths: {runs: .}\n")
            (root / "plan.yaml").write_text("paths_file: paths.yaml\nfile: ${missing}/x\n")
            with self.assertRaisesRegex(ValueError, "undefined path"):
                read(root / "plan.yaml")

    def test_old_documents_do_not_expand_shell_or_placeholder_text(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "old.yaml"
            path.write_text("text: '${HOME}/$(pwd)'\n")
            self.assertEqual(read(path)["text"], "${HOME}/$(pwd)")

    def test_all_delivered_plan_paths(self):
        base = Path(__file__).resolve().parents[1] / "experiments/plans"
        bindings = path_bindings(base / "paths.yaml")
        self.assertEqual(Path(bindings["benchmark"]), base.parent.parent)
        for path in base.rglob("*.yaml"):
            with self.subTest(path=path):
                document = read(path)
                if path.name == "paths.yaml":
                    continue
                self.assertNotIn("${", str(document))
                if "execution" in document:
                    for task in tasks(document["execution"]):
                        expected = "benchmark" if task["argv"][:3] == ["python3", "-m", "tools.campaigns.servers"] else "workspace"
                        self.assertEqual(task["cwd"], bindings[expected])
                        self.assertTrue(Path(task["output"]).is_absolute())
                        for index, argument in enumerate(task["argv"]):
                            if argument in ("-C", "--load-elf"):
                                self.assertTrue(Path(task["argv"][index + 1]).is_absolute())
                            if argument.startswith(("BUILD_DIR=", "RANDOM_INPUT_ROOT=")):
                                self.assertTrue(Path(argument.split("=", 1)[1]).is_absolute())


if __name__ == "__main__":
    unittest.main()
