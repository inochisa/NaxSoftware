import ast
from datetime import datetime
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tools.campaigns import execute
from tools.shared.input_files import read


class ExecuteTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.fixtures = Path(__file__).parent / "data/executor"
        shutil.copyfile(self.fixtures / "task.py", self.root / "task.py")
        self.output = self.root / "state"

    def plan(self, name="serial"):
        return read(self.fixtures / f"{name}.yaml")["execution"]

    def run_plan(self, plan, **kwargs):
        return execute.execute(plan, self.root, self.output, **kwargs)

    def test_serial_command_environment_and_records(self):
        plan = self.plan()
        state = self.run_plan(plan)
        self.assertEqual(state["status"], "completed")
        first, second = state["tasks"]["one"], state["tasks"]["two"]
        self.assertLessEqual(first["ended_at"], second["started_at"])
        console = json.loads((self.root / "one/console.log").read_text())
        self.assertEqual(console["value"], "spaces ; $literal")
        self.assertEqual(console["cwd"], str(self.root))
        self.assertEqual(first["argv"], plan["blocks"][0]["groups"][0]["tasks"][0]["argv"])
        self.assertNotIn("sha256", first)
        self.assertNotIn("functional_status", first)

    def test_parallel_limit_group_order_and_block_barrier(self):
        state = self.run_plan(self.plan("parallel"))
        rows = state["tasks"]
        self.assertEqual(state["status"], "completed")
        self.assertLessEqual(rows["left"]["ended_at"], rows["next"]["started_at"])
        self.assertLessEqual(max(rows[k]["ended_at"] for k in ("left", "next", "right")),
                             rows["last"]["started_at"])
        events = sorted((datetime.fromisoformat(row[key]), delta)
                        for row in rows.values() for key, delta in (("started_at", 1), ("ended_at", -1)))
        active = 0
        for _, delta in events:
            active += delta
            self.assertLessEqual(active, 2)

    def test_failure_stops_following_task_and_block(self):
        plan = self.plan("parallel")
        task = plan["blocks"][0]["groups"][0]["tasks"][0]
        task["argv"][3:5] = ["0", "7"]
        state = self.run_plan(plan)
        self.assertEqual(state["status"], "failed")
        self.assertNotIn("next", state["tasks"])
        self.assertNotIn("last", state["tasks"])
        if "right" in state["tasks"]:
            self.assertEqual(state["tasks"]["right"]["exit_code"], 0)
        with self.assertRaises(ValueError):
            self.run_plan(plan, resume=True)

    def test_pause_between_subtasks_then_explicit_resume(self):
        plan = self.plan()
        control = self.root / "control.json"
        control.write_text('{"jobs": 1}')
        plan["blocks"][0]["groups"][0]["tasks"][0]["argv"].append(str(control))
        state = self.run_plan(plan, control=control)
        self.assertEqual(state["status"], "paused")
        self.assertEqual(list(state["tasks"]), ["one"])
        first = (self.root / "one/execution.json").read_bytes()
        control.write_text('{"jobs": 1}')
        state = self.run_plan(plan, control=control, resume=True)
        self.assertEqual(state["status"], "completed")
        self.assertEqual((self.root / "one/execution.json").read_bytes(), first)

    def test_timeout_and_spawn_error_preserve_failure(self):
        plan = self.plan()
        task = plan["blocks"][0]["groups"][0]["tasks"][0]
        task["timeout_seconds"] = 0.05
        task["argv"][3] = "5"
        state = self.run_plan(plan)
        self.assertTrue(state["tasks"]["one"]["timed_out"])
        self.assertEqual(state["status"], "failed")
        self.assertNotIn("two", state["tasks"])

    def test_missing_program(self):
        plan = self.plan()
        plan["blocks"][0]["groups"][0]["tasks"][0]["argv"] = ["/no/such/executable"]
        state = self.run_plan(plan)
        self.assertEqual(state["status"], "failed")
        self.assertIsNone(state["tasks"]["one"]["exit_code"])
        self.assertIn("error", state["tasks"]["one"])

    def test_existing_output_rejected(self):
        plan = self.plan()
        self.output.mkdir()
        with self.assertRaises(FileExistsError):
            self.run_plan(plan)

    def test_changed_plan_and_running_state_cannot_resume(self):
        plan = self.plan()
        control = self.root / "control.json"
        control.write_text('{"jobs": 0}')
        state = self.run_plan(plan, control=control)
        self.assertEqual(state["status"], "paused")
        changed = self.plan()
        changed["jobs"] = 2
        with self.assertRaises(ValueError):
            self.run_plan(changed, resume=True)
        state["status"] = "running"
        (self.output / "execution.json").write_text(json.dumps(state))
        with self.assertRaises(ValueError):
            self.run_plan(plan, resume=True)

    def test_bad_control_fails_without_launch(self):
        control = self.root / "control.json"
        control.write_text('{"jobs": -1}')
        state = self.run_plan(self.plan(), control=control)
        self.assertEqual(state["status"], "failed")
        self.assertFalse(state["tasks"])

    def test_overlap_rejected_before_launch(self):
        plan = self.plan()
        plan["blocks"][0]["groups"][0]["tasks"][1]["output"] = "one/child"
        with self.assertRaises(ValueError):
            self.run_plan(plan)
        self.assertFalse(self.output.exists())

    def test_executor_imports_no_analysis_or_hash_pipeline(self):
        module = ast.parse(Path(execute.__file__).read_text())
        imports = [n.module for n in ast.walk(module) if isinstance(n, ast.ImportFrom)]
        self.assertEqual([n for n in imports if n and n.startswith("tools.")],
                         ["tools.campaigns.parallel_workspaces", "tools.shared.input_files"])


if __name__ == "__main__":
    unittest.main()
