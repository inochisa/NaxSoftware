import ast
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from tools.campaigns import execute
from tools.shared.input_files import read


class ExecuteTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.fixtures = Path(__file__).parent / "data/executor"
        shutil.copyfile(self.fixtures / "task.py", self.root / "task.py")
        shutil.copyfile(self.fixtures / "controlled.py", self.root / "controlled.py")
        self.output = self.root / "state"
        self.control = self.root / "control.json"
        self.control.write_text('{"jobs": 2}')

    def plan(self, name="serial"):
        return read(self.fixtures / f"{name}.yaml")["execution"]

    def run_plan(self, plan, **kwargs):
        kwargs.setdefault("control", self.control)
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

    def test_run_without_wall_timeout(self):
        plan = self.plan()
        task = next(iter(execute.tasks(plan)))
        task["timeout_seconds"] = None
        self.assertEqual(self.run_plan(plan)["status"], "completed")
        plan["stage"] = "build"
        with self.assertRaisesRegex(ValueError, "timeout"):
            execute.validate(plan, self.root, self.output)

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
        changed["blocks"][0]["groups"][0]["tasks"][0]["timeout_seconds"] += 1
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

    def test_plan_cannot_set_concurrency(self):
        plan = self.plan()
        plan["jobs"] = 1
        with self.assertRaisesRegex(ValueError, "only by --control"):
            self.run_plan(plan)
        self.assertFalse(self.output.exists())

    def test_raising_control_launches_three_groups_without_plan_limit(self):
        plan = self.plan("parallel")
        groups = plan["blocks"][0]["groups"]
        groups[0]["tasks"] = groups[0]["tasks"][:1]
        groups.append(plan["blocks"][1]["groups"][0])
        plan["blocks"] = plan["blocks"][:1]
        execute.write_record(self.control, {"jobs": 1})
        keys = [group["tasks"][0]["id"] for group in groups]
        for group in groups:
            task = group["tasks"][0]
            task["argv"] = [sys.executable, "controlled.py",
                            str(self.root / f"{task['id']}.ready"),
                            str(self.root / f"{task['id']}.release")]
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.run_plan, plan)
            try:
                deadline = time.monotonic() + 5
                while not (self.root / f"{keys[0]}.ready").exists():
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
                self.assertFalse((self.root / f"{keys[1]}.ready").exists())
                execute.write_record(self.control, {"jobs": 3})
                while not all((self.root / f"{key}.ready").exists() for key in keys):
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
            finally:
                for key in keys:
                    (self.root / f"{key}.release").touch()
            self.assertEqual(future.result(timeout=5)["status"], "completed")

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

    def test_retired_entrypoints_cannot_execute_or_replay(self):
        for module in read(self.fixtures / "retired.yaml")["modules"]:
            with self.subTest(module=module), \
                    mock.patch("subprocess.Popen", side_effect=AssertionError("unexpected process")), \
                    mock.patch("subprocess.run", side_effect=AssertionError("unexpected command")), \
                    mock.patch("subprocess.check_output", side_effect=AssertionError("unexpected query")):
                path = self.fixtures.parents[2] / (module.replace(".", "/") + ".py")
                with self.assertRaisesRegex(SystemExit, "Retired execution entrypoint"):
                    runpy.run_path(str(path), run_name="__main__")

    def test_signals_drain_current_task_without_launching_next(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=sig), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                plan = self.plan()
                ready, release = root / "ready", root / "release"
                plan["blocks"][0]["groups"][0]["tasks"][0]["argv"] = [
                    sys.executable, str(self.fixtures.resolve() / "controlled.py"),
                    str(ready), str(release)]
                plan_path = root / "plan.json"
                plan_path.write_text(json.dumps({"execution": plan}))
                control = root / "control.json"
                control.write_text('{"jobs": 2}')
                process = subprocess.Popen([
                    sys.executable, "-m", "tools.campaigns.execute", "--stage", "run", "--plan", str(plan_path),
                    "--root", str(root), "--output", str(root / "state"),
                    "--control", str(control)],
                    cwd=self.fixtures.parents[2], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    deadline = time.monotonic() + 5
                    while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(ready.exists())
                    process.send_signal(sig)
                    time.sleep(0.1)
                    self.assertIsNone(process.poll())
                    release.touch()
                    stdout, stderr = process.communicate(timeout=5)
                    self.assertEqual(process.returncode, 0, (stdout, stderr))
                    state = json.loads((root / "state/execution.json").read_text())
                    self.assertEqual(state["status"], "paused")
                    self.assertEqual(list(state["tasks"]), ["one"])
                    self.assertEqual(state["tasks"]["one"]["exit_code"], 0)
                finally:
                    release.touch()
                    if process.poll() is None:
                        process.kill()
                    process.communicate(timeout=5)

    def test_timeout_kills_descendant(self):
        plan = self.plan()
        task = plan["blocks"][0]["groups"][0]["tasks"][0]
        ready, release = self.root / "child", self.root / "release"
        task["argv"] = [sys.executable, "controlled.py", str(ready), str(release), "fork"]
        task["timeout_seconds"] = 0.5
        state = self.run_plan(plan)
        self.assertTrue(state["tasks"]["one"]["timed_out"])
        pid = int(ready.read_text())
        try:
            deadline = time.monotonic() + 3
            status = Path(f"/proc/{pid}/stat")
            while status.exists() and time.monotonic() < deadline:
                if status.read_text().split(")", 1)[1].split()[0] == "Z":
                    break  # Dead; the host's reaper owns the zombie now.
                time.sleep(0.01)
            if status.exists():
                self.assertEqual(status.read_text().split(")", 1)[1].split()[0], "Z")
        finally:
            release.touch()
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def test_nonprefix_and_cross_block_resume_rejected(self):
        for later in ("next", "last"):
            with self.subTest(task=later):
                plan = self.plan("parallel")
                control = self.root / "control.json"
                control.write_text('{"jobs": 0}')
                output = self.root / f"state-{later}"
                state = execute.execute(plan, self.root, output, control=control)
                state["tasks"][later] = {"exit_code": 0, "timed_out": False, "interrupted": False}
                (output / "execution.json").write_text(json.dumps(state))
                with self.assertRaisesRegex(ValueError, "unsafe resume"):
                    execute.execute(plan, self.root, output, resume=True, control=control)

    def test_lowering_limit_drains_groups_before_next_launch(self):
        plan = self.plan("parallel")
        groups = plan["blocks"][0]["groups"]
        groups[0]["tasks"] = groups[0]["tasks"][:1]
        groups.append(plan["blocks"][1]["groups"][0])
        plan["blocks"] = plan["blocks"][:1]
        control = self.root / "control.json"
        control.write_text('{"jobs": 2}')
        for group in groups[:2]:
            task = group["tasks"][0]
            task["argv"] = [sys.executable, "controlled.py",
                            str(self.root / f"{task['id']}.ready"),
                            str(self.root / f"{task['id']}.release")]
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.run_plan, plan, control=control)
            try:
                deadline = time.monotonic() + 5
                while not all((self.root / f"{key}.ready").exists() for key in ("left", "right")):
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
                execute.write_record(control, {"jobs": 1})
                (self.root / "left.release").touch()
                time.sleep(0.15)
                self.assertFalse((self.root / "last").exists())
            finally:
                (self.root / "left.release").touch()
                (self.root / "right.release").touch()
            state = future.result(timeout=5)
        self.assertEqual(state["status"], "completed")
        self.assertLessEqual(state["tasks"]["right"]["ended_at"],
                             state["tasks"]["last"]["started_at"])


if __name__ == "__main__":
    unittest.main()
