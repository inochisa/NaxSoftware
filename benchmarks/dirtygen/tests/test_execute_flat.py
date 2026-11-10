"""Independent tasks have no implicit backend, mode or block dependencies."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import time
import unittest

from tools.campaigns import execute


class FlatExecuteTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / "state"
        self.control = self.root / "control.json"
        self.control.write_text('{"jobs": 1}')
        controlled = Path(__file__).parent.resolve() / "data/executor/controlled.py"
        self.plan = {"stage": "run", "tasks": [
            {"id": key, "argv": [sys.executable, str(controlled),
                                  str(self.root / f"{key}.ready"),
                                  str(self.root / f"{key}.release")],
             "cwd": ".", "env": {}, "timeout_seconds": 10, "output": key}
            for key in ("E0-wp", "E0-shdlt", "E1-rvls", "E1-architecture")]}

    def run_plan(self, **kwargs):
        return execute.execute(self.plan, self.root, self.output,
                               control=self.control, **kwargs)

    def wait_ready(self, count):
        deadline = time.monotonic() + 5
        while len(list(self.root.glob("*.ready"))) < count:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)

    def release_all(self):
        for task in self.plan["tasks"]:
            (self.root / f"{task['id']}.release").touch()

    def test_raise_limit_starts_all_tasks_without_mode_or_block_barrier(self):
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.run_plan)
            try:
                self.wait_ready(1)
                self.assertEqual(len(list(self.root.glob("*.ready"))), 1)
                execute.write_record(self.control, {"jobs": 8})
                self.wait_ready(4)
            finally:
                self.release_all()
            self.assertEqual(future.result(timeout=5)["status"], "completed")

    def test_pause_drains_active_tasks_without_starting_remaining_tasks(self):
        execute.write_record(self.control, {"jobs": 2})
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.run_plan)
            try:
                self.wait_ready(2)
                execute.write_record(self.control, {"jobs": 0})
                self.release_all()
            finally:
                self.release_all()
            state = future.result(timeout=5)
        self.assertEqual(state["status"], "paused")
        self.assertEqual(len(state["tasks"]), 2)
        before = {key: (self.root / key / "execution.json").read_bytes()
                  for key in state["tasks"]}
        execute.write_record(self.control, {"jobs": 3})
        self.assertEqual(self.run_plan(resume=True)["status"], "completed")
        for key, data in before.items():
            self.assertEqual((self.root / key / "execution.json").read_bytes(), data)

    def test_resume_accepts_completed_nonprefix_tasks_but_checks_records(self):
        execute.write_record(self.control, {"jobs": 0})
        state = self.run_plan()
        key = self.plan["tasks"][-1]["id"]
        directory = self.root / key
        directory.mkdir()
        row = {"exit_code": 0, "timed_out": False, "interrupted": False,
               "ended_at": "test-completed"}
        state["tasks"][key] = row
        execute.write_record(directory / "execution.json", row)
        execute.write_record(self.output / "execution.json", state)
        self.release_all()
        execute.write_record(self.control, {"jobs": 3})
        self.assertEqual(self.run_plan(resume=True)["status"], "completed")
        self.assertFalse((self.root / f"{key}.ready").exists())

    def test_failure_stops_queue_and_reports_actual_diagnostic(self):
        self.plan["tasks"][0]["argv"] = [sys.executable, "-c",
                                           "print('specific build error'); exit(7)"]
        state = self.run_plan()
        self.assertEqual(state["status"], "failed")
        self.assertEqual(list(state["tasks"]), ["E0-wp"])
        self.assertIn("specific build error", (self.root / "E0-wp/console.log").read_text())
        with self.assertRaisesRegex(ValueError, "RESUME_REJECTED"):
            self.run_plan(resume=True)

    def test_mixed_flat_and_legacy_plan_rejected(self):
        self.plan["blocks"] = []
        with self.assertRaisesRegex(ValueError, "not both"):
            self.run_plan()
        self.assertFalse(self.output.exists())

    def test_legacy_pause_migrates_without_repeating_completed_work(self):
        self.plan["tasks"][0]["argv"] = [sys.executable, "-c",
            f"from pathlib import Path; Path({str(self.control)!r}).write_text('{{\"jobs\":0}}')"]
        legacy = {"stage": "run", "blocks": [{"id": "old", "groups": [
            {"id": "pair", "tasks": deepcopy(self.plan["tasks"])}]}]}
        state = execute.execute(legacy, self.root, self.output, control=self.control)
        self.assertEqual(state["status"], "paused")
        self.assertEqual(len(state["tasks"]), 1)
        record = self.root / "E0-wp/execution.json"
        before = record.read_bytes()
        old_state = (self.output / "execution.json").read_bytes()
        for field, value in (("argv", ["/bin/false"]), ("env", {"CHANGED": "1"}),
                             ("output", "different"), ("timeout_seconds", 99)):
            changed = deepcopy(self.plan)
            changed["tasks"][1][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "RESUME_REJECTED"):
                execute.execute(changed, self.root, self.output, control=self.control, resume=True)
            self.assertEqual((self.output / "execution.json").read_bytes(), old_state)
        # Migrate while still paused, then resume the new snapshot normally.
        state = self.run_plan(resume=True)
        self.assertEqual(state["status"], "paused")
        self.assertEqual(state["plan"], self.plan)
        self.assertEqual(state["schedule_history"][0]["plan"], legacy)
        self.release_all()
        execute.write_record(self.control, {"jobs": 3})
        state = self.run_plan(resume=True)
        self.assertEqual(state["status"], "completed")
        self.assertEqual(len(state["schedule_history"]), 1)
        self.assertEqual(record.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
