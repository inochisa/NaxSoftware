"""Real tiny processes exercise explicit stages and non-destructive restarts."""
from contextlib import redirect_stdout, redirect_stderr
import fcntl
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

from tools.campaigns import execute


class ExecuteStagesTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.family = self.root / "family"
        self.family.mkdir()
        self.control = self.family / "control.json"
        self.control.write_text('{"jobs":3}')
        self.artifact = self.family / "artifacts/image"

    def plan(self, stage):
        code = ("from pathlib import Path; p=Path('family/artifacts/image'); "
                "p.parent.mkdir(parents=True,exist_ok=True); p.write_text('built')"
                if stage == "build" else
                "from pathlib import Path; print(Path('family/artifacts/image').read_text())")
        directories = ["family/runs", "family/run-state"]
        if stage == "build":
            directories += ["family/artifacts", "family/build-logs", "family/build-state"]
        return {"stage": stage, "restart_paths": directories, "blocks": [{
            "id": stage, "groups": [{"id": "one", "tasks": [{
                "id": stage, "argv": [sys.executable, "-c", code],
                "cwd": ".", "env": {}, "timeout_seconds": 5,
                "output": "family/" + ("build-logs" if stage == "build" else "runs") + "/one"
            }]}]}]}

    def invoke(self, stage, action=None, plan=None):
        path = self.root / f"{stage}.json"
        path.write_text(json.dumps({"execution": plan or self.plan(stage)}))
        argv = ["--stage", stage, "--plan", str(path), "--root", str(self.root),
                "--output", str(self.family / f"{stage}-state"), "--control", str(self.control)]
        if action:
            argv.append(action)
        output = io.StringIO()
        with redirect_stdout(output):
            code = execute.main(argv)
        return code, output.getvalue()

    def test_rebuild_and_rerun_keep_stages_separate_and_preserve_history(self):
        code, text = self.invoke("build")
        self.assertEqual(code, 0)
        self.assertIn("[build] START build", text)
        self.assertIn("[build] COMPLETED", text)
        self.assertFalse((self.family / "runs").exists())
        self.assertEqual(self.invoke("run")[0], 0)
        self.artifact.write_text("existing ELF unchanged by rerun")
        before = self.artifact.stat().st_mtime_ns
        code, text = self.invoke("run", "--rerun")
        self.assertEqual(code, 0)
        self.assertIn("[run] RERUN", text)
        self.assertEqual(self.artifact.stat().st_mtime_ns, before)
        self.assertIn("existing ELF", (self.family / "runs/one/console.log").read_text())
        self.assertTrue(list((self.family / "history").glob("*-run/runs/one/console.log")))
        code, text = self.invoke("build", "--rebuild")
        self.assertEqual(code, 0)
        self.assertIn("[build] REBUILD", text)
        self.assertEqual(self.artifact.read_text(), "built")
        archived = list((self.family / "history").glob("*-build/artifacts/image"))
        self.assertEqual(archived[0].read_text(), "existing ELF unchanged by rerun")
        self.assertFalse((self.family / "runs").exists())
        self.assertFalse((self.family / "run-state").exists())
        self.assertTrue(self.control.exists())

    def test_wrong_stage_or_action_does_not_execute(self):
        for stage, action, plan in [("run", "--rebuild", self.plan("run")),
                                     ("build", "--rerun", self.plan("build")),
                                     ("run", None, self.plan("build"))]:
            with self.subTest(stage=stage, action=action), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    self.invoke(stage, action, plan)
        self.assertFalse(self.artifact.exists())

    def test_unsafe_paths_and_running_state_refuse_restart_before_moving(self):
        self.invoke("build")
        for unsafe in (str(self.root), str(self.family), str(self.control)):
            plan = self.plan("build")
            plan["restart_paths"].append(unsafe)
            with self.subTest(path=unsafe), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    self.invoke("build", "--rebuild", plan)
            self.assertTrue(self.artifact.exists())
            self.assertFalse((self.family / "history").exists())
        state = self.family / "build-state/execution.json"
        row = json.loads(state.read_text())
        row["status"] = "running"
        state.write_text(json.dumps(row))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.invoke("build", "--rebuild")
        self.assertTrue(self.artifact.exists())

    def test_active_family_lock_blocks_other_stage(self):
        with (self.family / ".executor.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.invoke("build")
        self.assertFalse(self.artifact.exists())

    def test_script_without_shebang_uses_explicit_interpreter_and_literal_arguments(self):
        script = self.root / "launcher"
        script.write_text('printf "%s\\n" "$1"\n')
        script.chmod(0o755)
        plan = self.plan("run")
        task = plan["blocks"][0]["groups"][0]["tasks"][0]
        task["argv"] = ["bash", str(script), "spaces ; $(not-a-command)"]
        self.assertEqual(self.invoke("run", plan=plan)[0], 0)
        self.assertEqual((self.family / "runs/one/console.log").read_text(),
                         "spaces ; $(not-a-command)\n")


if __name__ == "__main__":
    unittest.main()
