import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
from tools.campaigns import prepare_dirtygen_perf_mc_phase3 as prepared
from tools.campaigns import run_dirtygen_perf_mc as leaf
from tools.campaigns import run_dirtygen_perf_mc_phase3 as phase3


class PreparedPhase3Test(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.repo = Path(self.temporary.name)
        self.root = self.repo / "campaign"
        self.selection = phase3.Selection(
            "rvls-gate", 2, "same-pte", "B3", "I0", "architecture")
        self.fingerprint = {
            "elf_sha256": "sha",
            "selection": {
                "magic": "0x5348444c544d4331", "abi_version": 2,
                "hart_count": 2, "workload": 2, "baseline": 3, "runs": 6,
            },
        }

    def test_prepare_builds_each_unique_elf_once(self):
        other = phase3.dataclasses.replace(self.selection, mode="rvls")
        source = self.repo / "built.elf"
        calls = []

        def build(command, _cwd, _log, _timeout):
            calls.append(command)
            source.write_bytes(b"ELF")
            return 0

        fingerprint = dict(self.fingerprint)
        fingerprint["elf_sha256"] = phase3.sha256_bytes(b"ELF")
        with (mock.patch.object(phase3, "selected_schedule",
                                return_value=[self.selection, other]),
              mock.patch.object(prepared, "prepared_source_fingerprint",
                                return_value={"digest": "source"}),
              mock.patch.object(leaf, "top_level_gitlinks",
                                return_value={"links": "fixed"}),
              mock.patch.object(leaf, "repository_states", return_value={}),
              mock.patch.object(leaf, "build_command", return_value=["make"]),
              mock.patch.object(leaf, "elf_path", return_value=source),
              mock.patch.object(leaf, "run_logged", side_effect=build),
              mock.patch.object(leaf, "fingerprints",
                                return_value=fingerprint)):
            prepared.prepare(self.repo, self.root, "rvls-gate",
                             "test", 2, 2, 14400)

        document = phase3.load_json(self.root / "prepared-inputs.json")
        self.assertEqual(document["status"], "prepared")
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(document["artifacts"]), 1)
        frozen = Path(next(iter(document["artifacts"].values()))["elf"])
        self.assertEqual(frozen.read_bytes(), b"ELF")

    def write_verify_fixture(self):
        output = self.root / "runs" / "one"
        (output / "report").mkdir(parents=True)
        (output / "report" / "samples.json").write_text(
            json.dumps({"samples": [{}] * 6}))
        (output / "report" / "trace-report.json").write_text(
            json.dumps({"status": "PASS"}))
        phase3.write_json(self.root / "rvls-gate.json",
                          {"status": "PASS", "pair_count": 12})
        frozen = self.root / "prepared-elfs" / "one.elf"
        frozen.parent.mkdir()
        frozen.write_bytes(b"ELF")
        document = {
            "schema": prepared.SCHEMA, "status": "prepared",
            "phase": "rvls-gate", "experiment_id": "test", "seed": 2,
            "schedule": [self.selection.record()],
            "source_fingerprint": {"digest": "source"},
            "top_level_gitlinks": {"links": "fixed"},
            "legacy_h1_input": None,
            "artifacts": {prepared.artifact_key(self.selection): {
                "elf": str(frozen), "fingerprint": self.fingerprint}},
        }
        phase3.write_json(self.root / "prepared-inputs.json", document)
        manifest = {
            "status": "awaiting_verification",
            "prepared_inputs": str(self.root / "prepared-inputs.json"),
            "prepared_inputs_sha256": phase3.sha256_file(
                self.root / "prepared-inputs.json"),
            "source_fingerprint": document["source_fingerprint"],
            "planned_selection_count": 1, "planned_raw_sample_count": 6,
            "phase": "rvls-gate", "seed": 2, "experiment_id": "test",
            "runs": [self.selection.record() | {
                "status": "passed", "run_path": "runs/one"}],
        }
        phase3.write_json(self.root / "manifest.json", manifest)

    def test_verify_closes_only_unchanged_inputs(self):
        self.write_verify_fixture()
        with (mock.patch.object(prepared, "prepared_source_fingerprint",
                                return_value={"digest": "source"}),
              mock.patch.object(leaf, "top_level_gitlinks",
                                return_value={"links": "fixed"}),
              mock.patch.object(leaf, "repository_states", return_value={}),
              mock.patch.object(phase3, "selected_schedule",
                                return_value=[self.selection]),
              mock.patch.object(leaf, "fingerprints",
                                return_value=self.fingerprint),
              mock.patch.object(phase3, "validate_passed_run")):
            prepared.verify(self.repo, self.root)
        manifest = phase3.load_json(self.root / "manifest.json")
        self.assertEqual(manifest["status"], "passed")
        self.assertEqual(manifest["verification"]["raw_sample_count"], 6)

    def test_verify_marks_source_drift_failed(self):
        self.write_verify_fixture()
        with mock.patch.object(prepared, "prepared_source_fingerprint",
                               return_value={"digest": "changed"}):
            with self.assertRaisesRegex(RuntimeError, "source changed"):
                prepared.verify(self.repo, self.root)
        self.assertEqual(
            phase3.load_json(self.root / "manifest.json")["status"], "failed")

    def test_verify_marks_frozen_elf_drift_failed(self):
        self.write_verify_fixture()
        with (mock.patch.object(prepared, "prepared_source_fingerprint",
                                return_value={"digest": "source"}),
              mock.patch.object(leaf, "top_level_gitlinks",
                                return_value={"links": "fixed"}),
              mock.patch.object(leaf, "repository_states", return_value={}),
              mock.patch.object(phase3, "selected_schedule",
                                return_value=[self.selection]),
              mock.patch.object(leaf, "fingerprints",
                                return_value={"elf_sha256": "changed"})):
            with self.assertRaisesRegex(RuntimeError, "frozen ELF changed"):
                prepared.verify(self.repo, self.root)
        self.assertEqual(
            phase3.load_json(self.root / "manifest.json")["status"], "failed")

    def test_prepare_rejects_existing_output(self):
        self.root.mkdir()
        with self.assertRaisesRegex(RuntimeError, "already exists"):
            prepared.prepare(self.repo, self.root, "rvls-gate",
                             "test", 2, 2, 14400)

    def test_prepared_fingerprint_includes_testbench(self):
        path = self.repo / prepared.TESTBENCH
        path.parent.mkdir(parents=True)
        path.write_text("testbench")
        with mock.patch.object(phase3, "source_fingerprint",
                               return_value={"digest": "source"}) as fingerprint:
            self.assertEqual(prepared.prepared_source_fingerprint(self.repo),
                             {"digest": "source"})
        fingerprint.assert_called_once_with(self.repo, include_testbench=True)

    def test_prepared_leaf_skips_build_and_fingerprint(self):
        frozen = self.repo / "frozen.elf"
        frozen.write_bytes(b"ELF")
        document = {
            "schema": prepared.SCHEMA, "status": "prepared",
            "experiment_id": "test", "seed": 2,
            "host_timeout_seconds": 14400,
            "artifacts": {"h2:same-pte:B3": {
                "elf": str(frozen), "build_command": ["make"],
                "fingerprint": self.fingerprint}},
        }
        path = self.repo / "prepared-inputs.json"
        path.write_text(json.dumps(document))
        argv = [
            "--hart-count", "2", "--workload", "same-pte",
            "--baseline", "B3", "--isolation-block-id", "I0",
            "--experiment-id", "test", "--mode", "architecture",
            "--seed", "2", "--output-root", str(self.root),
            "--prepared-inputs", str(path), "--host-timeout", "14400",
        ]
        calls = []

        def run(command, *_args):
            calls.append(command)
            return 1

        with (mock.patch.object(leaf, "find_repo_root", return_value=self.repo),
              mock.patch.object(leaf, "build_command", return_value=["make"]),
              mock.patch.object(leaf, "mill_command", return_value=["mill"]),
              mock.patch.object(leaf, "report_command", return_value=["report"]),
              mock.patch.object(leaf, "initial_metadata",
                                return_value={"artifact": {"elf": str(frozen)}}),
              mock.patch.object(leaf, "write_metadata"),
              mock.patch.object(leaf, "finish_metadata"),
              mock.patch.object(leaf, "trace_path", return_value=self.repo / "none"),
              mock.patch.object(leaf, "trace_signature", return_value=None),
              mock.patch.object(leaf, "run_logged", side_effect=run),
              mock.patch.object(leaf, "fingerprints",
                                side_effect=AssertionError("unexpected hash"))):
            self.assertEqual(leaf.main(argv), 1)
        self.assertEqual(calls, [["mill"]])

    def test_runner_command_passes_prepared_contract(self):
        command = phase3.runner_command(
            self.repo, self.selection, "test", 2, self.root,
            self.repo / "inputs.json", 14400)
        self.assertEqual(command[-4:],
                         ["--prepared-inputs", str(self.repo / "inputs.json"),
                          "--host-timeout", "14400"])

    def test_legacy_logged_override_keeps_three_arguments(self):
        with mock.patch.object(leaf, "run_logged", return_value=0) as logged:
            self.assertEqual(leaf.run_step(["make"], self.repo,
                                           self.root / "build.log", 1800), 0)
        logged.assert_called_once_with(["make"], self.repo,
                                       self.root / "build.log")

    def test_campaign_run_uses_prepared_hash_without_source_rescan(self):
        self.root.mkdir()
        frozen = self.root / "prepared-elfs" / "one.elf"
        frozen.parent.mkdir()
        frozen.write_bytes(b"ELF")
        repository = {name: {"head": "head", "branch": "branch"}
                      for name in ("VexiiRiscv", "NaxSoftware", "Spike", "RVLS")}
        source = {name: dict(entry) for name, entry in repository.items()}
        source["digest"] = "frozen"
        document = {
            "schema": prepared.SCHEMA, "status": "prepared",
            "phase": "architecture", "experiment_id": "test", "seed": 2,
            "jobs": 2, "host_timeout_seconds": 14400,
            "environment": {name: os.environ.get(name)
                            for name in prepared.ENVIRONMENT},
            "schedule": [self.selection.record()],
            "source_fingerprint": source, "legacy_h1_input": None,
            "artifacts": {prepared.artifact_key(self.selection):
                          {"elf": str(frozen)}},
        }
        phase3.write_json(self.root / "prepared-inputs.json", document)
        other = phase3.dataclasses.replace(self.selection, mode="rvls")

        class FakeExecutor:
            def __init__(self, _repo, _root, _path, _manifest, rows,
                         *_args):
                self.rows = rows

            def run_stage(self, _stage):
                self.rows[self_key]["status"] = "passed"

            def terminate_active(self):
                pass

        self_key = self.selection.key
        with (mock.patch.object(phase3, "find_repo_root", return_value=self.repo),
              mock.patch.object(phase3, "selected_schedule",
                                return_value=[self.selection]),
              mock.patch.object(phase3, "execution_stages",
                                return_value=[[self.selection]]),
              mock.patch.object(phase3, "architecture_schedule",
                                return_value=[self.selection]),
              mock.patch.object(phase3, "rvls_gate_schedule",
                                return_value=[other]),
              mock.patch.object(phase3, "repository_states",
                                return_value=repository),
              mock.patch.object(phase3, "source_fingerprint",
                                side_effect=AssertionError("unexpected source hash")),
              mock.patch.object(phase3, "legacy_h1_input",
                                side_effect=AssertionError("unexpected legacy hash")),
              mock.patch.object(phase3, "CampaignExecutor", FakeExecutor),
              mock.patch.object(phase3, "run_main_comparison",
                                return_value=self.root / "architecture-comparison")):
            self.assertEqual(phase3.main([
                "--phase", "architecture", "--experiment-id", "test",
                "--seed", "2", "--jobs", "2", "--host-timeout", "14400",
                "--output-root", str(self.root), "--prepared-inputs",
                str(self.root / "prepared-inputs.json")]), 0)
        manifest = phase3.load_json(self.root / "manifest.json")
        self.assertEqual(manifest["status"], "awaiting_verification")


if __name__ == "__main__":
    unittest.main()
