import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
from tools.campaigns import perf_mc_matrix_inputs as prepared
from tools.campaigns import perf_mc_matrix as phase3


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


    def test_prepared_fingerprint_includes_testbench(self):
        path = self.repo / prepared.TESTBENCH
        path.parent.mkdir(parents=True)
        path.write_text("testbench")
        with mock.patch.object(phase3, "source_fingerprint",
                               return_value={"digest": "source"}) as fingerprint:
            self.assertEqual(prepared.prepared_source_fingerprint(self.repo),
                             {"digest": "source"})
        fingerprint.assert_called_once_with(self.repo, include_testbench=True)


    def test_runner_command_passes_prepared_contract(self):
        command = phase3.runner_command(
            self.repo, self.selection, "test", 2, self.root,
            self.repo / "inputs.json", 14400)
        self.assertEqual(command[-4:],
                         ["--prepared-inputs", str(self.repo / "inputs.json"),
                          "--host-timeout", "14400"])


if __name__ == "__main__":
    unittest.main()
