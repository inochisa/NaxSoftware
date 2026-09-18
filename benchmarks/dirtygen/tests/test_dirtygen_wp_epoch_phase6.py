from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import run_dirtygen_wp_epoch_gate as gate
import run_dirtygen_wp_epoch_phase6 as phase6


def sample_document(backend: str) -> dict:
    row = {
        "sample": 0, "warmup": 1, "repetition": 0, "hart_count": 2,
        "tracked_pages": 128, "canonical_dirty_pages": 1,
        "expected_bitmap0": 1, "expected_bitmap1": 0,
        "canonical_bitmap0": 1, "canonical_bitmap1": 0,
        "missing": 0, "extra": 0, "initial_pte_errors": 0,
        "pte_errors": 0, "data_errors": 0, "hfence_acks": 2,
        "reset_acks": 2, "rearm_pages": 1, "rearm_errors": 0,
        "reprotect_pages": 1, "status": 0, "backend": backend,
    }
    return {"begin": {"hart_count": 2, "tracked_pages": 128,
                       "samples": 1, "backend": backend},
            "samples": [row], "harts": [],
            "end": {"samples": 1, "failures": 0, "status": 0}}


def item(configuration: str, backend: str, mode: str) -> dict:
    return {"metadata": {"configuration": configuration,
                         "backend": backend, "mode": mode,
                         "elf_sha256": backend + "-elf"},
            "report": {"samples": sample_document(backend)}}


class ScheduleTest(unittest.TestCase):
    def test_schedule_has_twelve_serial_sources(self) -> None:
        entries = phase6.schedule()
        self.assertEqual(len(entries), 12)
        self.assertEqual(len({configuration.key
                              for configuration, *_ in entries}), 3)
        for configuration in phase6.configurations():
            selected = [entry for entry in entries
                        if entry[0].key == configuration.key]
            self.assertEqual([(row[2], row[1].backend, row[3])
                              for row in selected], [
                ("architecture", "wp-dirty", "disabled"),
                ("architecture", "shdlt", "disabled"),
                ("rvls", "wp-dirty", "required"),
                ("rvls", "shdlt", "required"),
            ])

    def test_artifact_keys_match_frozen_matrix(self) -> None:
        self.assertEqual([phase6.artifact_key(row)
                          for row in phase6.configurations()], [
            "E0:single:h1:unique:128",
            "build:mc:h2:same-pte",
            "build:mc:h4:private-weak",
        ])

    def test_dry_run_counts_samples(self) -> None:
        document = phase6.dry_run_document()
        self.assertEqual(document["process_count"], 12)
        self.assertEqual(document["raw_sample_count"], 72)

    def test_first_architecture_failure_runs_one_traced_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "campaign"
            calls = []

            def fake_run(*args, **kwargs):
                calls.append((args[4], args[5], kwargs.get("diagnostic", False)))
                if len(calls) == 1:
                    raise gate.GateError("primary failure")
                return {"metadata": {"status": "passed",
                                     "trace_requested": True}, "report": {}}

            provenance = {"heads": {}, "gitlinks": {},
                          "source": {"digest": "source"}}
            artifacts = {phase6.artifact_key(configuration): {}
                         for configuration in phase6.configurations()}
            with mock.patch.object(phase6.phase4, "worktree_provenance",
                                   return_value=provenance), \
                 mock.patch.object(phase6.phase4, "freeze_artifacts",
                                   return_value=artifacts), \
                 mock.patch.object(phase6, "run_one", side_effect=fake_run):
                self.assertEqual(phase6.main(
                    ["--repo", temporary, "--output", str(output)]), 1)
            self.assertEqual(calls, [
                ("architecture", "disabled", False),
                ("architecture", "required", True),
            ])
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["status"], "failed")
            self.assertTrue(manifest["diagnostic"]["trace_requested"])


class PairingTest(unittest.TestCase):
    def full_results(self) -> list[dict]:
        results = []
        for configuration in ("a", "b", "c"):
            for mode in ("architecture", "rvls"):
                for backend in ("wp-dirty", "shdlt"):
                    results.append(item(configuration, backend, mode))
        return results

    def test_complete_functional_pairs_pass(self) -> None:
        counts = phase6.validate_pairs(self.full_results())
        self.assertEqual(counts, {"mode_pairs": 6, "backend_pairs": 6})

    def test_missing_mode_is_rejected(self) -> None:
        with self.assertRaises(gate.GateError):
            phase6.validate_pairs(self.full_results()[:-1])

    def test_rearm_difference_is_rejected_across_backends(self) -> None:
        results = self.full_results()
        changed = copy.deepcopy(results)
        target = next(row for row in changed
                      if row["metadata"]["configuration"] == "a" and
                      row["metadata"]["mode"] == "architecture" and
                      row["metadata"]["backend"] == "shdlt")
        target["report"]["samples"]["samples"][0]["rearm_errors"] = 1
        with self.assertRaises(gate.GateError):
            phase6.validate_pairs(changed)


if __name__ == "__main__":
    unittest.main()
