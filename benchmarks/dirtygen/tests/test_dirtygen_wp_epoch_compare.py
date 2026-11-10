from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent / "tools"
sys.path.insert(0, str(TESTS))
sys.path.insert(0, str(TOOLS))

from tools.analysis import dirtygen_wp_epoch_compare as compare
from tools.reporting import dirtygen_wp_epoch_timing_report as timing
from tools.campaigns import control_dirtygen_wp_epoch_campaign as control
from tools.campaigns import run_dirtygen_wp_epoch_campaign as campaign
from test_dirtygen_wp_epoch_timing import encode, v2_document


def pair_item(backend: str, block: str = "E0", mode: str = "architecture",
              launch: int | None = None) -> dict:
    samples = timing.validate_console(
        v2_document("single", backend), "single", "repeat", 8, 1, backend)
    ordinal = (0 if backend == "wp-dirty" else 1) if launch is None else launch
    metadata = {
        "mode": mode, "block": block, "profile": "single",
        "workload": "repeat", "value": 8, "hart_count": 1,
        "backend": backend, "seed": 2, "heads": {"x": "y"},
        "gitlinks": {"g": "h"}, "source_fingerprint": "source",
        "configuration_fingerprint": "configuration",
        "workload_sha256": "workload", "timed_window_sha256": "timed",
        "address_layout": {"guest": 1}, "trace_mode": "disabled",
        "elf_sha256": f"{backend}-elf", "cpu_configuration": {"cpu": 1},
        "host_timeout_seconds": 7200,
        "launch_ordinal": ordinal,
        "started_at": f"2026-01-01T00:00:{ordinal * 2:02d}+00:00",
        "finished_at": f"2026-01-01T00:00:{ordinal * 2 + 1:02d}+00:00",
        "started_monotonic_ns": ordinal * 20 + 10,
        "finished_monotonic_ns": ordinal * 20 + 20,
    }
    return {"metadata": metadata, "report": {"samples": samples}}


class ComparisonMathTest(unittest.TestCase):
    def test_formal_metrics_are_per_repetition_and_instret_may_differ(self) -> None:
        pair = {backend: pair_item(backend)
                for backend in ("wp-dirty", "shdlt")}
        wp = pair["wp-dirty"]["report"]["samples"]["samples"]
        shdlt = pair["shdlt"]["report"]["samples"]["samples"]
        for ordinal, (left, right) in enumerate(zip(wp, shdlt)):
            left["workload_cycles"] = 100 + ordinal * 10
            left["pause_cycles"] = 50 + ordinal
            left["epoch_cycles"] = left["workload_cycles"] + left["pause_cycles"]
            left["resume_boundary"] = (left["workload_cycle_start"] +
                                       left["epoch_cycles"])
            left["workload_instret"] = 1000 + ordinal
            right["workload_cycles"] = 70 + ordinal
            right["pause_cycles"] = 20 + ordinal
            right["epoch_cycles"] = right["workload_cycles"] + right["pause_cycles"]
            right["resume_boundary"] = (right["workload_cycle_start"] +
                                        right["epoch_cycles"])
            right["workload_instret"] = 50 + ordinal
        rows = compare.compare_pair(pair)
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0]["runtime_gain"], 39)
        self.assertEqual(rows[0]["pause_gain"], 30)
        self.assertEqual(rows[0]["instret"]["scalar_delta"], 950)
        self.assertEqual(rows[0]["speedup"], 161 / 92)

    def test_zero_denominators_are_null(self) -> None:
        self.assertIsNone(compare._ratio(10, 0))
        summary = compare.summarize([None, None])
        self.assertIsNone(summary["median"])
        self.assertEqual(summary["non_null_count"], 0)

    def test_inclusive_iqr_and_paired_aggregate(self) -> None:
        stats = compare.summarize([1, 2, 10, 20, 100])
        self.assertEqual(stats["median"], 10)
        self.assertEqual(stats["q1_inclusive"], 2)
        self.assertEqual(stats["q3_inclusive"], 20)
        # This value is the median of per-repetition differences.  It is not
        # reconstructed from independent backend medians.
        rows = [{"runtime_gain": value, "pause_gain": value,
                 "epoch_gain": value, "speedup": 1.0,
                 "wp_faults_per_dirty_page": 1.0,
                 "wp_duplicate_ratio": 0.0,
                 "cycles_per_dirty_page": {
                     backend: {phase: 1.0 for phase in
                               ("workload", "pause", "epoch")}
                     for backend in ("wp-dirty", "shdlt")}}
                for value in (100, -1, -1, -1, 100)]
        self.assertEqual(compare._group_summary(rows)["runtime_gain"]["median"],
                         -1)

    def test_no_tracking_compatibility_rejects_contract_drift(self) -> None:
        current = pair_item("wp-dirty")["metadata"]
        current.update({
            "heads": {"vexiiriscv": "v", "spike": "s", "rvls": "r",
                      "naxsoftware": "new"},
            "gitlinks": {"ext/NaxSoftware": "old"},
            "cpu_configuration": campaign.cpu_configuration(
                campaign.Config("single", "repeat", 8, 1)),
        })
        frozen = {"metadata": {
            **current,
            "heads": {"vexiiriscv": "v", "spike": "s", "rvls": "r",
                      "naxsoftware": "old"}}}
        compare._check_no_tracking_compatibility(
            {"metadata": current}, frozen)
        for field, value in (("seed", 3), ("workload", "unique"),
                             ("workload_sha256", "drift")):
            broken = copy.deepcopy(frozen); broken["metadata"][field] = value
            with self.assertRaises(compare.ComparisonError):
                compare._check_no_tracking_compatibility(
                    {"metadata": current}, broken)
        broken = copy.deepcopy(frozen)
        broken["metadata"]["heads"]["rvls"] = "drift"
        with self.assertRaisesRegex(compare.ComparisonError, "rvls"):
            compare._check_no_tracking_compatibility(
                {"metadata": current}, broken)

    def test_missing_extra_backend_order_and_overlap_are_rejected(self) -> None:
        pair = {backend: pair_item(backend)
                for backend in ("wp-dirty", "shdlt")}
        with self.assertRaises(compare.ComparisonError):
            compare.compare_pair({"wp-dirty": pair["wp-dirty"]})
        extra = dict(pair); extra["NO_TRACKING"] = pair["wp-dirty"]
        with self.assertRaises(compare.ComparisonError):
            compare.compare_pair(extra)
        broken = copy.deepcopy(pair)
        broken["shdlt"]["metadata"]["launch_ordinal"] = -1
        with self.assertRaisesRegex(compare.ComparisonError, "order"):
            compare.compare_pair(broken)
        broken = copy.deepcopy(pair)
        broken["shdlt"]["metadata"]["started_monotonic_ns"] = 15
        with self.assertRaisesRegex(compare.ComparisonError, "overlap"):
            compare.compare_pair(broken)

    def test_functional_difference_and_mixed_trace_are_rejected(self) -> None:
        pair = {backend: pair_item(backend)
                for backend in ("wp-dirty", "shdlt")}
        pair["shdlt"]["report"]["samples"]["samples"][0]["rearm_pages"] += 1
        with self.assertRaisesRegex(compare.ComparisonError, "functional"):
            compare.compare_pair(pair)
        pair = {backend: pair_item(backend)
                for backend in ("wp-dirty", "shdlt")}
        pair["shdlt"]["metadata"]["trace_mode"] = "required"
        with self.assertRaisesRegex(compare.ComparisonError, "trace_mode"):
            compare.compare_pair(pair)

    def test_architecture_rvls_backend_signatures_and_order(self) -> None:
        architecture = {backend: pair_item(backend, mode="architecture")
                        for backend in ("wp-dirty", "shdlt")}
        rvls = {backend: pair_item(backend, mode="rvls")
                for backend in ("wp-dirty", "shdlt")}
        for ordinal, backend in enumerate(("wp-dirty", "shdlt")):
            architecture[backend]["metadata"].update({
                "pair_key": "architecture:E0:test",
                "started_at": f"2026-01-01T00:00:0{ordinal}+00:00",
                "finished_at": f"2026-01-01T00:00:1{ordinal}+00:00",
                "started_monotonic_ns": ordinal * 20 + 10,
                "finished_monotonic_ns": ordinal * 20 + 20,
            })
            rvls[backend]["metadata"].update({
                "pair_key": "rvls:E0:test", "trace_mode": "required",
                "started_at": f"2026-01-01T00:01:0{ordinal}+00:00",
                "finished_at": f"2026-01-01T00:01:1{ordinal}+00:00",
                "started_monotonic_ns": ordinal * 20 + 100,
                "finished_monotonic_ns": ordinal * 20 + 110,
            })
        rows = compare.compare_mode_pair(architecture, rvls)
        self.assertEqual([row["backend"] for row in rows],
                         ["wp-dirty", "shdlt"])
        self.assertTrue(all(row["status"] == "PASS" for row in rows))

        broken = copy.deepcopy(rvls)
        broken["wp-dirty"]["metadata"]["elf_sha256"] = "drift"
        with self.assertRaisesRegex(compare.ComparisonError, "elf_sha256"):
            compare.compare_mode_pair(architecture, broken)
        broken = copy.deepcopy(rvls)
        broken["wp-dirty"]["report"]["samples"]["samples"][0][
            "rearm_pages"] += 1
        with self.assertRaisesRegex(compare.ComparisonError,
                                    "functional signature"):
            compare.compare_mode_pair(architecture, broken)
        broken = copy.deepcopy(rvls)
        broken["wp-dirty"]["metadata"]["monotonic_clock_id"] = "same-boot"
        for item in architecture.values():
            item["metadata"]["monotonic_clock_id"] = "same-boot"
        broken["wp-dirty"]["metadata"]["started_monotonic_ns"] = 15
        with self.assertRaisesRegex(compare.ComparisonError,
                                    "before architecture"):
            compare.compare_mode_pair(architecture, broken)
        with self.assertRaisesRegex(compare.ComparisonError, "both WP"):
            compare.compare_mode_pair(architecture,
                                      {"wp-dirty": rvls["wp-dirty"]})


class SourceLoaderTest(unittest.TestCase):
    def _source(self, root: Path) -> dict:
        document = v2_document("single", "wp-dirty")
        console = root / "console.log"
        console.write_text(encode(document))
        samples = timing.validate_console(
            document, "single", "repeat", 8, 1, "wp-dirty")
        result = {"schema": "shdlt-dirtygen-wp-timing-phase8-report-v2",
                  "status": "PASS", "samples": samples,
                  "trace": timing.trace_not_collected(samples)}
        report_path = root / "report.json"
        report_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
        elf = root / "test.elf"; elf.write_bytes(b"ELF")
        selection = campaign._selection(
            campaign.Config("single", "repeat", 8, 1), "wp-dirty")
        command = ["simulator", "--load-elf", str(elf)]
        return {
            "schema": compare.SOURCE_SCHEMA, "status": "passed",
            "role": "primary", "mode": "architecture", "block": "E0",
            "profile": "single", "workload": "repeat", "value": 8,
            "hart_count": 1, "backend": "wp-dirty", "seed": 2,
            "launch_ordinal": 0, "pair_ordinal": 0,
            "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:00:01+00:00",
            "started_monotonic_ns": 10, "finished_monotonic_ns": 20,
            "trace_mode": "disabled", "trace_requested": False,
            "trace_generated": False, "host_timeout_seconds": 7200,
            "configuration_fingerprint":
                campaign.phase8.configuration_fingerprint(
                    selection, "architecture", "disabled", 7200),
            "elf": str(elf), "elf_sha256": campaign.gate.sha256(elf),
            "console": str(console),
            "console_sha256": campaign.gate.sha256(console),
            "report": str(report_path),
            "report_sha256": campaign.gate.sha256(report_path),
            "command": command,
            "command_sha256": compare.hashlib.sha256(json.dumps(
                command, separators=(",", ":")).encode()).hexdigest(),
        }

    def test_strict_v2_source_is_reparsed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = self._source(Path(temporary))
            loaded = compare.load_source(source)
            self.assertEqual(loaded["report"]["samples"]["begin"]["abi"], 2)

    def test_cross_boot_order_uses_wall_time(self) -> None:
        first = {
            "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:00:10+00:00",
            "started_monotonic_ns": 1000,
            "finished_monotonic_ns": 2000,
            "monotonic_clock_id": "boot-a",
        }
        second = {
            "started_at": "2026-01-01T00:00:11+00:00",
            "finished_at": "2026-01-01T00:00:20+00:00",
            "started_monotonic_ns": 10,
            "finished_monotonic_ns": 20,
            "monotonic_clock_id": "boot-b",
        }
        compare._cross_source_order([first], [second], "overlap")
        second["started_at"] = "2026-01-01T00:00:09+00:00"
        with self.assertRaisesRegex(compare.ComparisonError, "overlap"):
            compare._cross_source_order([first], [second], "overlap")

    def test_same_boot_order_retains_monotonic_check(self) -> None:
        first = {
            "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:00:10+00:00",
            "started_monotonic_ns": 10,
            "finished_monotonic_ns": 100,
            "monotonic_clock_id": "boot-a",
        }
        second = {
            "started_at": "2026-01-01T00:00:11+00:00",
            "finished_at": "2026-01-01T00:00:20+00:00",
            "started_monotonic_ns": 99,
            "finished_monotonic_ns": 200,
            "monotonic_clock_id": "boot-a",
        }
        with self.assertRaisesRegex(compare.ComparisonError, "overlap"):
            compare._cross_source_order([first], [second], "overlap")

    def test_hash_abi_and_configuration_drift_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = self._source(Path(temporary))
            broken = copy.deepcopy(source)
            broken["configuration_fingerprint"] = "drift"
            with self.assertRaisesRegex(compare.ComparisonError,
                                        "configuration"):
                compare.load_source(broken)
            report_path = Path(source["report"])
            saved = json.loads(report_path.read_text())
            saved["schema"] = "old-abi"
            report_path.write_text(json.dumps(saved))
            source["report_sha256"] = campaign.gate.sha256(report_path)
            with self.assertRaisesRegex(compare.ComparisonError, "timing-v2"):
                compare.load_source(source)
            report_path.write_text(report_path.read_text() + "\n")
            with self.assertRaisesRegex(compare.ComparisonError, "hash"):
                compare.load_source(source)


class CampaignScheduleTest(unittest.TestCase):
    def test_campaign_artifact_keys_match_phase8_frozen_matrix(self) -> None:
        frozen = {key for key, _, _ in campaign.phase8.all_build_pairs()}
        self.assertEqual(
            {campaign.artifact_key(config)
             for config in campaign.configurations()},
            frozen)
        self.assertTrue(all(
            campaign.artifact_key(config) in frozen
            for config in campaign._rvls_configs()))

    def test_presets_have_exact_cardinality_and_order(self) -> None:
        canary = campaign.dry_run_document("canary")
        self.assertEqual((canary["pair_count"], canary["source_count"],
                          canary["raw_sample_count"],
                          canary["formal_pairing_count"]), (1, 2, 12, 5))
        self.assertEqual(canary["pairs"][0]["launch_order"],
                         ["wp-dirty", "shdlt"])
        smoke = campaign.dry_run_document("rvls-smoke")
        self.assertEqual((smoke["pair_count"], smoke["source_count"]),
                         (12, 24))
        self.assertEqual((smoke["execution_group_count"],
                          smoke["mode_pair_count"]), (6, 12))
        self.assertTrue(all(group["mode_order"] == ["architecture", "rvls"]
                            for group in smoke["execution_groups"]))
        full = campaign.dry_run_document("full-architecture")
        self.assertEqual((full["pair_count"], full["source_count"],
                          full["raw_sample_count"],
                          full["formal_pairing_count"]), (34, 68, 408, 170))
        self.assertTrue(all(pair["launch_order"] == ["wp-dirty", "shdlt"]
                            for pair in full["pairs"][:17]))
        self.assertTrue(all(pair["launch_order"] == ["shdlt", "wp-dirty"]
                            for pair in full["pairs"][17:]))

    def test_launch_control_accepts_pause_and_rejects_drift(self) -> None:
        document = campaign.launch_control_document("test", 4, 0)
        self.assertEqual(campaign.validate_launch_control(document, "test", 4),
                         0)
        for field, value in (("desired_jobs", 5), ("maximum_jobs", 3),
                             ("experiment_id", "other"),
                             ("generation", -1)):
            broken = dict(document); broken[field] = value
            with self.assertRaises(campaign.CampaignError):
                campaign.validate_launch_control(broken, "test", 4)

    def test_launch_control_cli_pauses_and_resumes_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            campaign.gate.atomic_json(root / "manifest.json", {
                "schema": campaign.SCHEMA, "status": "running",
                "experiment_id": "test", "jobs": 4})
            campaign.gate.atomic_json(root / "launch-control.json",
                campaign.launch_control_document("test", 4, 4))
            with mock.patch("builtins.print"):
                self.assertEqual(control.main(
                    ["--output", str(root), "--pause"]), 0)
                self.assertEqual(control.main(
                    ["--output", str(root), "--jobs", "2"]), 0)
            document = json.loads((root / "launch-control.json").read_text())
            self.assertEqual((document["desired_jobs"], document["generation"]),
                             (2, 2))
            manifest = json.loads((root / "manifest.json").read_text())
            manifest["status"] = "passed"
            campaign.gate.atomic_json(root / "manifest.json", manifest)
            with self.assertRaisesRegex(RuntimeError, "completed"):
                control.main(["--output", str(root), "--pause"])

    def test_resume_rejects_running_failed_and_fingerprint_drift(self) -> None:
        pairs = campaign.pair_schedule("canary")
        base = {"schema": campaign.SCHEMA, "status": "running",
                "selection_set": "canary",
                "campaign_fingerprint": "fingerprint",
                "execution_groups": [group.record() for group in
                                     campaign.execution_groups("canary", pairs)],
                "pairs": [pairs[0].record()]}
        campaign.validate_resume(copy.deepcopy(base), "fingerprint", pairs)
        for status in ("running", "failed"):
            broken = copy.deepcopy(base)
            broken["pairs"][0]["status"] = status
            with self.assertRaises(campaign.CampaignError):
                campaign.validate_resume(broken, "fingerprint", pairs)
        with self.assertRaises(campaign.CampaignError):
            campaign.validate_resume(base, "other", pairs)

    def test_resume_accepts_architecture_passed_rvls_pending_only(self) -> None:
        pairs = campaign.pair_schedule("rvls-smoke")
        groups = campaign.execution_groups("rvls-smoke", pairs)
        records = [pair.record() for pair in pairs]
        first = groups[0]
        by_key = {row["key"]: row for row in records}
        by_key[first.pairs[0].key].update({
            "status": "passed",
            "sources": [{"backend": "wp-dirty"}, {"backend": "shdlt"}],
        })
        manifest = {
            "schema": campaign.SCHEMA, "status": "running",
            "selection_set": "rvls-smoke",
            "campaign_fingerprint": "fingerprint",
            "execution_groups": [group.record() for group in groups],
            "pairs": records,
        }
        with mock.patch.object(campaign, "validate_passed_source"), \
             mock.patch.object(campaign.compare, "load_source"):
            campaign.validate_resume(manifest, "fingerprint", pairs)
            by_key[first.pairs[0].key].update({"status": "pending",
                                               "sources": []})
            by_key[first.pairs[1].key].update({
                "status": "passed", "sources": [
                    {"backend": "wp-dirty"}, {"backend": "shdlt"}]})
            with self.assertRaisesRegex(campaign.CampaignError,
                                        "prefix"):
                campaign.validate_resume(manifest, "fingerprint", pairs)

    def test_configuration_fingerprint_changes_with_timeout_and_trace(self) \
            -> None:
        selection = campaign._selection(
            campaign.Config("single", "unique", 1, 1), "wp-dirty")
        base = campaign.phase8.configuration_fingerprint(
            selection, "architecture", "disabled", 7200)
        self.assertNotEqual(base, campaign.phase8.configuration_fingerprint(
            selection, "architecture", "required", 7200))
        self.assertNotEqual(base, campaign.phase8.configuration_fingerprint(
            selection, "architecture", "disabled", 7201))

    def test_diagnostic_target_is_failed_or_later_backend(self) -> None:
        pair = campaign.pair_schedule("canary")[0]
        self.assertEqual(campaign._diagnostic_target(pair, {"sources": []}),
                         "wp-dirty")
        self.assertEqual(campaign._diagnostic_target(pair, {"sources": [
            {"status": "passed", "backend": "wp-dirty"}]}), "shdlt")
        self.assertEqual(campaign._diagnostic_target(pair, {"sources": [
            {"status": "passed", "backend": "wp-dirty"},
            {"status": "passed", "backend": "shdlt"}]}), "shdlt")

    def test_first_primary_failure_gets_exactly_one_traced_replay(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "campaign"
            nt = root / "no-tracking.json"; nt.write_text("{}")
            pair = campaign.pair_schedule("canary")[0]
            artifacts = {pair.config.key: {
                "profile": "single", "workload": "unique",
                "hart_count": 1, "value": 1, "layout": {},
                "workload_sha256": "w", "timed_window_sha256": "t",
                "wp-dirty": {"elf": "wp", "sha256": "a"},
                "shdlt": {"elf": "sh", "sha256": "b"}}}
            provenance = {"heads": {}, "gitlinks": {}, "host": {},
                          "source": {"digest": "source"}}
            calls = []

            def fake_run(*args, **kwargs):
                calls.append((args[10], kwargs.get("diagnostic", False)))
                if len(calls) == 1:
                    raise campaign.SourceError("primary failure", {
                        "status": "failed", "backend": "wp-dirty"})
                return {"metadata": {"status": "passed",
                                     "trace_requested": True}, "report": {}}

            with mock.patch.object(campaign.phase8, "build_matrix"), \
                 mock.patch.object(campaign.phase8, "freeze_artifacts",
                                   return_value=artifacts), \
                 mock.patch.object(campaign.provenance_tools,
                                   "worktree_provenance",
                                   return_value=provenance), \
                 mock.patch.object(campaign.perf_tools,
                                   "toolchain_information", return_value={}), \
                 mock.patch.object(campaign.compare, "load_no_tracking",
                                   return_value={}), \
                 mock.patch.object(campaign.parallel, "group_environment",
                                   return_value={}), \
                 mock.patch.object(campaign, "run_one", side_effect=fake_run):
                code = campaign.main([
                    "--repo", str(root), "--output", str(output),
                    "--selection-set", "canary", "--jobs", "1",
                    "--no-tracking-manifest", str(nt)])
            self.assertEqual(code, 1)
            self.assertEqual(calls, [("disabled", False), ("required", True)])
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["status"], "failed")
            self.assertTrue(manifest["diagnostic"]["trace_requested"])

    def test_rvls_failure_uses_primary_trace_without_replay(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); output = root / "campaign"
            nt = root / "no-tracking.json"; nt.write_text("{}")
            config = campaign.Config("single", "unique", 1, 1)
            pairs = [campaign.Pair(0, "architecture", "E0", config),
                     campaign.Pair(1, "rvls", "E0", config)]
            groups = [campaign.ExecutionGroup(
                f"mode-group:{config.key}", "E0", tuple(pairs))]
            artifacts = {config.key: {
                "profile": "single", "workload": "unique",
                "hart_count": 1, "value": 1, "layout": {},
                "workload_sha256": "w", "timed_window_sha256": "t",
                "wp-dirty": {"elf": "wp", "sha256": "a"},
                "shdlt": {"elf": "sh", "sha256": "b"}}}
            provenance = {"heads": {}, "gitlinks": {}, "host": {},
                          "source": {"digest": "source"}}
            calls = []

            def fake_run(*args, **kwargs):
                trace_mode = args[10]
                pair, backend = args[2], args[3]
                calls.append((pair.mode, backend, trace_mode,
                              kwargs.get("diagnostic", False)))
                if pair.mode == "rvls":
                    raise campaign.SourceError("rvls failure", {
                        "status": "failed", "backend": backend,
                        "trace_requested": True})
                return {"metadata": {"status": "passed", "backend": backend},
                        "report": {}}

            with mock.patch.object(campaign, "pair_schedule",
                                   return_value=pairs), \
                 mock.patch.object(campaign, "execution_groups",
                                   return_value=groups), \
                 mock.patch.object(campaign.phase8, "build_matrix"), \
                 mock.patch.object(campaign.phase8, "freeze_artifacts",
                                   return_value=artifacts), \
                 mock.patch.object(campaign.provenance_tools,
                                   "worktree_provenance",
                                   return_value=provenance), \
                 mock.patch.object(campaign.perf_tools,
                                   "toolchain_information", return_value={}), \
                 mock.patch.object(campaign.compare, "load_no_tracking",
                                   return_value={}), \
                 mock.patch.object(campaign.compare, "compare_pair"), \
                 mock.patch.object(campaign.parallel, "group_environment",
                                   return_value={}), \
                 mock.patch.object(campaign, "run_one", side_effect=fake_run):
                code = campaign.main([
                    "--repo", str(root), "--output", str(output),
                    "--selection-set", "rvls-smoke", "--jobs", "1",
                    "--no-tracking-manifest", str(nt)])
            self.assertEqual(code, 1)
            self.assertEqual(calls, [
                ("architecture", "wp-dirty", "disabled", False),
                ("architecture", "shdlt", "disabled", False),
                ("rvls", "wp-dirty", "required", False),
            ])
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["diagnostic"]["status"], "NOT_RUN")


class CompleteManifestTest(unittest.TestCase):
    def test_comparison_requires_complete_manifest_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manifest.json"
            manifest = {
                "schema": compare.CAMPAIGN_SCHEMA, "status": "passed",
                "selection_set": "canary",
                "expected": {"pair_count": 1, "source_count": 2,
                             "raw_sample_count": 12,
                             "measured_sample_count": 10,
                             "formal_pairing_count": 5,
                             "architecture_pair_count": 1},
                "pairs": [],
            }
            path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(compare.ComparisonError,
                                        "cardinality"):
                compare.compare_campaign(path, reparse=False)

    def test_phase8_sources_are_only_compatibility_inputs(self) -> None:
        # The audit result explicitly forbids promotion into E0/E1 data.
        manifest = {"schema": "shdlt-dirtygen-wp-timing-phase8-gate-v2",
                    "status": "passed", "processes": 16,
                    "raw_samples": 96, "sources": []}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "manifest.json"
            path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(compare.ComparisonError,
                                        "source count"):
                compare.audit_phase8(path)

    def test_complete_canary_writes_five_rows_and_refuses_overwrite(self) \
            -> None:
        wp, shdlt = pair_item("wp-dirty"), pair_item("shdlt")
        key = "architecture:E0:single:h1:unique:1"
        for ordinal, item in enumerate((wp, shdlt)):
            item["metadata"].update({
                "pair_key": key, "pair_ordinal": 0,
                "profile": "single", "workload": "unique", "value": 1,
                "launch_ordinal": ordinal,
                "started_monotonic_ns": ordinal * 20 + 10,
                "finished_monotonic_ns": ordinal * 20 + 20,
            })
        manifest = {
            "schema": compare.CAMPAIGN_SCHEMA, "status": "passed",
            "selection_set": "canary",
            "expected": {"pair_count": 1, "source_count": 2,
                         "raw_sample_count": 12,
                         "measured_sample_count": 10,
                         "formal_pairing_count": 5,
                         "architecture_pair_count": 1},
            "pairs": [{
                "key": key, "ordinal": 0, "status": "passed",
                "mode": "architecture", "block": "E0",
                "profile": "single", "workload": "unique", "value": 1,
                "hart_count": 1, "launch_order": ["wp-dirty", "shdlt"],
                "sources": [wp["metadata"], shdlt["metadata"]],
            }],
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); path = root / "manifest.json"
            path.write_text(json.dumps(manifest))
            with mock.patch.object(compare, "load_source",
                                   side_effect=(wp, shdlt)):
                result = compare.compare_campaign(path, reparse=False)
            self.assertEqual((result["source_count"],
                              result["formal_pairing_count"]), (2, 5))
            output = root / "comparison"
            compare.write_comparison(result, output)
            self.assertEqual(len((output / "comparison.csv").read_text()
                                 .splitlines()), 6)
            with self.assertRaisesRegex(compare.ComparisonError, "overwrite"):
                compare.write_comparison(result, output)


if __name__ == "__main__":
    unittest.main()
