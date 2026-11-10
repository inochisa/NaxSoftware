"""Negative and positive tests for the random H1 functional gate."""

from __future__ import annotations

import copy
import io
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

from tools.trace import dirtygen_h1_random_trace as trace
from tools.campaigns import run_dirtygen_h1_random_gate as gate


LAYOUT = {"epoch_start": 0x1000, "timed_start": 0x10,
          "store_pc": 0x20, "timed_end": 0x30, "epoch_end": 0x2000}


def fixture_trace(stores: int = 512) -> str:
    lines = []
    for _ in range(6):
        lines += ["rv commit 0 0000000000001000 0",
                  "rv commit 0 0000000000000010 0"]
        lines += ["rv commit 0 0000000000000020 0"] * stores
        lines += ["rv commit 0 0000000000000030 0",
                  "rv commit 0 0000000000002000 0"]
    return "\n".join(lines) + "\n"


def source(mode: str, backend: str) -> dict:
    metadata = {"pattern": "uniform_random", "workload_seed": 2,
                "sequence_sha256": "sequence", "guest_sha256": "guest",
                "timed_window_sha256": "window", "heads": {"nax": "tip"},
                "gitlinks": {"nax": "base"}, "source_sha256": "source",
                "cpu_config_sha256": "cpu", "mode": mode,
                "backend": backend, "elf_sha256": backend,
                "started_monotonic_ns": 1, "finished_monotonic_ns": 2}
    row = {field: 0 for field in
           ("sample", "warmup", "repetition", "pattern", "operations",
            "dirty_pages", "canonical_dirty_pages", "expected_bitmap0",
            "expected_bitmap1", "canonical_bitmap0", "canonical_bitmap1",
            "missing", "extra", "duplicates", "rearm_pages",
            "hfence_acks", "reset_acks", "pte_errors", "data_errors",
            "control_errors", "status")}
    row.update(pattern="UNIFORM_RANDOM", operations=512)
    return {"metadata": metadata, "report": {"samples": {"samples": [row]}}}


class RandomGateTests(unittest.TestCase):
    def test_schedule_is_serial_arch_then_rvls(self):
        rows = gate.schedule()
        self.assertEqual(len(rows), 12)
        self.assertEqual(rows[:4], [
            {"pattern": "uniform_random", "workload_seed": 2,
             "mode": mode, "backend": backend,
             "block": "E0" if mode == "architecture" else None,
             "trace_mode": "disabled" if mode == "architecture" else "required"}
            for mode in ("architecture", "rvls")
            for backend in ("wp-dirty", "shdlt")])
        self.assertEqual(gate.dry_run()["measured_samples"], 60)

    def test_tlb_suite_is_separately_identified_without_changing_matrix(self):
        legacy = gate.dry_run()
        tlb = gate.dry_run(with_implicit_ptw_tlb=True)
        self.assertEqual(legacy["suite"], gate.SUITE)
        self.assertNotIn("with_implicit_ptw_tlb", legacy)
        self.assertEqual(tlb["suite"], gate.PTW_TLB_SUITE)
        self.assertTrue(tlb["with_implicit_ptw_tlb"])
        self.assertEqual(tlb["cpu_option"], "--with-implicit-ptw-tlb")
        self.assertEqual((tlb["processes"], tlb["raw_samples"],
                          tlb["measured_samples"]), (12, 72, 60))
        self.assertEqual(tlb["fail_after_simulation_steps"], 20_000_000_000)
        self.assertEqual(tlb["clock_period_simulation_steps"], 10)
        self.assertEqual(tlb["effective_dut_cycle_limit"], 2_000_000_000)
        self.assertEqual(tlb["selections"], gate.schedule())

    def test_command_adds_ptw_tlb_once_before_elf(self):
        artifact = {"backend": "wp-dirty", "elf": "/frozen/test.elf"}
        base = ["mill", "--no-server", "Test[]", "runMain", "TestBench",
                "--xlen", "64", "--fail-after", "2000000000",
                "--load-elf", "/frozen/test.elf"]
        with patch.object(gate.old_gate, "command", return_value=list(base)):
            argv = gate.command(Path("."), artifact, "architecture", "test", True)
        self.assertEqual(argv.count("--with-implicit-ptw-tlb"), 1)
        self.assertLess(argv.index("--with-implicit-ptw-tlb"),
                        argv.index("--load-elf"))
        self.assertEqual(argv[argv.index("--fail-after") + 1],
                         str(gate.PTW_TLB_FAIL_AFTER_SIM_STEPS))
        with patch.object(gate.old_gate, "command",
                          return_value=list(base) + ["--with-implicit-ptw-tlb"]):
            with self.assertRaisesRegex(gate.GateError, "duplicated"):
                gate.command(Path("."), artifact, "architecture", "test", True)

    def test_legacy_gate_watchdog_is_unchanged(self):
        artifact = {"backend": "wp-dirty", "elf": "/frozen/test.elf"}
        base = ["mill", "--no-server", "Test[]", "runMain", "TestBench",
                "--xlen", "64", "--fail-after", "2000000000",
                "--load-elf", "/frozen/test.elf"]
        with patch.object(gate.old_gate, "command", return_value=list(base)):
            argv = gate.command(Path("."), artifact, "architecture", "test", False)
        self.assertEqual(argv[argv.index("--fail-after") + 1], "2000000000")

    def test_retired_store_count_and_interval(self):
        self.assertEqual(trace.retired_stores(fixture_trace().splitlines(),
                                              LAYOUT), [512] * 6)
        with self.assertRaisesRegex(trace.RandomTraceError, "counts differ"):
            trace.retired_stores(fixture_trace(511).splitlines(), LAYOUT)
        with self.assertRaisesRegex(trace.RandomTraceError, "outside workload"):
            trace.retired_stores(["rv commit 0 0000000000000020 0"], LAYOUT)
        with self.assertRaisesRegex(trace.RandomTraceError, "incomplete"):
            trace.retired_stores(fixture_trace().splitlines()[:-1], LAYOUT)

    def test_wp_rejects_implicit_events_and_bad_markers(self):
        with patch.object(trace, "layout_for", return_value=LAYOUT):
            result = trace.check_trace(io.StringIO(fixture_trace()),
                                       {"samples": [{}] * 6}, Path("fixture"),
                                       "WP_DIRTY")
            self.assertEqual(result["store_address_value_evidence"],
                             "NOT_COLLECTED")
            for suffix in ("rv mmu pte-cas 0 0 1", "rv mmu store 0 100 8 1 0",
                           "rvls mismatch example", "attribution error example"):
                with self.subTest(suffix=suffix):
                    with self.assertRaises(trace.RandomTraceError):
                        trace.check_trace(io.StringIO(fixture_trace() + suffix + "\n"),
                                          {"samples": [{}] * 6}, Path("fixture"),
                                          "WP_DIRTY")

    def test_shdlt_passes_through_lifecycle_checker(self):
        with patch.object(trace, "layout_for", return_value=LAYOUT), \
             patch.object(trace.epoch_trace, "check_trace",
                          return_value={"status": "PASS"}) as checker:
            result = trace.check_trace(io.StringIO(fixture_trace()),
                                       {"samples": [{}] * 6}, Path("fixture"),
                                       "SHDLT")
            self.assertEqual(result["status"], "PASS")
            checker.assert_called_once()

    def test_pair_rejects_mismatch_and_overlap(self):
        wp = source("architecture", "wp-dirty")
        shdlt = source("architecture", "shdlt")
        shdlt["metadata"]["started_monotonic_ns"] = 3
        gate.check_pair(wp, shdlt, same_backend=False)
        bad = copy.deepcopy(shdlt)
        bad["metadata"]["started_monotonic_ns"] = 1
        with self.assertRaisesRegex(gate.GateError, "overlap"):
            gate.check_pair(wp, bad, same_backend=False)
        bad = copy.deepcopy(shdlt)
        bad["report"]["samples"]["samples"][0]["data_errors"] = 1
        with self.assertRaisesRegex(gate.GateError, "common function"):
            gate.check_pair(wp, bad, same_backend=False)
        rvls_wp = source("rvls", "wp-dirty")
        gate.check_pair(wp, rvls_wp, same_backend=True)
        rvls_wp["report"]["samples"]["samples"][0]["operations"] = 511
        with self.assertRaisesRegex(gate.GateError, "DUT result"):
            gate.check_pair(wp, rvls_wp, same_backend=True)


if __name__ == "__main__":
    unittest.main()
