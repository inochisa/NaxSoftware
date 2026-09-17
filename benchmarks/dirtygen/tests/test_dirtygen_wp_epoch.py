from __future__ import annotations

import io
import sys
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import audit_dirtygen_wp_epoch as audit
import dirtygen_wp_epoch_report as report
import run_dirtygen_wp_epoch_gate as gate


class StaticHelpersTest(unittest.TestCase):
    def test_order_accepts_release_hfence(self) -> None:
        audit.require_order("amoor.d.aqrl x\nfence\trw,w\n.insn\t4, 0x620\nfence\tr,rw",
                            ["amoor.d.aqrl", "fence\trw,w", ".insn\t4, 0x620",
                             "fence\tr,rw"], "test")

    def test_order_rejects_hfence_before_release(self) -> None:
        with self.assertRaises(audit.AuditError):
            audit.require_order(".insn\t4, 0x620\nfence\trw,w",
                                ["fence\trw,w", ".insn\t4, 0x620"], "test")

    def test_missing_fence_i_is_rejected(self) -> None:
        with self.assertRaises(audit.AuditError):
            audit.require_order("call dirtygen_perf_mc_boot\nsret",
                                ["dirtygen_perf_mc_boot", ".word\t0x0000100f"],
                                "test")


class ParserNegativeTest(unittest.TestCase):
    def test_old_prefix_is_not_accepted(self) -> None:
        parsed = report.parse_console(io.StringIO(
            "SHDLT_DIRTYGEN_PERF_EPOCH_BEGIN abi=0x1\n"), "single")
        with self.assertRaises(report.ReportError):
            report.validate_console(parsed, "single", "repeat", 8, 1,
                                    "wp-dirty")

    def test_firmware_error_is_rejected(self) -> None:
        with self.assertRaises(report.ReportError):
            report.parse_console(io.StringIO(
                "SHDLT_DIRTYGEN_WP_EPOCH_BEGIN abi=0x1\n"
                "SHDLT_DIRTYGEN_WP_EPOCH_ERROR scause=0x17\n"), "single")

    def test_wp_trace_rejects_logger_attempt(self) -> None:
        fake = io.StringIO("rv mmu physical-store 0 1 1 1 1000 8 10000 0 pending\n")
        samples = {"backend": "wp-dirty", "profile": "single",
                   "workload": "repeat", "hart_count": 1}
        original_symbols = report.legacy.symbol_values
        original_layout = report.legacy.trace_layout
        try:
            report.legacy.symbol_values = lambda *_: {}
            report.legacy.trace_layout = lambda *_: {
                "harts": 1, "epoch_start": 1, "epoch_end": 2}
            with self.assertRaises(report.ReportError):
                report.check_trace(fake, samples, Path("unused"))
        finally:
            report.legacy.symbol_values = original_symbols
            report.legacy.trace_layout = original_layout


class GateScheduleTest(unittest.TestCase):
    def test_mill_wrapper_and_trace_modes_are_explicit(self) -> None:
        selection = gate.SELECTIONS[0]
        with mock.patch.object(gate.shutil, "which", return_value="/usr/bin/mill"):
            architecture = gate.command(Path("."), selection,
                                        "architecture", "test", Path("x.elf"))
            rvls = gate.command(Path("."), selection, "rvls", "test",
                                Path("x.elf"))
        self.assertEqual(architecture[:2], ["/bin/sh", "/usr/bin/mill"])
        self.assertIn("--with-rvls-log", architecture)
        self.assertIn("--no-rvls-check", architecture)
        self.assertIn("--with-rvls-log", rvls)
        self.assertNotIn("--no-rvls-check", rvls)

    def test_gate_has_eight_fresh_processes(self) -> None:
        entries = gate.schedule()
        self.assertEqual(len(entries), 8)
        self.assertEqual([mode for _, mode in entries],
                         ["architecture", "architecture", "rvls", "rvls"] * 2)
        self.assertEqual({item.profile for item, _ in entries}, {"single", "mc"})

    def test_pair_validation_rejects_missing_mode(self) -> None:
        with self.assertRaises(gate.GateError):
            gate.validate_pairs([])


if __name__ == "__main__":
    unittest.main()
