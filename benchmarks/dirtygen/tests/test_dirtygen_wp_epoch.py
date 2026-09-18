from __future__ import annotations

import io
import sys
import tempfile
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

    def test_trap_frame_rejects_register_at_wrong_offset(self) -> None:
        actual = dict(audit.FRAME_REGISTERS)
        actual[80], actual[88] = actual[88], actual[80]
        with self.assertRaises(audit.AuditError):
            audit.require_frame_registers(actual, audit.FRAME_REGISTERS,
                                          "test frame")

    def test_any_sepc_write_form_is_rejected(self) -> None:
        for instruction in ("csrw\tsepc,a0", "csrrw\ta0,sepc,a1",
                            "csrs\tsepc,a0"):
            with self.assertRaises(audit.AuditError):
                audit.require_no_sepc_write(instruction, "test")

    def test_common_rearm_requires_one_ordered_call(self) -> None:
        body = ("jal <dirtygen_wp_rearm_from_bitmap>\n"
                "fence\trw,w\n.insn\t4, 0x620\nfence\tr,rw\n"
                "amoadd.d.aqrl a0,a1,(a2)\n")
        with mock.patch.object(audit, "function_disassembly",
                               return_value=body), \
             mock.patch.object(audit, "function_range", return_value=(1, 2)), \
             mock.patch.object(audit, "byte_range", return_value=b"rearm"):
            result = audit.audit_rearm(Path("test.elf"), "mc")
        self.assertEqual(result["calls_from_epoch_path"], 1)
        self.assertTrue(result["hfence_ack_after_hfence"])

    def test_common_rearm_rejects_duplicate_or_historical_call(self) -> None:
        duplicate = ("jal <dirtygen_wp_rearm_from_bitmap>\n"
                     "jal <dirtygen_wp_rearm_from_bitmap>\n")
        historical = ("jal <dirtygen_wp_rearm_from_bitmap>\n"
                      "jal <dirtygen_epoch_rearm_from_bitmap>\n"
                      "fence\trw,w\n.insn\t4, 0x620\nfence\tr,rw\n")
        for body in (duplicate, historical):
            with mock.patch.object(audit, "function_disassembly",
                                   return_value=body):
                with self.assertRaises(audit.AuditError):
                    audit.audit_rearm(Path("test.elf"), "single")


class ParserNegativeTest(unittest.TestCase):
    def test_begin_requires_exact_ordered_schema(self) -> None:
        values = {name: 0 for name in report.SINGLE_BEGIN_FIELDS}
        values.update({"abi": 1, "harvest_backend": "WP_DIRTY",
                       "runtime_mode": "B0", "pattern": "REPEAT",
                       "hart_count": 1, "tracked_pages": 128,
                       "dirty_pages": 1, "operations": 8, "samples": 6})
        ordered = list(report.SINGLE_BEGIN_FIELDS)
        ordered[0], ordered[1] = ordered[1], ordered[0]
        line = "SHDLT_DIRTYGEN_WP_EPOCH_BEGIN " + " ".join(
            f"{name}={values[name]}" for name in ordered) + "\n"
        with self.assertRaises(report.ReportError):
            report.parse_console(io.StringIO(line), "single")

    def test_begin_rejects_extra_field(self) -> None:
        line = "SHDLT_DIRTYGEN_WP_EPOCH_BEGIN " + " ".join(
            f"{name}=0" for name in report.SINGLE_BEGIN_FIELDS) + \
            " extra=0\n"
        with self.assertRaises(report.ReportError):
            report.parse_console(io.StringIO(line), "single")

    def test_sample_rejects_missing_field(self) -> None:
        with self.assertRaises(report.ReportError):
            report._require_schema(
                {name: 0 for name in report.SINGLE_SAMPLE_FIELDS[:-1]},
                report.SINGLE_SAMPLE_FIELDS, "sample")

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

    def test_architecture_no_trace_is_explicit(self) -> None:
        result = report.trace_not_collected(
            {"profile": "single", "backend": "wp-dirty"})
        self.assertEqual(result["status"], "NOT_COLLECTED")
        self.assertFalse(result["requested"])
        self.assertFalse(result["generated"])


class GateScheduleTest(unittest.TestCase):
    def test_trace_is_archived_outside_shared_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw = root / "workspace/TestBenchDut/run/tracer.log"
            raw.parent.mkdir(parents=True)
            raw.write_text("trace evidence\n", encoding="utf-8")
            folder = root / "runs/source"
            folder.mkdir(parents=True)
            archived = gate.archive_trace(raw, folder)
            self.assertEqual(archived, folder / "tracer.log")
            self.assertEqual(archived.read_text(encoding="utf-8"),
                             "trace evidence\n")
            raw.unlink()
            self.assertTrue(archived.is_file())

    def test_missing_trace_is_not_archived(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            folder = root / "runs/source"
            folder.mkdir(parents=True)
            self.assertIsNone(gate.archive_trace(root / "missing.log", folder))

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
        with mock.patch.object(gate.shutil, "which", return_value="/usr/bin/mill"):
            no_trace = gate.command(Path("."), selection, "architecture",
                                    "test", Path("x.elf"), "disabled")
        self.assertNotIn("--with-rvls-log", no_trace)

    def test_rvls_cannot_disable_trace(self) -> None:
        with self.assertRaises(gate.GateError):
            gate.command(Path("."), gate.SELECTIONS[0], "rvls", "test",
                         Path("x.elf"), "disabled")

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
