from __future__ import annotations

import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

from tools.audits import audit_dirtygen_wp_epoch as audit
from tools.reporting import dirtygen_wp_epoch_report as report
from tools.campaigns import run_dirtygen_wp_epoch_gate as gate


class StaticHelpersTest(unittest.TestCase):
    @staticmethod
    def dispatch(hfence: str = "0x62068073",
                 shift: str = "srli\ta3,s4,0x2",
                 cause: str = "li\ta5,23\nbne\ta1,a5,240") -> str:
        return "\n".join((
            "00000200 <dispatch>:", cause,
            "jal <dirtygen_wp_classify_pte>",
            "amoor.d.aqrl\ta0,a5,(s2)",
            "jal <dirtygen_wp_classify_pte>",
            "jal <dirtygen_wp_bitmap_record_atomic>",
            shift, "fence\trw,w", f".insn\t4, {hfence}",
            "fence\tr,rw", "00000240 <after>:", "ret",
        ))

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

    def test_dispatch_requires_cause_and_gpa_targeted_hfence(self) -> None:
        result = audit.audit_dispatch(self.dispatch(), "dispatch")
        self.assertEqual(result["fault_cause"], 23)
        self.assertEqual(result["targeted_hfence"], {
            "encoding": "0x62068073", "rs1": 13, "rs2": 0,
            "gpa_shift": 2,
        })
        variants = (
            self.dispatch(cause="li\ta5,24\nbne\ta1,a5,240"),
            self.dispatch(hfence="0x62000073"),
            self.dispatch(shift="srli\ta4,s4,0x2"),
        )
        for block in variants:
            with self.subTest(block=block):
                with self.assertRaises(audit.AuditError):
                    audit.audit_dispatch(block, "dispatch")

    def test_guest_store_symbols_must_be_exact_instructions(self) -> None:
        table = {
            "dirtygen_perf_guest_entry": 0x100,
            "dirtygen_perf_guest_unique_store": 0x104,
            "dirtygen_perf_guest_repeat_store": 0x108,
            "dirtygen_perf_trap_handler": 0x10c,
        }
        text = "\n".join((
            "00000100 <dirtygen_perf_guest_entry>:",
            " 100: 00000013 nop",
            "00000104 <dirtygen_perf_guest_unique_store>:",
            " 104: 00a5b023 sd a0,0(a1)",
            "00000108 <dirtygen_perf_guest_repeat_store>:",
            " 108: 00a5b023 sd a0,0(a1)",
            "0000010c <dirtygen_perf_trap_handler>:",
            " 10c: 00008067 ret",
        ))
        dispatch = ("addi a0,a0,0 # 104 "
                    "<dirtygen_perf_guest_unique_store>\n"
                    "addi a0,a0,0 # 108 <dirtygen_perf_guest_repeat_store>")
        with mock.patch.object(audit, "symbols", return_value=table):
            result = audit.audit_guest_store_contract(
                Path("test.elf"), text, "single", dispatch)
            self.assertEqual(result["store_instruction"], "sd")
            broken = text.replace("104: 00a5b023 sd", "104: 00000013 nop")
            with self.assertRaisesRegex(audit.AuditError, "not an RV64 store"):
                audit.audit_guest_store_contract(
                    Path("test.elf"), broken, "single", dispatch)

    def test_dedicated_trap_stack_layout_and_setup(self) -> None:
        single_symbols = {
            "dirtygen_perf_wp_trap_stack_bottom": 0x8000,
            "dirtygen_perf_wp_trap_stack_top": 0x9000,
        }
        single = "\n".join((
            "00000100 <hs_entry>:",
            " 100: 00000297 auipc t0,0 # 9000 <stack_alias>",
            " 104: 14029073 csrw\tsscratch,t0",
            " 106: 0000006f j 200 <dirtygen_perf_hs_start>",
            "00000108 <after>:", " 108: 00008067 ret",
        ))
        with mock.patch.object(audit, "symbols", return_value=single_symbols):
            self.assertEqual(audit.audit_trap_stack(
                Path("test.elf"), single, "single")["stack_count"], 1)
            single_symbols["dirtygen_perf_wp_trap_stack_top"] = 0xa000
            with self.assertRaisesRegex(audit.AuditError, "4 KiB"):
                audit.audit_trap_stack(Path("test.elf"), single, "single")

        mc_symbols = {
            "dirtygen_perf_mc_trap_stack_space": 0x10000,
            "dirtygen_perf_mc_trap_stack_end": 0x14000,
        }
        mc = "\n".join((
            "00000100 <_start>:",
            " 100: 00000297 auipc t0,0 # 10000 <stack_alias>",
            " 104: 00c21313 slli\tt1,tp,0xc",
            " 108: 006282b3 add\tt0,t0,t1",
            " 10c: 00001337 lui\tt1,0x1",
            " 110: 006282b3 add\tt0,t0,t1",
            " 114: 14029073 csrw\tsscratch,t0",
            " 116: 000000ef jal 200 <dirtygen_perf_mc_boot>",
            " 11a: 0000100f .word\t0x0000100f",
            " 11e: 30200073 mret",
            "00000118 <after>:", " 118: 00008067 ret",
        ))
        with mock.patch.object(audit, "symbols", return_value=mc_symbols):
            result = audit.audit_trap_stack(Path("test.elf"), mc, "mc")
            self.assertEqual((result["stack_count"], result["hart_stride"]),
                             (4, 4096))
            broken = mc.replace("slli\tt1,tp,0xc", "slli\tt1,tp,0xb")
            with self.assertRaises(audit.AuditError):
                audit.audit_trap_stack(Path("test.elf"), broken, "mc")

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
