from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import audit_dirtygen_wp_cost_timing_window as timing


def guest_fixture() -> tuple[str, dict[str, int]]:
    symbols = {
        "dirtygen_perf_hs_start": 0x80,
        "dirtygen_perf_guest_entry": 0x100,
        "dirtygen_perf_unique_timed_start": 0x110,
        "dirtygen_perf_guest_unique_store": 0x118,
        "dirtygen_perf_guest_complete": 0x124,
        "dirtygen_perf_timed_end": 0x130,
        "dirtygen_perf_trap_handler": 0x150,
    }
    text = "\n".join((
        " 080: 00000013 csrs hstatus,t0",
        " 084: 00000013 sret",
        " 100: 00000013 li s6,1",
        " 110: 00000013 rdcycle s4",
        " 114: 00000013 rdinstret s5",
        " 118: 00000013 sd t2,0(a0)",
        " 11c: 00000013 addi t0,t0,1",
        " 120: 00000013 bltu t0,a1,118",
        " 124: 00000013 fence rw,rw",
        " 128: 00000013 rdcycle t3",
        " 12c: 00000013 rdinstret t4",
        " 130: 00000013 sub a0,t3,s4",
        " 134: 00000013 sub a1,t4,s5",
        " 138: 00000013 mv a2,s4",
        " 13c: 00000013 mv a3,t3",
        " 140: 00000013 ecall",
        " 144: 00000013 unimp",
        " 150: 00000013 ret",
    ))
    return text, symbols


def counter_model() -> str:
    return "\n".join((
        "csr.readWrite(RegInit(False), CSR.MCOUNTINHIBIT, counterId)",
        "val MINH    = RegInit(False)",
        "val SINH    = RegInit(False)",
        "val UINH    = RegInit(False)",
        "val VSINH   = RegInit(False)",
        "val VUINH   = RegInit(False)",
        "cycle.value := cycle.value + (!cycle.mcountinhibit).asUInt",
        "instret.value := instret.value + anything",
    ))


class GuestWindowTest(unittest.TestCase):
    def test_real_window_shape(self) -> None:
        text, symbols = guest_fixture()
        result = timing.audit_guest_window_text(text, symbols)
        self.assertEqual(result["privilege_at_timestamps"], "VS")
        self.assertEqual(result["unique_store"], "0x0000000000000118")
        self.assertFalse(result["terminal_ecall_inside_workload"])

    def test_missing_or_reordered_timestamp_is_rejected(self) -> None:
        text, symbols = guest_fixture()
        variants = (
            text.replace("rdcycle s4", "nop"),
            text.replace("rdcycle t3", "rdinstret t3"),
        )
        for bad in variants:
            with self.subTest(bad=bad):
                with self.assertRaises(timing.TimingWindowError):
                    timing.audit_guest_window_text(bad, symbols)
        reordered = dict(symbols, dirtygen_perf_guest_unique_store=0x108)
        with self.assertRaisesRegex(timing.TimingWindowError, "out of order"):
            timing.audit_guest_window_text(text, reordered)

    def test_terminal_ecall_inside_window_is_rejected(self) -> None:
        text, symbols = guest_fixture()
        text = text.replace(" 120: 00000013 bltu t0,a1,118",
                            " 120: 00000013 ecall")
        with self.assertRaisesRegex(timing.TimingWindowError,
                                    "timed interval contains"):
            timing.audit_guest_window_text(text, symbols)


class ControlFlowTest(unittest.TestCase):
    def test_dead_counter_read_after_jump_is_not_reachable(self) -> None:
        text = "\n".join((
            " 100: 0000006f j 200 <dirtygen_perf_wp_trap_entry>",
            " 104: c0002ff3 rdcycle t6",
            " 108: 00000013 nop",
        ))
        symbols = {"hs_trap": 0x100, "dirtygen_perf_hs_start": 0x10c,
                   "dirtygen_perf_wp_trap_entry": 0x200}
        result = timing.audit_hs_trap_control_flow(text, symbols)
        self.assertEqual(result["reachable_counter_reads"], [])
        self.assertEqual(result["unreachable_legacy_counter_reads"],
                         ["0x0000000000000104"])

    def test_reachable_counter_read_is_rejected(self) -> None:
        text = "\n".join((
            " 100: 00000013 nop",
            " 104: c0002ff3 rdcycle t6",
            " 108: 0000006f j 200 <dirtygen_perf_wp_trap_entry>",
        ))
        symbols = {"hs_trap": 0x100, "dirtygen_perf_hs_start": 0x10c,
                   "dirtygen_perf_wp_trap_entry": 0x200}
        with self.assertRaises(timing.TimingWindowError):
            timing.audit_hs_trap_control_flow(text, symbols)

    def test_fault_instruction_order(self) -> None:
        dispatch = "\n".join((
            " 200: 00000013 amoor.d.aqrl a0,a5,(s2)",
            " 204: 00000013 fence rw,w",
            " 208: 62068073 .insn 4, 0x62068073",
            " 20c: 00000013 fence r,rw",
        ))
        resume = " 300: 10200073 sret"
        result = timing.audit_fault_instruction_order(dispatch, resume)
        self.assertEqual(result["pte_amo"], "0x0000000000000200")
        for old, new in (("fence rw,w", "nop"),
                         (".insn 4, 0x62068073", "nop"),
                         ("fence r,rw", "nop")):
            with self.subTest(old=old):
                with self.assertRaises(timing.TimingWindowError):
                    timing.audit_fault_instruction_order(
                        dispatch.replace(old, new), resume)
        with self.assertRaises(timing.TimingWindowError):
            timing.audit_fault_instruction_order(dispatch, resume.replace(
                "sret", "csrw sepc,a0"))

    def test_fault_helper_counter_read_is_rejected(self) -> None:
        blocks = {
            "trap": " 100: 00000013 nop",
            "dispatch": " 200: 00000013 rdcycle a0",
        }
        with self.assertRaisesRegex(timing.TimingWindowError,
                                    "reads counters"):
            timing.audit_no_fault_counter_reads(blocks)


class CounterConfigurationTest(unittest.TestCase):
    @staticmethod
    def fixture() -> tuple[str, dict[str, int], list[str]]:
        text = "\n".join((
            " 000: 00000013 csrr t0,mhartid",
            " 004: 00000013 bnez t0,020 <park_hart>",
            " 008: 00000013 li t0,5",
            " 00c: 00000013 csrs mcounteren,t0",
            " 010: 00000013 csrs hcounteren,t0",
            " 014: 00000013 ret",
        ))
        return text, {"reset_vector": 0, "park_hart": 0x20}, [
            "TestBench", "--cpu-count", "1", "--with-isa",
            "h,svadu,shdlt,zicntr"]

    def test_counter_access_and_clear_filters(self) -> None:
        text, symbols, command = self.fixture()
        result = timing.audit_counter_configuration_text(
            text, symbols, counter_model(), command)
        self.assertEqual(result["enabled_bits"], ["CY", "IR"])
        self.assertFalse(result["smcntrpmf_advertised"])
        self.assertEqual(result["forbidden_counter_csr_writes"], [])

    def test_missing_permission_or_inhibit_write_is_rejected(self) -> None:
        text, symbols, command = self.fixture()
        variants = (
            text.replace("li t0,5", "li t0,1"),
            text.replace(" 014: 00000013 ret",
                         " 014: 00000013 csrw mcountinhibit,t0"),
            text.replace(" 014: 00000013 ret",
                         " 014: 00000013 csrw mcyclecfg,t0"),
        )
        for bad in variants:
            with self.subTest(bad=bad):
                with self.assertRaises(timing.TimingWindowError):
                    timing.audit_counter_configuration_text(
                        bad, symbols, counter_model(), command)

    def test_missing_model_reset_evidence_is_rejected(self) -> None:
        text, symbols, command = self.fixture()
        with self.assertRaisesRegex(timing.TimingWindowError,
                                    "model reset"):
            timing.audit_counter_configuration_text(
                text, symbols, counter_model().replace(
                    "val VSINH   = RegInit(False)", ""), command)


class InputProtectionTest(unittest.TestCase):
    def test_elf_hash_drift_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.elf"
            path.write_bytes(b"elf")
            with self.assertRaisesRegex(timing.TimingWindowError,
                                        "ELF hash differs"):
                timing._require_hash(path, "wrong", "ELF")

    def test_e0_e1_artifact_drift_is_rejected(self) -> None:
        records = []
        for block in ("E0", "E1"):
            for value in timing.VALUES:
                sources = []
                for backend in timing.BACKENDS:
                    sources.append({
                        "backend": backend, "elf": f"{value}-{backend}",
                        "elf_sha256": f"elf-{value}-{backend}",
                        "workload_sha256": "work", "timed_window_sha256": "timed",
                        "configuration_fingerprint": "config", "command": [],
                    })
                records.append({"block": block, "value": value,
                                "sources": sources})
        self.assertEqual(len(timing._artifact_records(records)), 8)
        broken = copy.deepcopy(records)
        broken[-1]["sources"][0]["timed_window_sha256"] = "drift"
        with self.assertRaisesRegex(timing.TimingWindowError,
                                    "timed_window_sha256"):
            timing._artifact_records(broken)

    def test_existing_output_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(timing.TimingWindowError,
                                        "refusing to overwrite"):
                timing.write_outputs(Path(directory), {}, "")


if __name__ == "__main__":
    unittest.main()
