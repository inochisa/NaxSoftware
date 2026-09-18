from __future__ import annotations

import copy
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import audit_dirtygen_wp_epoch as audit
import dirtygen_epoch_report as legacy
import dirtygen_wp_epoch_report as report
from tests.test_dirtygen_epoch_report import mc_document, trace_lines


def slot_fixture() -> tuple[dict, dict, dict]:
    samples = {
        "profile": "mc", "hart_count": 2,
        "samples": [{
            "harts": [{"hart": 0, "idx_after": 2},
                      {"hart": 1, "idx_after": 1}],
        }],
    }
    layout = {"log_bases": [0x1000, 0x2000]}
    trace = {"lifecycles": [
        {"sample": 0, "hart": 0, "address": "0x0000000000001000",
         "terminal_state": "committed"},
        {"sample": 0, "hart": 0, "address": "0x0000000000001008",
         "terminal_state": "committed"},
        {"sample": 0, "hart": 1, "address": "0x0000000000002000",
         "terminal_state": "committed"},
        # A superseded attempt may use a slot that a later commit reuses.
        {"sample": 0, "hart": 0, "address": "0x0000000000001008",
         "terminal_state": "superseded"},
    ]}
    return trace, samples, layout


def single_reset_block() -> str:
    return "\n".join((
        "jal <dirtygen_epoch_copy_log>",
        "jal <dirtygen_epoch_normalize_log>",
        "jal <dirtygen_wp_rearm_from_bitmap>",
        "fence\trw,w", ".insn\t4, 0x620", "fence\tr,rw",
        "csrw\t0x681,a0", "csrw\t0x682,a0", "csrw\t0x681,a1",
        "csrr\ta0,0x682", "fence\trw,rw",
    ))


def mc_reset_block() -> str:
    return "\n".join((
        "jal <dirtygen_epoch_copy_log>",
        "jal <dirtygen_epoch_normalize_log>",
        "jal <dirtygen_wp_rearm_from_bitmap>",
        "fence\trw,w", ".insn\t4, 0x620", "amoadd.d.aqrl a0,a1,(a2)",
        "fence\trw,w", "csrw\t0x681,a0", "csrw\t0x682,a0",
        "csrw\t0x681,a1", "csrr\ta0,0x682",
        "amoadd.d.aqrl a0,a1,(a2)", "fence\trw,w",
        "amoadd.d.aqrl a0,a1,(a2)",
    ))


def discovery_cfg(copy_target: str = "120", normalize_target: str = "108") -> str:
    # Deliberately place rearm before normalize in address/text order. The
    # runtime edges still require copy -> normalize -> rearm.
    return "\n".join((
        "  100:\t000000ef\tjal\t300 <dirtygen_epoch_copy_log>",
        f"  104:\t0000006f\tj\t{copy_target} <local_copy_return>",
        "  108:\t000000ef\tjal\t340 <dirtygen_wp_rearm_from_bitmap>",
        "  10c:\t00008067\tret",
        "  120:\t000000ef\tjal\t320 <dirtygen_epoch_normalize_log>",
        f"  124:\t0000006f\tj\t{normalize_target} <local_normalize_return>",
    ))


class SlotCoverageTest(unittest.TestCase):
    def test_exact_prefix_accepts_reused_superseded_slot(self) -> None:
        trace, samples, layout = slot_fixture()
        result = report.validate_shdlt_slot_coverage(trace, samples, layout)
        self.assertEqual(result[0]["harts"][0]["committed_slots"], [0, 1])
        self.assertEqual(result[0]["harts"][1]["committed_slots"], [0])

    def test_duplicate_gap_and_outside_index_are_rejected(self) -> None:
        for addresses in ((0x1000, 0x1000), (0x1000, 0x1010)):
            trace, samples, layout = slot_fixture()
            committed = [row for row in trace["lifecycles"]
                         if row["hart"] == 0 and
                         row["terminal_state"] == "committed"]
            for row, address in zip(committed, addresses):
                row["address"] = hex(address)
            with self.subTest(addresses=addresses):
                with self.assertRaisesRegex(report.ReportError,
                                            "do not cover"):
                    report.validate_shdlt_slot_coverage(
                        trace, samples, layout)

    def test_invalid_attribution_and_address_are_rejected(self) -> None:
        trace, samples, layout = slot_fixture()
        trace["lifecycles"][0]["hart"] = 2
        with self.assertRaisesRegex(report.ReportError, "attribution"):
            report.validate_shdlt_slot_coverage(trace, samples, layout)
        trace, samples, layout = slot_fixture()
        trace["lifecycles"][0]["address"] = "not-an-address"
        with self.assertRaisesRegex(report.ReportError, "invalid address"):
            report.validate_shdlt_slot_coverage(trace, samples, layout)


class LifecycleDelegationTest(unittest.TestCase):
    def normalized(self) -> tuple[dict, dict]:
        layout = {"harts": 2, "epoch_start": 0x100, "epoch_end": 0x104,
                  "timed_start": 0x40, "timed_end": 0x80,
                  "pte_base": 0x81005080,
                  "tracked_physical": 0x81200000,
                  "log_bases": [0x82010000, 0x82810000]}
        document = mc_document("shdlt-log")
        for sample in document["samples"]:
            sample["pte_cas_attempts"] = 2
            sample["cas_retries"] = 1
        for row in document["harts"]:
            if row["hart"] == 1:
                row["pte_cas_attempts"] = 1
                row["cas_retries"] = 1
        normalized = legacy.validate_console(
            document, "mc", "same-pte", None, 2, "shdlt-log")
        normalized.update({"backend": "shdlt", "workload": "same-pte",
                           "hart_count": 2})
        return normalized, layout

    def check(self, lines: list[str], samples: dict, layout: dict) -> dict:
        with mock.patch.object(report.legacy, "symbol_values", return_value={}), \
             mock.patch.object(report.legacy, "trace_layout",
                               return_value=layout):
            return report.check_trace(iter(lines), samples, Path("unused"))

    def test_valid_superseded_lifecycle_is_excluded_from_index(self) -> None:
        samples, layout = self.normalized()
        checked = self.check(
            trace_lines(samples, "shdlt-log", layout, 1), samples, layout)
        self.assertEqual(checked["totals"]["superseded"], 6)
        for sample in checked["slot_coverage"]:
            self.assertEqual(sample["harts"][0]["committed_slots"], [0])
            self.assertEqual(sample["harts"][1]["committed_slots"], [])

    def test_open_duplicate_and_architectural_superseded_are_rejected(self) -> None:
        samples, layout = self.normalized()
        base = trace_lines(samples, "shdlt-log", layout, 1)
        first_superseded = next(
            index for index, line in enumerate(base)
            if line.endswith(" superseded"))
        variants = []
        variants.append([line for index, line in enumerate(base)
                         if index != first_superseded])
        variants.append(base + [base[first_superseded]])
        architectural = list(base)
        architectural.insert(first_superseded + 1,
            f"rv mmu store 1 {layout['log_bases'][1]:016x} 8 "
            f"{legacy.TRACKED_GPA:016x} 0")
        variants.append(architectural)
        for lines in variants:
            with self.assertRaises(report.ReportError):
                self.check(lines, samples, layout)


class StaticShdltOrderTest(unittest.TestCase):
    def test_discovery_cfg_follows_runtime_not_text_order(self) -> None:
        result = audit.audit_shdlt_discovery_control_flow(discovery_cfg())
        self.assertTrue(result["copy_reaches_normalize"])
        self.assertTrue(result["normalize_reaches_common_rearm"])

    def test_discovery_cfg_rejects_bypassed_stage(self) -> None:
        with self.assertRaisesRegex(audit.AuditError,
                                    "copy_log cannot reach normalize_log"):
            audit.audit_shdlt_discovery_control_flow(
                discovery_cfg(copy_target="108"))
        with self.assertRaisesRegex(audit.AuditError,
                                    "normalize_log cannot reach common rearm"):
            audit.audit_shdlt_discovery_control_flow(
                discovery_cfg(normalize_target="10c"))

    def test_freeze_index_and_completion_order_pass(self) -> None:
        dispatch = ("csrr\ta0,0x681\nandi\ta0,a0,-2\ncsrw\t0x681,a0\n"
                    "fence\trw,rw\njal <dirtygen_perf_mc_record_trap>")
        record = "csrr\ta0,0x682\nfence\trw,w\nsd a0,0(a1)"
        result = audit.audit_shdlt_freeze_blocks(dispatch, "mc", record)
        self.assertTrue(result["completion_release_after_index"])

    def test_missing_freeze_fence_is_rejected(self) -> None:
        dispatch = ("csrr\ta0,0x681\nandi\ta0,a0,-2\ncsrw\t0x681,a0\n"
                    "jal <dirtygen_perf_mc_record_trap>")
        with self.assertRaises(audit.AuditError):
            audit.audit_shdlt_freeze_blocks(
                dispatch, "mc", "csrr\ta0,0x682\nfence\trw,w")

    def test_single_reset_requires_hfence_before_index_and_restart(self) -> None:
        self.assertTrue(audit.audit_shdlt_reset_block(
            single_reset_block(), "single")["index_reset_after_hfence"])
        early = single_reset_block().replace(
            "fence\trw,w\n.insn\t4, 0x620\nfence\tr,rw\n"
            "csrw\t0x681,a0\ncsrw\t0x682,a0",
            "csrw\t0x681,a0\ncsrw\t0x682,a0\n"
            "fence\trw,w\n.insn\t4, 0x620\nfence\tr,rw", 1)
        with self.assertRaises(audit.AuditError):
            audit.audit_shdlt_reset_block(early, "single")
        restart_first = single_reset_block().replace(
            "csrw\t0x681,a0\ncsrw\t0x682,a0\ncsrw\t0x681,a1",
            "csrw\t0x681,a0\ncsrw\t0x681,a1\ncsrw\t0x682,a0", 1)
        with self.assertRaises(audit.AuditError):
            audit.audit_shdlt_reset_block(restart_first, "single")

    def test_mc_reset_ack_must_precede_resume(self) -> None:
        self.assertTrue(audit.audit_shdlt_reset_block(
            mc_reset_block(), "mc")["reset_ack_before_resume"])
        broken = mc_reset_block().replace(
            "amoadd.d.aqrl a0,a1,(a2)\nfence\trw,w\n"
            "amoadd.d.aqrl a0,a1,(a2)",
            "fence\trw,w\namoadd.d.aqrl a0,a1,(a2)\n"
            "amoadd.d.aqrl a0,a1,(a2)", 1)
        with self.assertRaises(audit.AuditError):
            audit.audit_shdlt_reset_block(broken, "mc")


if __name__ == "__main__":
    unittest.main()
