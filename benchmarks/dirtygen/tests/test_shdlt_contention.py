#!/usr/bin/env python3
"""Focused accounting tests for physical/architectural SHDLT separation."""

import sys
import unittest
import copy
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from tools.analysis.shdlt_contention import AttributionError, parse_trace, summarize
from tools.shared.input_files import read

CASE = read(Path(__file__).parent / "data/audits/contention.yaml")
LAYOUT = CASE["layout"]
HART_STRIDE, LOG_BASE, PTE_BASE, TRACKED_GPA = (
    LAYOUT["hart_stride"], LAYOUT["log_base"], CASE["pte_base"], LAYOUT["tracked_gpa"])


def fixture():
    physical = {
        (0, 1, 1): dict(sample=0, hart=0, source=1, attempt=1, cycle=10,
                        address=LOG_BASE, length=8, data=TRACKED_GPA,
                        error=0, states=["pending", "committed"]),
        (1, 1, 1): dict(sample=0, hart=1, source=1, attempt=1, cycle=11,
                        address=LOG_BASE + HART_STRIDE, length=8,
                        data=TRACKED_GPA, error=0,
                        states=["pending", "superseded"]),
    }
    cas = {
        (0, 1, 1): dict(sample=0, hart=0, source=1, attempt=1, cycle=12,
                        accepted_cycle=11,
                        address=PTE_BASE, length=8, expected=0x57,
                        desired=0xd7, observed=0x57, error=0, updated=1),
        (1, 1, 1): dict(sample=0, hart=1, source=1, attempt=1, cycle=13,
                        accepted_cycle=11,
                        address=PTE_BASE, length=8, expected=0x57,
                        desired=0xd7, observed=0xd7, error=0, updated=0),
    }
    stores = defaultdict(Counter)
    stores[0][(0, LOG_BASE, 8, TRACKED_GPA, 0)] = 1
    stores[0][(0, PTE_BASE, 8, 0xd7, 0)] = 1
    accepts = defaultdict(list)
    for hart in (0, 1):
        accepts[0].append(dict(hart=hart, logger=1, cas=0))
        accepts[0].append(dict(hart=hart, logger=1, cas=1,
                               expected=0x57, data=0xd7))
    doc = {"samples": [{
        "sample": 0, "warmup": 0, "baseline": "B3", "workload": "SAME_PTE",
        "hart_count": 2, "status": 0, "distinct_dirty_pages": 1,
        "total_operations": 2, "completion_cycles": 100,
        "harts": [dict(hart=0, idx_before=0, idx_delta=1, valid_log_entries=1,
                       d_transitions=1, pte_cas_attempts=1),
                  dict(hart=1, idx_before=0, idx_delta=0, valid_log_entries=0,
                       d_transitions=0, pte_cas_attempts=1)]}]}
    return doc, (physical, cas, stores, accepts, defaultdict(int), True)


class ContentionTests(unittest.TestCase):
    def test_relocated_layout_and_other_winner(self):
        doc, events = copy.deepcopy(fixture())
        layout = dict(LAYOUT, log_base=LAYOUT["log_base"] + 0x1000000)
        for index in (0, 1):
            moved = {}
            for (hart, source, attempt), event in events[index].items():
                event["hart"] = 1 - hart
                if index == 0:
                    event["address"] = layout["log_base"] + (1 - hart) * layout["hart_stride"]
                moved[(1 - hart, source, attempt)] = event
            events[index].clear()
            events[index].update(moved)
        stores = Counter()
        for (hart, address, width, value, error), count in events[2][0].items():
            if address == LOG_BASE + hart * HART_STRIDE:
                address = layout["log_base"] + (1 - hart) * layout["hart_stride"]
            stores[(1 - hart, address, width, value, error)] = count
        events[2][0] = stores
        for event in events[3][0]:
            event["hart"] = 1 - event["hart"]
        for hart in doc["samples"][0]["harts"]:
            hart["hart"] = 1 - hart["hart"]
        row = summarize(doc, events, layout)[0]
        self.assertEqual(row["valid_log_commits"], 1)
        self.assertEqual(row["superseded_physical_writes"], 1)
        self.assertEqual(row["per_hart"][1]["valid_log_commits"], 1)

    def test_confirmed_loser_and_valid_prefix(self):
        doc, events = fixture()
        row = summarize(doc, events, LAYOUT)[0]
        self.assertEqual((row["physical_log_write_attempts"],
                          row["physical_log_write_successes"],
                          row["valid_log_commits"],
                          row["superseded_physical_writes"]), (2, 2, 1, 1))
        self.assertEqual((row["same_pte_cas_contention"],
                          row["same_pte_cas_mismatch"],
                          row["same_pte_unknown_mismatch"]), (1, 1, 0))
        self.assertEqual(row["physical_write_amplification"], 2)

    def test_old_trace_does_not_invent_request_acceptance(self):
        doc, events = fixture()
        events = (*events[:3], defaultdict(list), events[4], False)
        row = summarize(doc, events, LAYOUT)[0]
        self.assertIsNone(row["physical_log_write_attempts"])
        self.assertIsNone(row["same_pte_cas_contention"])
        self.assertEqual(row["pte_cas_attempts"], 2)  # Existing HPM handshake counter.

    def test_causal_mismatch_without_request_overlap_is_not_contention(self):
        doc, events = fixture()
        events[1][(1, 1, 1)]["accepted_cycle"] = 13
        row = summarize(doc, events, LAYOUT)[0]
        self.assertEqual(row["same_pte_cas_mismatch"], 1)
        self.assertEqual(row["same_pte_cas_contention"], 0)

    def test_unknown_mismatch_is_not_asserted_as_contention(self):
        doc, events = fixture()
        events[1][(1, 1, 1)]["observed"] = 0x157
        row = summarize(doc, events, LAYOUT)[0]
        self.assertEqual(row["same_pte_cas_contention"], 0)
        self.assertEqual(row["same_pte_unknown_mismatch"], 1)

    def test_missing_architectural_store_is_not_a_commit(self):
        doc, events = fixture()
        del events[2][0][(0, LOG_BASE, 8, TRACKED_GPA, 0)]
        with self.assertRaises(AttributionError):
            summarize(doc, events, LAYOUT)

    def test_unproven_multiple_drain_is_not_silently_summed(self):
        doc, events = fixture()
        doc["samples"][0]["harts"][0]["idx_before"] = 1
        with self.assertRaises(AttributionError):
            summarize(doc, events, LAYOUT)

    def test_pending_prewrite_cannot_pass_final_drain(self):
        doc, events = fixture()
        events[0][(1, 1, 1)]["states"] = ["pending"]
        with self.assertRaises(AttributionError):
            summarize(doc, events, LAYOUT)

    def test_mismatch_cannot_publish_index(self):
        doc, events = fixture()
        doc["samples"][0]["harts"][1]["idx_delta"] = 1
        with self.assertRaises(AttributionError):
            summarize(doc, events, LAYOUT)

    def test_log_failure_is_not_a_pte_update(self):
        doc, events = fixture()
        del events[0][(1, 1, 1)]
        del events[1][(1, 1, 1)]
        events[0][(1, 1, 1)] = dict(sample=0, hart=1, source=1, attempt=1,
                                      cycle=11, address=LOG_BASE + HART_STRIDE,
                                      length=8, data=TRACKED_GPA, error=1,
                                      states=["error"])
        events[2][0][(1, LOG_BASE + HART_STRIDE, 8, TRACKED_GPA, 1)] = 1
        events[3].clear()
        events = (*events[:5], False)
        doc["samples"][0]["harts"][1]["pte_cas_attempts"] = 0
        row = summarize(doc, events, LAYOUT)[0]
        self.assertEqual(row["physical_log_write_failures"], 1)
        self.assertEqual(row["pte_cas_success_d01"], 1)

    def test_cas_error_after_prewrite_is_not_valid_commit(self):
        doc, events = fixture()
        del events[0][(1, 1, 1)]
        del events[1][(1, 1, 1)]
        events[1][(0, 1, 1)]["error"] = 1
        events[1][(0, 1, 1)]["updated"] = 0
        del events[2][0][(0, PTE_BASE, 8, 0xd7, 0)]
        events[2][0][(0, PTE_BASE, 8, 0xd7, 1)] = 1
        doc["samples"][0]["harts"][0]["idx_delta"] = 0
        doc["samples"][0]["harts"][0]["valid_log_entries"] = 0
        doc["samples"][0]["harts"][0]["d_transitions"] = 0
        doc["samples"][0]["harts"][1]["pte_cas_attempts"] = 0
        events = (*events[:5], False)
        row = summarize(doc, events, LAYOUT)[0]
        self.assertEqual(row["cas_error_after_prewrite"], 1)
        self.assertEqual(row["valid_log_commits"], 0)
        self.assertEqual(row["physical_log_write_successes"], 1)

    def test_request_is_counted_on_handshake_and_redo_is_separate(self):
        lines = []
        for sample in range(6):
            lines += ["rv commit 0 0000000000000100 00000013\n",
                      "rv mmu update-accept 0 1 10 0000000082010000 8 0000000000000000 0000000000010000 1 0\n",
                      "rv mmu update-redo 0 1 11 0\n",
                      "rv commit 0 0000000000000104 00000013\n"]
        result = parse_trace(lines, {"start": 0x100,
                                     "end": 0x104}, 1, 6)
        self.assertTrue(result[-1])
        self.assertEqual(sum(value for key, value in result[4].items() if isinstance(key, int)), 6)

    def test_repeated_accept_without_response_is_rejected(self):
        lines = ["rv commit 0 0000000000000100 00000013\n",
                 "rv mmu update-accept 0 1 10 0000000082010000 8 0000000000000000 0000000000010000 1 0\n",
                 "rv mmu update-accept 0 1 11 0000000082010000 8 0000000000000000 0000000000010000 1 0\n"]
        with self.assertRaises(AttributionError):
            parse_trace(lines, {"start": 0x100,
                                "end": 0x104}, 1, 6)

    def test_cas_request_redo_is_not_a_terminal_attempt(self):
        lines = []
        for sample in range(6):
            lines += ["rv commit 0 0000000000000100 00000013\n",
                      "rv mmu update-accept 0 1 10 0000000081005080 8 0000000000000057 00000000000000d7 1 1\n",
                      "rv mmu update-redo 0 1 11 1\n",
                      "rv mmu update-accept 0 1 12 0000000081005080 8 0000000000000057 00000000000000d7 1 1\n",
                      f"rv mmu pte-cas 0 1 {sample + 1} 13 0000000081005080 8 0000000000000057 00000000000000d7 0000000000000057 0 1\n",
                      "rv commit 0 0000000000000104 00000013\n"]
        result = parse_trace(lines, {"start": 0x100,
                                     "end": 0x104}, 1, 6)
        self.assertEqual(result[4][(0, "cas")], 1)
        self.assertEqual(result[1][(0, 1, 1)]["accepted_cycle"], 12)

    def test_malformed_accept_is_not_downgraded_to_old_trace(self):
        with self.assertRaises(AttributionError):
            parse_trace(["rv mmu update-accept malformed\n"],
                        {"start": 0x100,
                         "end": 0x104}, 1, 6)


if __name__ == "__main__":
    unittest.main()
