from __future__ import annotations

import unittest

from tools.reporting import wp_epoch as report


def valid_document(backend: str = "wp-dirty") -> dict:
    backend_name, runtime = report.BACKENDS[backend]
    begin = {
        "abi": 1, "harvest_backend": backend_name, "runtime_mode": runtime,
        "pattern": "REPEAT", "hart_count": 1, "tracked_pages": 128,
        "dirty_pages": 1, "operations": 8, "samples": 6,
    }
    samples = []
    for ordinal in range(6):
        row = {name: 0 for name in report.SINGLE_SAMPLE_FIELDS}
        row.update({
            "sample": ordinal, "warmup": int(ordinal == 0),
            "repetition": 0 if ordinal == 0 else ordinal - 1,
            "pattern": "REPEAT", "harvest_backend": backend_name,
            "runtime_mode": runtime, "hart_count": 1,
            "tracked_pages": 128, "dirty_pages": 1, "operations": 8,
            "workload_cycle_start": 100, "workload_cycle_end": 110,
            "workload_cycles": 10, "epoch_cycles": 10,
            "actual_cause": 10,
            "canonical_dirty_pages": 1, "expected_bitmap0": 1,
            "canonical_bitmap0": 1, "hfence_acks": 1, "reset_acks": 1,
            "rearm_pages": 1, "reprotect_pages": 1,
        })
        if backend == "wp-dirty":
            row.update({"wp_faults": 1, "unique_faults": 1,
                        "pte_transitions": 1, "fault_hfences": 1,
                        "retry_count": 1})
        else:
            row.update({"raw_log_entries": 1, "committed_log_entries": 1})
        samples.append(row)
    return {"begin": begin, "samples": samples, "harts": [],
            "end": {"samples": 6, "failures": 0, "status": 0},
            "order": [("sample", index, None) for index in range(6)]}


class OracleTest(unittest.TestCase):
    def test_mixed_pte_error_is_rejected(self) -> None:
        document = valid_document()
        document["samples"][0]["fault_pte_errors"] = 1
        with self.assertRaises(report.ReportError):
            report.validate_console(document, "single", "repeat", 8, 1,
                                    "wp-dirty")

    def test_single_duplicate_fault_is_rejected(self) -> None:
        document = valid_document()
        document["samples"][2].update(
            {"wp_faults": 2, "duplicate_faults": 1, "fault_hfences": 2,
             "retry_count": 2, "status": 1})
        with self.assertRaises(report.ReportError):
            report.validate_console(document, "single", "repeat", 8, 1,
                                    "wp-dirty")

    def test_missing_next_epoch_fault_is_rejected(self) -> None:
        document = valid_document()
        document["samples"][4].update(
            {"wp_faults": 0, "unique_faults": 0, "pte_transitions": 0,
             "fault_hfences": 0, "retry_count": 0, "status": 1})
        with self.assertRaises(report.ReportError):
            report.validate_console(document, "single", "repeat", 8, 1,
                                    "wp-dirty")

    def test_wp_logger_or_scan_activity_is_rejected(self) -> None:
        for field in ("raw_log_entries", "pte_entries_scanned"):
            document = valid_document()
            document["samples"][1][field] = 1
            document["samples"][1]["status"] = 1
            with self.assertRaises(report.ReportError):
                report.validate_console(document, "single", "repeat", 8, 1,
                                        "wp-dirty")


if __name__ == "__main__":
    unittest.main()
