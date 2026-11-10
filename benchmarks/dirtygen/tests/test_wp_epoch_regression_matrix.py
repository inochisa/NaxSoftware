from __future__ import annotations

import copy
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.test_epoch_report import mc_document, trace_lines
from tests.test_wp_epoch_compare import pair_item
from tests.test_wp_epoch_timing import v2_document

from tools.reporting import epoch as legacy
from tools.analysis import wp_epoch_compare as compare
from tools.reporting import wp_epoch as v1
from tools.reporting import wp_epoch_timing as v2
from tools.campaigns import wp_epoch as campaign


def validate_single(document: dict) -> None:
    v2.validate_console(document, "single", "repeat", 8, 1, "wp-dirty")


def validate_mc(document: dict) -> None:
    v2.validate_console(document, "mc", "same-pte", None, 2, "wp-dirty")


class FirmwareOracleNegativeMatrixTest(unittest.TestCase):
    def test_fault_and_restore_evidence_fields_are_rejected(self) -> None:
        mutations = {
            "wrong-gpa": ("fault_gpa_errors", 1),
            "wrong-pc-or-sepc": ("fault_sepc_errors", 1),
            "invalid-pte-or-w1d0": ("fault_pte_errors", 1),
            "missing-register-restore": ("register_errors", 1),
            "unexpected-cause-status": ("status", 1),
        }
        for name, (field, value) in mutations.items():
            with self.subTest(case=name):
                document = v2_document()
                document["samples"][0][field] = value
                with self.assertRaises(v2.ReportError):
                    validate_single(document)


    def test_reported_wp_hpm_failure_is_rejected(self) -> None:
        mc_fields = (
            "d_transitions", "committed_appends",
            "pte_cas_attempts", "cas_retries", "logger_event_errors",
        )
        for field in mc_fields:
            with self.subTest(profile="mc", field=field):
                document = v2_document("mc")
                document["samples"][0][field] = 1
                document["samples"][0]["status"] = 1
                with self.assertRaises(v2.ReportError):
                    validate_mc(document)


    def test_every_common_error_field_is_rejected(self) -> None:
        for field in v1.ERROR_FIELDS:
            with self.subTest(profile="single", field=field):
                document = v2_document()
                document["samples"][0][field] = 1
                with self.assertRaises(v2.ReportError):
                    validate_single(document)
            with self.subTest(profile="mc", field=field):
                document = v2_document("mc")
                document["samples"][0][field] = 1
                with self.assertRaises(v2.ReportError):
                    validate_mc(document)
        document = v2_document("mc")
        document["samples"][0]["sync_errors"] = 1
        with self.assertRaises(v2.ReportError):
            validate_mc(document)


    def test_zero_fault_ratio_is_null(self) -> None:
        self.assertEqual(v1.wp_fault_metrics(0, (0, 0)), {
            "wp_faults": 0,
            "wp_unique_dirty_pages": 0,
            "wp_duplicate_faults": 0,
            "faults_per_unique_dirty_page": None,
            "duplicate_fault_ratio": None,
        })


class TraceNegativeMatrixTest(unittest.TestCase):
    def wp_samples(self) -> dict:
        return v2.validate_console(
            v2_document(), "single", "repeat", 8, 1, "wp-dirty")

    def check_wp(self, line: str) -> None:
        layout = {"harts": 1, "epoch_start": 1, "epoch_end": 2,
                  "timed_start": 3, "timed_end": 4}
        with mock.patch.object(v1.legacy, "symbol_values", return_value={}), \
             mock.patch.object(v1.legacy, "trace_layout",
                               return_value=layout):
            v2.check_trace(io.StringIO(line + "\n"), self.wp_samples(),
                           Path("unused"))

    def test_rvls_failures_and_all_implicit_events_are_rejected(self) -> None:
        variants = (
            "RVLS mismatch: forced negative",
            "attribution error: forced negative",
            "residual mmuStoreQueue: 1",
            "residual PTE CAS: 1",
            "missing PTE CAS reservation",
            "rv mmu pte-cas 0 1 1 1 1000 8 1 2 1 0 1",
            "rv mmu physical-store 0 1 1 1 1000 8 1 0 pending",
            "rv mmu store 0 1000 8 1 0",
        )
        for line in variants:
            with self.subTest(line=line):
                with self.assertRaises(v2.ReportError):
                    self.check_wp(line)

    def test_shdlt_open_and_duplicate_lifecycles_are_rejected(self) -> None:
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
        samples = legacy.validate_console(
            document, "mc", "same-pte", None, 2, "shdlt-log")
        samples.update({"backend": "shdlt", "workload": "same-pte",
                        "hart_count": 2})
        base = trace_lines(samples, "shdlt-log", layout, 1)
        terminal = next(index for index, line in enumerate(base)
                        if line.endswith(" superseded"))
        for lines in ([line for index, line in enumerate(base)
                       if index != terminal], base + [base[terminal]]):
            with self.assertRaises(v1.ReportError):
                with mock.patch.object(v1.legacy, "symbol_values",
                                       return_value={}), \
                     mock.patch.object(v1.legacy, "trace_layout",
                                       return_value=layout):
                    v1.check_trace(iter(lines), samples, Path("unused"))


class ComparisonNegativeMatrixTest(unittest.TestCase):
    def test_rvls_cannot_use_trace_disabled_evidence(self) -> None:
        samples = v2.validate_console(
            v2_document(), "single", "repeat", 8, 1, "wp-dirty")
        source = {
            "mode": "rvls", "trace_mode": "disabled",
            "trace_requested": False, "trace_generated": False,
        }
        with self.assertRaisesRegex(compare.ComparisonError,
                                    "mode and trace policy"):
            compare._validate_trace(
                source, {"trace": v2.trace_not_collected(samples)})

    def test_backend_pair_compatibility_fields_are_independent(self) -> None:
        fields = {
            "mode": "rvls", "block": "E1", "profile": "mc",
            "workload": "unique", "value": 9, "hart_count": 2,
            "seed": 3, "heads": {"drift": 1},
            "gitlinks": {"drift": 1}, "source_fingerprint": "drift",
            "configuration_fingerprint": "drift",
            "workload_sha256": "drift", "timed_window_sha256": "drift",
            "address_layout": {"drift": 1},
            "cpu_configuration": {"drift": 1}, "trace_mode": "required",
        }
        for field, value in fields.items():
            with self.subTest(field=field):
                pair = {backend: pair_item(backend)
                        for backend in ("wp-dirty", "shdlt")}
                pair["shdlt"]["metadata"][field] = value
                with self.assertRaises(compare.ComparisonError):
                    compare.compare_pair(pair)

    def test_backend_identity_and_output_overwrite_are_rejected(self) -> None:
        pair = {backend: pair_item(backend)
                for backend in ("wp-dirty", "shdlt")}
        pair["wrong-backend"] = pair.pop("shdlt")
        with self.assertRaises(compare.ComparisonError):
            compare.compare_pair(pair)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "comparison"
            output.mkdir()
            with self.assertRaisesRegex(compare.ComparisonError, "overwrite"):
                compare.write_comparison({"groups": []}, output)

    def test_unsafe_resume_states_and_fingerprint_are_rejected(self) -> None:
        pairs = campaign.pair_schedule("canary")
        manifest = {
            "schema": campaign.SCHEMA, "status": "running",
            "selection_set": "canary",
            "campaign_fingerprint": "fingerprint",
            "execution_groups": [group.record() for group in
                                 campaign.execution_groups("canary", pairs)],
            "pairs": [pairs[0].record()],
        }
        for state in ("running", "failed"):
            broken = copy.deepcopy(manifest)
            broken["pairs"][0]["status"] = state
            with self.assertRaises(campaign.CampaignError):
                campaign.validate_resume(broken, "fingerprint", pairs)
        with self.assertRaises(campaign.CampaignError):
            campaign.validate_resume(manifest, "drift", pairs)


if __name__ == "__main__":
    unittest.main()
