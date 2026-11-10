"""Direct tests for the random firmware identity, parser and run matrix."""

import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

from tools.audits import audit_dirtygen_h1_random_elf as static
from tools.reporting import dirtygen_h1_random_report as report
from tools.reporting import dirtygen_wp_measurement_report as old_measurement
from tools.inputs import prepare_dirtygen_h1_random_input as prepare_input
from tools.inputs import prepare_dirtygen_h1_random_phase2 as phase2

BENCH = Path(__file__).resolve().parents[1]
FROZEN = (BENCH / "build/wp-dirty/h1-random-burst-v1-20261010/"
          "phase1-sequences/uniform_random-ws2")


def identity(row, frozen, reference=False):
    meta = frozen["meta"]
    row.update(workload_seed=2, simulation_seed=2, generator_version=1)
    if not reference:
        row.update(burst_x_min=1, burst_x_max=8)
    digest = bytes.fromhex(meta["sequence_sha256"])
    for i in range(4):
        row[f"sequence_sha256_{i}"] = int.from_bytes(digest[i * 8:i * 8 + 8],
                                                       "little")


def epoch_document(frozen, backend="WP_DIRTY"):
    meta = frozen["meta"]
    bitmap = frozen["bitmap"]
    dirty = sum(word.bit_count() for word in bitmap)
    begin = dict.fromkeys(report.EPOCH_BEGIN_FIELDS, 0)
    begin.update(abi=2, validation_profile="MEASUREMENT", random_schema=1,
                 harvest_backend=backend,
                 runtime_mode="B0" if backend == "WP_DIRTY" else "B3",
                 pattern=meta["pattern"], hart_count=1, tracked_pages=128,
                 dirty_pages=128, operations=512, samples=6)
    identity(begin, frozen)
    rows = []
    for i in range(6):
        row = dict.fromkeys(report.EPOCH_SAMPLE_FIELDS, 0)
        row.update(sample=i, warmup=int(i == 0), repetition=max(0, i - 1),
                   pattern=meta["pattern"], harvest_backend=backend,
                   runtime_mode=begin["runtime_mode"], hart_count=1,
                   tracked_pages=128, dirty_pages=dirty, operations=512,
                   workload_cycle_start=100, workload_cycle_end=110,
                   workload_cycles=10, quiesce_boundary=120,
                   discover_boundary=130, harvest_boundary=140,
                   rearm_boundary=150, hfence_boundary=160,
                   backend_reset_boundary=170, resume_boundary=180,
                   quiesce_cycles=10, discover_cycles=10, normalize_cycles=10,
                   harvest_cycles=20, rearm_cycles=10, hfence_cycles=10,
                   backend_reset_cycles=10, resume_cycles=10,
                   pause_cycles=70, epoch_cycles=80,
                   canonical_dirty_pages=dirty, expected_bitmap0=bitmap[0],
                   expected_bitmap1=bitmap[1], canonical_bitmap0=bitmap[0],
                   canonical_bitmap1=bitmap[1], hfence_acks=1, reset_acks=1,
                   rearm_pages=dirty, actual_cause=10)
        identity(row, frozen)
        for field in report.NOT_COLLECTED:
            row[field] = "NOT_COLLECTED"
        if backend == "WP_DIRTY":
            for field in ("wp_faults", "unique_faults", "pte_transitions",
                          "fault_hfences", "retry_count", "reprotect_pages"):
                row[field] = dirty
        else:
            row.update(idx_after=dirty, raw_log_entries=dirty,
                       committed_log_entries=dirty)
        rows.append(row)
    return {"begin": begin, "samples": rows,
            "end": {"samples": 6, "failures": 0, "status": 0}}


def reference_document(frozen):
    begin = dict.fromkeys(report.REFERENCE_BEGIN_FIELDS, 0)
    begin.update(abi=1, timing_scope="GUEST_WORKLOAD_ONLY",
                 comparison_role="REFERENCE_ONLY", configs=1, samples=6)
    identity(begin, frozen, reference=True)
    rows = []
    for i in range(6):
        row = dict.fromkeys(report.REFERENCE_SAMPLE_FIELDS, 0)
        row.update(config=0, warmup=int(i == 0), repetition=max(0, i - 1),
                   baseline="B0", pattern=frozen["meta"]["pattern"],
                   pages=128, operations=512, buffer_capacity=512,
                   initial_d=1, workload_cycles=100, workload_instret=50,
                   prepare_cycles="NOT_APPLICABLE",
                   collect_cycles="NOT_APPLICABLE",
                   epoch_cycles="NOT_APPLICABLE", expected_cause=10,
                   actual_cause=10, expected_dirty_pages=128,
                   actual_dirty_pages=128,
                   expected_pte_bitmap0=(1 << 64) - 1,
                   expected_pte_bitmap1=(1 << 64) - 1,
                   actual_pte_bitmap0=(1 << 64) - 1,
                   actual_pte_bitmap1=(1 << 64) - 1)
        identity(row, frozen, reference=True)
        rows.append(row)
    return {"begin": begin, "samples": rows,
            "end": {"configs": 1, "samples": 6, "failures": 0,
                    "status": 0}}


def render(document, reference=False):
    lines = []
    prefix = report.REFERENCE_PREFIX if reference else report.EPOCH_PREFIX
    for suffix, rows in (("BEGIN", [document["begin"]]),
                         ("SAMPLE", document["samples"]),
                         ("END", [document["end"]])):
        for row in rows:
            fields = " ".join(f"{key}={value if isinstance(value, str) else hex(value)}"
                              for key, value in row.items())
            lines.append(f"{prefix}_{suffix} {fields}")
    return "\n".join(lines) + "\n"


class RandomFirmwareToolsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frozen = report.load_input(FROZEN)

    def test_epoch_valid_wp_and_shdlt(self):
        for backend in ("WP_DIRTY", "SHDLT"):
            with self.subTest(backend=backend):
                document = epoch_document(self.frozen, backend)
                parsed = report.parse_console(io.StringIO(render(document)),
                                              reference=False)
                result = report.validate_console(parsed, self.frozen,
                                                 backend=backend)
                self.assertEqual(result["distinct_dirty_pages"], 126)
                self.assertIsNone(result["samples"][0]["register_errors"])

    def test_reference_workload_only(self):
        document = reference_document(self.frozen)
        parsed = report.parse_console(io.StringIO(render(document, True)),
                                      reference=True)
        result = report.validate_console(parsed, self.frozen, reference=True)
        self.assertEqual(result["backend"], "NO_TRACKING")
        self.assertIsNone(result["samples"][0]["epoch_cycles"])
        document["samples"][0]["epoch_cycles"] = 0
        with self.assertRaises(report.RandomReportError):
            report.validate_console(document, self.frozen, reference=True)

    def test_reference_end_requires_config_count_and_exact_order(self):
        document = reference_document(self.frozen)
        rendered = render(document, True)
        parsed = report.parse_console(io.StringIO(rendered), reference=True)
        self.assertEqual(parsed["end"],
                         {"configs": 1, "samples": 6, "failures": 0,
                          "status": 0})
        report.validate_console(parsed, self.frozen, reference=True)

        missing_configs = rendered.replace("END configs=0x1 ", "END ")
        with self.assertRaisesRegex(report.RandomReportError,
                                    "END field set/order differs"):
            report.parse_console(io.StringIO(missing_configs), reference=True)

        wrong_order = rendered.replace(
            "END configs=0x1 samples=0x6 failures=0x0 status=0x0",
            "END samples=0x6 configs=0x1 failures=0x0 status=0x0")
        with self.assertRaisesRegex(report.RandomReportError,
                                    "END field set/order differs"):
            report.parse_console(io.StringIO(wrong_order), reference=True)

        wrong_count = copy.deepcopy(parsed)
        wrong_count["end"]["configs"] = 2
        with self.assertRaisesRegex(report.RandomReportError,
                                    "sample count/end status differs"):
            report.validate_console(wrong_count, self.frozen, reference=True)

    def test_missing_or_extra_field_rejected(self):
        document = epoch_document(self.frozen)
        del document["samples"][0]["fault_sepc_errors"]
        with self.assertRaises(report.RandomReportError):
            report.parse_console(io.StringIO(render(document)), reference=False)
        document = epoch_document(self.frozen)
        document["samples"][0]["invented"] = 0
        with self.assertRaises(report.RandomReportError):
            report.parse_console(io.StringIO(render(document)), reference=False)

    def test_wrong_identity_or_oracle_rejected(self):
        for key, value in (("workload_seed", 17), ("expected_bitmap0", 0),
                           ("dirty_pages", 128), ("rearm_pages", 0),
                           ("fault_sepc_errors", 1)):
            document = epoch_document(self.frozen)
            document["samples"][0][key] = value
            with self.subTest(key=key), self.assertRaises(report.RandomReportError):
                report.validate_console(document, self.frozen,
                                        backend="WP_DIRTY")

    def test_timing_and_not_collected_rejected(self):
        document = epoch_document(self.frozen)
        document["samples"][0]["epoch_cycles"] += 1
        with self.assertRaises(report.RandomReportError):
            report.validate_console(document, self.frozen, backend="WP_DIRTY")
        document = epoch_document(self.frozen)
        document["samples"][0]["register_errors"] = 0
        with self.assertRaises(report.RandomReportError):
            report.validate_console(document, self.frozen, backend="WP_DIRTY")

    def test_old_prefix_rejected(self):
        rendered = render(epoch_document(self.frozen)).replace(
            report.EPOCH_PREFIX, "SHDLT_DIRTYGEN_WP_EPOCH_MEASUREMENT_V1")
        with self.assertRaises(report.RandomReportError):
            report.parse_console(io.StringIO(rendered), reference=False)
        old_view = old_measurement.parse_console(
            io.StringIO(render(epoch_document(self.frozen))), "single")
        with self.assertRaises(old_measurement.ReportError):
            old_measurement.validate_console(
                old_view, "single", "unique", 1, 1, "wp-dirty")

    def test_frozen_binary_drift_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            for name in ("input.json", "oracle.json", "page_ids.bin"):
                (path / name).write_bytes((FROZEN / name).read_bytes())
            data = bytearray((path / "page_ids.bin").read_bytes())
            data[0] ^= 1
            (path / "page_ids.bin").write_bytes(data)
            with self.assertRaises(report.RandomReportError):
                report.load_input(path)

    def test_prepare_header_has_frozen_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "input.h"
            prepare_input.prepare(FROZEN, "uniform_random", 2, output)
            contents = output.read_text()
            self.assertIn("DIRTYGEN_RANDOM_INPUT_PATTERN 2", contents)
            self.assertIn("DIRTYGEN_RANDOM_INPUT_SEED 2", contents)
            with self.assertRaises(AssertionError):
                prepare_input.prepare(FROZEN, "uniform_random", 17, output)

    def test_runner_dry_run_matrix(self):
        matrix = phase2.dry_run_matrix()
        self.assertEqual([len(matrix[name]) for name in
                          ("functional_gate", "architecture_campaign",
                           "reference")], [12, 36, 9])
        self.assertEqual([row["backend"] for row in
                          matrix["architecture_campaign"][:2]],
                         ["wp-dirty", "shdlt"])
        self.assertEqual([row["backend"] for row in
                          matrix["architecture_campaign"][18:20]],
                         ["shdlt", "wp-dirty"])
        self.assertFalse(matrix["simulation_executed"])

    def test_real_elf_input_and_store(self):
        elf = (BENCH / "build/perf-wp-random-epoch-v1-uniform_random-ws2-wp-dirty/"
               "dirtygen_perf_wp_random_epoch.elf")
        if not elf.exists():
            self.skipTest("ELF not built")
        result = static.audit_elf(elf, self.frozen, "wp-dirty")
        self.assertEqual(result["selection"]["rearm_impl"], 1)
        self.assertEqual(result["addresses"]["dirtygen_random_page_ids"],
                         0x80004000)

    def test_non_64_bit_store_is_rejected(self):
        elf = (BENCH / "build/perf-wp-random-epoch-v1-uniform_random-ws2-wp-dirty/"
               "dirtygen_perf_wp_random_epoch.elf")
        if not elf.exists():
            self.skipTest("ELF not built")
        store = static.elf_audit.symbols(elf)["dirtygen_perf_guest_random_store"]
        real_reader = static.elf_audit.byte_range

        def altered_reader(path, start, end):
            if start == store and end == store + 4:
                return (0x00002023).to_bytes(4, "little")
            return real_reader(path, start, end)

        with patch.object(static.elf_audit, "byte_range", side_effect=altered_reader):
            with self.assertRaises(static.AuditError):
                static.audit_elf(elf, self.frozen, "wp-dirty")


if __name__ == "__main__":
    unittest.main()
