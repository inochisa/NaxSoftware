from __future__ import annotations

import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent / "tools"
sys.path.insert(0, str(TESTS))
sys.path.insert(0, str(TOOLS))

from tools.reporting import dirtygen_wp_epoch_report as v1
from tools.reporting import dirtygen_wp_epoch_timing_report as v2
from tools.audits import audit_dirtygen_wp_epoch_timing as audit
from tools.campaigns import run_dirtygen_wp_epoch_phase8 as phase8
from test_dirtygen_wp_single_oracle import valid_document
from test_dirtygen_wp_mc_accounting import valid_same_pte_document


BOUNDARIES = {
    "quiesce_boundary": 112,
    "discover_boundary": 115,
    "harvest_boundary": 119,
    "rearm_boundary": 124,
    "hfence_boundary": 130,
    "backend_reset_boundary": 137,
    "resume_boundary": 145,
}
TIMING = {
    "quiesce_cycles": 2,
    "discover_cycles": 3,
    "normalize_cycles": 4,
    "rearm_cycles": 5,
    "hfence_cycles": 6,
    "backend_reset_cycles": 7,
    "resume_cycles": 8,
    "harvest_cycles": 7,
    "pause_cycles": 35,
    "epoch_cycles": 45,
}


def v2_document(profile: str = "single", backend: str = "wp-dirty") -> dict:
    if profile == "single":
        document = valid_document(backend)
        expected_fields = v2.SINGLE_SAMPLE_FIELDS
    else:
        if backend != "wp-dirty":
            raise ValueError("MC fixture only models WP_DIRTY")
        document = valid_same_pte_document()
        expected_fields = v2.MC_SAMPLE_FIELDS
    document["begin"] = dict(document["begin"], abi=2)
    converted = []
    for source in document["samples"]:
        row = dict(source)
        row.update(BOUNDARIES)
        row.update(TIMING)
        if profile == "mc":
            row["quiesce_boundary"] = 112
        converted.append({name: row[name] for name in expected_fields})
    document["samples"] = converted
    return document


def encode(document: dict, profile: str = "single") -> str:
    prefix = v2.SINGLE_PREFIX if profile == "single" else v2.MC_PREFIX
    lines = []
    records = [("BEGIN", document["begin"])]
    for kind, sample, hart in document["order"]:
        if kind == "sample":
            records.append(("SAMPLE", document["samples"][sample]))
        else:
            row = next(item for item in document["harts"]
                       if item["sample"] == sample and item["hart"] == hart)
            records.append(("HART", row))
    records.append(("END", document["end"]))
    for tag, record in records:
        fields = " ".join(f"{name}={value}" for name, value in record.items())
        lines.append(f"{prefix}_{tag} {fields}")
    return "\n".join(lines) + "\n"


class TimingParserTest(unittest.TestCase):
    def test_single_wp_and_shdlt(self) -> None:
        for backend in ("wp-dirty", "shdlt"):
            document = v2_document("single", backend)
            parsed = v2.validate_console(document, "single", "repeat", 8, 1,
                                         backend)
            self.assertEqual(parsed["samples"][0]["harvest_cycles"], 7)
            self.assertEqual(parsed["samples"][0]["rearm_cycles"], 5)

    def test_mc_hart_counter_offsets_are_local(self) -> None:
        document = v2_document("mc")
        for row in document["harts"]:
            offset = row["hart"] * 10_000
            row["cycle_start"] += offset
            row["cycle_end"] += offset
            row["instret_start"] += offset
            row["instret_end"] += offset
        parsed = v2.validate_console(document, "mc", "same-pte", None, 2,
                                     "wp-dirty")
        self.assertEqual(parsed["samples"][0]["quiesce_cycles"], 2)

    def test_each_reversed_boundary_is_rejected(self) -> None:
        names = list(v2.BOUNDARY_FIELDS)
        for index in range(1, len(names)):
            with self.subTest(boundary=names[index]):
                document = v2_document()
                row = document["samples"][0]
                row[names[index]] = row[names[index - 1]] - 1
                with self.assertRaisesRegex(v2.ReportError, "reversed"):
                    v2.validate_console(document, "single", "repeat", 8, 1,
                                        "wp-dirty")

    def test_component_and_total_mismatches_are_rejected(self) -> None:
        for field in ("quiesce_cycles", "discover_cycles",
                      "normalize_cycles", "rearm_cycles", "hfence_cycles",
                      "backend_reset_cycles", "resume_cycles",
                      "harvest_cycles", "pause_cycles", "epoch_cycles"):
            with self.subTest(field=field):
                document = v2_document()
                document["samples"][0][field] += 1
                with self.assertRaises(v2.ReportError):
                    v2.validate_console(document, "single", "repeat", 8, 1,
                                        "wp-dirty")

    def test_unsigned_cycle_overflow_is_rejected(self) -> None:
        document = v2_document()
        document["samples"][0]["resume_boundary"] = 1 << 64
        with self.assertRaisesRegex(v2.ReportError, "unsigned 64-bit"):
            v2.validate_console(document, "single", "repeat", 8, 1,
                                "wp-dirty")

    def test_mc_uses_max_local_workload(self) -> None:
        document = v2_document("mc")
        document["harts"][1]["cycle_end"] += 1
        document["harts"][1]["workload_cycles"] += 1
        with self.assertRaisesRegex(v2.ReportError, "MC workload"):
            v2.validate_console(document, "mc", "same-pte", None, 2,
                                "wp-dirty")

    def test_strict_schema_and_prefix_separation(self) -> None:
        document = v2_document()
        console = encode(document)
        parsed = v2.parse_console(io.StringIO(console), "single")
        self.assertEqual(parsed["begin"]["abi"], 2)
        with self.assertRaises(v1.ReportError):
            v1.parse_console(io.StringIO(console), "single")

        line = console.splitlines()[1]
        tokens = line.split()
        bad = "\n".join([console.splitlines()[0],
                         " ".join(tokens[:2] + tokens[3:] + tokens[2:3]),
                         *console.splitlines()[2:]]) + "\n"
        with self.assertRaises(v2.ReportError):
            v2.parse_console(io.StringIO(bad), "single")

    def test_v1_document_is_not_accepted_as_v2(self) -> None:
        document = valid_document()
        with self.assertRaisesRegex(v2.ReportError, "not v2"):
            v2.validate_console(document, "single", "repeat", 8, 1,
                                "wp-dirty")

    def test_wp_instret_is_not_forced_to_shdlt_contract(self) -> None:
        document = v2_document("mc")
        for row in document["harts"]:
            row["instret_start"] = 123
            row["instret_end"] = 222
            row["workload_instret"] = 99
        v2.validate_console(document, "mc", "same-pte", None, 2,
                            "wp-dirty")


class TimingStaticAuditTest(unittest.TestCase):
    def test_v2_selection_magic_and_size_are_strict(self) -> None:
        for profile, magic in audit.SELECTION_MAGIC.items():
            data = (magic.to_bytes(8, "little") +
                    (2).to_bytes(8, "little") + bytes(48))
            self.assertEqual(audit.audit_selection_bytes(data, profile)["abi"],
                             2)
            with self.assertRaises(audit.AuditError):
                audit.audit_selection_bytes(data[:-1], profile)
            with self.assertRaises(audit.AuditError):
                audit.audit_selection_bytes(bytes(8) + data[8:], profile)

    def test_ordered_reader_rejects_missing_or_reversed_fence(self) -> None:
        good = "fence\trw,i\nrdcycle\ta0\nfence\ti,rw\nret"
        self.assertEqual(audit.audit_ordered_cycle_reader(good)["status"],
                         "PASS")
        for bad in ("rdcycle\ta0\nfence\ti,rw\nret",
                    "fence\ti,rw\nrdcycle\ta0\nfence\trw,i\nret"):
            with self.assertRaises(audit.AuditError):
                audit.audit_ordered_cycle_reader(bad)

    def test_fault_path_rejects_cycle_read(self) -> None:
        text = "\n".join((
            "00000000 <dirtygen_perf_wp_trap_entry>:",
            " 0: 00000000 rdcycle a0",
            "00000004 <dirtygen_perf_wp_trap_resume>:",
            " 4: 00000000 ret",
            "00000008 <dirtygen_perf_wp_trap_dispatch>:",
            " 8: 00000000 ret",
        ))
        with self.assertRaisesRegex(audit.AuditError, "per-fault"):
            audit.audit_no_fault_cycle_reads(text, "single")

    def test_phase_rejects_wrong_read_count(self) -> None:
        block = "\n".join(["call <read_cycle_ordered>"] * 6)
        with self.assertRaisesRegex(audit.AuditError, "seven"):
            audit.audit_phase_block(block, "single")

    def test_mc_nonzero_hart_must_not_reach_cycle_read(self) -> None:
        escaped = "\n".join((
            " 0: 00000000 mv s9,a0",
            " 4: 00000000 jal 20 <read_cycle_ordered>",
            " 8: 00000000 ret",
        ))
        with self.assertRaisesRegex(audit.AuditError, "nonzero MC hart"):
            audit.audit_mc_hart0_cycle_reads(escaped)


class TimingRunnerTest(unittest.TestCase):
    @staticmethod
    def _pair_item(backend: str, mode: str) -> dict:
        samples = v2.validate_console(v2_document("single", backend),
                                      "single", "repeat", 8, 1, backend)
        return {
            "metadata": {
                "configuration": "single:h1:repeat:8", "mode": mode,
                "backend": backend, "elf_sha256": backend,
                "seed": 2, "configuration_fingerprint": mode,
                "workload_sha256": "work", "timed_window_sha256": "timed",
                "address_layout": {"guest": 1},
            },
            "report": {"samples": samples},
        }

    def test_full_build_and_focused_schedule(self) -> None:
        build = phase8.all_build_pairs()
        self.assertEqual(len(build), 17)
        self.assertEqual(sum(len(pair) - 1 for pair in build), 34)
        dry = phase8.dry_run_document()
        self.assertEqual((dry["build_elf_count"], dry["process_count"],
                          dry["raw_sample_count"]), (34, 16, 96))

    def test_pair_order_and_trace_policy(self) -> None:
        entries = phase8.schedule()
        self.assertEqual(
            [(entry[2], entry[1].backend, entry[3]) for entry in entries[:4]],
            [("architecture", "wp-dirty", "disabled"),
             ("architecture", "shdlt", "disabled"),
             ("rvls", "wp-dirty", "required"),
             ("rvls", "shdlt", "required")])
        self.assertEqual([entry[0].key for entry in entries[::4]], [
            "single:h1:unique:128", "single:h1:repeat:4096",
            "mc:h2:same-pte", "mc:h4:private-weak"])

    def test_build_arguments_are_v2_only(self) -> None:
        for _, wp, shdlt in phase8.all_build_pairs():
            for selection in (wp, shdlt):
                arguments = phase8.make_arguments(selection)
                self.assertIn("v2", arguments[0])
                self.assertNotIn("v1", " ".join(arguments))

    def test_completed_configuration_is_checked_before_next_launch(self) -> None:
        items = [self._pair_item(backend, mode)
                 for mode in ("architecture", "rvls")
                 for backend in ("wp-dirty", "shdlt")]
        phase8.validate_completed_configuration(items, True)
        items[1]["report"]["samples"]["samples"][0]["rearm_pages"] = 2
        with self.assertRaisesRegex(phase8.PairError, "canonical signature"):
            phase8.validate_completed_configuration(items, True)

    def test_first_architecture_failure_gets_one_traced_replay(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "campaign"
            calls = []

            def fake_run(*args, **kwargs):
                calls.append(args[5])
                if len(calls) == 1:
                    raise phase8.gate.GateError("primary failure")
                return {"metadata": {"status": "passed",
                                     "trace_requested": True}, "report": {}}

            provenance = {"heads": {"naxsoftware": "a"},
                          "source": {"digest": "b"}, "gitlinks": {}}
            artifacts = {configuration.key: {}
                         for configuration in phase8.configurations()}
            with mock.patch.object(phase8.phase4, "worktree_provenance",
                                   return_value=provenance), \
                 mock.patch.object(phase8, "build_matrix"), \
                 mock.patch.object(phase8, "freeze_artifacts",
                                   return_value=artifacts), \
                 mock.patch.object(phase8, "run_one", side_effect=fake_run):
                self.assertEqual(phase8.main(
                    ["--repo", temporary, "--output", str(output)]), 1)
            self.assertEqual(calls, ["disabled", "required"])
            manifest = phase8.json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["status"], "failed")
            self.assertTrue(manifest["diagnostic"]["trace_requested"])


if __name__ == "__main__":
    unittest.main()
