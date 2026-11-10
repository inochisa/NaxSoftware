from __future__ import annotations

import io
import sys
import unittest
from pathlib import Path


TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent / "tools"
sys.path.insert(0, str(TESTS))
sys.path.insert(0, str(TOOLS))

from tools.reporting import dirtygen_wp_epoch_timing_report as validated
from tools.reporting import dirtygen_wp_measurement_report as measurement
from tools.audits import audit_dirtygen_wp_measurement as audit
from test_dirtygen_wp_epoch_timing import v2_document


def measurement_record(record: dict, fields: tuple[str, ...]) -> dict:
    result = {}
    for name in fields:
        if name == "rearm_function_errors":
            result[name] = record["rearm_errors"]
        elif name in ("rearm_prestate_errors", "rearm_readback_errors",
                      "fault_sepc_errors", "full_pte_template_errors",
                      "register_errors"):
            result[name] = measurement.NOT_COLLECTED
        elif name == "fault_pte_state_errors":
            result[name] = record["fault_pte_errors"]
        else:
            result[name] = record[name]
    return result


def measurement_document(profile: str = "single",
                         backend: str = "wp-dirty") -> dict:
    source = v2_document(profile, backend)
    begin_fields = (measurement.SINGLE_BEGIN_FIELDS if profile == "single"
                    else measurement.MC_BEGIN_FIELDS)
    begin = dict(source["begin"])
    begin["validation_profile"] = measurement.PROFILE
    begin["measurement_schema"] = measurement.WIRE_SCHEMA
    sample_fields = (measurement.SINGLE_SAMPLE_FIELDS if profile == "single"
                     else measurement.MC_SAMPLE_FIELDS)
    return {
        "begin": {name: begin[name] for name in begin_fields},
        "samples": [measurement_record(row, sample_fields)
                    for row in source["samples"]],
        "harts": [measurement_record(row, measurement.MC_HART_FIELDS)
                  for row in source["harts"]],
        "end": dict(source["end"]),
        "order": list(source["order"]),
    }


def encode(document: dict, profile: str) -> str:
    prefix = (measurement.SINGLE_PREFIX if profile == "single" else
              measurement.MC_PREFIX)
    records = [("BEGIN", document["begin"])]
    for kind, sample, hart in document["order"]:
        if kind == "sample":
            records.append(("SAMPLE", document["samples"][sample]))
        else:
            row = next(item for item in document["harts"]
                       if item["sample"] == sample and item["hart"] == hart)
            records.append(("HART", row))
    records.append(("END", document["end"]))
    return "\n".join(
        f"{prefix}_{tag} " +
        " ".join(f"{name}={value}" for name, value in row.items())
        for tag, row in records) + "\n"


class MeasurementParserTest(unittest.TestCase):
    def test_single_profiles_and_markers(self) -> None:
        for backend in ("wp-dirty", "shdlt"):
            document = measurement_document("single", backend)
            result = measurement.validate_console(
                document, "single", "repeat", 8, 1, backend)
            sample = result["samples"][0]
            self.assertIsNone(sample["fault_sepc_errors"])
            self.assertIsNone(sample["rearm_readback_errors"])
            self.assertEqual(sample["fault_pte_state_errors"], 0)
            self.assertEqual(
                sample["collection_status"]["register_errors"],
                "NOT_COLLECTED")

    def test_mc_profile_and_hart_markers(self) -> None:
        document = measurement_document("mc")
        result = measurement.validate_console(
            document, "mc", "same-pte", None, 2, "wp-dirty")
        self.assertEqual(len(result["samples"][0]["harts"]), 2)
        self.assertIsNone(
            result["samples"][0]["harts"][0]["fault_sepc_errors"])

    def test_prefixes_are_mutually_rejected(self) -> None:
        document = measurement_document("single")
        console = encode(document, "single")
        parsed = measurement.parse_console(io.StringIO(console), "single")
        self.assertEqual(parsed["begin"]["validation_profile"], "MEASUREMENT")
        with self.assertRaises(validated.ReportError):
            validated.validate_console(
                validated.parse_console(io.StringIO(console), "single"),
                "single", "repeat", 8, 1, "wp-dirty")

        validated_document = v2_document("single", "wp-dirty")
        validated_console = "\n".join(
            f"{validated.SINGLE_PREFIX}_{tag} " +
            " ".join(f"{name}={value}" for name, value in row.items())
            for tag, row in (("BEGIN", validated_document["begin"]),
                             ("END", validated_document["end"]))) + "\n"
        with self.assertRaises(measurement.ReportError):
            measurement.validate_console(
                measurement.parse_console(io.StringIO(validated_console),
                                          "single"),
                "single", "repeat", 8, 1, "wp-dirty")

    def test_not_collected_cannot_be_zero(self) -> None:
        document = measurement_document("single")
        document["samples"][0]["register_errors"] = 0
        with self.assertRaisesRegex(measurement.ReportError,
                                    "must be NOT_COLLECTED"):
            measurement.validate_console(
                document, "single", "repeat", 8, 1, "wp-dirty")

    def test_profile_schema_and_field_order_are_strict(self) -> None:
        for field, value in (("validation_profile", "VALIDATED"),
                             ("measurement_schema", 2)):
            document = measurement_document("single")
            document["begin"][field] = value
            with self.assertRaisesRegex(measurement.ReportError,
                                        "profile/schema"):
                measurement.validate_console(
                    document, "single", "repeat", 8, 1, "wp-dirty")
        document = measurement_document("single")
        moved = document["samples"][0].pop("register_errors")
        document["samples"][0]["register_errors"] = moved
        with self.assertRaises(measurement.ReportError):
            measurement.parse_console(
                io.StringIO(encode(document, "single")), "single")
        for action in ("missing", "extra"):
            document = measurement_document("single")
            if action == "missing":
                document["samples"][0].pop("register_errors")
            else:
                document["samples"][0]["unexpected"] = 0
            with self.assertRaises(measurement.ReportError):
                measurement.parse_console(
                    io.StringIO(encode(document, "single")), "single")


class MeasurementStaticAuditTest(unittest.TestCase):
    def test_selection_identity_is_strict(self) -> None:
        single = bytearray(64)
        single[:8] = audit.SELECTION_MAGIC["single"].to_bytes(8, "little")
        single[8:12] = (2).to_bytes(4, "little")
        single[12:16] = (1).to_bytes(4, "little")
        single[40:48] = (1).to_bytes(8, "little")
        result = audit.audit_selection_bytes(bytes(single), "single", "shdlt")
        self.assertEqual(result["validation_profile"], 1)
        for offset in (0, 8, 40):
            broken = bytearray(single)
            broken[offset] ^= 1
            with self.assertRaises(audit.AuditError):
                audit.audit_selection_bytes(bytes(broken), "single", "shdlt")

        mc = bytearray(64)
        mc[:8] = audit.SELECTION_MAGIC["mc"].to_bytes(8, "little")
        mc[8:16] = (2).to_bytes(8, "little")
        mc[48:56] = (0).to_bytes(8, "little")
        mc[56:64] = (1).to_bytes(8, "little")
        audit.audit_selection_bytes(bytes(mc), "mc", "wp-dirty")

    def test_dispatch_requires_functional_path_without_templates(self) -> None:
        good = "\n".join((
            "li t0,23", "bne a1,t0,20", "amoor.d.aqrl a0,a4,(a5)",
            "jal <dirtygen_wp_classify_wd_state>",
            "jal <dirtygen_wp_bitmap_record_atomic>", "srli t1,a2,0x2",
            "fence\trw,w", ".insn\t4, 0x62030073", "fence\tr,rw"))
        self.assertEqual(audit.audit_measurement_dispatch_block(good)["status"],
                         "PASS")
        for addition in ("\njal <dirtygen_wp_classify_pte>",
                         "\nld a0,0(a0) # <wp_clean_ptes>",
                         "\njal <dirtygen_perf_guest_unique_store>"):
            with self.assertRaises(audit.AuditError):
                audit.audit_measurement_dispatch_block(good + addition)

    def test_rearm_requires_one_real_rmw_without_readback(self) -> None:
        good = "\n".join(("ld a3,0(a4)", "and a3,a6,a3",
                           "sd a3,0(a4)", "ld a4,0(a5)"))
        self.assertEqual(audit.audit_measurement_rearm_block(good)["status"],
                         "PASS")
        with self.assertRaisesRegex(audit.AuditError, "readback"):
            audit.audit_measurement_rearm_block(
                good + "\nld a2,0(a4)")
        with self.assertRaisesRegex(audit.AuditError, "template"):
            audit.audit_measurement_rearm_block(
                good + "\nld a2,0(a0) # <clean_ptes>")


if __name__ == "__main__":
    unittest.main()
