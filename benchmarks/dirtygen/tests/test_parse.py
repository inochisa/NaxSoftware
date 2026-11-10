import copy
import io
import json
from pathlib import Path
import runpy
import shutil
import tempfile
import unittest
from unittest.mock import patch

from tools.reporting import parse, wp_measurement
from tools.shared.input_files import read


class ParseTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        data = Path(__file__).parent / "data/parsing"
        self.plan = read(data / "inputs.yaml")["parsing"]
        self.expected = read(data / "expected.json")
        shutil.copyfile(data / "measurement.txt", self.root / "console.txt")
        self.record = {"task_id": "wp", "exit_code": 0, "timed_out": False,
                       "interrupted": False, "ended_at": "2026-11-10T00:00:01+00:00",
                       "console": str(self.root / "console.txt")}
        self.write_record()

    def write_record(self):
        (self.root / "execution.json").write_text(json.dumps(self.record))

    def test_fixed_values_and_collection_status_without_external_work(self):
        with patch("subprocess.Popen", side_effect=AssertionError("no execution")), \
                patch("hashlib.sha256", side_effect=AssertionError("no hashing")):
            result, = parse.parse_plan(self.plan, self.root)
        self.assertEqual(len(result["samples"]), self.expected["samples"])
        for row in result["samples"]:
            for key, value in self.expected.items():
                if key != "samples":
                    self.assertEqual(row[key], value)
            self.assertIsNone(row["register_errors"])
            self.assertEqual(row["collection_status"]["register_errors"], "NOT_COLLECTED")
        self.assertNotIn("trace", result)

    def test_actual_execution_failure_stops_before_parsing(self):
        for key, value in (("exit_code", 7), ("timed_out", True),
                           ("interrupted", True), ("ended_at", None)):
            record = dict(self.record, **{key: value})
            (self.root / "execution.json").write_text(json.dumps(record))
            with patch.object(wp_measurement, "parse_console", side_effect=AssertionError("not reached")):
                with self.assertRaisesRegex(ValueError, "source wp"):
                    parse.parse_plan(self.plan, self.root)
            self.assertFalse((self.root / "report.json").exists())

    def test_real_firmware_error_and_truncated_console(self):
        path = self.root / "console.txt"
        original = path.read_text()
        for text in (original.replace("failures=0 status=0", "failures=1 status=1"),
                     "\n".join(original.splitlines()[:-1]),
                     original + wp_measurement.SINGLE_PREFIX + "_ERROR status=1\n"):
            path.write_text(text)
            with self.assertRaisesRegex(ValueError, "source wp"):
                parse.parse_plan(self.plan, self.root)
            self.assertFalse((self.root / "report.json").exists())

    def test_identity_and_sample_plan_mismatch(self):
        for field, value in (("backend", "shdlt"), ("value", 128), ("measured", 4)):
            plan = copy.deepcopy(self.plan)
            plan["sources"][0]["expected"][field] = value
            with self.assertRaises(ValueError):
                parse.parse_plan(plan, self.root)

    def test_wrong_console_and_output_overwrite_rejected(self):
        self.record["console"] = str(self.root / "other.txt")
        self.write_record()
        with self.assertRaisesRegex(ValueError, "console differs"):
            parse.parse_plan(self.plan, self.root)
        output = self.root / "report.json"
        output.write_text("keep")
        with self.assertRaises(FileExistsError):
            parse.parse_plan(self.plan, self.root)
        self.assertEqual(output.read_text(), "keep")

    def test_no_partial_publication_if_later_source_fails(self):
        source = dict(self.plan["sources"][0], id="missing", execution_record="absent.json", output="other.json")
        self.plan["sources"].append(source)
        with self.assertRaises(ValueError):
            parse.parse_plan(self.plan, self.root)
        self.assertFalse((self.root / "report.json").exists())

    def test_trace_adapter_does_not_revalidate_console(self):
        samples = parse.parse_source(self.plan["sources"][0], self.root)
        with patch.object(wp_measurement.v2, "validate_console", side_effect=AssertionError("duplicate validation")):
            self.assertEqual(wp_measurement.trace_not_collected(samples)["status"], "NOT_COLLECTED")
            with patch.object(wp_measurement.v2, "check_trace", return_value={}) as check:
                stream = io.StringIO("")
                wp_measurement.check_trace(stream, samples, Path("fixture.elf"))
                self.assertIs(check.call_args.args[1], samples)

    def test_real_wp_trace_checker_still_rejects_incomplete_lifecycle(self):
        samples = parse.parse_source(self.plan["sources"][0], self.root)
        layout = {"epoch_start": 16, "timed_start": 32, "timed_end": 48, "epoch_end": 64}
        legacy = wp_measurement.v1.legacy
        with patch.object(legacy, "symbol_values", return_value={}), \
                patch.object(legacy, "trace_layout", return_value=layout), \
                patch.object(wp_measurement.v2, "validate_console", side_effect=AssertionError("duplicate validation")):
            with self.assertRaises(wp_measurement.ReportError):
                wp_measurement.check_trace(io.StringIO(""), samples, Path("fixture.elf"))
            trace = "\n".join(f"rv commit 0 {pc:016x} 00000013" for _ in range(6)
                              for pc in (16, 32, 48, 64))
            result = wp_measurement.check_trace(io.StringIO(trace), samples, Path("fixture.elf"))
            self.assertEqual(result["status"], "PASS")

    def test_protocol_fixtures_and_missing_completion(self):
        data = Path(__file__).parent / "data/parsing"
        for case in read(data / "protocols.json")["cases"]:
            with self.subTest(protocol=case["id"]):
                console = self.root / case["console"]
                shutil.copyfile(data / case["console"], console)
                source = {key: value for key, value in case.items() if key != "checks"}
                source.update(execution_record="execution.json", output=f"{case['id']}.json")
                if "input" in source:
                    shutil.copyfile(data / source["input"], self.root / source["input"])
                self.record.update(task_id=source["id"], console=str(console))
                self.write_record()
                with patch("subprocess.Popen", side_effect=AssertionError("no process")), \
                        patch("hashlib.sha256", side_effect=AssertionError("no hash")):
                    result, = parse.parse_plan({"sources": [source]}, self.root)
                for key, value in case["checks"].items():
                    self.assertEqual(result[key], value)
                original = console.read_text()
                console.write_text("\n".join(original.splitlines()[:-1]) + "\n")
                with self.assertRaises((ValueError, RuntimeError)):
                    parse.parse_source(source, self.root)

    def test_firmware_error_fields_and_no_legacy_view(self):
        data = Path(__file__).parent / "data/parsing"
        document = wp_measurement.parse_console(io.StringIO((data / "measurement.txt").read_text()), "single")
        with patch.object(wp_measurement.v1, "validate_console", side_effect=AssertionError("no legacy ABI")), \
                patch.object(wp_measurement.v2, "_validate_timing", side_effect=AssertionError("firmware owns timing checks")):
            wp_measurement.validate_console(document, "single", "repeat", 8, 1, "wp-dirty")
        for field in read(data / "firmware-errors.json")["fields"]:
            with self.subTest(field=field):
                bad = copy.deepcopy(document)
                bad["samples"][0][field] = 1
                with self.assertRaises(wp_measurement.ReportError):
                    wp_measurement.validate_console(bad, "single", "repeat", 8, 1, "wp-dirty")

    def test_wire_counter_type_and_range_are_input_errors(self):
        text = (Path(__file__).parent / "data/parsing/measurement.txt").read_text()
        for value in ("broken", "-1", str(1 << 64)):
            bad = text.replace("workload_cycles=10", f"workload_cycles={value}")
            self.assertNotEqual(bad, text)
            with self.assertRaises(wp_measurement.ReportError):
                wp_measurement.parse_console(io.StringIO(bad), "single")

    def test_old_protocol_cli_cannot_run_combined_audits(self):
        folder = Path(parse.__file__).parent
        for path in sorted(folder.glob("*.py")):
            if path.name in ("parse.py", "__init__.py"):
                continue
            with self.subTest(module=path.name), \
                    patch("subprocess.Popen", side_effect=AssertionError("no execution")), \
                    patch("hashlib.sha256", side_effect=AssertionError("no hash")):
                with self.assertRaisesRegex(SystemExit, "tools.reporting.parse"):
                    runpy.run_path(str(path), run_name="__main__")


if __name__ == "__main__":
    unittest.main()
