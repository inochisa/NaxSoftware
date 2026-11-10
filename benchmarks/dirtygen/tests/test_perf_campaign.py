"""Offline tests of retained library helpers, not the retired campaign builder."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from tools.campaigns import perf


class DirtygenPerfCampaignTest(unittest.TestCase):
    def test_stale_rvls_trace_is_not_copied(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "repo"
            output = Path(directory) / "output"
            output.mkdir()
            trace = perf.rvls_trace_path(repo, "smoke", "rvls")
            trace.parent.mkdir(parents=True)
            trace.write_text("old trace\n", encoding="utf-8")
            previous = perf.trace_signature(trace)
            self.assertIsNone(
                perf.copy_rvls_trace(
                    repo, "smoke", "rvls", output, previous
                )
            )
            trace.write_text("new trace with changed size\n", encoding="utf-8")
            copied = perf.copy_rvls_trace(
                repo, "smoke", "rvls", output, previous
            )
            self.assertEqual(copied, output / "tracer.log")
            self.assertEqual(
                (output / "tracer.log").read_text(encoding="utf-8"),
                "new trace with changed size\n",
            )
            self.assertIsNone(
                perf.copy_rvls_trace(
                    repo, "smoke", "architecture", output, None
                )
            )

    def test_trace_sources_are_distinct_by_schedule_and_seed(self):
        first = perf.rvls_trace_path(
            Path("/repo"), "smoke", "rvls", "S0", 2
        )
        second = perf.rvls_trace_path(
            Path("/repo"), "smoke", "rvls", "S1", 2
        )
        third = perf.rvls_trace_path(
            Path("/repo"), "smoke", "rvls", "S0", 3
        )
        self.assertEqual(len({first, second, third}), 3)

    def test_atomic_metadata_write_preserves_previous_document_on_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "metadata.json"
            perf.write_metadata(path, {"generation": 1})
            self.assertEqual(json.loads(path.read_text()), {"generation": 1})
            with mock.patch.object(
                perf.os, "replace", side_effect=OSError("replace failed")
            ):
                with self.assertRaisesRegex(OSError, "replace failed"):
                    perf.write_metadata(path, {"generation": 2})
            self.assertEqual(json.loads(path.read_text()), {"generation": 1})
            self.assertEqual(
                [item.name for item in Path(directory).iterdir()],
                ["metadata.json"],
            )

if __name__ == "__main__":
    unittest.main()
