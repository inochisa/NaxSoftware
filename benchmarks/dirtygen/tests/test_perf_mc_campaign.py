"""Retained MC trace-path helper; no default ELF or host-toolchain probing."""
import os
import unittest
from pathlib import Path
from unittest import mock
from tools.campaigns import perf_mc as runner


class McCampaignTest(unittest.TestCase):
    def test_trace_path_honors_spinal_workspace(self):
        root = Path("/repo")
        with mock.patch.dict(os.environ, {"SPINALSIM_WORKSPACE": "build/sim-worker"}):
            self.assertEqual(
                runner.trace_path(root, "run"),
                root / "build/sim-worker/TestBenchDut/run/tracer.log",
            )
        with mock.patch.dict(os.environ, {"SPINALSIM_WORKSPACE": "/tmp/sim-worker"}):
            self.assertEqual(
                runner.trace_path(root, "run"),
                Path("/tmp/sim-worker/TestBenchDut/run/tracer.log"),
            )

if __name__ == "__main__":
    unittest.main()
