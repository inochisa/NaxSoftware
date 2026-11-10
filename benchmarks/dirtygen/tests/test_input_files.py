import tempfile
import unittest
from pathlib import Path

from tools.shared import input_files


class InputFilesTest(unittest.TestCase):
    def test_tracked_catalog_resolves_inputs(self):
        bench = Path(__file__).resolve().parents[1]
        self.assertEqual(
            input_files.path("random.phase1", bench),
            bench / "build/wp-dirty/h1-random-burst-v1-20261010/phase1-sequences",
        )
        self.assertEqual(
            input_files.template("random.epoch_elf", pattern="uniform_random",
                                 seed=2, backend="shdlt"),
            "build/perf-wp-random-epoch-v1-uniform_random-ws2-shdlt/"
            "dirtygen_perf_wp_random_epoch.elf",
        )
        self.assertEqual(len(input_files.paths("normative.documents", bench)), 8)
        self.assertEqual(
            input_files.template("elf.wp_single_dir", version="v2",
                                 workload="unique", marker="p", value=128,
                                 backend="shdlt"),
            "perf-wp-epoch-v2-unique-p128-shdlt",
        )

    def test_invalid_or_missing_entry_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory) / "inputs.yaml"
            for contents in ("[]\n", "version: 1\ninputs: {bad: 0}\n"):
                catalog.write_text(contents)
                with self.assertRaises(ValueError):
                    input_files.value("bad", catalog)
            catalog.write_text("version: 1\ninputs: {one: file.json}\n")
            with self.assertRaisesRegex(ValueError, "absent"):
                input_files.value("missing", catalog)
            self.assertEqual(input_files.path("one", Path(directory), catalog),
                             Path(directory) / "file.json")


if __name__ == "__main__":
    unittest.main()
