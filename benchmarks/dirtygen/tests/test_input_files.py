import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from tools.shared import input_files


class InputFilesTest(unittest.TestCase):
    def setUp(self):
        input_files.load.cache_clear()
        self.expected = json.loads(
            (Path(__file__).parent / "data/input_files/expected.json").read_text())

    def test_independent_catalogs(self):
        bench = Path(__file__).resolve().parents[1]
        for name, console, reports, elf in self.expected["catalogs"]:
            catalog = bench / "tests/data/input_files" / f"{name}.yaml"
            with self.subTest(name=name), patch.object(input_files, "read", wraps=input_files.read) as read:
                self.assertEqual(input_files.path("console", bench, catalog), bench / console)
                self.assertEqual(input_files.paths("reports", bench, catalog),
                                 tuple(bench / p for p in reports))
                self.assertEqual(input_files.template("elf", catalog, backend="wp"), elf)
                self.assertEqual(read.call_count, 1)

    def test_stage_examples_are_only_read(self):
        examples = Path(__file__).resolve().parents[1] / "experiments"
        for name, ids, jobs, timeout, measured in self.expected["plans"]:
            document = input_files.read(examples / f"{name}.yaml")
            tasks = document["execution"]["blocks"][0]["groups"][0]["tasks"]
            self.assertEqual([task["id"] for task in tasks], ids)
            self.assertEqual(document["execution"]["jobs"], jobs)
            self.assertEqual(tasks[0]["timeout_seconds"], timeout)
            self.assertEqual([s["id"] for s in document["parsing"]["sources"]], ids)
            self.assertEqual(document["parsing"]["sources"][0]["expected"]["measured"], measured)

    def test_wrong_path_kind(self):
        catalog = Path(__file__).parent / "data/input_files/one.yaml"
        with self.assertRaisesRegex(ValueError, "not a path"):
            input_files.path("reports", Path("."), catalog)
        with self.assertRaisesRegex(ValueError, "not a path list"):
            input_files.paths("console", Path("."), catalog)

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

    def test_missing_file_and_bad_yaml_are_not_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.yaml"
            with self.assertRaises(FileNotFoundError):
                input_files.read(path)
            path.write_text("broken: [")
            with self.assertRaises(input_files.yaml.YAMLError):
                input_files.read(path)


if __name__ == "__main__":
    unittest.main()
