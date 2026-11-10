import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from tools.audits import files


class FilesTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "data").write_bytes(b"abc")
        self.digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        self.plan = self.root / "inputs.yaml"
        self.plan.write_text("files:\n  inputs: [data]\n  manifest: manifest.json\n")
        self.manifest = self.root / "manifest.json"

    def test_generate_and_verify_without_changing_inputs(self):
        result = files.generate(self.plan, self.root)
        self.assertEqual(result, {"files": [{"path": "data", "sha256": self.digest}]})
        before = self.manifest.read_bytes()
        self.assertEqual(files.verify(self.manifest, self.root)["status"], "PASS")
        self.assertEqual(self.manifest.read_bytes(), before)
        self.assertEqual((self.root / "data").read_bytes(), b"abc")

    def test_changed_and_missing_files_do_not_repair_manifest(self):
        files.generate(self.plan, self.root)
        before = self.manifest.read_bytes()
        for contents, status in ((b"changed", "MISMATCH"), (None, "UNREADABLE")):
            if contents is None:
                (self.root / "data").unlink()
            else:
                (self.root / "data").write_bytes(contents)
            result = files.verify(self.manifest, self.root)
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["files"][0]["status"], status)
            self.assertEqual(self.manifest.read_bytes(), before)

    def test_existing_output_not_overwritten(self):
        self.manifest.write_text("keep")
        with self.assertRaises(FileExistsError):
            files.generate(self.plan, self.root)
        self.assertEqual(self.manifest.read_text(), "keep")

    def test_missing_input_does_not_create_manifest(self):
        (self.root / "data").unlink()
        with self.assertRaises(FileNotFoundError):
            files.generate(self.plan, self.root)
        self.assertFalse(self.manifest.exists())

    def test_existing_output_sha256_and_files_mapping(self):
        for field in ("files", "output_sha256"):
            self.manifest.write_text(json.dumps({field: {"data": self.digest}, "status": "FAIL"}))
            # Integrity is independent of a historical experiment's failure status.
            self.assertEqual(files.verify(self.manifest, self.root, field)["status"], "PASS")

    def test_empty_duplicate_and_self_references_rejected(self):
        for names in ([], ["data", "./data"], ["manifest.json"]):
            self.plan.write_text(json.dumps({"files": {"inputs": names, "manifest": "manifest.json"}}))
            with self.assertRaises(ValueError):
                files.generate(self.plan, self.root)
            self.assertFalse(self.manifest.exists())
        for entries in ([], [{"path": "data", "sha256": self.digest}] * 2):
            self.manifest.write_text(json.dumps({"files": entries}))
            with self.assertRaises(ValueError):
                files.verify(self.manifest, self.root)

    def test_cli_exit_status_and_explicit_root(self):
        self.assertEqual(files.main(["generate", "--inputs", str(self.plan),
                                    "--root", str(self.root)]), 0)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(files.main(["verify", "--manifest", str(self.manifest),
                                        "--root", str(self.root)]), 0)
        self.assertEqual(json.loads(output.getvalue())["scope"], "FILE_INTEGRITY_ONLY")
        (self.root / "data").write_bytes(b"wrong")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(files.main(["verify", "--manifest", str(self.manifest),
                                        "--root", str(self.root)]), 1)

    def test_malformed_manifest_reports_cli_failure(self):
        self.manifest.write_text("files: [")
        with contextlib.redirect_stderr(io.StringIO()) as output:
            with self.assertRaises(SystemExit) as error:
                files.main(["verify", "--manifest", str(self.manifest),
                            "--root", str(self.root)])
        self.assertEqual(error.exception.code, 1)
        self.assertIn("file inventory:", output.getvalue())


if __name__ == "__main__":
    unittest.main()
