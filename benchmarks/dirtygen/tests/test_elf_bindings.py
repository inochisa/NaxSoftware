import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.inputs import elf_bindings


class ElfBindingsTest(unittest.TestCase):
    def test_selected_symbol_binding_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "template.json").write_text('{"sources": [{"pc": null}]}')
            plan = {"documents": [{"template": "template.json", "output": "result.json",
                    "bindings": [{"elf": "input.elf", "symbol": "store",
                                  "path": ["sources", 0, "pc"]}]}]}
            with patch.object(elf_bindings, "symbols", return_value={"store": 1234}):
                elf_bindings.bind(plan, root)
            self.assertEqual(json.loads((root / "result.json").read_text()), {"sources": [{"pc": 1234}]})
            with self.assertRaises(ValueError):
                elf_bindings.bind(plan, root)

    def test_missing_symbol_does_not_publish(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "template.json").write_text('{"pc": null}')
            plan = {"documents": [{"template": "template.json", "output": "result.json",
                    "bindings": [{"elf": "input.elf", "symbol": "missing", "path": ["pc"]}]}]}
            with patch.object(elf_bindings, "symbols", return_value={}):
                with self.assertRaises(KeyError):
                    elf_bindings.bind(plan, root)
            self.assertFalse((root / "result.json").exists())

    def test_relative_symbol_and_explicit_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "template.json").write_text('{"pc": null}')
            (root / "result.json").write_text('{"pc": 2147488008}')
            plan = {"documents": [{"template": "template.json", "output": "result.json",
                    "bindings": [{"elf": "input.elf", "symbol": "store",
                                  "relative_to": "guest", "path": ["pc"]}]}]}
            for offset in (0x108, 0x10c):
                with self.subTest(offset=offset), patch.object(elf_bindings, "symbols",
                        return_value={"store": 0x80001000 + offset, "guest": 0x80001000}):
                    elf_bindings.bind(plan, root, overwrite=True)
                    self.assertEqual(json.loads((root / "result.json").read_text()), {"pc": offset})
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["result.json", "template.json"])

    def test_missing_base_preserves_all_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "template.json").write_text('{"pc": null}')
            (root / "result.json").write_text('unchanged')
            first = {"template": "template.json", "output": "result.json",
                     "bindings": [{"elf": "input.elf", "symbol": "store", "path": ["pc"]}]}
            second = {"template": "template.json", "output": "other.json",
                      "bindings": [{"elf": "input.elf", "symbol": "store",
                                    "relative_to": "missing", "path": ["pc"]}]}
            with patch.object(elf_bindings, "symbols", return_value={"store": 1234}):
                with self.assertRaises(KeyError):
                    elf_bindings.bind({"documents": [first, second]}, root, overwrite=True)
            self.assertEqual((root / "result.json").read_text(), 'unchanged')
            self.assertFalse((root / "other.json").exists())

    def test_overwrite_still_rejects_duplicate_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "template.json").write_text('{"pc": null}')
            document = {"template": "template.json", "output": "result.json", "bindings": []}
            with self.assertRaises(ValueError):
                elf_bindings.bind({"documents": [document, document]}, root, overwrite=True)
            self.assertFalse((root / "result.json").exists())

    def test_overwrite_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "original.json").write_text('unchanged')
            (root / "result.json").symlink_to(root / "original.json")
            with self.assertRaises(ValueError):
                elf_bindings.bind({"documents": [{"output": "result.json"}]}, root, overwrite=True)
            self.assertEqual((root / "original.json").read_text(), 'unchanged')
