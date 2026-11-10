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
