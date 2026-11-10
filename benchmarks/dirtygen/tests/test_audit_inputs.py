"""Explicit audit selection; algorithms have separate instruction/event tests."""
from pathlib import Path
import hashlib
import struct
import unittest
from unittest.mock import patch

from tools.audits import wp_epoch, wp_epoch_timing, no_tracking, h1_random_elf
from tools.shared.input_files import read


class AuditInputTests(unittest.TestCase):
    def random_elf(self, *, relocate=0, invalid_store=False, wrong_layout=False):
        data = read(Path(__file__).parent / "data/audits/random-elf.yaml")
        symbols = {key: value + relocate for key, value in data["symbols"].items()}
        layout = {"addresses": {key: symbols[key] for key in
                  ("data_start", "dirty_log_buffers", "tracked_data", "gpt")},
                  "code_page_bytes": 4096}
        if wrong_layout:
            layout["addresses"]["gpt"] += 4096
        raw = bytes(1024)
        digest = hashlib.sha256(raw).hexdigest()
        meta = {"pattern_id": 2, "pattern": "UNIFORM_RANDOM", "workload_seed": 2,
                "simulation_seed": 2, "tracked_pages": 128, "operations": 512,
                "burst_x_uniform_integer": [1, 8]}
        descriptor = struct.pack("<Q8I32s", 0x534852414e444f4d, 1, 2, 2, 2, 128, 512, 1, 8,
                                 bytes.fromhex(digest))
        records = {
            symbols["dirtygen_random_page_ids"]: raw,
            symbols["dirtygen_random_input"]: descriptor,
            symbols["dirtygen_perf_epoch_selection"]: struct.pack("<Q8I3Q", *data["selection"]),
            symbols["dirtygen_perf_guest_random_store"]:
                data["non_store" if invalid_store else "store"].to_bytes(4, "little"),
        }
        def read_bytes(elf, start, end):
            return records.get(start, bytes(end - start))
        with patch.object(wp_epoch, "symbols", return_value=symbols), \
                patch.object(wp_epoch, "byte_range", side_effect=read_bytes), \
                patch.object(wp_epoch, "disassembly", return_value=data["disassembly"]), \
                patch.object(wp_epoch, "function_disassembly", return_value=data["dispatcher"]), \
                patch("subprocess.Popen", side_effect=AssertionError("unexpected execution")):
            return h1_random_elf.audit_elf(Path("synthetic.elf"),
                {"meta": meta, "sequence_sha256": digest}, "wp-dirty", layout)

    def test_random_layout_is_data_but_store_semantics_are_not(self):
        for relocate in (0, 0x100000):
            self.assertEqual(self.random_elf(relocate=relocate)["status"], "PASS")
        with self.assertRaisesRegex(h1_random_elf.AuditError, "SD"):
            self.random_elf(invalid_store=True)
        with self.assertRaisesRegex(h1_random_elf.AuditError, "layout"):
            self.random_elf(wrong_layout=True)

    def test_only_selected_pairs_are_inspected(self):
        pairs = read(Path(__file__).parent / "data/audits/pairs.yaml")["pairs"]
        root = Path("/selected-workspace")
        for module in (wp_epoch, wp_epoch_timing):
            for selected in (pairs[:1], pairs):
                with self.subTest(module=module.__name__, count=len(selected)), \
                        patch.object(module, "audit_pair", return_value={"status": "PASS"}) as audit:
                    result = module.audit_matrix(root, selected)
                    self.assertEqual(len(result), len(selected))
                    for call, expected in zip(audit.call_args_list, selected):
                        paths = [root / expected[name] for name in
                                 (("wp", "shdlt") if module is wp_epoch else
                                  ("wp", "shdlt", "v1_wp", "v1_shdlt"))]
                        self.assertEqual(call.args, (*paths, expected["profile"], expected["workload"]))

    def test_reference_scope_is_not_a_historical_matrix(self):
        objects = read(Path(__file__).parent / "data/audits/pairs.yaml")["objects"]
        for selected in (objects[:1], objects):
            rows = no_tracking.matrix_paths(Path("/artifacts"), selected)
            self.assertEqual(len(rows), len(selected))
            for row, expected in zip(rows, selected):
                self.assertEqual(row.no_tracking, Path("/artifacts") / expected["no_tracking"])
                self.assertEqual(row.hart_count, expected["hart_count"])
            with patch.object(no_tracking, "audit_artifact", return_value={"status": "PASS"}):
                self.assertEqual(no_tracking.audit_matrix(Path("/artifacts"), selected)
                                 ["artifact_count"], len(selected))

    def test_real_audit_error_is_not_repaired_or_skipped(self):
        pairs = read(Path(__file__).parent / "data/audits/pairs.yaml")["pairs"]
        with patch.object(wp_epoch, "audit_pair", side_effect=wp_epoch.AuditError("bad store")) as audit:
            with self.assertRaisesRegex(wp_epoch.AuditError, "bad store"):
                wp_epoch.audit_matrix(Path("/artifacts"), pairs)
            self.assertEqual(audit.call_count, 1)
