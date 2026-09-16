import copy
import sys
import tempfile
import unittest
from pathlib import Path


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import audit_dirtygen_epoch_phase6 as audit


MC_START = """\
0000000080000000 <_start>:
    80000000: f1402273           csrr tp,mhartid
    80000004: 0062f663           bgeu t0,t1,80000100 <dirtygen_perf_mc_park>
    80000008: 00002097           auipc ra,0x2
    8000000c: 100080e7           jalr 256(ra) # 80002108 <dirtygen_perf_mc_boot>
    80000010: 0000100f           .word 0x0000100f
    80000014: 30200073           mret

0000000080000100 <dirtygen_perf_mc_complete>:
    80000100: 00053783           ld a5,0(a0)
    80000104: 0230000f           fence r,rw
    80000108: fef51ce3           bne a0,a5,80000100 <dirtygen_perf_mc_complete>
    8000010c: 0100006f           j 8000011c <dirtygen_perf_mc_complete+0x1c>
    80000110: 100080e7           jalr 256(ra) # 80002110 <dirtygen_epoch_rearm_from_bitmap>
    80000114: 0310000f           fence rw,w
    80000118: 00f53023           sd a5,0(a0)
    8000011c: 62000073           .insn 4, 0x62000073
    80000120: 00008067           ret

"""


class Phase6InstructionAuditTest(unittest.TestCase):
    def test_accepts_active_hart_boot_fence_i_order(self):
        positions = audit.validate_mc_start_disassembly(MC_START)
        self.assertLess(positions["boot_instruction"],
                        positions["fence_i_instruction"])
        hfence = audit.validate_hfence_disassembly(MC_START, "mc")
        self.assertLess(hfence["rearm_instruction"],
                        hfence["release_instruction"])
        self.assertLess(hfence["release_instruction"],
                        hfence["hfence_instruction"])

    def test_rejects_missing_fence_i(self):
        with self.assertRaisesRegex(audit.AuditError, "lacks FENCE.I"):
            audit.validate_mc_start_disassembly(
                MC_START.replace("    80000010: 0000100f           .word 0x0000100f\n", ""))

    def test_rejects_fence_i_before_boot(self):
        broken = MC_START.replace(
            "    80000008: 00002097           auipc ra,0x2\n"
            "    8000000c: 100080e7           jalr 256(ra) # 80002108 <dirtygen_perf_mc_boot>\n"
            "    80000010: 0000100f           .word 0x0000100f\n",
            "    80000008: 0000100f           .word 0x0000100f\n"
            "    8000000c: 00002097           auipc ra,0x2\n"
            "    80000010: 100080e7           jalr 256(ra) # 80002108 <dirtygen_perf_mc_boot>\n")
        with self.assertRaisesRegex(audit.AuditError, "does not order"):
            audit.validate_mc_start_disassembly(broken)

    def test_rejects_instruction_between_boot_and_fence_i(self):
        broken = MC_START.replace(
            "    80000010: 0000100f           .word 0x0000100f\n",
            "    80000010: 0001               nop\n"
            "    80000012: 0000100f           .word 0x0000100f\n")
        with self.assertRaisesRegex(audit.AuditError, "immediately after"):
            audit.validate_mc_start_disassembly(broken)

    def test_single_hart_requires_release_hfence_acquire_sequence(self):
        valid = """\
0000000080001000 <function>:
    80001000: 0310000f           fence rw,w
    80001004: 62000073           .insn 4, 0x62000073
    80001008: 0230000f           fence r,rw

"""
        self.assertEqual(audit.validate_hfence_disassembly(valid, "single"),
                         {"ordered_hfence_sequences": 1})
        with self.assertRaisesRegex(audit.AuditError, "ordered release"):
            audit.validate_hfence_disassembly(
                valid.replace("62000073", "00000013"), "single")

    def test_mc_rejects_release_before_rearm(self):
        broken = MC_START.replace(
            "    80000110: 100080e7           jalr 256(ra) # 80002110 <dirtygen_epoch_rearm_from_bitmap>\n"
            "    80000114: 0310000f           fence rw,w\n",
            "    80000110: 0310000f           fence rw,w\n"
            "    80000114: 100080e7           jalr 256(ra) # 80002110 <dirtygen_epoch_rearm_from_bitmap>\n")
        with self.assertRaisesRegex(audit.AuditError, "release publication"):
            audit.validate_hfence_disassembly(broken, "mc")

    def test_mc_rejects_observer_without_acquire_convergence(self):
        broken = MC_START.replace(
            "    8000010c: 0100006f           j 8000011c <dirtygen_perf_mc_complete+0x1c>\n",
            "    8000010c: 00000013           nop\n")
        with self.assertRaisesRegex(audit.AuditError, "observer path"):
            audit.validate_hfence_disassembly(broken, "mc")


class Phase6EvidenceAuditTest(unittest.TestCase):
    @staticmethod
    def pair_rows():
        common = {"profile": "mc", "elf_sha256": "elf",
                  "workload_code_sha256": "workload",
                  "timed_window_sha256": "timed",
                  "text_init_sha256": "init"}
        return [dict(common, key="mc:h2:same-pte:none:pte-scan-serial",
                     backend="pte-scan-serial"),
                dict(common, key="mc:h2:same-pte:none:shdlt-log",
                     backend="shdlt-log")]

    def test_rejects_backend_startup_mismatch(self):
        rows = []
        for index in range(17):
            for backend in ("pte-scan-serial", "shdlt-log"):
                rows.append({"key": f"selection-{index}:{backend}",
                             "profile": "mc", "backend": backend,
                             "elf_sha256": f"elf-{index}-{backend}",
                             "workload_code_sha256": f"workload-{index}",
                             "timed_window_sha256": f"timed-{index}",
                             "text_init_sha256": "init"})
        self.assertEqual(audit.validate_backend_pairs(rows)["groups"], 17)
        broken = copy.deepcopy(rows)
        broken[1]["text_init_sha256"] = "changed"
        with self.assertRaisesRegex(audit.AuditError, "text_init_sha256"):
            audit.validate_backend_pairs(broken)

    def test_rejects_elf_hash_drift(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "image.elf"
            path.write_bytes(b"actual")
            expected = audit.sha256_bytes(b"expected")
            with self.assertRaisesRegex(audit.AuditError, "SHA256 differs"):
                audit.require_sha(path, expected, "ELF")

    def test_rejects_existing_output(self):
        document = {"artifacts": [], "status": "PASS", "counts": {
            "artifacts": 0, "mc_fence_i": 0, "sources": 0,
            "historical_files": 0, "historical_failures": 0}}
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(audit.AuditError, "already exists"):
                audit.write_outputs(document, Path(folder))


if __name__ == "__main__":
    unittest.main()
