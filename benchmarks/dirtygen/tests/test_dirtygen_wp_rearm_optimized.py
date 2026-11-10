from __future__ import annotations

import sys
import unittest
from pathlib import Path


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

from tools.audits import audit_dirtygen_wp_rearm_optimized as audit


def selection(profile: str, backend: int = 0, impl: int = 1) -> bytes:
    data = bytearray(64)
    data[:8] = audit.measurement.SELECTION_MAGIC[profile].to_bytes(8, "little")
    if profile == "single":
        data[8:12] = (2).to_bytes(4, "little")
        data[12:16] = backend.to_bytes(4, "little")
        data[40:48] = (1).to_bytes(8, "little")
        data[48:56] = impl.to_bytes(8, "little")
    else:
        data[8:16] = (2).to_bytes(8, "little")
        data[48:52] = backend.to_bytes(4, "little")
        data[52:56] = (1).to_bytes(4, "little")
        data[56:60] = impl.to_bytes(4, "little")
    return bytes(data)


def good_block() -> str:
    return "\n".join((
        "  10: 00187813 andi a6,a5,1",
        "  14: 00030713 mv a4,t1",
        "  18: 0017d793 srli a5,a5,0x1",
        "  1c: 00130313 addi t1,t1,1",
        "  20: fe0808e3 beqz a6,10 <loop>",
        "  24: 00073683 ld a3,0(a4)",
        "  28: 00d876b3 and a3,a6,a3",
        "  2c: 00d73023 sd a3,0(a4)",
        "  30: 0007b703 ld a4,0(a5)",
        "  34: 00170713 addi a4,a4,1",
        "  38: 00e7b023 sd a4,0(a5)",
    ))


class OptimizedRearmAuditTest(unittest.TestCase):
    def test_selection_identity_single_and_mc(self) -> None:
        for profile in ("single", "mc"):
            for backend, name in ((0, "wp-dirty"), (1, "shdlt")):
                result = audit.audit_optimized_selection_bytes(
                    selection(profile, backend), profile, name)
                self.assertEqual(result["rearm_impl"], 1)
                self.assertEqual(result["bytes"], 64)

    def test_selection_rejects_wrong_identity(self) -> None:
        for profile in ("single", "mc"):
            with self.assertRaisesRegex(audit.AuditError, "implementation"):
                audit.audit_optimized_selection_bytes(
                    selection(profile, impl=0), profile, "wp-dirty")
            with self.assertRaises(audit.AuditError):
                audit.audit_optimized_selection_bytes(
                    selection(profile, backend=1), profile, "wp-dirty")

    def test_monotonic_cfg_and_work_model(self) -> None:
        result = audit.audit_monotonic_rearm_block(good_block())
        self.assertEqual(result["helper_calls"], 0)
        self.assertEqual(
            result["work_model"]["dense_128"]["wp_instructions"], 2450)

    def test_rejects_helper_bitmanip_and_restart(self) -> None:
        for extra, pattern in (("\n  3c: 000000ef jal ra,__ctzdi2", "helper"),
                               ("\n  3c: 60179793 ctz a5,a5", "unsupported"),
                               ("\n  3c: 00e797b3 sll a5,a5,a4", "bit mask")):
            with self.assertRaisesRegex(audit.AuditError, pattern):
                audit.audit_monotonic_rearm_block(good_block() + extra)

    def test_rejects_missing_cursor_or_pte_rmw(self) -> None:
        with self.assertRaisesRegex(audit.AuditError, "monotonic"):
            audit.audit_monotonic_rearm_block(
                good_block().replace("mv a4,t1\n", ""))
        with self.assertRaisesRegex(audit.AuditError, "load/AND/store"):
            audit.audit_monotonic_rearm_block(
                good_block().replace("sd a3,0(a4)", "addi a3,a3,0"))

    def test_rejects_synchronization_inside_rearm(self) -> None:
        with self.assertRaisesRegex(audit.AuditError, "synchronization"):
            audit.audit_monotonic_rearm_block(
                good_block() + "\n  3c: 0310000f fence rw,w")


if __name__ == "__main__":
    unittest.main()
