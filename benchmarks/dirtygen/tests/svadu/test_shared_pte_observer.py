"""Offline checks for the H2 observer fixture's trace oracle."""

from pathlib import Path
import sys
import unittest
from tools.shared.input_files import read


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from tools.isa.svadu_h2_observer import validate_trace  # noqa: E402


CASE = read(Path(__file__).parents[1] / "data/audits/observer.yaml")
SYMBOLS = CASE["symbols"]


def trace_lines() -> list[str]:
    return list(CASE["trace"])


class SharedPteObserverTraceTest(unittest.TestCase):
    def check(self, lines: list[str]) -> dict[str, object]:
        return validate_trace("\n".join(lines), SYMBOLS)

    def test_success_without_a_required_mismatch(self) -> None:
        result = self.check(trace_lines())
        self.assertEqual(result["pte_cas_mismatch"], 0)
        self.assertEqual(result["pte_cas_mismatch_status"], "NOT_OBSERVED")
        self.assertEqual(result["expected_final_pte"], "0x200010d7")

    def test_real_mismatch_must_not_add_an_architectural_store(self) -> None:
        lines = trace_lines()
        lines.insert(7, "rv mmu pte-cas 0 1 2 13 000000008000d008 8 "
                        "0000000020001057 00000000200010d7 00000000200010d7 0 0")
        result = self.check(lines)
        self.assertEqual(result["pte_cas_mismatch"], 1)
        self.assertEqual(result["architectural_pte_stores"], 2)

    def test_missing_success_store_is_rejected(self) -> None:
        lines = trace_lines()
        lines.pop(5)
        with self.assertRaisesRegex(ValueError, "PTE stores differ"):
            self.check(lines)

    def test_extra_store_for_mismatch_is_rejected(self) -> None:
        lines = trace_lines()
        lines.insert(6, "rv mmu store 0 000000008000d008 8 00000000200010d7 0")
        with self.assertRaisesRegex(ValueError, "PTE stores differ"):
            self.check(lines)

    def test_wrong_pte_store_width_is_rejected(self) -> None:
        lines = trace_lines()
        lines[5] = lines[5].replace(" 8 ", " 4 ")
        with self.assertRaisesRegex(ValueError, "store width"):
            self.check(lines)

    def test_wrong_guest_order_is_rejected(self) -> None:
        lines = trace_lines()
        lines[0], lines[3] = lines[3], lines[0]
        with self.assertRaisesRegex(ValueError, "access order"):
            self.check(lines)

    def test_missing_hart_pass_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "terminal verdict"):
            self.check(trace_lines()[:-1])

    def test_repeated_guest_store_commit_is_rejected(self) -> None:
        lines = trace_lines()
        lines.insert(8, lines[7])
        with self.assertRaisesRegex(ValueError, "missing or repeated"):
            self.check(lines)

    def test_wrong_final_pte_is_rejected(self) -> None:
        lines = trace_lines()
        lines[4] = lines[4].replace("200010d7", "20001057")
        lines[5] = lines[5].replace("200010d7", "20001057")
        with self.assertRaisesRegex(ValueError, "lost A/D"):
            self.check(lines)


if __name__ == "__main__":
    unittest.main()
