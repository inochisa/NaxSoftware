"""Offline checks for the Svadu PTE-write PMP-fault trace oracle."""

from pathlib import Path
import sys
import unittest
from tools.shared.input_files import read

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.isa.svadu_pmp_pte_fault import APP, parse_symbols, validate_trace


CASE = read(Path(__file__).parents[1] / "data/audits/pmp.yaml")
SYMBOLS = CASE["symbols"]


def trace(*extra: str) -> str:
    return "\n".join(("rv commit 0 0000000000000008 00000000",
                      "rv commit 0 0000000080000300 0000006f", *extra))


class PmpPteFaultOracleTest(unittest.TestCase):
    def test_fixture_path_resolves_from_current_tree(self) -> None:
        self.assertTrue((APP / "makefile").is_file())


    def test_accepts_error_only_lifecycle(self) -> None:
        events = (
            "rv mmu pte-cas 0 1 1 10 0000000080009008 8 17 57 17 1 1",
            "rv mmu store 0 0000000080009008 8 57 1",
        )
        result = validate_trace(trace(*events), SYMBOLS)
        self.assertEqual(result["implicit_store_errors"], 1)
        self.assertEqual(result["successful_implicit_pte_stores"], 0)

    def test_accepts_no_cas_when_rejected_before_attempt(self) -> None:
        self.assertEqual(validate_trace(trace(), SYMBOLS)["pte_cas_attempts"], 0)

    def test_rejects_successful_implicit_store(self) -> None:
        with self.assertRaisesRegex(ValueError, "successful implicit store"):
            validate_trace(trace("rv mmu store 0 0000000080009008 8 57 0"), SYMBOLS)

    def test_rejects_successful_cas(self) -> None:
        with self.assertRaisesRegex(ValueError, "CAS succeeded"):
            validate_trace(trace("rv mmu pte-cas 0 1 1 10 0000000080009008 8 17 57 17 0 1"), SYMBOLS)

    def test_rejects_retired_faulting_access(self) -> None:
        with self.assertRaisesRegex(ValueError, "retired"):
            validate_trace(trace("rv commit 0 0000000000000014 00003083"), SYMBOLS)

    def test_rejects_missing_pass_or_reached_fail(self) -> None:
        with self.assertRaisesRegex(ValueError, "control/pass/fail"):
            validate_trace("rv commit 0 0000000000000008 00000000", SYMBOLS)
        with self.assertRaisesRegex(ValueError, "control/pass/fail"):
            validate_trace(trace("rv commit 0 00000000800002fc 0000006f"), SYMBOLS)

    def test_symbol_layout(self) -> None:
        lines = "\n".join(f"{address:016x} T {name}" for name, address in SYMBOLS.items())
        self.assertEqual(parse_symbols(lines), SYMBOLS)
        with self.assertRaisesRegex(ValueError, "aligned"):
            parse_symbols(lines.replace("80009000 T gpt_l0", "80009008 T gpt_l0"))


if __name__ == "__main__":
    unittest.main()
