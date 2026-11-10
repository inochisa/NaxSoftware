"""Offline checks for the Svadu PTE-write PMP-fault trace oracle."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.isa.svadu_pmp_pte_fault import (  # noqa: E402
    APP, EXPECTED_SPIKE, parse_symbols, run, validate_trace,
)


SYMBOLS = {"_start": 0x80000000, "guest_code_page": 0x80001000,
           "guest_data_page": 0x80003000, "gpt_l0": 0x80009000,
           "control_store": 0x80001008, "control_done": 0x8000100c,
           "faulting_load": 0x80001014, "faulting_store": 0x80001024,
           "pass": 0x80000300, "fail": 0x800002fc}


def trace(*extra: str) -> str:
    return "\n".join(("rv commit 0 0000000000000008 00000000",
                      "rv commit 0 0000000080000300 0000006f", *extra))


class PmpPteFaultOracleTest(unittest.TestCase):
    def test_fixture_path_resolves_from_current_tree(self) -> None:
        self.assertTrue((APP / "makefile").is_file())

    def test_rejects_wrong_expected_rvls_head_before_creating_output(self) -> None:
        def head(path: Path) -> str:
            if path.name == "riscv-isa-sim":
                return EXPECTED_SPIKE
            if path.name == "rvls":
                return "a" * 40
            return "b" * 40

        with tempfile.TemporaryDirectory() as directory, patch(
                "tools.isa.svadu_pmp_pte_fault.git_head", side_effect=head):
            output = Path(directory) / "run"
            with self.assertRaisesRegex(ValueError, "Svadu Spike/RVLS heads"):
                run(output, 1, "c" * 40)
            self.assertFalse(output.exists())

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
