import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
#!/usr/bin/env python3
import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO


PREFIX = "SHDLT_PHASE6"
LEVEL_PREFIX = "SHDLT_PHASE6_LEVEL"
CASE_NAME = "implicit_vs_pte_store"
PTE_V = 0x01
PTE_R = 0x02
PTE_W = 0x04
PTE_U = 0x10
PTE_A = 0x40
PTE_D = 0x80
PTE_LOW_MASK = 0x3FF
VS_PTE_FLAGS_BEFORE = PTE_V | PTE_R | PTE_W | PTE_D
GSTAGE_PT_FLAGS_BEFORE = PTE_V | PTE_R | PTE_W | PTE_U | PTE_A
GSTAGE_DATA_FLAGS = GSTAGE_PT_FLAGS_BEFORE | PTE_D
EXPECTED_CAUSE = 10
EXPECTED_LOG_ENTRY = 0x202000
LEVEL_EXPECTED_LOG_ENTRY = 0x200002
EXPECTED_DATA_BEFORE = 0xA60D1C0000000000
EXPECTED_DATA_AFTER = 0x1122334455667788


def _parse_value(value: str) -> Any:
    if value.startswith("0x"):
        return int(value, 16)
    return value


def _fields(tokens: list[str], kind: str) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for token in tokens:
        if "=" not in token:
            raise ValueError(f"malformed {kind} token: {token!r}")
        key, value = token.split("=", 1)
        if key in result:
            raise ValueError(f"duplicate {kind} field: {key!r}")
        result[key] = _parse_value(value)
    return result


def _required_int(record: dict[str, Any], key: str, kind: str) -> int:
    value = record.get(key)
    if not isinstance(value, int):
        raise ValueError(f"{kind} is missing numeric field {key!r}")
    return value


def _validate_pte_transition(
    record: dict[str, Any],
    before_key: str,
    after_key: str,
    before_flags: int,
    added_flag: int,
) -> None:
    before = _required_int(record, before_key, CASE_NAME)
    after = _required_int(record, after_key, CASE_NAME)
    if before & PTE_LOW_MASK != before_flags:
        raise ValueError(f"{CASE_NAME} has incorrect initial {before_key}")
    if after != before | added_flag:
        raise ValueError(f"{CASE_NAME} has incorrect {before_key[:-7]} transition")


@dataclass
class Phase6Report:
    begin: dict[str, Any] | None = None
    cases: list[dict[str, Any]] = field(default_factory=list)
    end: dict[str, Any] | None = None
    profile: str = "legacy"

    def validate(self) -> None:
        if self.profile not in ("legacy", "level"):
            raise ValueError(f"unknown Phase-6 profile {self.profile!r}")
        prefix = PREFIX if self.profile == "legacy" else LEVEL_PREFIX
        expected_log_entry = (
            EXPECTED_LOG_ENTRY if self.profile == "legacy" else LEVEL_EXPECTED_LOG_ENTRY
        )
        if self.begin is None:
            raise ValueError(f"missing {prefix}_BEGIN")
        if self.end is None:
            raise ValueError(f"missing {prefix}_END")
        if _required_int(self.begin, "cases", f"{prefix}_BEGIN") != 1:
            raise ValueError(f"{prefix}_BEGIN has the wrong case count")
        if len(self.cases) != 1:
            raise ValueError(f"expected 1 Phase-6 case, found {len(self.cases)}")

        record = self.cases[0]
        if record.get("case") != CASE_NAME:
            raise ValueError(f"unknown Phase-6 case {record.get('case')!r}")
        for key, expected in (
            ("id", 0),
            ("status", 0),
            ("expected_cause", EXPECTED_CAUSE),
            ("actual_cause", EXPECTED_CAUSE),
            ("idx_before", 0),
            ("idx_after", 1),
            ("expected_log_entry", expected_log_entry),
            ("actual_log_entry", expected_log_entry),
            ("buffer_errors", 0),
        ):
            actual = _required_int(record, key, CASE_NAME)
            if actual != expected:
                raise ValueError(f"{CASE_NAME} {key}={actual}, expected {expected}")

        _validate_pte_transition(
            record,
            "vs_pte_before",
            "vs_pte_after",
            VS_PTE_FLAGS_BEFORE,
            PTE_A,
        )
        _validate_pte_transition(
            record,
            "gstage_pt_pte_before",
            "gstage_pt_pte_after",
            GSTAGE_PT_FLAGS_BEFORE,
            PTE_D,
        )

        data_before = _required_int(record, "gstage_data_pte_before", CASE_NAME)
        data_after = _required_int(record, "gstage_data_pte_after", CASE_NAME)
        if data_before & PTE_LOW_MASK != GSTAGE_DATA_FLAGS:
            raise ValueError(f"{CASE_NAME} has incorrect initial gstage_data_pte")
        if data_after != data_before:
            raise ValueError(f"{CASE_NAME} changed gstage_data_pte")
        for key, expected in (
            ("data_before", EXPECTED_DATA_BEFORE),
            ("data_after", EXPECTED_DATA_AFTER),
        ):
            actual = _required_int(record, key, CASE_NAME)
            if actual != expected:
                raise ValueError(f"{CASE_NAME} {key}={actual}, expected {expected}")

        for key, expected in (("cases", 1), ("failures", 0), ("status", 0)):
            actual = _required_int(self.end, key, f"{prefix}_END")
            if actual != expected:
                raise ValueError(
                    f"{prefix}_END {key}={actual}, expected {expected}"
                )

    def as_dict(self) -> dict[str, Any]:
        return {"begin": self.begin, "cases": self.cases, "end": self.end}


def parse_lines(stream: TextIO, *, profile: str = "legacy") -> Phase6Report:
    if profile not in ("legacy", "level"):
        raise ValueError(f"unknown Phase-6 profile {profile!r}")
    prefix = PREFIX if profile == "legacy" else LEVEL_PREFIX
    other_prefix = LEVEL_PREFIX if profile == "legacy" else PREFIX
    report = Phase6Report(profile=profile)
    for line in stream:
        start = line.find(PREFIX)
        if start < 0:
            continue
        tokens = line[start:].strip().split()
        tag = tokens[0]
        if tag in (other_prefix, f"{other_prefix}_BEGIN", f"{other_prefix}_END"):
            raise ValueError(f"wrong Phase-6 profile prefix: {tag}")
        if tag == f"{prefix}_BEGIN":
            if report.begin is not None:
                raise ValueError(f"duplicate {prefix}_BEGIN")
            report.begin = _fields(tokens[1:], tag)
        elif tag == f"{prefix}_END":
            if report.end is not None:
                raise ValueError(f"duplicate {prefix}_END")
            report.end = _fields(tokens[1:], tag)
        elif tag == prefix:
            report.cases.append(_fields(tokens[1:], tag))
        else:
            raise ValueError(f"unexpected firmware record {tag}")
    return report


if __name__ == "__main__":
    raise SystemExit("Use python3 -m tools.reporting.parse --inputs PLAN --root ROOT; trace/ELF audits are separate")
