#!/usr/bin/env python3
"""Static compatibility and ELF audit for the NO_TRACKING reference."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.audits import mc_boot
from tools.audits import wp_epoch as wp_audit
from tools.audits import wp_epoch_timing as timing_audit
from tools.shared import provenance as phase4
from tools.shared import input_files as files


class AuditError(RuntimeError):
    pass


@dataclass(frozen=True)
class Selection:
    profile: str
    workload: str
    value: int | None
    hart_count: int
    config_id: int | None
    no_tracking: Path
    wp: Path
    shdlt: Path


WORKLOAD_ID = {"private-strong": 0, "private-weak": 1, "same-pte": 2}
FORBIDDEN_SYMBOLS = (
    "dirtygen_perf_wp_trap_entry", "dirtygen_perf_wp_trap_dispatch",
    "dirtygen_perf_mc_wp_trap_entry", "dirtygen_perf_mc_wp_trap_dispatch",
    "dirtygen_wp_rearm_from_bitmap", "dirtygen_perf_epoch_trace_start",
)


def matrix_paths(root: Path, objects: list[dict]) -> list[Selection]:
    return [Selection(**{**row, **{key: root / row[key]
                                  for key in ("no_tracking", "wp", "shdlt")}})
            for row in objects]


def audit_single_selection(elf: Path, expected: int) -> dict[str, Any]:
    table = wp_audit.symbols(elf)
    symbol = "dirtygen_perf_isolated_config"
    if symbol not in table:
        raise AuditError("single NO_TRACKING selection symbol is missing")
    observed = int.from_bytes(
        wp_audit.byte_range(elf, table[symbol], table[symbol] + 4), "little")
    if observed != expected or observed % 4 != 0:
        raise AuditError(f"single selection {observed}, expected B0 config {expected}")
    return {"status": "PASS", "config_id": observed, "baseline": "B0"}


def audit_mc_selection_bytes(data: bytes, harts: int,
                             workload: str) -> dict[str, Any]:
    if len(data) != 64:
        raise AuditError("MC selection is not 64 bytes")
    words = [int.from_bytes(data[offset:offset + 8], "little")
             for offset in range(0, 48, 8)]
    expected = (0x5348444C544D4331, 2, harts, WORKLOAD_ID[workload], 0, 6)
    if tuple(words) != expected:
        raise AuditError(f"MC NO_TRACKING selection {tuple(words)} != {expected}")
    return {"status": "PASS", "magic": f"0x{words[0]:016x}",
            "abi": words[1], "hart_count": words[2],
            "workload": words[3], "baseline": "B0", "runs": words[5]}


def audit_mc_selection(elf: Path, harts: int,
                       workload: str) -> dict[str, Any]:
    table = wp_audit.symbols(elf)
    symbol = "dirtygen_perf_mc_selection"
    if symbol not in table:
        raise AuditError("MC NO_TRACKING selection symbol is missing")
    return audit_mc_selection_bytes(
        wp_audit.byte_range(elf, table[symbol], table[symbol] + 64),
        harts, workload)


def audit_absent_epoch_symbols(elf: Path) -> dict[str, Any]:
    table = wp_audit.symbols(elf)
    present = sorted(set(FORBIDDEN_SYMBOLS) & set(table))
    if present:
        raise AuditError(f"NO_TRACKING links dirty-epoch symbols: {present}")
    legacy_markers = sorted(name for name in
                            ("dirtygen_perf_mc_epoch_start",
                             "dirtygen_perf_mc_epoch_end") if name in table)
    return {"status": "PASS", "forbidden_symbols_present": [],
            "legacy_trace_markers": legacy_markers,
            "legacy_trace_marker_classification":
                "SAMPLE_ATTRIBUTION_ONLY_NOT_DIRTY_EPOCH"}


def audit_artifact(selection: Selection) -> dict[str, Any]:
    for path in (selection.no_tracking, selection.wp, selection.shdlt):
        if not path.is_file():
            raise AuditError(f"missing ELF {path}")
    reference = timing_audit.paired_range_hash(
        selection.no_tracking, selection.profile, selection.workload)
    wp = timing_audit.paired_range_hash(
        selection.wp, selection.profile, selection.workload)
    shdlt = timing_audit.paired_range_hash(
        selection.shdlt, selection.profile, selection.workload)
    if reference != wp or reference != shdlt:
        raise AuditError(
            f"NO_TRACKING guest contract differs for {selection}")
    layouts = [phase4.layout_symbols(path, selection.profile)
               for path in (selection.no_tracking, selection.wp,
                            selection.shdlt)]
    if not layouts[0] == layouts[1] == layouts[2]:
        raise AuditError(f"NO_TRACKING address layout differs for {selection}")
    select = (audit_single_selection(selection.no_tracking,
                                     int(selection.config_id))
              if selection.profile == "single" else
              audit_mc_selection(selection.no_tracking,
                                 selection.hart_count, selection.workload))
    fence_i: dict[str, Any] | str
    if selection.profile == "mc":
        try:
            fence_i = mc_boot.validate_mc_start_disassembly(
                wp_audit.disassembly(selection.no_tracking))
        except mc_boot.AuditError as error:
            raise AuditError(str(error)) from error
    else:
        fence_i = "NOT_APPLICABLE_NO_RUNTIME_GUEST_COPY"
    return {
        "status": "PASS", "profile": selection.profile,
        "workload": selection.workload, "value": selection.value,
        "hart_count": selection.hart_count,
        "no_tracking_elf": str(selection.no_tracking),
        **reference, "address_layout": layouts[0], "selection": select,
        "epoch_symbols": audit_absent_epoch_symbols(selection.no_tracking),
        "fence_i": fence_i,
    }


def audit_matrix(root: Path, objects: list[dict]) -> dict[str, Any]:
    artifacts = [audit_artifact(selection) for selection in matrix_paths(root, objects)]
    return {"schema": "shdlt-dirtygen-no-tracking-static-audit-v1",
            "status": "PASS", "artifact_count": len(artifacts), "artifacts": artifacts}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        document = audit_matrix(args.root, files.read(args.inputs)["objects"])
        payload = json.dumps(document, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, KeyError, ValueError, json.JSONDecodeError,
            AuditError) as error:
        print(f"dirtygen NO_TRACKING static audit: FAIL: {error}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
