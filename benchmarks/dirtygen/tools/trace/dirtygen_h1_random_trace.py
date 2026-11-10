#!/usr/bin/env python3
"""Check the random guest's retired stores and existing MMU lifecycles."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pathlib import Path
from typing import Any, Iterable, TextIO

from tools.audits import audit_dirtygen_wp_epoch as elf_audit
from tools.reporting import dirtygen_epoch_report as epoch_trace


class RandomTraceError(ValueError):
    pass


def layout_for(elf: Path) -> dict[str, Any]:
    symbols = elf_audit.symbols(elf)
    required = ("dirtygen_perf_epoch_trace_start",
                "dirtygen_perf_epoch_trace_end",
                "dirtygen_perf_random_timed_start",
                "dirtygen_perf_timed_end",
                "dirtygen_perf_guest_random_store", "gpt",
                "tracked_data", "dirty_log_buffers")
    missing = set(required) - set(symbols)
    if missing:
        raise RandomTraceError(f"trace symbols missing: {sorted(missing)}")
    return {
        "harts": 1,
        "epoch_start": symbols["dirtygen_perf_epoch_trace_start"],
        "epoch_end": symbols["dirtygen_perf_epoch_trace_end"],
        "timed_start": symbols["dirtygen_perf_random_timed_start"] & 0xfff,
        "timed_end": symbols["dirtygen_perf_timed_end"] & 0xfff,
        "store_pc": symbols["dirtygen_perf_guest_random_store"] & 0xfff,
        "pte_base": symbols["gpt"] + 2 * epoch_trace.PAGE_SIZE +
                    (epoch_trace.TRACKED_GPA >> 12) * 8,
        "tracked_physical": symbols["tracked_data"],
        "log_bases": [symbols["dirty_log_buffers"]],
    }


def retired_stores(lines: Iterable[str], layout: dict[str, Any]) -> list[int]:
    active = None
    timed = None
    next_sample = 0
    counts = [0] * epoch_trace.RUNS
    for line in lines:
        match = epoch_trace.COMMIT_RE.match(line.strip())
        if match is None:
            continue
        hart, pc = int(match.group(1)), int(match.group(2), 16)
        if hart != 0:
            raise RandomTraceError(f"unexpected hart {hart} in H1 trace")
        if pc == layout["epoch_start"]:
            if active is not None or next_sample >= epoch_trace.RUNS:
                raise RandomTraceError("invalid random epoch start")
            active = next_sample
            next_sample += 1
        elif pc == layout["timed_start"]:
            if active is None or timed is not None:
                raise RandomTraceError("invalid random timed start")
            timed = active
        elif pc == layout["store_pc"]:
            if timed is None:
                raise RandomTraceError("target store retired outside workload")
            counts[timed] += 1
        elif pc == layout["timed_end"]:
            if timed != active or timed is None:
                raise RandomTraceError("invalid random timed end")
            timed = None
        elif pc == layout["epoch_end"]:
            if active is None or timed is not None:
                raise RandomTraceError("invalid random epoch end")
            active = None
    if active is not None or timed is not None or next_sample != epoch_trace.RUNS:
        raise RandomTraceError("incomplete random epoch/timed segmentation")
    if counts != [512] * epoch_trace.RUNS:
        raise RandomTraceError(f"retired target store counts differ: {counts}")
    return counts


def check_trace(stream: TextIO, samples: dict[str, Any], elf: Path,
                backend: str) -> dict[str, Any]:
    if backend not in ("WP_DIRTY", "SHDLT"):
        raise RandomTraceError("invalid random trace backend")
    layout = layout_for(elf)
    counts = retired_stores(stream, layout)
    stream.seek(0)
    view = {"profile": "single", "samples": samples["samples"]}
    if backend == "SHDLT":
        try:
            lifecycle = epoch_trace.check_trace(
                stream, view, "shdlt-log", layout)
        except epoch_trace.ReportError as error:
            raise RandomTraceError(str(error)) from error
    else:
        # WP performs an explicit HS PTE AMO.  The SHDLT implicit-store
        # checker expects one CAS per canonical page and cannot represent it.
        for line in stream:
            if any(marker in line.lower() for marker in epoch_trace.BAD_MARKERS):
                raise RandomTraceError(f"RVLS failure marker: {line.strip()}")
            if line.startswith(("rv mmu pte-cas", "rv mmu physical-store",
                                "rv mmu store")):
                raise RandomTraceError(f"WP emitted implicit MMU event: {line.strip()}")
        lifecycle = {"status": "PASS", "implicit_mmu_events": 0,
                     "samples": epoch_trace.RUNS}
    return {"schema": "shdlt-h1-random-trace-v1", "status": "PASS",
            "backend": backend, "retired_target_stores": counts,
            "store_address_value_evidence": "NOT_COLLECTED",
            "lifecycle": lifecycle}
