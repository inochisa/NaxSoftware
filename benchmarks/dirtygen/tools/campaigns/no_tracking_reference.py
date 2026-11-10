#!/usr/bin/env python3
"""Build and collect the complete workload-only NO_TRACKING reference."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import concurrent.futures
import csv
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.audits import no_tracking as static_audit
from tools.reporting import no_tracking as report
from tools.campaigns import parallel_workspaces as parallel
from tools.campaigns import wp_epoch_gate as gate
from tools.shared import input_files as files
from tools.shared import provenance as provenance_tools


SCHEMA = "shdlt-dirtygen-no-tracking-phase9-campaign-v1"
RUNS = 6
MEASURED = 5


class CampaignError(RuntimeError):
    pass


class SourceError(CampaignError):
    def __init__(self, message: str, metadata: dict[str, Any]):
        super().__init__(message)
        self.metadata = metadata


@dataclass(frozen=True)
class Selection:
    ordinal: int
    profile: str
    workload: str
    value: int | None
    harts: int

    @property
    def key(self) -> str:
        value = "none" if self.value is None else str(self.value)
        return f"{self.profile}:h{self.harts}:{self.workload}:{value}"

    @property
    def slug(self) -> str:
        value = "" if self.value is None else f"-{self.value}"
        return f"{self.profile}-h{self.harts}-{self.workload}{value}"

    @property
    def elf_dir(self) -> str:
        if self.profile == "single":
            marker = "p" if self.workload == "unique" else "o"
            return f"perf-wp-no-tracking-v1-{self.workload}-{marker}{self.value}"
        return f"perf-mc-wp-no-tracking-v1-h{self.harts}-{self.workload}"

    @property
    def elf_name(self) -> str:
        return files.value("elf.wp_no_tracking_single" if self.profile == "single"
                           else "elf.wp_no_tracking_mc")

    def record(self) -> dict[str, Any]:
        return {"ordinal": self.ordinal, "key": self.key,
                "profile": self.profile, "workload": self.workload,
                "value": self.value, "hart_count": self.harts}


def selections() -> list[Selection]:
    definitions: list[tuple[str, str, int | None, int]] = [
        ("single", "unique", 1, 1),
        ("single", "unique", 8, 1),
        ("single", "unique", 32, 1),
        ("single", "unique", 128, 1),
        ("single", "repeat", 1, 1),
        ("single", "repeat", 8, 1),
        ("single", "repeat", 128, 1),
        ("single", "repeat", 4096, 1),
    ]
    # Start the longest remaining processes first after the serial canary.
    definitions.extend(("mc", workload, None, harts)
                       for harts in (4, 2, 1)
                       for workload in ("private-strong", "private-weak",
                                        "same-pte"))
    return [Selection(index, *definition)
            for index, definition in enumerate(definitions)]


def make_arguments(selection: Selection) -> list[str]:
    if selection.profile == "single":
        return ["perf-wp-no-tracking",
                f"PERF_EPOCH_PATTERN={selection.workload}",
                f"PERF_EPOCH_VALUE={selection.value}"]
    return ["perf-mc-wp-no-tracking",
            f"PERF_MC_HARTS={selection.harts}",
            f"PERF_MC_WORKLOAD={selection.workload}"]


def artifact_map(audit: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result = {}
    for row in audit["artifacts"]:
        value = "none" if row["value"] is None else str(row["value"])
        key = f"{row['profile']}:h{row['hart_count']}:{row['workload']}:{value}"
        result[key] = row
    if len(result) != 17:
        raise CampaignError("static audit did not return 17 unique artifacts")
    return result


def campaign_fingerprint(provenance: dict[str, Any],
                         artifacts: dict[str, dict[str, Any]], jobs: int,
                         timeout: int) -> str:
    payload = {
        "heads": provenance["heads"], "gitlinks": provenance["gitlinks"],
        "source": provenance["source"]["digest"],
        "artifacts": {key: {
            "elf": row["no_tracking_elf_sha256"],
            "workload": row["workload_sha256"],
            "timed": row["timed_window_sha256"],
            "layout": row["address_layout"],
        } for key, row in sorted(artifacts.items())},
        "seed": 2, "jobs": jobs, "timeout": timeout,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "fail_after_cycles": 2_000_000_000,
        "trace_policy": "disabled-with-first-failure-replay",
    }
    return hashlib.sha256(json.dumps(
        payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def configuration_fingerprint(selection: Selection, trace_mode: str,
                              timeout: int) -> str:
    payload = {
        "mode": "architecture", "profile": selection.profile,
        "workload": selection.workload, "value": selection.value,
        "hart_count": selection.harts, "seed": 2,
        "xlen": 64, "physical_width": 32,
        "reset_vector": "0x80000000",
        "isa": "h,m,a,c,svadu,shdlt,zicntr", "fetch_l1": True,
        "lsu_l1": True, "coherency": selection.harts > 1,
        "performance_counters": 4 if selection.profile == "mc" else 0,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "fail_after_cycles": 2_000_000_000,
        "host_timeout_seconds": timeout, "trace_mode": trace_mode,
    }
    return hashlib.sha256(json.dumps(
        payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _gate_selection(selection: Selection) -> gate.Selection:
    return gate.Selection(selection.profile, selection.workload,
                          selection.value, selection.harts, "no-tracking",
                          selection.elf_dir, selection.elf_name)


def trace_diagnostic(path: Path) -> dict[str, Any]:
    bad = []
    implicit = []
    commits = 0
    for raw in path.read_text(errors="replace").splitlines():
        lower = raw.lower()
        if raw.startswith("rv commit "):
            commits += 1
        if raw.startswith(("rv mmu store ", "rv mmu physical-store ",
                           "rv mmu pte-cas ")):
            implicit.append(raw)
        if any(marker in lower for marker in (
                "rvls mismatch", "attribution error", "failure context",
                "residual mmustorequeue", "timeout")):
            bad.append(raw)
    if bad or implicit:
        raise CampaignError(
            f"NO_TRACKING diagnostic trace contains forbidden evidence: "
            f"bad={len(bad)} implicit={len(implicit)}")
    return {"status": "PASS", "commit_records": commits,
            "implicit_mmu_events": 0, "failure_markers": 0}


def validate_passed_source(source: dict[str, Any]) -> None:
    if source.get("status") != "passed":
        raise CampaignError("resume source is not passed")
    path = Path(source.get("report", ""))
    if not path.is_file() or gate.sha256(path) != source.get("report_sha256"):
        raise CampaignError(f"resume report drift: {path}")
    result = json.loads(path.read_text())
    report.validate_reference(result["reference"])


def write_global_results(output: Path, results: list[dict[str, Any]]) \
        -> dict[str, Any]:
    ordered = sorted(results, key=lambda item: item["metadata"]["ordinal"])
    sources = []
    for item in ordered:
        reference = item["report"]["reference"]
        sources.append({
            "key": item["metadata"]["key"],
            "profile": reference["profile"], "workload": reference["workload"],
            "value": reference["value"], "hart_count": reference["hart_count"],
            "elf_sha256": item["metadata"]["elf_sha256"],
            "workload_sha256": item["metadata"]["workload_sha256"],
            "timed_window_sha256": item["metadata"]["timed_window_sha256"],
            "summary": item["report"]["summary"],
        })
    document = {
        "schema": "shdlt-dirtygen-no-tracking-phase9-results-v1",
        "status": "PASS", "timing_scope": "GUEST_WORKLOAD_ONLY",
        "epoch_protocol": False, "source_count": len(sources),
        "raw_samples": len(sources) * RUNS,
        "measured_samples": len(sources) * MEASURED,
        "sources": sources,
    }
    gate.atomic_json(output / "reference-results.json", document)
    fields = (
        "key", "profile", "workload", "value", "hart_count", "count",
        "min", "median", "max", "mad", "q1_inclusive", "q3_inclusive",
        "iqr_inclusive", "timing_scope", "epoch_protocol",
    )
    csv_path = output / "reference-results.csv"
    temporary = csv_path.with_suffix(".csv.tmp")
    with temporary.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for source in sources:
            summary = source["summary"]
            writer.writerow({
                "key": source["key"], "profile": source["profile"],
                "workload": source["workload"], "value": source["value"],
                "hart_count": source["hart_count"],
                **summary["workload_cycles"],
                "timing_scope": summary["timing_scope"],
                "epoch_protocol": summary["epoch_protocol"],
            })
    temporary.replace(csv_path)
    return document


def dry_run_document() -> dict[str, Any]:
    rows = selections()
    return {"schema": SCHEMA, "artifact_count": len(rows),
            "process_count": len(rows), "raw_sample_count": len(rows) * RUNS,
            "measured_sample_count": len(rows) * MEASURED,
            "canary": rows[0].key, "default_jobs": 2,
            "order": [row.record() for row in rows]}


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --stage STAGE --plan PLAN --root ROOT --output STATE --control CONTROL")
