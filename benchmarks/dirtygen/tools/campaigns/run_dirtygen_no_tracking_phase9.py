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

from tools.audits import audit_dirtygen_no_tracking as static_audit
from tools.reporting import dirtygen_no_tracking_report as report
from tools.campaigns import parallel_workspaces as parallel
from tools.campaigns import run_dirtygen_wp_epoch_gate as gate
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
        return ("dirtygen_perf_wp_no_tracking.elf" if self.profile == "single"
                else "dirtygen_perf_mc_wp_no_tracking.elf")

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


def build_matrix(dirty: Path) -> None:
    for index, selection in enumerate(selections(), 1):
        print(f"[build {index}/17] {selection.key}", flush=True)
        try:
            subprocess.run(["make", "-C", str(dirty),
                            *make_arguments(selection)], check=True)
        except (OSError, subprocess.CalledProcessError) as error:
            raise CampaignError(f"NO_TRACKING build failed: {error}") from error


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


def run_one(repo: Path, output: Path, selection: Selection,
            artifact: dict[str, Any], provenance: dict[str, Any],
            timeout: int, environment: dict[str, str], attempt: int,
            trace_mode: str = "disabled", diagnostic: bool = False) \
        -> dict[str, Any]:
    dirty = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    elf = dirty / "build" / selection.elf_dir / selection.elf_name
    if not elf.is_file() or gate.sha256(elf) != artifact["no_tracking_elf_sha256"]:
        raise CampaignError(f"ELF drift before launch: {elf}")
    role = "diagnostic" if diagnostic else "primary"
    base = output / ("diagnostics" if diagnostic else "runs") / selection.slug
    folder = base / f"attempt-{attempt}"
    if folder.exists():
        raise CampaignError(f"refusing to overwrite {folder}")
    folder.mkdir(parents=True)
    name = (f"shdlt_wp_phase9_{selection.ordinal:02d}_{role}_"
            f"{selection.slug}_a{attempt}").replace("_", "-")
    argv = gate.command(repo, _gate_selection(selection), "architecture",
                        name, elf, trace_mode)
    console = folder / "console.log"
    started = time.time()
    with console.open("wb") as stream:
        try:
            completed = subprocess.run(
                argv, cwd=repo, env=environment, stdout=stream,
                stderr=subprocess.STDOUT, timeout=timeout, check=False)
            exit_code, timed_out = completed.returncode, False
        except subprocess.TimeoutExpired:
            exit_code, timed_out = 124, True
    raw_trace = (Path(environment["SPINALSIM_WORKSPACE"]) /
                 "TestBenchDut" / name / "tracer.log")
    archived = gate.archive_trace(raw_trace, folder) \
        if trace_mode == "required" else None
    metadata: dict[str, Any] = {
        "schema": "shdlt-dirtygen-no-tracking-phase9-source-v1",
        "status": "failed", "role": role, "attempt": attempt,
        **selection.record(), "backend": "NO_TRACKING",
        "mode": "architecture", "seed": 2,
        "trace_mode": trace_mode, "trace_requested": trace_mode == "required",
        "trace_generated": archived is not None,
        "heads": provenance["heads"], "gitlinks": provenance["gitlinks"],
        "source_fingerprint": provenance["source"]["digest"],
        "elf": str(elf), "elf_sha256": gate.sha256(elf),
        "workload_sha256": artifact["workload_sha256"],
        "timed_window_sha256": artifact["timed_window_sha256"],
        "address_layout": artifact["address_layout"],
        "configuration_fingerprint": configuration_fingerprint(
            selection, trace_mode, timeout),
        "command": argv,
        "command_sha256": hashlib.sha256(json.dumps(argv).encode()).hexdigest(),
        "console": str(console),
        "tracer": str(archived) if archived else None,
        "host_timeout_seconds": timeout, "exit_code": exit_code,
        "timed_out": timed_out, "duration_seconds": time.time() - started,
        "timing_scope": "GUEST_WORKLOAD_ONLY", "epoch_protocol": False,
    }
    gate.atomic_json(folder / "metadata.json", metadata)
    if exit_code != 0:
        raise SourceError(f"{selection.key} simulation exited {exit_code}",
                          metadata)
    try:
        with console.open(errors="replace") as stream:
            document = report.parse_and_validate(
                stream, selection.profile, selection.workload,
                selection.value, selection.harts)
        report.write_outputs(document, folder / "report")
        if trace_mode == "required":
            if archived is None:
                raise CampaignError("requested diagnostic trace is absent")
            trace = trace_diagnostic(archived)
        else:
            if raw_trace.is_file():
                raise CampaignError("disabled primary unexpectedly produced trace")
            trace = {"status": "NOT_COLLECTED", "requested": False,
                     "generated": False}
        result = {"schema": report.SCHEMA, "status": "PASS",
                  "reference": document,
                  "summary": report.summary_document(document),
                  "trace": trace}
        gate.atomic_json(folder / "report.json", result)
    except (OSError, report.ReferenceError, CampaignError) as error:
        metadata["failure"] = str(error)
        gate.atomic_json(folder / "metadata.json", metadata)
        raise SourceError(str(error), metadata) from error
    metadata["status"] = "passed"
    metadata["report"] = str(folder / "report.json")
    metadata["report_sha256"] = gate.sha256(folder / "report.json")
    if archived:
        metadata["trace_sha256"] = gate.sha256(archived)
    gate.atomic_json(folder / "metadata.json", metadata)
    return {"metadata": metadata, "report": result}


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--host-timeout-seconds", type=int, default=7200)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.dry_run:
        print(json.dumps(dry_run_document(), indent=2))
        return 0
    if args.output is None:
        parser.error("--output is required unless --dry-run is used")
    if args.jobs not in (1, 2, 3, 4):
        parser.error("--jobs must be in 1..4")
    if args.host_timeout_seconds <= 0:
        parser.error("--host-timeout-seconds must be positive")
    repo, output = args.repo.resolve(), args.output.resolve()
    dirty = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    candidates = dirty / "build/wp-dirty/freeze-v1-20260917/b0-candidates.json"
    try:
        if not args.skip_build:
            build_matrix(dirty)
        audit = static_audit.audit_matrix(dirty / "build", candidates)
        provenance = provenance_tools.worktree_provenance(repo)
        artifacts = artifact_map(audit)
        fingerprint = campaign_fingerprint(
            provenance, artifacts, args.jobs, args.host_timeout_seconds)
    except (OSError, static_audit.AuditError, CampaignError,
            provenance_tools.ProvenanceError) as error:
        print(f"NO_TRACKING Phase 9: FAIL before launch: {error}",
              file=sys.stderr)
        return 1

    manifest_path = output / "manifest.json"
    rows = selections()
    if args.resume:
        try:
            manifest = json.loads(manifest_path.read_text())
            if manifest.get("campaign_fingerprint") != fingerprint or \
                    manifest.get("status") in ("failed", "passed"):
                raise CampaignError("resume fingerprint/status is incompatible")
            records = {row["key"]: row for row in manifest["selections"]}
            if set(records) != {row.key for row in rows}:
                raise CampaignError("resume schedule differs")
            for record in records.values():
                if record["status"] == "passed":
                    validate_passed_source(record["source"])
                elif record["status"] == "running":
                    record["status"] = "pending"
        except (OSError, KeyError, ValueError, json.JSONDecodeError,
                CampaignError, report.ReferenceError) as error:
            print(f"NO_TRACKING Phase 9: FAIL: {error}", file=sys.stderr)
            return 1
    else:
        if output.exists():
            print(f"NO_TRACKING Phase 9: FAIL: refusing to overwrite {output}",
                  file=sys.stderr)
            return 1
        output.mkdir(parents=True)
        records = {row.key: row.record() | {
            "status": "pending", "attempts": [], "source": None}
            for row in rows}
        manifest = {
            "schema": SCHEMA, "status": "initialized",
            "campaign_fingerprint": fingerprint, "seed": 2,
            "jobs": args.jobs,
            "host_timeout_seconds": args.host_timeout_seconds,
            "fail_after_cycles": 2_000_000_000,
            "dbus_ready_factor": "1.01", "memory_latency": 0,
            "trace_policy": "disabled-with-first-failure-replay",
            "timing_scope": "GUEST_WORKLOAD_ONLY", "epoch_protocol": False,
            "expected_processes": 17, "expected_raw_samples": 102,
            "expected_measured_samples": 85,
            "provenance": provenance, "static_audit": audit,
            "selections": list(records.values()), "diagnostic": None,
        }
    gate.atomic_json(manifest_path, manifest)
    lock = threading.RLock()
    clone_lock = threading.Lock()
    stop = threading.Event()
    first_failure: list[tuple[Selection, dict[str, Any], str]] = []
    results: dict[str, dict[str, Any]] = {}
    for selection in rows:
        record = records[selection.key]
        if record["status"] == "passed":
            source = record["source"]
            loaded = json.loads(Path(source["report"]).read_text())
            results[selection.key] = {"metadata": source, "report": loaded}

    def save() -> None:
        with lock:
            gate.atomic_json(manifest_path, manifest)

    def execute(selection: Selection) -> None:
        record = records[selection.key]
        attempt = len(record["attempts"]) + 1
        environment = parallel.group_environment(
            repo, output, selection, clone_lock)
        with lock:
            record["status"] = "running"
            record["attempts"].append(attempt)
            save()
        try:
            result = run_one(
                repo, output, selection, artifacts[selection.key], provenance,
                args.host_timeout_seconds, environment, attempt)
        except SourceError as error:
            with lock:
                record["status"] = "failed"
                record["source"] = error.metadata
                if not first_failure:
                    first_failure.append((selection, error.metadata, str(error)))
                stop.set()
                save()
            return
        with lock:
            record["status"] = "passed"
            record["source"] = result["metadata"]
            results[selection.key] = result
            save()

    def run_batch(batch: list[Selection], jobs: int) -> None:
        pending = [row for row in batch if records[row.key]["status"] != "passed"]
        next_index = 0
        active: dict[concurrent.futures.Future[None], Selection] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            while active or next_index < len(pending):
                while not stop.is_set() and next_index < len(pending) and \
                        len(active) < jobs:
                    selection = pending[next_index]
                    next_index += 1
                    active[pool.submit(execute, selection)] = selection
                if not active:
                    break
                done, _ = concurrent.futures.wait(
                    active, return_when=concurrent.futures.FIRST_COMPLETED)
                for future in done:
                    selection = active.pop(future)
                    try:
                        future.result()
                    except BaseException as error:
                        metadata = {"status": "failed", **selection.record(),
                                    "internal_error": repr(error)}
                        with lock:
                            records[selection.key]["status"] = "failed"
                            records[selection.key]["source"] = metadata
                            if not first_failure:
                                first_failure.append(
                                    (selection, metadata, repr(error)))
                            stop.set()
                            save()

    try:
        manifest["status"] = "running"; save()
        if records[rows[0].key]["status"] != "passed":
            print(f"[canary 1/17] {rows[0].key}", flush=True)
            run_batch([rows[0]], 1)
        if not stop.is_set():
            print(f"[matrix] launching remaining selections with jobs={args.jobs}",
                  flush=True)
            run_batch(rows[1:], args.jobs)
        if stop.is_set():
            selection, source, message = first_failure[0]
            environment = parallel.group_environment(
                repo, output, selection, clone_lock)
            diagnostic: dict[str, Any]
            try:
                item = run_one(
                    repo, output, selection, artifacts[selection.key],
                    provenance, args.host_timeout_seconds, environment, 1,
                    trace_mode="required", diagnostic=True)
                diagnostic = item["metadata"]
            except SourceError as error:
                diagnostic = error.metadata
                diagnostic["diagnostic_failure"] = str(error)
            manifest["diagnostic"] = diagnostic
            manifest["status"] = "failed"
            manifest["failure"] = {"selection": selection.record(),
                                   "message": message, "source": source}
            save()
            print(f"NO_TRACKING Phase 9: FAIL: {message}", file=sys.stderr)
            return 1
        if len(results) != 17:
            raise CampaignError(f"campaign has {len(results)} of 17 results")
        aggregate = write_global_results(output, list(results.values()))
        manifest["status"] = "passed"
        manifest["processes"] = len(results)
        manifest["raw_samples"] = aggregate["raw_samples"]
        manifest["measured_samples"] = aggregate["measured_samples"]
        manifest["results"] = str(output / "reference-results.json")
        manifest["results_sha256"] = gate.sha256(output / "reference-results.json")
        save()
        print("NO_TRACKING Phase 9: PASS "
              "(17 processes, 102 samples, 85 measured)")
        return 0
    except (OSError, CampaignError, report.ReferenceError) as error:
        manifest["status"] = "failed"
        manifest["failure"] = {"internal_error": repr(error)}
        save()
        print(f"NO_TRACKING Phase 9: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
