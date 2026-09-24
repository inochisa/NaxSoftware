#!/usr/bin/env python3
"""Run the validation-separated WP/SHDLT measurement campaign.

The Phase-4 ``functional-gate`` and Phase-5 ``h1-unique`` suites deliberately
share artifact/provenance machinery while retaining separate schemas and
trace policies.  Neither suite may weaken the functional gate's all-trace,
fail-fast contract.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import audit_dirtygen_wp_epoch as functional_audit
import audit_dirtygen_wp_epoch_timing as timing_audit
import audit_dirtygen_wp_measurement as measurement_audit
import dirtygen_wp_measurement_report as measurement_report
import run_dirtygen_wp_epoch_gate as gate


SCHEMA = "shdlt-dirtygen-wp-validation-overhead-gate-v1"
SOURCE_SCHEMA = "shdlt-dirtygen-wp-measurement-gate-source-v1"
REPORT_SCHEMA = "shdlt-dirtygen-wp-measurement-gate-report-v1"
SUITE = "functional-gate"
H1_SUITE = "h1-unique"
H1_SCHEMA = "shdlt-dirtygen-wp-validation-overhead-h1-unique-v1"
H1_SOURCE_SCHEMA = "shdlt-dirtygen-wp-measurement-h1-source-v1"
H1_REPORT_SCHEMA = "shdlt-dirtygen-wp-measurement-h1-report-v1"
RUNS = 6
MEASURED = 5
EXPECTED_NAX_HEAD = "c85a76fc27ea54bfc94fba264fd01fe83de8a973"
EXPECTED_HEADS = {
    "vexiiriscv": "1f29cf11971232d967fb8eb5bd47b3d17590ba1c",
    "naxsoftware": EXPECTED_NAX_HEAD,
    "spike": "3bb8c37b3a9f0d690fe9726ff942feb4ef0773ae",
    "rvls": "bf8d5fb95eab316d129f5f45c6f0a499eb0c8a87",
}
EXPECTED_GITLINKS = {
    "ext/NaxSoftware": "539e82c5476bb4594cfde4b46ab1b60a26dba432",
    "ext/riscv-isa-sim": "6bd1623d89e1859e32b6547cca4d94045e3a64bc",
    "ext/rvls": "b26582b9dee53e9fc2d966d16ab460da47e6b1b9",
}
PHASE3_RELATIVE = Path(
    "benchmarks/dirtygen/build/wp-dirty/"
    "validation-overhead-phase3-implementation-v1-20260923")
PHASE3_HASHES = {
    "inputs.json": "9b2a0c37eb344776716e94eb96708d235eec592709eda73743aeeaaecbf7bcce",
    "measurement-artifacts.json": "b917d6af283a3ad282fec81d75f3101934b241a525ae7cdb659b8c6ac38c31aa",
    "static-audit.json": "df0fe350be824a87be2e38910a417ab6cc73046541971717fbc511cb64910062",
    "phase3-results.json": "d6deaa9c87b061387541f0d6905342f0917893bcb7a96b8b61375f40611abbb1",
}
DEFAULT_OUTPUT = Path(
    "ext/NaxSoftware/benchmarks/dirtygen/build/wp-dirty/"
    "validation-overhead-phase4-gate-v1-20260923")
H1_DEFAULT_OUTPUT = Path(
    "ext/NaxSoftware/benchmarks/dirtygen/build/wp-dirty/"
    "validation-overhead-h1-unique-v1-20260923")
PHASE4_RELATIVE = Path(
    "benchmarks/dirtygen/build/wp-dirty/"
    "validation-overhead-phase4-gate-v1-20260923-rerun1")
PHASE4_HASHES = {
    "inputs.json": "6bb1f1eae55698083ebd2fc4b57c97ea9bb8b03854b93162e92a2174510fd80d",
    "artifact-manifest.json": "a6090a64cf38b14e34fe43a34766f71d56b90494aab0a0780a93e6a6bd8f24ea",
    "static-audit.json": "961c6d6559fbdc35153e24bb87c5add61fe0e01de13d3409ade2b21df11ea456",
    "gate-results.json": "20be18cc3e9a87b54b1321d8927cef26448f8c7c717995480952125d189d8fe2",
    "manifest.json": "918af53ee065efc8ace10ec3a199e6cd087e2844d58b82e481744e37f8cc7529",
}
ALLOWED_UNTRACKED_TOOLS = (
    "benchmarks/dirtygen/tools/run_dirtygen_wp_validation_overhead.py",
    "benchmarks/dirtygen/tests/test_dirtygen_wp_validation_overhead.py",
)


class CampaignError(RuntimeError):
    pass


@dataclass(frozen=True)
class Configuration:
    key: str
    profile: str
    workload: str
    value: int | None
    harts: int


@dataclass(frozen=True)
class Selection:
    configuration: Configuration
    backend: str

    @property
    def profile(self) -> str:
        return self.configuration.profile

    @property
    def workload(self) -> str:
        return self.configuration.workload

    @property
    def value(self) -> int | None:
        return self.configuration.value

    @property
    def harts(self) -> int:
        return self.configuration.harts

    @property
    def elf_dir(self) -> str:
        delimited = (f"unique-p{self.value}" if self.profile == "single" else
                     f"h{self.harts}-{self.workload}")
        prefix = ("perf-wp-epoch-v2-measurement" if self.profile == "single"
                  else "perf-mc-wp-epoch-v2-measurement")
        return f"{prefix}-{delimited}-{self.backend}"

    @property
    def elf_name(self) -> str:
        return ("dirtygen_perf_wp_epoch_v2_measurement.elf"
                if self.profile == "single" else
                "dirtygen_perf_mc_wp_epoch_v2_measurement.elf")


@dataclass(frozen=True)
class PairGroup:
    ordinal: int
    block: str
    configuration: Configuration

    @property
    def key(self) -> str:
        return f"{self.block}:{self.configuration.key}"

    @property
    def ordered_selections(self) -> tuple[Selection, Selection]:
        ordered = ("wp-dirty", "shdlt") if self.block == "E0" else \
                  ("shdlt", "wp-dirty")
        return tuple(Selection(self.configuration, backend)
                     for backend in ordered)  # type: ignore[return-value]


def configurations() -> tuple[Configuration, ...]:
    return (
        Configuration("single:h1:unique:1", "single", "unique", 1, 1),
        Configuration("single:h1:unique:128", "single", "unique", 128, 1),
        Configuration("mc:h2:same-pte", "mc", "same-pte", None, 2),
        Configuration("mc:h4:same-pte", "mc", "same-pte", None, 4),
    )


def h1_configurations() -> tuple[Configuration, ...]:
    return tuple(Configuration(f"single:h1:unique:{pages}", "single",
                               "unique", pages, 1)
                 for pages in (1, 8, 32, 128))


def h1_pair_schedule() -> tuple[PairGroup, ...]:
    pairs = []
    for block in ("E0", "E1"):
        for configuration in h1_configurations():
            pairs.append(PairGroup(len(pairs), block, configuration))
    return tuple(pairs)


def selections(configuration: Configuration) -> tuple[Selection, Selection]:
    return tuple(Selection(configuration, backend)
                 for backend in ("wp-dirty", "shdlt"))  # type: ignore[return-value]


def schedule() -> list[tuple[Configuration, Selection, str]]:
    result = []
    for configuration in configurations():
        selected = selections(configuration)
        result.extend((configuration, item, "architecture")
                      for item in selected)
        result.extend((configuration, item, "rvls") for item in selected)
    return result


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def digest_json(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True,
                         separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def atomic_json(path: Path, document: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def checked_output(*argv: str, cwd: Path) -> str:
    try:
        return subprocess.check_output(argv, cwd=cwd, text=True).strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise CampaignError(f"command failed: {' '.join(argv)}: {error}") from error


def git_head(path: Path) -> str:
    return checked_output("git", "rev-parse", "HEAD", cwd=path)


def gitlink(repo: Path, path: str) -> str:
    fields = checked_output("git", "ls-tree", "HEAD", path,
                            cwd=repo).split()
    if len(fields) < 3 or fields[1] != "commit":
        raise CampaignError(f"missing top-level gitlink {path}")
    return fields[2]


def source_fingerprint(nax: Path) -> dict[str, Any]:
    tracked_status = checked_output(
        "git", "status", "--porcelain", "--untracked-files=no", cwd=nax)
    if tracked_status:
        raise CampaignError(
            "NaxSoftware has tracked modifications; the gate only permits "
            "its two untracked runner/test files")
    tracked = checked_output("git", "ls-files", "benchmarks/dirtygen",
                             cwd=nax).splitlines()
    names = list(tracked)
    for name in ALLOWED_UNTRACKED_TOOLS:
        if (nax / name).is_file():
            names.append(name)
    entries = []
    for name in sorted(set(names)):
        path = nax / name
        if not path.is_file():
            raise CampaignError(f"source input is missing: {name}")
        entries.append({"path": name, "sha256": sha256(path)})
    return {"digest": digest_json(entries), "file_count": len(entries),
            "files": entries,
            "uncommitted_gate_tools": [name for name in ALLOWED_UNTRACKED_TOOLS
                                         if (nax / name).is_file()]}


def phase3_evidence(nax: Path) -> dict[str, Any]:
    folder = nax / PHASE3_RELATIVE
    evidence = []
    for name, expected in PHASE3_HASHES.items():
        path = folder / name
        if not path.is_file() or sha256(path) != expected:
            raise CampaignError(f"Phase-3 evidence hash differs: {path}")
        evidence.append({"path": str(path.relative_to(nax)),
                         "sha256": expected})
    results = json.loads((folder / "phase3-results.json").read_text())
    if results.get("status") != "PASS" or \
            results.get("next_stop") != "PHASE_C_FUNCTIONAL_GATE_READY" or \
            results.get("measurement_artifacts") != 34:
        raise CampaignError("Phase-3 evidence is not gate-ready")
    artifacts = json.loads(
        (folder / "measurement-artifacts.json").read_text())
    if artifacts.get("status") != "PASS" or \
            artifacts.get("artifact_count") != 34:
        raise CampaignError("Phase-3 artifact manifest is incomplete")
    by_folder = {Path(row["path"]).parent.name: row
                 for row in artifacts["artifacts"]}
    return {"folder": str(folder), "files": evidence,
            "artifact_count": len(by_folder), "artifacts": by_folder}


def phase4_evidence(nax: Path) -> dict[str, Any]:
    folder = nax / PHASE4_RELATIVE
    evidence = []
    for name, expected in PHASE4_HASHES.items():
        path = folder / name
        if not path.is_file() or sha256(path) != expected:
            raise CampaignError(f"Phase-4 evidence hash differs: {path}")
        evidence.append({"path": str(path.relative_to(nax)),
                         "sha256": expected})
    results = json.loads((folder / "gate-results.json").read_text())
    if results.get("status") != "PASS" or \
            results.get("next_stop") != "PHASE_D_H1_UNIQUE_CAMPAIGN_READY" or \
            results.get("processes") != 16 or \
            results.get("raw_samples") != 96 or \
            results.get("measured_samples") != 80:
        raise CampaignError("Phase-4 evidence is not H1-campaign ready")
    return {"folder": str(folder), "files": evidence,
            "gate_results": results}


def provenance(repo: Path) -> dict[str, Any]:
    nax = repo / "ext/NaxSoftware"
    heads = {
        "vexiiriscv": git_head(repo),
        "naxsoftware": git_head(nax),
        "spike": git_head(repo / "ext/riscv-isa-sim"),
        "rvls": git_head(repo / "ext/rvls"),
    }
    links = {name: gitlink(repo, name) for name in EXPECTED_GITLINKS}
    if heads != EXPECTED_HEADS:
        raise CampaignError(f"working HEADs differ: {heads}")
    if links != EXPECTED_GITLINKS:
        raise CampaignError(f"top-level gitlinks differ: {links}")
    return {
        "heads": heads, "gitlinks": links,
        "source": source_fingerprint(nax),
        "phase3": phase3_evidence(nax),
        "host": {"platform": platform.platform(),
                 "machine": platform.machine(),
                 "python": platform.python_version()},
    }


def h1_provenance(repo: Path) -> dict[str, Any]:
    document = provenance(repo)
    document["phase4"] = phase4_evidence(repo / "ext/NaxSoftware")
    return document


def selection_build_command(dirty: Path, output: Path,
                            selection: Selection) -> list[str]:
    backend_id = "0" if selection.backend == "wp-dirty" else "1"
    target = output / "artifacts" / selection.elf_dir
    common = ["make", "SUITE=" + ("perf-wp-epoch-v2-measurement"
                                   if selection.profile == "single" else
                                   "perf-mc-wp-epoch-v2-measurement"),
              f"BUILD_DIR={target}", f"PERF_WP_BACKEND_ID={backend_id}"]
    if selection.profile == "single":
        common += ["PERF_EPOCH_PATTERN_ID=0",
                   f"PERF_EPOCH_PAGES={selection.value}",
                   f"PERF_EPOCH_OPERATIONS={selection.value}"]
    else:
        common += [f"PERF_MC_HARTS={selection.harts}",
                   "PERF_MC_WORKLOAD_ID=2"]
    return [*common, "all"]


def build_artifacts(repo: Path, output: Path,
                    frozen: dict[str, Any],
                    matrix: tuple[Configuration, ...] | None = None) \
        -> dict[str, Any]:
    dirty = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    rows: dict[str, Any] = {}
    for configuration in matrix or configurations():
        backend_rows = {}
        for selection in selections(configuration):
            command = selection_build_command(dirty, output, selection)
            log = output / "build-logs" / (selection.elf_dir + ".log")
            log.parent.mkdir(parents=True, exist_ok=True)
            with log.open("wb") as stream:
                completed = subprocess.run(command, cwd=dirty, stdout=stream,
                                           stderr=subprocess.STDOUT,
                                           check=False)
            if completed.returncode != 0:
                raise CampaignError(
                    f"measurement ELF build failed: {selection.elf_dir}")
            elf = output / "artifacts" / selection.elf_dir / selection.elf_name
            if not elf.is_file():
                raise CampaignError(f"build did not produce {elf}")
            expected = frozen["artifacts"].get(selection.elf_dir)
            if expected is None or sha256(elf) != expected["sha256"]:
                raise CampaignError(
                    f"rebuilt ELF differs from Phase 3: {selection.elf_dir}")
            backend_rows[selection.backend] = {
                "elf": str(elf), "sha256": sha256(elf),
                "bytes": elf.stat().st_size, "build_command": command,
                "build_command_sha256": digest_json(command),
                "build_log": str(log), "build_log_sha256": sha256(log),
            }
        rows[configuration.key] = {
            "status": "BUILT", "profile": configuration.profile,
            "workload": configuration.workload, "value": configuration.value,
            "hart_count": configuration.harts, **backend_rows,
        }
    return rows


def validated_reference(phase3: Path, selection: Selection) -> Path:
    if selection.profile == "single":
        folder = (f"perf-wp-epoch-v2-unique-p{selection.value}-"
                  f"{selection.backend}")
        name = "dirtygen_perf_wp_epoch_v2.elf"
    else:
        folder = (f"perf-mc-wp-epoch-v2-h{selection.harts}-same-pte-"
                  f"{selection.backend}")
        name = "dirtygen_perf_mc_wp_epoch_v2.elf"
    return phase3 / folder / name


def _layout(elf: Path, profile: str) -> dict[str, int]:
    return measurement_audit._layout(elf, profile)


def audit_artifacts(artifacts: dict[str, Any], phase3: Path,
                    matrix: tuple[Configuration, ...] | None = None) \
        -> dict[str, Any]:
    results = []
    for configuration in matrix or configurations():
        row = artifacts[configuration.key]
        ranges = []
        layouts = []
        audited = []
        for selection in selections(configuration):
            current = Path(row[selection.backend]["elf"])
            old = validated_reference(phase3, selection)
            if not old.is_file():
                raise CampaignError(f"validated reference ELF is missing: {old}")
            current_ranges = timing_audit.paired_range_hash(
                current, selection.profile, selection.workload)
            old_ranges = timing_audit.paired_range_hash(
                old, selection.profile, selection.workload)
            if current_ranges != old_ranges:
                raise CampaignError(
                    f"measurement guest window differs: {selection.elf_dir}")
            current_layout, old_layout = (_layout(current, selection.profile),
                                          _layout(old, selection.profile))
            if current_layout != old_layout:
                raise CampaignError(
                    f"measurement address layout differs: {selection.elf_dir}")
            text = functional_audit.disassembly(current)
            prefix = ("dirtygen_perf_wp" if selection.profile == "single"
                      else "dirtygen_perf_mc_wp")
            try:
                trap = functional_audit.audit_trap(text, prefix)
                trap_stack = functional_audit.audit_trap_stack(
                    current, text, selection.profile)
                no_cycles = timing_audit.audit_no_fault_cycle_reads(
                    text, selection.profile)
                shdlt = functional_audit.audit_shdlt_epoch(
                    current, selection.profile)
                dispatch_name = ("dirtygen_perf_wp_trap_dispatch"
                                 if selection.profile == "single" else
                                 "dirtygen_perf_mc_wp_trap_dispatch")
                dispatch = measurement_audit.audit_measurement_dispatch_block(
                    functional_audit.function_disassembly(current,
                                                          dispatch_name))
                rearm = measurement_audit.audit_measurement_rearm_block(
                    functional_audit.function_disassembly(
                        current, "dirtygen_wp_rearm_from_bitmap"))
                for unchanged in ("dirtygen_epoch_copy_log",
                                  "dirtygen_epoch_normalize_log",
                                  "read_cycle_ordered"):
                    if measurement_audit._normalized_function(current,
                                                               unchanged) != \
                            measurement_audit._normalized_function(old,
                                                                   unchanged):
                        raise CampaignError(
                            f"unexpected symbol drift {unchanged}: "
                            f"{selection.elf_dir}")
                selection_audit = measurement_audit.audit_selection(
                    current, selection.profile, selection.backend)
                store = measurement_audit._guest_store_contract(
                    current, selection.profile)
            except (functional_audit.AuditError,
                    timing_audit.AuditError,
                    measurement_audit.AuditError) as error:
                raise CampaignError(str(error)) from error
            audited.append({
                "backend": selection.backend, "elf": str(current),
                "elf_sha256": sha256(current),
                "validated_elf": str(old),
                "validated_elf_sha256": sha256(old), **current_ranges,
                "selection": selection_audit, "trap": trap,
                "trap_stack": trap_stack, "fault_path": dispatch,
                "guest_store": store, "rearm": rearm,
                "shdlt_epoch": shdlt, "no_fault_cycle_reads": no_cycles,
            })
            ranges.append(current_ranges)
            layouts.append(current_layout)
        if ranges[0] != ranges[1] or layouts[0] != layouts[1]:
            raise CampaignError(
                f"measurement backend contract differs: {configuration.key}")
        row["workload_sha256"] = ranges[0]["workload_sha256"]
        row["timed_window_sha256"] = ranges[0]["timed_window_sha256"]
        row["layout"] = layouts[0]
        row["status"] = "PASS"
        results.append({"configuration": configuration.key,
                        "status": "PASS", "artifacts": audited})
    return {"schema": "shdlt-dirtygen-wp-measurement-gate-audit-v1",
            "status": "PASS", "configuration_count": len(results),
            "measurement_elf_count": len(results) * 2, "matrix": results}


def cpu_configuration(selection: Selection) -> dict[str, Any]:
    return {
        "xlen": 64, "cpu_count": selection.harts,
        "physical_width": 32, "reset_vector": "0x80000000",
        "isa": "h,m,a,c,svadu,shdlt,zicntr", "fetch_l1": True,
        "lsu_l1": True, "coherency": selection.harts > 1,
        "performance_counters": 4 if selection.profile == "mc" else 0,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "fail_after_cycles": 2_000_000_000,
    }


def configuration_fingerprint(selection: Selection, mode: str,
                              timeout: int,
                              trace_mode: str = "required") -> str:
    return digest_json({"mode": mode, "trace_mode": trace_mode, "seed": 2,
                        "host_timeout_seconds": timeout,
                        "cpu": cpu_configuration(selection)})


def _present(record: dict[str, Any], names: tuple[str, ...]) -> dict[str, Any]:
    return {name: record[name] for name in names if name in record}


COMMON_SAMPLE_FIELDS = (
    "sample", "warmup", "repetition", "pattern", "workload",
    "hart_count", "tracked_pages", "dirty_pages", "operations",
    "canonical_dirty_pages", "expected_bitmap0", "expected_bitmap1",
    "canonical_bitmap0", "canonical_bitmap1", "missing", "extra",
    "invalid_log_entries", "reserved_bit_errors", "index_errors",
    "initial_pte_errors", "pte_errors", "data_errors", "control_errors",
    "rearm_function_errors", "timing_errors", "hfence_acks", "reset_acks",
    "rearm_pages", "reprotect_pages", "status", "actual_cause",
)
WP_FIELDS = (
    "wp_faults", "unique_faults", "duplicate_faults", "pte_transitions",
    "fault_hfences", "retry_count", "reprotect_pages", "fault_gpa_errors",
    "fault_pte_state_errors", "logger_event_errors", "fault_sepc_errors",
    "register_errors", "full_pte_template_errors", "rearm_prestate_errors",
    "rearm_readback_errors", "collection_status",
)
SHDLT_FIELDS = (
    "raw_log_entries", "committed_log_entries", "duplicates", "idx_before",
    "idx_after", "idx_reset", "idx_before_total", "idx_after_total",
    "idx_reset_total", "d_transitions", "committed_appends",
    "pte_cas_attempts", "cas_retries", "collection_status",
)
HART_COMMON_FIELDS = (
    "sample", "hart", "scause", "done", "hfence_done", "reset_done",
    "status", "operations",
)


def common_signature(samples: dict[str, Any]) -> dict[str, Any]:
    return {
        "identity": {name: samples[name] for name in
                     ("validation_profile", "timing_contract_abi",
                      "wire_schema_version", "profile", "workload", "value",
                      "hart_count")},
        "samples": [
            {**_present(row, COMMON_SAMPLE_FIELDS),
             "harts": [_present(hart, HART_COMMON_FIELDS)
                       for hart in row.get("harts", [])]}
            for row in samples["samples"]],
        "end": samples["end"],
    }


def backend_signature(samples: dict[str, Any], backend: str) -> dict[str, Any]:
    fields = WP_FIELDS if backend == "wp-dirty" else SHDLT_FIELDS
    signature = common_signature(samples)
    signature["backend"] = [
        {**_present(row, fields),
         "harts": [_present(hart, fields) for hart in row.get("harts", [])]}
        for row in samples["samples"]]
    return signature


def validate_source_identity(item: dict[str, Any], artifact: dict[str, Any],
                             expected_mode: str,
                             expected_backend: str) -> None:
    metadata, report = item["metadata"], item["report"]
    samples = report.get("samples", {})
    trace = report.get("trace", {})
    if metadata.get("validation_profile") != "measurement" or \
            samples.get("validation_profile") != "measurement" or \
            samples.get("schema") != \
            "shdlt-dirtygen-wp-measurement-samples-v1":
        raise CampaignError("gate source is not a measurement-profile result")
    if metadata.get("mode") != expected_mode or \
            metadata.get("backend") != expected_backend:
        raise CampaignError("gate source mode/backend identity differs")
    if metadata.get("elf_sha256") != artifact[expected_backend]["sha256"]:
        raise CampaignError("gate source ELF hash differs")
    if metadata.get("trace_mode") != "required" or \
            not metadata.get("trace_requested") or \
            not metadata.get("trace_generated") or \
            trace.get("status") != "PASS" or \
            trace.get("validation_profile") != "measurement":
        raise CampaignError("gate source lacks a passing measurement trace")
    for row in samples.get("samples", []):
        status = row.get("collection_status", {})
        for field in measurement_report.NOT_COLLECTED_FIELDS:
            if field in row and (row[field] is not None or
                                 status.get(field) != "NOT_COLLECTED"):
                raise CampaignError(
                    f"measurement field {field} is not explicitly uncollected")


def validate_backend_pair(left: dict[str, Any], right: dict[str, Any],
                          artifact: dict[str, Any], mode: str) -> None:
    validate_source_identity(left, artifact, mode, "wp-dirty")
    validate_source_identity(right, artifact, mode, "shdlt")
    lm, rm = left["metadata"], right["metadata"]
    for field in ("configuration", "validation_profile", "seed", "heads",
                  "gitlinks", "source_fingerprint", "workload_sha256",
                  "timed_window_sha256", "address_layout",
                  "cpu_configuration", "configuration_fingerprint",
                  "host_timeout_seconds"):
        if lm.get(field) != rm.get(field):
            raise CampaignError(f"backend pair differs in {field}")
    if common_signature(left["report"]["samples"]) != \
            common_signature(right["report"]["samples"]):
        raise CampaignError("WP/SHDLT common functional signatures differ")


def validate_mode_pair(architecture: dict[str, Any], rvls: dict[str, Any],
                       artifact: dict[str, Any], backend: str) -> None:
    validate_source_identity(architecture, artifact, "architecture", backend)
    validate_source_identity(rvls, artifact, "rvls", backend)
    lm, rm = architecture["metadata"], rvls["metadata"]
    for field in ("configuration", "validation_profile", "profile",
                  "workload", "value", "hart_count", "backend", "seed",
                  "heads", "gitlinks", "source_fingerprint", "elf_sha256",
                  "workload_sha256", "timed_window_sha256", "address_layout",
                  "cpu_configuration", "host_timeout_seconds"):
        if lm.get(field) != rm.get(field):
            raise CampaignError(f"architecture/RVLS pair differs in {field}")
    if backend_signature(architecture["report"]["samples"], backend) != \
            backend_signature(rvls["report"]["samples"], backend):
        raise CampaignError(
            f"architecture/RVLS functional signature differs for {backend}")


def validate_results(results: list[dict[str, Any]],
                     artifacts: dict[str, Any]) -> dict[str, Any]:
    grouped: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}
    for item in results:
        meta = item["metadata"]
        modes = grouped.setdefault(meta["configuration"], {})
        backends = modes.setdefault(meta["mode"], {})
        if meta["backend"] in backends:
            raise CampaignError("duplicate backend source")
        backends[meta["backend"]] = item
    if set(grouped) != {configuration.key for configuration in configurations()}:
        raise CampaignError("gate configuration set is incomplete")
    mode_pairs = 0
    backend_pairs = 0
    for configuration in configurations():
        modes = grouped[configuration.key]
        if set(modes) != {"architecture", "rvls"}:
            raise CampaignError("gate mode set is incomplete")
        artifact = artifacts[configuration.key]
        for mode in ("architecture", "rvls"):
            if set(modes[mode]) != {"wp-dirty", "shdlt"}:
                raise CampaignError("gate backend set is incomplete")
            validate_backend_pair(modes[mode]["wp-dirty"],
                                  modes[mode]["shdlt"], artifact, mode)
            backend_pairs += 1
        for backend in ("wp-dirty", "shdlt"):
            validate_mode_pair(modes["architecture"][backend],
                               modes["rvls"][backend], artifact, backend)
            mode_pairs += 1
    return {"status": "PASS", "processes": len(results),
            "raw_samples": len(results) * RUNS,
            "measured_samples": len(results) * MEASURED,
            "mode_pairs": mode_pairs, "backend_pairs": backend_pairs}


def testbench_command(repo: Path, selection: Selection, mode: str,
                      name: str, elf: Path) -> list[str]:
    compatible = gate.Selection(
        selection.profile, selection.workload, selection.value,
        selection.harts, selection.backend, selection.elf_dir,
        selection.elf_name)
    return gate.command(repo, compatible, mode, name, elf, "required")


def archive_trace(raw: Path, folder: Path) -> Path | None:
    if not raw.is_file():
        return None
    target = folder / "tracer.log"
    shutil.copy2(raw, target)
    return target


def run_one(repo: Path, output: Path, selection: Selection, mode: str,
            timeout: int, ordinal: int, provenance_document: dict[str, Any],
            artifact: dict[str, Any]) -> dict[str, Any]:
    elf = Path(artifact[selection.backend]["elf"])
    if not elf.is_file() or sha256(elf) != artifact[selection.backend]["sha256"]:
        raise CampaignError(f"ELF drift before launch: {elf}")
    key = (f"{ordinal:02d}-{mode}-{selection.profile}-h{selection.harts}-"
           f"{selection.workload}-{selection.value or 'none'}-"
           f"{selection.backend}")
    folder = output / "runs" / key
    if folder.exists():
        raise CampaignError(f"refusing to overwrite run output {folder}")
    folder.mkdir(parents=True)
    name = "shdlt_wp_measurement_gate_" + key.replace("_", "-")
    command = testbench_command(repo, selection, mode, name, elf)
    console = folder / "console.log"
    environment = os.environ.copy()
    environment["MILL_OUTPUT_DIR"] = str(output / "mill-out")
    environment["SPINALSIM_WORKSPACE"] = str(output / "workspace")
    started_at = datetime.now(timezone.utc).isoformat()
    started_monotonic = time.monotonic_ns()
    metadata = {
        "schema": SOURCE_SCHEMA, "status": "running", "ordinal": ordinal,
        "suite": SUITE, "configuration": selection.configuration.key,
        "mode": mode, "validation_profile": "measurement",
        "profile": selection.profile, "workload": selection.workload,
        "value": selection.value, "hart_count": selection.harts,
        "backend": selection.backend, "seed": 2,
        "trace_mode": "required", "trace_requested": True,
        "trace_generated": False, "heads": provenance_document["heads"],
        "gitlinks": provenance_document["gitlinks"],
        "source_fingerprint": provenance_document["source"]["digest"],
        "elf": str(elf), "elf_sha256": sha256(elf),
        "workload_sha256": artifact["workload_sha256"],
        "timed_window_sha256": artifact["timed_window_sha256"],
        "address_layout": artifact["layout"],
        "cpu_configuration": cpu_configuration(selection),
        "configuration_fingerprint": configuration_fingerprint(
            selection, mode, timeout),
        "command": command, "command_sha256": digest_json(command),
        "console": str(console), "host_timeout_seconds": timeout,
        "started_at": started_at,
        "started_monotonic_ns": started_monotonic,
    }
    atomic_json(folder / "metadata.json", metadata)
    try:
        with console.open("wb") as stream:
            try:
                completed = subprocess.run(
                    command, cwd=repo, env=environment, stdout=stream,
                    stderr=subprocess.STDOUT, timeout=timeout, check=False)
                exit_code, timed_out = completed.returncode, False
            except subprocess.TimeoutExpired:
                exit_code, timed_out = 124, True
        raw = output / "workspace/TestBenchDut" / name / "tracer.log"
        tracer = archive_trace(raw, folder)
        metadata.update({
            "exit_code": exit_code, "timed_out": timed_out,
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "finished_monotonic_ns": time.monotonic_ns(),
            "duration_seconds": (time.monotonic_ns() - started_monotonic) / 1e9,
            "console_sha256": sha256(console),
            "trace_generated": tracer is not None,
            "tracer": str(tracer) if tracer else None,
        })
        if exit_code != 0:
            raise CampaignError(f"{key} simulation exited {exit_code}")
        if tracer is None:
            raise CampaignError(f"{key} did not generate its required trace")
        with console.open(errors="replace") as stream:
            parsed = measurement_report.parse_console(stream,
                                                       selection.profile)
        samples = measurement_report.validate_console(
            parsed, selection.profile, selection.workload, selection.value,
            selection.harts, selection.backend)
        with tracer.open(errors="replace") as stream:
            trace = measurement_report.check_trace(stream, samples, elf)
        if trace.get("status") != "PASS":
            raise CampaignError(f"{key} trace did not pass")
        report = {"schema": REPORT_SCHEMA, "status": "PASS",
                  "validation_profile": "measurement", "samples": samples,
                  "trace": trace}
        report_path = folder / "report.json"
        atomic_json(report_path, report)
        metadata.update({
            "status": "passed", "report": str(report_path),
            "report_sha256": sha256(report_path),
            "trace_sha256": sha256(tracer),
        })
        atomic_json(folder / "metadata.json", metadata)
        item = {"metadata": metadata, "report": report}
        validate_source_identity(item, artifact, mode, selection.backend)
        return item
    except (CampaignError, measurement_report.ReportError, OSError) as error:
        metadata.update({"status": "failed", "failure": str(error),
                         "finished_at": metadata.get(
                             "finished_at", datetime.now(timezone.utc).isoformat()),
                         "finished_monotonic_ns": metadata.get(
                             "finished_monotonic_ns", time.monotonic_ns())})
        atomic_json(folder / "metadata.json", metadata)
        if isinstance(error, CampaignError):
            raise
        raise CampaignError(str(error)) from error


def dry_run_document() -> dict[str, Any]:
    entries = schedule()
    return {
        "schema": SCHEMA, "suite": SUITE,
        "configuration_count": len(configurations()),
        "process_count": len(entries),
        "raw_sample_count": len(entries) * RUNS,
        "measured_sample_count": len(entries) * MEASURED,
        "mode_pair_count": 8, "backend_pair_count": 8,
        "trace_mode": "required",
        "order": [{"configuration": configuration.key, "mode": mode,
                   "backend": selection.backend,
                   "profile": selection.profile,
                   "hart_count": selection.harts,
                   "workload": selection.workload, "value": selection.value}
                  for configuration, selection, mode in entries],
    }


def write_review(path: Path, verdict: dict[str, Any]) -> None:
    path.write_text(
        "# Measurement Phase 4 functional gate\n\n"
        f"- Status: **{verdict['status']}**\n"
        f"- Fresh processes: {verdict['processes']}\n"
        f"- Raw samples: {verdict['raw_samples']}\n"
        f"- Measured samples: {verdict['measured_samples']}\n"
        f"- Architecture/RVLS mode pairs: {verdict['mode_pairs']}\n"
        f"- WP/SHDLT backend pairs: {verdict['backend_pairs']}\n"
        "- Trace policy: required for every architecture and RVLS source\n"
        "- Next stop: `PHASE_D_H1_UNIQUE_CAMPAIGN_READY`\n")


H1_TIMING_FIELDS = (
    "workload_cycles", "workload_instret", "quiesce_cycles",
    "discover_cycles", "normalize_cycles", "harvest_cycles",
    "rearm_cycles", "hfence_cycles", "backend_reset_cycles",
    "resume_cycles", "pause_cycles", "epoch_cycles",
)


def h1_dry_run_document(jobs: int = 2) -> dict[str, Any]:
    pairs = h1_pair_schedule()
    return {
        "schema": H1_SCHEMA, "suite": H1_SUITE,
        "jobs": jobs, "trace_mode": "disabled",
        "blocks_serial": True, "pair_serial": True,
        "configuration_count": len(h1_configurations()),
        "pair_group_count": len(pairs), "process_count": len(pairs) * 2,
        "raw_sample_count": len(pairs) * 2 * RUNS,
        "measured_sample_count": len(pairs) * 2 * MEASURED,
        "formal_pairing_count": len(pairs) * MEASURED,
        "pairs": [
            {"ordinal": pair.ordinal, "key": pair.key,
             "block": pair.block,
             "configuration": pair.configuration.key,
             "backend_order": [item.backend
                               for item in pair.ordered_selections]}
            for pair in pairs
        ],
    }


def h1_validate_source_identity(item: dict[str, Any],
                                artifact: dict[str, Any],
                                selection: Selection, block: str,
                                trace_mode: str = "disabled") -> None:
    metadata, report = item["metadata"], item["report"]
    samples, trace = report.get("samples", {}), report.get("trace", {})
    if metadata.get("schema") != H1_SOURCE_SCHEMA or \
            report.get("schema") != H1_REPORT_SCHEMA or \
            metadata.get("validation_profile") != "measurement" or \
            samples.get("validation_profile") != "measurement" or \
            samples.get("schema") != \
            "shdlt-dirtygen-wp-measurement-samples-v1":
        raise CampaignError("H1 source is not a measurement-profile result")
    expected = {
        "mode": "architecture", "block": block,
        "profile": "single", "workload": "unique",
        "value": selection.value, "hart_count": 1,
        "backend": selection.backend, "seed": 2,
    }
    for field, value in expected.items():
        if metadata.get(field) != value:
            raise CampaignError(f"H1 source differs in {field}")
    if metadata.get("elf_sha256") != artifact[selection.backend]["sha256"]:
        raise CampaignError("H1 source ELF hash differs")
    if trace_mode == "disabled":
        if metadata.get("trace_mode") != "disabled" or \
                metadata.get("trace_requested") or \
                metadata.get("trace_generated") or \
                trace.get("status") != "NOT_COLLECTED" or \
                trace.get("validation_profile") != "measurement":
            raise CampaignError("H1 primary source trace state differs")
    elif metadata.get("trace_mode") != "required" or \
            not metadata.get("trace_requested") or \
            not metadata.get("trace_generated") or \
            trace.get("status") != "PASS":
        raise CampaignError("H1 diagnostic source lacks a passing trace")
    for row in samples.get("samples", []):
        status = row.get("collection_status", {})
        for field in measurement_report.NOT_COLLECTED_FIELDS:
            if field in row and (row[field] is not None or
                                 status.get(field) != "NOT_COLLECTED"):
                raise CampaignError(
                    f"measurement field {field} is not explicitly uncollected")


def h1_validate_pair(left: dict[str, Any], right: dict[str, Any],
                     pair: PairGroup, artifact: dict[str, Any]) -> None:
    expected = pair.ordered_selections
    h1_validate_source_identity(left, artifact, expected[0], pair.block)
    h1_validate_source_identity(right, artifact, expected[1], pair.block)
    lm, rm = left["metadata"], right["metadata"]
    if lm["backend"] != expected[0].backend or \
            rm["backend"] != expected[1].backend:
        raise CampaignError(f"backend launch order differs for {pair.key}")
    if lm["finished_monotonic_ns"] > rm["started_monotonic_ns"]:
        raise CampaignError(f"backend processes overlap for {pair.key}")
    for field in ("configuration", "validation_profile", "seed", "heads",
                  "gitlinks", "source_fingerprint", "workload_sha256",
                  "timed_window_sha256", "address_layout",
                  "cpu_configuration", "host_timeout_seconds"):
        if lm.get(field) != rm.get(field):
            raise CampaignError(f"H1 backend pair differs in {field}")
    by_backend = {lm["backend"]: left, rm["backend"]: right}
    if common_signature(by_backend["wp-dirty"]["report"]["samples"]) != \
            common_signature(by_backend["shdlt"]["report"]["samples"]):
        raise CampaignError(f"H1 functional signature differs for {pair.key}")


def h1_pairing_rows(pair: PairGroup, items: list[dict[str, Any]]) \
        -> list[dict[str, Any]]:
    by_backend = {item["metadata"]["backend"]: item for item in items}
    if set(by_backend) != {"wp-dirty", "shdlt"}:
        raise CampaignError(f"incomplete H1 pair {pair.key}")
    measured: dict[str, dict[int, dict[str, Any]]] = {}
    for backend, item in by_backend.items():
        rows = item["report"]["samples"]["samples"]
        warmups = [row for row in rows if row["warmup"]]
        selected = {row["repetition"]: row for row in rows
                    if not row["warmup"]}
        if len(warmups) != 1 or len(selected) != MEASURED or \
                set(selected) != set(range(MEASURED)):
            raise CampaignError(f"sample sequence differs for {pair.key}")
        measured[backend] = selected
    result = []
    for repetition in range(MEASURED):
        row = {
            "mode": "architecture", "block": pair.block,
            "validation_profile": "measurement", "profile": "single",
            "workload": "unique", "hart_count": 1,
            "value": pair.configuration.value, "seed": 2,
            "repetition": repetition,
        }
        for backend in ("wp-dirty", "shdlt"):
            sample = measured[backend][repetition]
            row[backend] = {
                "sample": sample["sample"],
                **{field: sample[field] for field in H1_TIMING_FIELDS},
                "canonical_dirty_pages": sample["canonical_dirty_pages"],
            }
        result.append(row)
    return result


def h1_environment(repo: Path, output: Path, pair: PairGroup,
                   clone_lock: threading.Lock) -> dict[str, str]:
    environment = os.environ.copy()
    slug = pair.configuration.key.replace(":", "-")
    environment["SPINALSIM_WORKSPACE"] = str(
        output / "parallel-workspaces" / pair.block.lower() / slug)
    clone = output / "parallel-mill-out-v1" / slug
    marker = clone / ".validation-overhead-reflink-complete.json"
    with clone_lock:
        clone.parent.mkdir(parents=True, exist_ok=True)
        if clone.exists() and not marker.is_file():
            raise CampaignError(f"incomplete Mill output clone: {clone}")
        if not clone.exists():
            source = repo / "out"
            if not (source / "mill-launcher").is_dir():
                raise CampaignError("cannot clone an incomplete Mill output cache")
            subprocess.run(["cp", "-a", "--reflink=always", str(source),
                            str(clone)], cwd=repo, check=True)
            atomic_json(marker, {
                "schema": "shdlt-dirtygen-wp-validation-overhead-mill-v1",
                "source": str(source),
            })
    environment["MILL_OUTPUT_DIR"] = str(clone)
    return environment


def run_h1_one(repo: Path, output: Path, pair: PairGroup,
               selection: Selection, timeout: int, ordinal: int,
               provenance_document: dict[str, Any], artifact: dict[str, Any],
               environment: dict[str, str], diagnostic: bool = False) \
        -> dict[str, Any]:
    trace_mode = "required" if diagnostic else "disabled"
    if source_fingerprint(repo / "ext/NaxSoftware")["digest"] != \
            provenance_document["source"]["digest"]:
        raise CampaignError("source fingerprint drift before launch")
    current_heads = {
        "vexiiriscv": git_head(repo),
        "naxsoftware": git_head(repo / "ext/NaxSoftware"),
        "spike": git_head(repo / "ext/riscv-isa-sim"),
        "rvls": git_head(repo / "ext/rvls"),
    }
    current_links = {name: gitlink(repo, name) for name in EXPECTED_GITLINKS}
    if current_heads != provenance_document["heads"] or \
            current_links != provenance_document["gitlinks"]:
        raise CampaignError("HEAD or gitlink drift before launch")
    elf = Path(artifact[selection.backend]["elf"])
    if not elf.is_file() or sha256(elf) != artifact[selection.backend]["sha256"]:
        raise CampaignError(f"ELF drift before launch: {elf}")
    role = "diagnostic" if diagnostic else "primary"
    key = (f"{ordinal:02d}-{role}-{pair.block.lower()}-unique-"
           f"p{selection.value}-{selection.backend}")
    folder = output / ("diagnostics" if diagnostic else "runs") / key
    if folder.exists():
        raise CampaignError(f"refusing to overwrite run output {folder}")
    folder.mkdir(parents=True)
    name = "shdlt_wp_measurement_h1_" + key.replace("_", "-")
    compatible = gate.Selection(
        selection.profile, selection.workload, selection.value,
        selection.harts, selection.backend, selection.elf_dir,
        selection.elf_name)
    command = gate.command(repo, compatible, "architecture", name, elf,
                           trace_mode)
    console = folder / "console.log"
    started_at = datetime.now(timezone.utc).isoformat()
    started_monotonic = time.monotonic_ns()
    metadata = {
        "schema": H1_SOURCE_SCHEMA, "status": "running", "role": role,
        "ordinal": ordinal, "suite": H1_SUITE, "pair": pair.key,
        "configuration": pair.configuration.key, "block": pair.block,
        "mode": "architecture", "validation_profile": "measurement",
        "profile": selection.profile, "workload": selection.workload,
        "value": selection.value, "hart_count": selection.harts,
        "backend": selection.backend, "seed": 2,
        "trace_mode": trace_mode,
        "trace_requested": trace_mode == "required",
        "trace_generated": False, "heads": provenance_document["heads"],
        "gitlinks": provenance_document["gitlinks"],
        "source_fingerprint": provenance_document["source"]["digest"],
        "elf": str(elf), "elf_sha256": sha256(elf),
        "workload_sha256": artifact["workload_sha256"],
        "timed_window_sha256": artifact["timed_window_sha256"],
        "address_layout": artifact["layout"],
        "cpu_configuration": cpu_configuration(selection),
        "configuration_fingerprint": configuration_fingerprint(
            selection, "architecture", timeout, trace_mode),
        "command": command, "command_sha256": digest_json(command),
        "console": str(console), "host_timeout_seconds": timeout,
        "started_at": started_at,
        "started_monotonic_ns": started_monotonic,
        "execution_environment": {
            "MILL_OUTPUT_DIR": environment["MILL_OUTPUT_DIR"],
            "SPINALSIM_WORKSPACE": environment["SPINALSIM_WORKSPACE"],
        },
    }
    atomic_json(folder / "metadata.json", metadata)
    try:
        with console.open("wb") as stream:
            try:
                completed = subprocess.run(
                    command, cwd=repo, env=environment, stdout=stream,
                    stderr=subprocess.STDOUT, timeout=timeout, check=False)
                exit_code, timed_out = completed.returncode, False
            except subprocess.TimeoutExpired:
                exit_code, timed_out = 124, True
        raw = (Path(environment["SPINALSIM_WORKSPACE"]) /
               "TestBenchDut" / name / "tracer.log")
        tracer = archive_trace(raw, folder) if trace_mode == "required" else None
        metadata.update({
            "exit_code": exit_code, "timed_out": timed_out,
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "finished_monotonic_ns": time.monotonic_ns(),
            "duration_seconds": (time.monotonic_ns() - started_monotonic) / 1e9,
            "console_sha256": sha256(console),
            "trace_generated": tracer is not None,
            "tracer": str(tracer) if tracer else None,
        })
        if exit_code != 0:
            raise CampaignError(f"{key} simulation exited {exit_code}")
        if trace_mode == "disabled" and raw.is_file():
            raise CampaignError(f"{key} unexpectedly generated a disabled trace")
        if trace_mode == "required" and tracer is None:
            raise CampaignError(f"{key} did not generate its required trace")
        with console.open(errors="replace") as stream:
            parsed = measurement_report.parse_console(stream,
                                                       selection.profile)
        samples = measurement_report.validate_console(
            parsed, selection.profile, selection.workload, selection.value,
            selection.harts, selection.backend)
        if trace_mode == "required":
            assert tracer is not None
            with tracer.open(errors="replace") as stream:
                trace = measurement_report.check_trace(stream, samples, elf)
        else:
            trace = measurement_report.trace_not_collected(samples)
        report = {"schema": H1_REPORT_SCHEMA, "status": "PASS",
                  "validation_profile": "measurement", "samples": samples,
                  "trace": trace}
        report_path = folder / "report.json"
        atomic_json(report_path, report)
        metadata.update({
            "status": "passed", "report": str(report_path),
            "report_sha256": sha256(report_path),
        })
        if tracer is not None:
            metadata["trace_sha256"] = sha256(tracer)
        atomic_json(folder / "metadata.json", metadata)
        item = {"metadata": metadata, "report": report}
        h1_validate_source_identity(item, artifact, selection, pair.block,
                                    trace_mode)
        return item
    except (CampaignError, measurement_report.ReportError, OSError) as error:
        metadata.update({
            "status": "failed", "failure": str(error),
            "finished_at": metadata.get(
                "finished_at", datetime.now(timezone.utc).isoformat()),
            "finished_monotonic_ns": metadata.get(
                "finished_monotonic_ns", time.monotonic_ns()),
        })
        atomic_json(folder / "metadata.json", metadata)
        if isinstance(error, CampaignError):
            raise
        raise CampaignError(str(error)) from error


def write_h1_review(path: Path, verdict: dict[str, Any]) -> None:
    path.write_text(
        "# Measurement Phase 5 H1 UNIQUE campaign\n\n"
        f"- Status: **{verdict['status']}**\n"
        f"- Fresh processes: {verdict['processes']}\n"
        f"- Raw samples: {verdict['raw_samples']}\n"
        f"- Measured samples: {verdict['measured_samples']}\n"
        f"- Backend pair groups: {verdict['pair_groups']}\n"
        f"- Formal repetition pairings: {verdict['formal_pairings']}\n"
        "- Primary trace policy: disabled / NOT_COLLECTED\n"
        "- Next stop: `PHASE_E_CROSS_PROFILE_COMPARISON_READY`\n")


def run_h1_campaign(args: argparse.Namespace) -> int:
    if args.jobs < 1 or args.jobs > 2:
        raise CampaignError("h1-unique --jobs must be in 1..2")
    repo = args.repo.resolve()
    output = (args.output.resolve() if args.output else
              (repo / H1_DEFAULT_OUTPUT).resolve())
    if output.exists():
        print(f"validation-overhead H1: FAIL: refusing to overwrite {output}",
              file=sys.stderr)
        return 1
    output.mkdir(parents=True)
    pairs = h1_pair_schedule()
    pair_rows = [{
        "ordinal": pair.ordinal, "key": pair.key, "block": pair.block,
        "configuration": pair.configuration.key, "status": "pending",
        "selections": [
            {"backend": selection.backend, "status": "pending",
             "source": None}
            for selection in pair.ordered_selections
        ],
    } for pair in pairs]
    manifest: dict[str, Any] = {
        **h1_dry_run_document(args.jobs), "status": "initializing",
        "host_timeout_seconds": args.host_timeout_seconds,
        "fail_after_cycles": 2_000_000_000,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "seed": 2, "sources": [], "execution_groups": pair_rows,
        "diagnostic": None,
    }
    manifest_path = output / "manifest.json"
    atomic_json(manifest_path, manifest)
    lock = threading.RLock()
    clone_lock = threading.Lock()

    def save() -> None:
        with lock:
            atomic_json(manifest_path, manifest)

    try:
        provenance_document = h1_provenance(repo)
        inputs = {
            "schema": "shdlt-dirtygen-wp-measurement-h1-inputs-v1",
            "status": "PASS", "suite": H1_SUITE,
            "provenance": provenance_document,
            "parameters": {
                "seed": 2, "dbus_ready_factor": "1.01",
                "memory_latency": 0, "fail_after_cycles": 2_000_000_000,
                "host_timeout_seconds": args.host_timeout_seconds,
                "trace_mode": "disabled", "jobs": args.jobs,
                "blocks_serial": True, "pair_serial": True,
            },
        }
        atomic_json(output / "inputs.json", inputs)
        matrix = h1_configurations()
        artifacts = build_artifacts(
            repo, output, provenance_document["phase3"], matrix)
        audit = audit_artifacts(
            artifacts, Path(provenance_document["phase3"]["folder"]),
            matrix)
        audit["schema"] = \
            "shdlt-dirtygen-wp-measurement-h1-static-audit-v1"
        atomic_json(output / "static-audit.json", audit)
        artifact_document = {
            "schema": "shdlt-dirtygen-wp-measurement-h1-artifacts-v1",
            "status": "PASS", "artifact_count": 8,
            "configuration_count": 4, "artifacts": artifacts,
        }
        atomic_json(output / "artifact-manifest.json", artifact_document)
        manifest.update({
            "status": "prepared", "provenance": provenance_document,
            "artifact_manifest_sha256": sha256(
                output / "artifact-manifest.json"),
            "static_audit_sha256": sha256(output / "static-audit.json"),
        })
        save()
        if args.prepare_only:
            result = {
                "schema": "shdlt-dirtygen-wp-measurement-h1-results-v1",
                "status": "PREPARED", "processes": 0,
                "next_stop": "H1_UNIQUE_EXECUTION_READY",
            }
            atomic_json(output / "campaign-results.json", result)
            print("validation-overhead H1: PREPARED (8 ELF, 8 static audits)")
            return 0

        rows = {row["key"]: row for row in manifest["execution_groups"]}
        completed: dict[str, list[dict[str, Any]]] = {}
        stop = threading.Event()
        first_failure: list[dict[str, Any]] = []
        manifest["status"] = "running"
        save()

        def run_pair(pair: PairGroup) -> None:
            row = rows[pair.key]
            environment = h1_environment(repo, output, pair, clone_lock)
            with lock:
                row["status"] = "running"
                save()
            items = []
            for position, selection in enumerate(pair.ordered_selections):
                selection_row = row["selections"][position]
                ordinal = pair.ordinal * 2 + position
                with lock:
                    selection_row["status"] = "running"
                    save()
                try:
                    item = run_h1_one(
                        repo, output, pair, selection,
                        args.host_timeout_seconds, ordinal,
                        provenance_document, artifacts[pair.configuration.key],
                        environment)
                except BaseException as error:
                    with lock:
                        selection_row["status"] = "failed"
                        selection_row["failure"] = str(error)
                        row["status"] = "failed"
                        if not first_failure:
                            first_failure.append({
                                "pair": pair, "selection": selection,
                                "ordinal": ordinal, "failure": str(error),
                            })
                        stop.set()
                        save()
                    raise
                items.append(item)
                with lock:
                    selection_row["status"] = "passed"
                    selection_row["source"] = item["metadata"]
                    manifest["sources"].append(item["metadata"])
                    save()
            try:
                h1_validate_pair(items[0], items[1], pair,
                                 artifacts[pair.configuration.key])
                pairing_rows = h1_pairing_rows(pair, items)
            except BaseException as error:
                with lock:
                    row["status"] = "failed"
                    if not first_failure:
                        first_failure.append({
                            "pair": pair,
                            "selection": pair.ordered_selections[-1],
                            "ordinal": pair.ordinal * 2 + 1,
                            "failure": str(error),
                        })
                    stop.set()
                    save()
                raise
            with lock:
                completed[pair.key] = items
                row["status"] = "passed"
                row["formal_pairings"] = len(pairing_rows)
                save()

        def run_block(block: str) -> None:
            batch = [pair for pair in pairs if pair.block == block]
            next_index = 0
            active: dict[concurrent.futures.Future[None], PairGroup] = {}
            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=args.jobs) as pool:
                while active or next_index < len(batch):
                    while not stop.is_set() and next_index < len(batch) and \
                            len(active) < args.jobs:
                        pair = batch[next_index]
                        next_index += 1
                        active[pool.submit(run_pair, pair)] = pair
                    if not active:
                        break
                    done, _ = concurrent.futures.wait(
                        active, return_when=concurrent.futures.FIRST_COMPLETED)
                    for future in done:
                        pair = active.pop(future)
                        try:
                            future.result()
                        except BaseException:
                            stop.set()
                if stop.is_set():
                    for pair in batch[next_index:]:
                        with lock:
                            rows[pair.key]["status"] = "stopped"
                    save()

        for block in ("E0", "E1"):
            run_block(block)
            if stop.is_set():
                break
            manifest.setdefault("completed_blocks", []).append(block)
            save()

        if stop.is_set():
            for row in manifest["execution_groups"]:
                if row["status"] == "pending":
                    row["status"] = "stopped"
            failure = first_failure[0] if first_failure else None
            if failure is not None:
                pair = failure["pair"]
                selection = failure["selection"]
                environment = h1_environment(repo, output, pair, clone_lock)
                try:
                    diagnostic = run_h1_one(
                        repo, output, pair, selection,
                        args.host_timeout_seconds, failure["ordinal"],
                        provenance_document, artifacts[pair.configuration.key],
                        environment, diagnostic=True)
                    manifest["diagnostic"] = diagnostic["metadata"]
                except BaseException as error:
                    manifest["diagnostic"] = {
                        "status": "failed", "pair": pair.key,
                        "backend": selection.backend, "failure": str(error),
                    }
            manifest["status"] = "failed"
            manifest["failure"] = ({
                "pair": failure["pair"].key,
                "backend": failure["selection"].backend,
                "failure": failure["failure"],
            } if failure is not None else {"failure": "internal failure"})
            save()
            failure_result = {
                "schema": "shdlt-dirtygen-wp-measurement-h1-results-v1",
                "status": "FAIL", "completed_processes": len(
                    manifest["sources"]),
                "next_stop": "STOPPED_AT_FIRST_FAILURE",
            }
            atomic_json(output / "campaign-results.json", failure_result)
            print("validation-overhead H1: FAIL", file=sys.stderr)
            return 1

        if len(completed) != len(pairs):
            raise CampaignError("H1 pair group set is incomplete")
        pairing_rows = []
        for pair in pairs:
            items = completed[pair.key]
            h1_validate_pair(items[0], items[1], pair,
                             artifacts[pair.configuration.key])
            pairing_rows.extend(h1_pairing_rows(pair, items))
        if len(pairing_rows) != 40:
            raise CampaignError("H1 formal pairing count differs")
        pairing_document = {
            "schema": "shdlt-dirtygen-wp-measurement-h1-pairings-v1",
            "status": "PASS", "pair_group_count": 8,
            "formal_pairing_count": len(pairing_rows),
            "pairings": pairing_rows,
        }
        atomic_json(output / "pairing-index.json", pairing_document)
        manifest["sources"] = sorted(manifest["sources"],
                                     key=lambda item: item["ordinal"])
        verdict = {
            "schema": "shdlt-dirtygen-wp-measurement-h1-results-v1",
            "status": "PASS", "processes": 16, "raw_samples": 96,
            "measured_samples": 80, "pair_groups": 8,
            "formal_pairings": 40, "trace_sources": 0,
            "not_collected_trace_sources": 16,
            "next_stop": "PHASE_E_CROSS_PROFILE_COMPARISON_READY",
        }
        atomic_json(output / "campaign-results.json", verdict)
        write_h1_review(output / "campaign-review.md", verdict)
        manifest.update({key: value for key, value in verdict.items()
                         if key != "schema"})
        manifest["results_schema"] = verdict["schema"]
        manifest["pairing_index_sha256"] = sha256(
            output / "pairing-index.json")
        manifest["campaign_results_sha256"] = sha256(
            output / "campaign-results.json")
        save()
        print("validation-overhead H1: PASS "
              "(16 processes, 96 raw samples, 40 formal pairings)")
        return 0
    except (CampaignError, OSError, json.JSONDecodeError,
            subprocess.SubprocessError) as error:
        manifest["status"] = "failed"
        manifest["failure"] = str(error)
        save()
        failure = {
            "schema": "shdlt-dirtygen-wp-measurement-h1-results-v1",
            "status": "FAIL", "failure": str(error),
            "completed_processes": len(manifest.get("sources", [])),
            "next_stop": "STOPPED_AT_FIRST_FAILURE",
        }
        atomic_json(output / "campaign-results.json", failure)
        print(f"validation-overhead H1: FAIL: {error}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--suite", choices=(SUITE, H1_SUITE), default=SUITE)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--host-timeout-seconds", type=int, default=7200)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args(argv)
    if args.dry_run:
        document = (dry_run_document() if args.suite == SUITE else
                    h1_dry_run_document(args.jobs))
        print(json.dumps(document, indent=2))
        return 0
    if args.host_timeout_seconds <= 0:
        parser.error("--host-timeout-seconds must be positive")
    if args.suite == H1_SUITE:
        try:
            return run_h1_campaign(args)
        except CampaignError as error:
            print(f"validation-overhead H1: FAIL: {error}", file=sys.stderr)
            return 1
    repo = args.repo.resolve()
    output = (args.output.resolve() if args.output else
              (repo / DEFAULT_OUTPUT).resolve())
    if output.exists():
        print(f"validation-overhead gate: FAIL: refusing to overwrite {output}",
              file=sys.stderr)
        return 1
    output.mkdir(parents=True)
    manifest: dict[str, Any] = {
        **dry_run_document(), "status": "initializing",
        "host_timeout_seconds": args.host_timeout_seconds,
        "fail_after_cycles": 2_000_000_000,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "seed": 2, "sources": [],
    }
    atomic_json(output / "manifest.json", manifest)
    current: tuple[Configuration, Selection, str] | None = None
    try:
        provenance_document = provenance(repo)
        inputs = {"schema": "shdlt-dirtygen-wp-measurement-gate-inputs-v1",
                  "status": "PASS", "suite": SUITE,
                  "provenance": provenance_document,
                  "parameters": {"seed": 2, "dbus_ready_factor": "1.01",
                                 "memory_latency": 0,
                                 "fail_after_cycles": 2_000_000_000,
                                 "host_timeout_seconds":
                                 args.host_timeout_seconds,
                                 "trace_mode": "required"}}
        atomic_json(output / "inputs.json", inputs)
        artifacts = build_artifacts(
            repo, output, provenance_document["phase3"])
        audit = audit_artifacts(
            artifacts, Path(provenance_document["phase3"]["folder"]))
        atomic_json(output / "static-audit.json", audit)
        artifact_document = {
            "schema": "shdlt-dirtygen-wp-measurement-gate-artifacts-v1",
            "status": "PASS", "artifact_count": 8,
            "configuration_count": 4, "artifacts": artifacts,
        }
        atomic_json(output / "artifact-manifest.json", artifact_document)
        manifest.update({"status": "prepared",
                         "provenance": provenance_document,
                         "artifact_manifest_sha256": sha256(
                             output / "artifact-manifest.json"),
                         "static_audit_sha256": sha256(
                             output / "static-audit.json")})
        atomic_json(output / "manifest.json", manifest)
        if args.prepare_only:
            result = {"schema": "shdlt-dirtygen-wp-measurement-gate-results-v1",
                      "status": "PREPARED", "processes": 0,
                      "next_stop": "FUNCTIONAL_GATE_EXECUTION_READY"}
            atomic_json(output / "gate-results.json", result)
            print("validation-overhead gate: PREPARED (8 ELF, 8 static audits)")
            return 0

        manifest["status"] = "running"
        atomic_json(output / "manifest.json", manifest)
        results = []
        grouped: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}
        entries = schedule()
        for ordinal, current in enumerate(entries):
            configuration, selection, mode = current
            print(f"[{ordinal + 1}/{len(entries)}] {mode} "
                  f"{configuration.key} {selection.backend}", flush=True)
            item = run_one(repo, output, selection, mode,
                           args.host_timeout_seconds, ordinal,
                           provenance_document, artifacts[configuration.key])
            results.append(item)
            manifest["sources"].append(item["metadata"])
            atomic_json(output / "manifest.json", manifest)
            modes = grouped.setdefault(configuration.key, {})
            backends = modes.setdefault(mode, {})
            backends[selection.backend] = item
            if selection.backend == "shdlt":
                validate_backend_pair(backends["wp-dirty"],
                                      backends["shdlt"],
                                      artifacts[configuration.key], mode)
                if mode == "rvls":
                    for backend in ("wp-dirty", "shdlt"):
                        validate_mode_pair(
                            modes["architecture"][backend],
                            modes["rvls"][backend],
                            artifacts[configuration.key], backend)
        verdict = validate_results(results, artifacts)
        verdict.update({
            "schema": "shdlt-dirtygen-wp-measurement-gate-results-v1",
            "next_stop": "PHASE_D_H1_UNIQUE_CAMPAIGN_READY",
            "trace_sources": len(results),
            "rvls_mismatches": 0, "attribution_errors": 0,
            "open_lifecycles": 0, "final_drain_residue": 0,
        })
        atomic_json(output / "gate-results.json", verdict)
        write_review(output / "gate-review.md", verdict)
        manifest.update(verdict)
        manifest["gate_results_sha256"] = sha256(
            output / "gate-results.json")
        atomic_json(output / "manifest.json", manifest)
        print("validation-overhead functional gate: PASS "
              "(16 processes, 96 raw samples, 8 mode pairs, 8 backend pairs)")
        return 0
    except (CampaignError, OSError, json.JSONDecodeError) as error:
        manifest["status"] = "failed"
        manifest["failure"] = str(error)
        if current is not None:
            manifest["failed_selection"] = {
                "configuration": current[0].key,
                "backend": current[1].backend, "mode": current[2]}
        atomic_json(output / "manifest.json", manifest)
        failure = {"schema":
                   "shdlt-dirtygen-wp-measurement-gate-results-v1",
                   "status": "FAIL", "failure": str(error),
                   "completed_processes": len(manifest["sources"]),
                   "next_stop": "STOPPED_AT_FIRST_FAILURE"}
        atomic_json(output / "gate-results.json", failure)
        print(f"validation-overhead gate: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
