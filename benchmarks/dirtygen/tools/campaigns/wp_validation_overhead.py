#!/usr/bin/env python3
"""Run the validation-separated WP/SHDLT measurement campaign.

The Phase-4 ``functional-gate`` and Phase-5 ``h1-unique`` suites deliberately
share artifact/provenance machinery while retaining separate schemas and
trace policies.  Neither suite may weaken the functional gate's all-trace,
fail-fast contract.
"""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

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

from tools.audits import wp_epoch as functional_audit
from tools.audits import wp_epoch_timing as timing_audit
from tools.audits import wp_measurement as measurement_audit
from tools.audits import wp_rearm_optimized as optimized_audit
from tools.analysis import wp_rearm_optimization as rearm_analysis
from tools.reporting import wp_measurement as measurement_report
from tools.campaigns import wp_epoch_gate as gate
from tools.shared import input_files as files


SCHEMA = "shdlt-dirtygen-wp-validation-overhead-gate-v1"
SOURCE_SCHEMA = "shdlt-dirtygen-wp-measurement-gate-source-v1"
REPORT_SCHEMA = "shdlt-dirtygen-wp-measurement-gate-report-v1"
SUITE = "functional-gate"
H1_SUITE = "h1-unique"
H1_SCHEMA = "shdlt-dirtygen-wp-validation-overhead-h1-unique-v1"
H1_SOURCE_SCHEMA = "shdlt-dirtygen-wp-measurement-h1-source-v1"
H1_REPORT_SCHEMA = "shdlt-dirtygen-wp-measurement-h1-report-v1"
OPT_GATE_SUITE = "rearm-opt-functional-gate"
OPT_H1_SUITE = "rearm-opt-h1-unique"
RANDOM_GATE_SUITE = "h1-random-functional-gate"
OPT_GATE_SCHEMA = "shdlt-dirtygen-wp-rearm-optimized-gate-v1"
OPT_GATE_SOURCE_SCHEMA = \
    "shdlt-dirtygen-wp-rearm-optimized-gate-source-v1"
OPT_GATE_REPORT_SCHEMA = \
    "shdlt-dirtygen-wp-rearm-optimized-gate-report-v1"
OPT_H1_SCHEMA = "shdlt-dirtygen-wp-rearm-optimized-h1-v1"
OPT_H1_SOURCE_SCHEMA = "shdlt-dirtygen-wp-rearm-optimized-h1-source-v1"
OPT_H1_REPORT_SCHEMA = "shdlt-dirtygen-wp-rearm-optimized-h1-report-v1"
REARM_LEGACY = "LEGACY_SHIFT_RESTART"
REARM_OPTIMIZED = "MONOTONIC_WORD"
REARM_OPTIMIZED_ID = 1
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
PHASE3_RELATIVE = Path(files.value("wp_overhead.phase3"))
PHASE3_HASHES = {
    "inputs.json": "9b2a0c37eb344776716e94eb96708d235eec592709eda73743aeeaaecbf7bcce",
    "measurement-artifacts.json": "b917d6af283a3ad282fec81d75f3101934b241a525ae7cdb659b8c6ac38c31aa",
    "static-audit.json": "df0fe350be824a87be2e38910a417ab6cc73046541971717fbc511cb64910062",
    "phase3-results.json": "d6deaa9c87b061387541f0d6905342f0917893bcb7a96b8b61375f40611abbb1",
}
REARM_PHASE2_RELATIVE = Path(files.value("wp_overhead.rearm_phase2"))
REARM_PHASE2_RESULT_SHA256 = \
    "76cf373bffccedf4215063317e9f1c38fa786240a2924d8c24bfda8e922014fc"
REARM_IMPLEMENTATION_COMMIT = \
    "f713eedc4318dbe0b11df9db4ddace15593efe50"
PHASE4_RELATIVE = Path(files.value("wp_overhead.phase4"))
PHASE4_HASHES = {
    "inputs.json": "6bb1f1eae55698083ebd2fc4b57c97ea9bb8b03854b93162e92a2174510fd80d",
    "artifact-manifest.json": "a6090a64cf38b14e34fe43a34766f71d56b90494aab0a0780a93e6a6bd8f24ea",
    "static-audit.json": "961c6d6559fbdc35153e24bb87c5add61fe0e01de13d3409ade2b21df11ea456",
    "gate-results.json": "20be18cc3e9a87b54b1321d8927cef26448f8c7c717995480952125d189d8fe2",
    "manifest.json": "918af53ee065efc8ace10ec3a199e6cd087e2844d58b82e481744e37f8cc7529",
}
ALLOWED_UNTRACKED_TOOLS = files.value("wp_overhead.untracked_gate_sources")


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
    rearm_impl: str = REARM_LEGACY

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
        suffix = "-rearm-opt" if self.rearm_impl == REARM_OPTIMIZED else ""
        prefix = (("perf-wp-epoch-v2-measurement" if self.profile == "single"
                   else "perf-mc-wp-epoch-v2-measurement") + suffix)
        return f"{prefix}-{delimited}-{self.backend}"

    @property
    def elf_name(self) -> str:
        suffix = "_rearm_opt" if self.rearm_impl == REARM_OPTIMIZED else ""
        return (("dirtygen_perf_wp_epoch_v2_measurement" if
                 self.profile == "single" else
                 "dirtygen_perf_mc_wp_epoch_v2_measurement") + suffix +
                ".elf")


@dataclass(frozen=True)
class PairGroup:
    ordinal: int
    block: str
    configuration: Configuration
    rearm_impl: str = REARM_LEGACY

    @property
    def key(self) -> str:
        return f"{self.block}:{self.configuration.key}"

    @property
    def ordered_selections(self) -> tuple[Selection, Selection]:
        ordered = ("wp-dirty", "shdlt") if self.block == "E0" else \
                  ("shdlt", "wp-dirty")
        return tuple(Selection(self.configuration, backend, self.rearm_impl)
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


def optimized_gate_configurations() -> tuple[Configuration, ...]:
    return tuple(configuration for configuration in h1_configurations()
                 if configuration.value in (1, 128))


def h1_pair_schedule(rearm_impl: str = REARM_LEGACY) -> tuple[PairGroup, ...]:
    pairs = []
    for block in ("E0", "E1"):
        for configuration in h1_configurations():
            pairs.append(PairGroup(len(pairs), block, configuration,
                                   rearm_impl))
    return tuple(pairs)


def selections(configuration: Configuration,
               rearm_impl: str = REARM_LEGACY) \
        -> tuple[Selection, Selection]:
    return tuple(Selection(configuration, backend, rearm_impl)
                 for backend in ("wp-dirty", "shdlt"))  # type: ignore[return-value]


def schedule(matrix: tuple[Configuration, ...] | None = None,
             rearm_impl: str = REARM_LEGACY) \
        -> list[tuple[Configuration, Selection, str]]:
    result = []
    for configuration in matrix or configurations():
        selected = selections(configuration, rearm_impl)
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


def rearm_phase2_evidence(nax: Path) -> dict[str, Any]:
    folder = nax / REARM_PHASE2_RELATIVE
    result_path = folder / "phase2-results.json"
    if not result_path.is_file() or \
            sha256(result_path) != REARM_PHASE2_RESULT_SHA256:
        raise CampaignError("rearm Phase-2 result hash differs")
    result = json.loads(result_path.read_text())
    if result.get("status") != "PASS" or \
            result.get("stop_point") != "REARM_OPT_FUNCTIONAL_GATE_READY" or \
            result.get("optimized_h1_elfs") != 8:
        raise CampaignError("rearm Phase-2 evidence is not gate-ready")
    for name, expected in result.get("outputs_sha256", {}).items():
        path = folder / name
        if not path.is_file() or sha256(path) != expected:
            raise CampaignError(f"rearm Phase-2 evidence hash differs: {name}")
    artifacts_path = folder / "optimized-artifacts.json"
    artifacts = json.loads(artifacts_path.read_text())
    if artifacts.get("status") != "PASS" or \
            artifacts.get("artifact_count") != 8:
        raise CampaignError("rearm Phase-2 artifact manifest is incomplete")
    by_folder = {}
    for row in artifacts["artifacts"]:
        folder_name = Path(row["elf"]).parent.name
        by_folder[folder_name] = {"sha256": row["elf_sha256"], **row}
    return {
        "folder": str(folder), "results_sha256": sha256(result_path),
        "artifacts_sha256": sha256(artifacts_path),
        "artifact_count": len(by_folder), "artifacts": by_folder,
    }


def optimized_provenance(repo: Path) -> dict[str, Any]:
    nax = repo / "ext/NaxSoftware"
    heads = {
        "vexiiriscv": git_head(repo), "naxsoftware": git_head(nax),
        "spike": git_head(repo / "ext/riscv-isa-sim"),
        "rvls": git_head(repo / "ext/rvls"),
    }
    for name in ("vexiiriscv", "spike", "rvls"):
        if heads[name] != EXPECTED_HEADS[name]:
            raise CampaignError(f"working {name} HEAD differs")
    ancestor = subprocess.run(
        ["git", "merge-base", "--is-ancestor", REARM_IMPLEMENTATION_COMMIT,
         heads["naxsoftware"]], cwd=nax, check=False)
    if ancestor.returncode != 0:
        raise CampaignError("NaxSoftware HEAD lacks the rearm implementation")
    links = {name: gitlink(repo, name) for name in EXPECTED_GITLINKS}
    if links != EXPECTED_GITLINKS:
        raise CampaignError(f"top-level gitlinks differ: {links}")
    return {
        "heads": heads, "gitlinks": links,
        "source": source_fingerprint(nax),
        "rearm_phase2": rearm_phase2_evidence(nax),
        "host": {"platform": platform.platform(),
                 "machine": platform.machine(),
                 "python": platform.python_version()},
    }


def selection_build_command(dirty: Path, output: Path,
                            selection: Selection) -> list[str]:
    backend_id = "0" if selection.backend == "wp-dirty" else "1"
    target = output / "artifacts" / selection.elf_dir
    optimized = selection.rearm_impl == REARM_OPTIMIZED
    suite = ("perf-wp-epoch-v2-measurement" if
             selection.profile == "single" else
             "perf-mc-wp-epoch-v2-measurement")
    if optimized:
        suite += "-rearm-opt"
    common = ["make", "SUITE=" + suite,
              f"BUILD_DIR={target}", f"PERF_WP_BACKEND_ID={backend_id}"]
    if selection.profile == "single":
        common += ["PERF_EPOCH_PATTERN_ID=0",
                   f"PERF_EPOCH_PAGES={selection.value}",
                   f"PERF_EPOCH_OPERATIONS={selection.value}"]
    else:
        common += [f"PERF_MC_HARTS={selection.harts}",
                   "PERF_MC_WORKLOAD_ID=2"]
    return [*common, "all"]


def validated_reference(phase3: Path, selection: Selection) -> Path:
    if selection.profile == "single":
        folder = files.template("elf.wp_single_dir", version="v2", workload="unique",
                                marker="p", value=selection.value,
                                backend=selection.backend)
        name = files.value("elf.wp_v2_single")
    else:
        folder = files.template("elf.wp_mc_dir", version="v2", harts=selection.harts,
                                workload="same-pte", backend=selection.backend)
        name = files.value("elf.wp_v2_mc")
    return phase3 / folder / name


def legacy_measurement_reference(phase3: Path, selection: Selection) -> Path:
    if selection.profile == "single":
        folder = files.template("elf.wp_measurement_single_dir", suffix="",
                                workload="unique", marker="p", value=selection.value,
                                backend=selection.backend)
        name = files.value("elf.wp_measurement_single")
    else:
        folder = files.template("elf.wp_measurement_mc_dir", suffix="",
                                harts=selection.harts, workload=selection.workload,
                                backend=selection.backend)
        name = files.value("elf.wp_measurement_mc")
    return phase3 / folder / name


def _layout(elf: Path, profile: str) -> dict[str, int]:
    return measurement_audit._layout(elf, profile)


def audit_artifacts(artifacts: dict[str, Any], phase3: Path,
                    matrix: tuple[Configuration, ...] | None = None,
                    rearm_impl: str = REARM_LEGACY) \
        -> dict[str, Any]:
    results = []
    for configuration in matrix or configurations():
        row = artifacts[configuration.key]
        ranges = []
        layouts = []
        audited = []
        for selection in selections(configuration, rearm_impl):
            current = Path(row[selection.backend]["elf"])
            old = (legacy_measurement_reference(phase3, selection)
                   if rearm_impl == REARM_OPTIMIZED else
                   validated_reference(phase3, selection))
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
                rearm_block = functional_audit.function_disassembly(
                    current, "dirtygen_wp_rearm_from_bitmap")
                rearm = (optimized_audit.audit_monotonic_rearm_block(
                    rearm_block) if rearm_impl == REARM_OPTIMIZED else
                    measurement_audit.audit_measurement_rearm_block(
                        rearm_block))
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
                selection_audit = (
                    optimized_audit.audit_optimized_selection(
                        current, selection.profile, selection.backend)
                    if rearm_impl == REARM_OPTIMIZED else
                    measurement_audit.audit_selection(
                        current, selection.profile, selection.backend))
                store = measurement_audit._guest_store_contract(
                    current, selection.profile)
            except (functional_audit.AuditError,
                    timing_audit.AuditError,
                    measurement_audit.AuditError,
                    optimized_audit.AuditError) as error:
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
    schema = ("shdlt-dirtygen-wp-rearm-optimized-static-audit-v1"
              if rearm_impl == REARM_OPTIMIZED else
              "shdlt-dirtygen-wp-measurement-gate-audit-v1")
    document = {"schema": schema,
                "status": "PASS", "configuration_count": len(results),
                "measurement_elf_count": len(results) * 2,
                "matrix": results}
    if rearm_impl == REARM_OPTIMIZED:
        document["rearm_impl"] = REARM_OPTIMIZED
    return document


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
                             expected_backend: str,
                             rearm_impl: str = REARM_LEGACY) -> None:
    metadata, report = item["metadata"], item["report"]
    samples = report.get("samples", {})
    trace = report.get("trace", {})
    expected_source_schema = (OPT_GATE_SOURCE_SCHEMA if
                              rearm_impl == REARM_OPTIMIZED else
                              SOURCE_SCHEMA)
    expected_report_schema = (OPT_GATE_REPORT_SCHEMA if
                              rearm_impl == REARM_OPTIMIZED else
                              REPORT_SCHEMA)
    if metadata.get("schema") != expected_source_schema or \
            report.get("schema") != expected_report_schema:
        raise CampaignError("gate source/report schema differs")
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
    if rearm_impl == REARM_OPTIMIZED:
        if metadata.get("rearm_impl") != REARM_OPTIMIZED or \
                metadata.get("rearm_impl_id") != REARM_OPTIMIZED_ID or \
                artifact.get("rearm_impl") != REARM_OPTIMIZED or \
                artifact.get("rearm_impl_id") != REARM_OPTIMIZED_ID:
            raise CampaignError("optimized rearm implementation identity differs")
        optimized_trace = trace.get("optimized_rearm", {})
        if optimized_trace.get("status") != "PASS" or \
                optimized_trace.get("rearm_impl") != REARM_OPTIMIZED:
            raise CampaignError("optimized rearm trace interval is incomplete")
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
                          artifact: dict[str, Any], mode: str,
                          rearm_impl: str = REARM_LEGACY) -> None:
    validate_source_identity(left, artifact, mode, "wp-dirty", rearm_impl)
    validate_source_identity(right, artifact, mode, "shdlt", rearm_impl)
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
                       artifact: dict[str, Any], backend: str,
                       rearm_impl: str = REARM_LEGACY) -> None:
    validate_source_identity(architecture, artifact, "architecture", backend,
                             rearm_impl)
    validate_source_identity(rvls, artifact, "rvls", backend, rearm_impl)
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
                     artifacts: dict[str, Any],
                     matrix: tuple[Configuration, ...] | None = None,
                     rearm_impl: str = REARM_LEGACY) -> dict[str, Any]:
    expected_matrix = matrix or configurations()
    grouped: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}
    for item in results:
        meta = item["metadata"]
        modes = grouped.setdefault(meta["configuration"], {})
        backends = modes.setdefault(meta["mode"], {})
        if meta["backend"] in backends:
            raise CampaignError("duplicate backend source")
        backends[meta["backend"]] = item
    if set(grouped) != {configuration.key for configuration in expected_matrix}:
        raise CampaignError("gate configuration set is incomplete")
    mode_pairs = 0
    backend_pairs = 0
    for configuration in expected_matrix:
        modes = grouped[configuration.key]
        if set(modes) != {"architecture", "rvls"}:
            raise CampaignError("gate mode set is incomplete")
        artifact = artifacts[configuration.key]
        for mode in ("architecture", "rvls"):
            if set(modes[mode]) != {"wp-dirty", "shdlt"}:
                raise CampaignError("gate backend set is incomplete")
            validate_backend_pair(modes[mode]["wp-dirty"],
                                  modes[mode]["shdlt"], artifact, mode,
                                  rearm_impl)
            backend_pairs += 1
        for backend in ("wp-dirty", "shdlt"):
            validate_mode_pair(modes["architecture"][backend],
                               modes["rvls"][backend], artifact, backend,
                               rearm_impl)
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


def optimized_gate_dry_run_document() -> dict[str, Any]:
    matrix = optimized_gate_configurations()
    entries = schedule(matrix, REARM_OPTIMIZED)
    return {
        "schema": OPT_GATE_SCHEMA, "suite": OPT_GATE_SUITE,
        "rearm_impl": REARM_OPTIMIZED,
        "rearm_impl_id": REARM_OPTIMIZED_ID,
        "configuration_count": len(matrix), "process_count": len(entries),
        "raw_sample_count": len(entries) * RUNS,
        "measured_sample_count": len(entries) * MEASURED,
        "mode_pair_count": len(matrix) * 2,
        "backend_pair_count": len(matrix) * 2,
        "trace_mode": "required", "serial": True,
        "order": [{"configuration": configuration.key, "mode": mode,
                   "backend": selection.backend,
                   "profile": selection.profile,
                   "hart_count": selection.harts,
                   "workload": selection.workload, "value": selection.value,
                   "rearm_impl": selection.rearm_impl}
                  for configuration, selection, mode in entries],
    }


def write_review(path: Path, verdict: dict[str, Any],
                 optimized: bool = False) -> None:
    title = ("Optimized rearm functional gate" if optimized else
             "Measurement Phase 4 functional gate")
    path.write_text(
        f"# {title}\n\n"
        f"- Status: **{verdict['status']}**\n"
        f"- Fresh processes: {verdict['processes']}\n"
        f"- Raw samples: {verdict['raw_samples']}\n"
        f"- Measured samples: {verdict['measured_samples']}\n"
        f"- Architecture/RVLS mode pairs: {verdict['mode_pairs']}\n"
        f"- WP/SHDLT backend pairs: {verdict['backend_pairs']}\n"
        "- Trace policy: required for every architecture and RVLS source\n"
        f"- Next stop: `{verdict['next_stop']}`\n")


H1_TIMING_FIELDS = (
    "workload_cycles", "workload_instret", "quiesce_cycles",
    "discover_cycles", "normalize_cycles", "harvest_cycles",
    "rearm_cycles", "hfence_cycles", "backend_reset_cycles",
    "resume_cycles", "pause_cycles", "epoch_cycles",
)


def h1_dry_run_document(jobs: int = 2,
                        rearm_impl: str = REARM_LEGACY) -> dict[str, Any]:
    optimized = rearm_impl == REARM_OPTIMIZED
    pairs = h1_pair_schedule(rearm_impl)
    document = {
        "schema": OPT_H1_SCHEMA if optimized else H1_SCHEMA,
        "suite": OPT_H1_SUITE if optimized else H1_SUITE,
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
    if optimized:
        document.update({"rearm_impl": REARM_OPTIMIZED,
                         "rearm_impl_id": REARM_OPTIMIZED_ID})
    return document


def h1_validate_source_identity(item: dict[str, Any],
                                artifact: dict[str, Any],
                                selection: Selection, block: str,
                                trace_mode: str = "disabled",
                                optimized: bool = False) -> None:
    metadata, report = item["metadata"], item["report"]
    samples, trace = report.get("samples", {}), report.get("trace", {})
    expected_source_schema = OPT_H1_SOURCE_SCHEMA if optimized else H1_SOURCE_SCHEMA
    expected_report_schema = OPT_H1_REPORT_SCHEMA if optimized else H1_REPORT_SCHEMA
    if metadata.get("schema") != expected_source_schema or \
            report.get("schema") != expected_report_schema or \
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
    if optimized and (metadata.get("rearm_impl") != REARM_OPTIMIZED or
                      metadata.get("rearm_impl_id") != REARM_OPTIMIZED_ID or
                      artifact.get("rearm_impl") != REARM_OPTIMIZED):
        raise CampaignError("H1 optimized rearm implementation identity differs")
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
    if optimized and trace_mode == "required":
        optimized_trace = trace.get("optimized_rearm", {})
        if optimized_trace.get("status") != "PASS" or \
                optimized_trace.get("rearm_impl") != REARM_OPTIMIZED:
            raise CampaignError("H1 optimized diagnostic trace is incomplete")
    for row in samples.get("samples", []):
        status = row.get("collection_status", {})
        for field in measurement_report.NOT_COLLECTED_FIELDS:
            if field in row and (row[field] is not None or
                                 status.get(field) != "NOT_COLLECTED"):
                raise CampaignError(
                    f"measurement field {field} is not explicitly uncollected")


def h1_validate_pair(left: dict[str, Any], right: dict[str, Any],
                     pair: PairGroup, artifact: dict[str, Any],
                     optimized: bool = False) -> None:
    expected = pair.ordered_selections
    h1_validate_source_identity(left, artifact, expected[0], pair.block,
                                optimized=optimized)
    h1_validate_source_identity(right, artifact, expected[1], pair.block,
                                optimized=optimized)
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
        if pair.rearm_impl == REARM_OPTIMIZED:
            row.update({"rearm_impl": REARM_OPTIMIZED,
                        "rearm_impl_id": REARM_OPTIMIZED_ID})
        for backend in ("wp-dirty", "shdlt"):
            sample = measured[backend][repetition]
            row[backend] = {
                "sample": sample["sample"],
                **{field: sample[field] for field in H1_TIMING_FIELDS},
                "canonical_dirty_pages": sample["canonical_dirty_pages"],
            }
        result.append(row)
    return result


def write_h1_review(path: Path, verdict: dict[str, Any],
                    optimized: bool = False) -> None:
    title = ("Optimized rearm H1 UNIQUE campaign" if optimized else
             "Measurement Phase 5 H1 UNIQUE campaign")
    path.write_text(
        f"# {title}\n\n"
        f"- Status: **{verdict['status']}**\n"
        f"- Fresh processes: {verdict['processes']}\n"
        f"- Raw samples: {verdict['raw_samples']}\n"
        f"- Measured samples: {verdict['measured_samples']}\n"
        f"- Backend pair groups: {verdict['pair_groups']}\n"
        f"- Formal repetition pairings: {verdict['formal_pairings']}\n"
        "- Primary trace policy: disabled / NOT_COLLECTED\n"
        f"- Next stop: `{verdict['next_stop']}`\n")


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --plan PLAN --root ROOT --output STATE")
