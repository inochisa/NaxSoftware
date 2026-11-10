#!/usr/bin/env python3
"""Run complete, paired WP_DIRTY/SHDLT timing-v2 campaign selections."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.analysis import dirtygen_wp_epoch_compare as compare
from tools.reporting import dirtygen_wp_epoch_timing_report as report
from tools.campaigns import parallel_workspaces as parallel
from tools.campaigns import run_dirtygen_perf as perf_tools
from tools.campaigns import run_dirtygen_wp_epoch_gate as gate
from tools.shared import provenance as provenance_tools
from tools.campaigns import run_dirtygen_wp_epoch_phase8 as phase8


SCHEMA = compare.CAMPAIGN_SCHEMA
SOURCE_SCHEMA = compare.SOURCE_SCHEMA
CONTROL_SCHEMA = "shdlt-dirtygen-wp-paired-launch-control-v1"
RUNS = 6
MEASURED = 5


class CampaignError(RuntimeError):
    pass


class SourceError(CampaignError):
    def __init__(self, message: str, metadata: dict[str, Any]):
        super().__init__(message)
        self.metadata = metadata


@dataclass(frozen=True)
class Config:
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


@dataclass(frozen=True)
class Pair:
    ordinal: int
    mode: str
    block: str
    config: Config

    @property
    def key(self) -> str:
        return f"{self.mode}:{self.block}:{self.config.key}"

    @property
    def launch_order(self) -> tuple[str, str]:
        return ("wp-dirty", "shdlt") if self.block == "E0" else (
            "shdlt", "wp-dirty")

    def record(self) -> dict[str, Any]:
        return {"key": self.key, "ordinal": self.ordinal,
                "mode": self.mode, "block": self.block,
                "profile": self.config.profile,
                "workload": self.config.workload,
                "value": self.config.value,
                "hart_count": self.config.harts,
                "launch_order": list(self.launch_order),
                "status": "pending", "attempts": [], "sources": []}


@dataclass(frozen=True)
class ExecutionGroup:
    key: str
    block: str
    pairs: tuple[Pair, ...]

    def record(self) -> dict[str, Any]:
        return {"key": self.key, "block": self.block,
                "pair_keys": [pair.key for pair in self.pairs],
                "mode_order": [pair.mode for pair in self.pairs]}


@dataclass(frozen=True)
class EnvironmentKey:
    slug: str


def configurations() -> list[Config]:
    result = [Config("single", workload, value, 1)
              for workload, values in (("unique", (1, 8, 32, 128)),
                                       ("repeat", (1, 8, 128, 4096)))
              for value in values]
    result.extend(Config("mc", workload, None, harts)
                  for harts in (1, 2, 4)
                  for workload in ("private-strong", "private-weak",
                                   "same-pte"))
    return result


def _rvls_configs() -> list[Config]:
    return [Config("single", "unique", 128, 1),
            Config("single", "repeat", 4096, 1),
            Config("mc", "private-weak", None, 2),
            Config("mc", "private-weak", None, 4),
            Config("mc", "same-pte", None, 2),
            Config("mc", "same-pte", None, 4)]


def pair_schedule(selection_set: str) -> list[Pair]:
    definitions: list[tuple[str, str, Config]]
    if selection_set == "canary":
        definitions = [("architecture", "E0",
                        Config("single", "unique", 1, 1))]
    elif selection_set == "rvls-smoke":
        definitions = [(mode, "E0", config) for config in _rvls_configs()
                       for mode in ("architecture", "rvls")]
    elif selection_set == "full-architecture":
        definitions = [("architecture", block, config)
                       for block in ("E0", "E1")
                       for config in configurations()]
    else:
        raise CampaignError(f"unknown selection set {selection_set}")
    return [Pair(ordinal, *definition)
            for ordinal, definition in enumerate(definitions)]


def execution_groups(selection_set: str,
                     pairs: list[Pair] | None = None) -> list[ExecutionGroup]:
    schedule = pair_schedule(selection_set) if pairs is None else pairs
    if selection_set != "rvls-smoke":
        return [ExecutionGroup(pair.key, pair.block, (pair,))
                for pair in schedule]
    by_config: dict[str, dict[str, Pair]] = {}
    for pair in schedule:
        modes = by_config.setdefault(pair.config.key, {})
        if pair.mode in modes:
            raise CampaignError("duplicate mode in RVLS smoke schedule")
        modes[pair.mode] = pair
    groups = []
    for config in _rvls_configs():
        modes = by_config.get(config.key, {})
        if set(modes) != {"architecture", "rvls"}:
            raise CampaignError("incomplete RVLS smoke execution group")
        groups.append(ExecutionGroup(
            f"mode-group:{config.key}", "E0",
            (modes["architecture"], modes["rvls"])))
    if len(groups) != 6 or len(by_config) != 6:
        raise CampaignError("RVLS smoke execution-group count differs")
    return groups


def expected_counts(pairs: list[Pair]) -> dict[str, int]:
    sources = len(pairs) * 2
    modes = {(pair.config.key, pair.mode) for pair in pairs}
    mode_pair_count = sum(
        (key, "architecture") in modes and (key, "rvls") in modes
        for key in {pair.config.key for pair in pairs}) * 2
    return {"pair_count": len(pairs), "source_count": sources,
            "architecture_pair_count": sum(pair.mode == "architecture"
                                           for pair in pairs),
            "raw_sample_count": sources * RUNS,
            "measured_sample_count": sources * MEASURED,
            "formal_pairing_count": len(pairs) * MEASURED,
            "mode_pair_count": mode_pair_count}


def _selection(config: Config, backend: str) -> gate.Selection:
    if config.profile == "single":
        return phase8.single_selection(config.workload, int(config.value), backend)
    return phase8.mc_selection(config.workload, config.harts, backend)


def artifact_key(config: Config) -> str:
    """Return the Phase 8 frozen-artifact key for a campaign config."""
    if config.profile == "single":
        return config.key
    return f"mc:h{config.harts}:{config.workload}"


def launch_control_document(experiment_id: str, maximum_jobs: int,
                            desired_jobs: int) -> dict[str, Any]:
    if maximum_jobs not in (1, 2, 3, 4) or \
            desired_jobs < 0 or desired_jobs > maximum_jobs:
        raise CampaignError("invalid launch-control job count")
    return {"schema": CONTROL_SCHEMA, "campaign_schema": SCHEMA,
            "experiment_id": experiment_id, "maximum_jobs": maximum_jobs,
            "desired_jobs": desired_jobs, "generation": 0,
            "updated_at": perf_tools.now()}


def validate_launch_control(document: dict[str, Any], experiment_id: str,
                            maximum_jobs: int) -> int:
    desired = document.get("desired_jobs")
    if document.get("schema") != CONTROL_SCHEMA or \
            document.get("campaign_schema") != SCHEMA or \
            document.get("experiment_id") != experiment_id or \
            document.get("maximum_jobs") != maximum_jobs or \
            not isinstance(desired, int) or isinstance(desired, bool) or \
            not 0 <= desired <= maximum_jobs or \
            not isinstance(document.get("generation"), int) or \
            document["generation"] < 0:
        raise CampaignError("invalid or mismatched launch control")
    return desired


class LaunchControl:
    def __init__(self, path: Path, manifest: dict[str, Any],
                 save: Any, lock: threading.RLock):
        self.path, self.manifest = path, manifest
        self.save, self.lock = save, lock

    def desired_jobs(self) -> int:
        try:
            document = json.loads(self.path.read_text())
        except (OSError, ValueError, json.JSONDecodeError) as error:
            raise CampaignError(f"cannot read launch control: {error}") from error
        desired = validate_launch_control(
            document, self.manifest["experiment_id"], self.manifest["jobs"])
        observed = {"generation": document["generation"],
                    "desired_jobs": desired, "paused": desired == 0,
                    "observed_at": perf_tools.now()}
        with self.lock:
            old = self.manifest.get("launch_control", {})
            if (old.get("generation"), old.get("desired_jobs")) != \
                    (observed["generation"], desired):
                self.manifest["launch_control"] = observed
                self.manifest.setdefault("launch_control_history", []).append(
                    observed)
                self.save()
        return desired


def campaign_fingerprint(selection_set: str, pairs: list[Pair],
                         provenance: dict[str, Any],
                         artifacts: dict[str, Any], jobs: int, timeout: int,
                         no_tracking_manifest: Path | None) -> str:
    nt_hash = gate.sha256(no_tracking_manifest) if no_tracking_manifest else None
    payload = {
        "selection_set": selection_set,
        "pairs": [{"mode": row.mode, "block": row.block,
                   "config": row.config.key,
                   "launch_order": row.launch_order} for row in pairs],
        "heads": provenance["heads"], "gitlinks": provenance["gitlinks"],
        "source": provenance["source"]["digest"],
        "toolchain": provenance.get("toolchain"),
        "artifacts": {key: {name: row[name] for name in
                             ("workload_sha256", "timed_window_sha256",
                              "layout", "wp-dirty", "shdlt")}
                      for key, row in sorted(artifacts.items())},
        "seed": 2, "jobs": jobs, "timeout": timeout,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "fail_after_cycles": 2_000_000_000,
        "trace_policy": "architecture-disabled-rvls-required",
        "no_tracking_manifest_sha256": nt_hash,
    }
    return hashlib.sha256(json.dumps(
        payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _command_sha(argv: list[str]) -> str:
    return hashlib.sha256(json.dumps(
        argv, separators=(",", ":")).encode()).hexdigest()


def cpu_configuration(config: Config) -> dict[str, Any]:
    return {"xlen": 64, "cpu_count": config.harts, "physical_width": 32,
            "reset_vector": "0x80000000",
            "isa": "h,m,a,c,svadu,shdlt,zicntr",
            "fetch_l1": True, "lsu_l1": True,
            "coherency": config.harts > 1,
            "performance_counters": 4 if config.profile == "mc" else 0,
            "dbus_ready_factor": "1.01", "memory_latency": 0,
            "fail_after_cycles": 2_000_000_000}


def monotonic_clock_id() -> str | None:
    """Identify the boot-local domain of time.monotonic_ns()."""
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return None
    return value or None


def run_one(repo: Path, output: Path, pair: Pair, backend: str,
            artifact: dict[str, Any], provenance: dict[str, Any],
            timeout: int, environment: dict[str, str], launch_ordinal: int,
            attempt: int, trace_mode: str, diagnostic: bool = False) \
        -> dict[str, Any]:
    selection = _selection(pair.config, backend)
    elf = Path(artifact[backend]["elf"])
    if not elf.is_file() or gate.sha256(elf) != artifact[backend]["sha256"]:
        raise CampaignError(f"ELF drift before launch: {elf}")
    role = "diagnostic" if diagnostic else "primary"
    slug = (f"p{pair.ordinal:02d}-{pair.mode}-{pair.block}-"
            f"{pair.config.slug}-{backend}")
    folder = output / ("diagnostics" if diagnostic else "runs") / slug / \
        f"attempt-{attempt}"
    if folder.exists():
        raise CampaignError(f"refusing to overwrite {folder}")
    folder.mkdir(parents=True)
    name = (f"shdlt-wp-paired-{pair.ordinal:02d}-{role}-{pair.mode}-"
            f"{pair.block}-{pair.config.slug}-{backend}-a{attempt}").replace(
                "_", "-")
    argv = gate.command(repo, selection, pair.mode, name, elf, trace_mode)
    console = folder / "console.log"
    started_wall = perf_tools.now()
    started_ns = time.monotonic_ns()
    with console.open("wb") as stream:
        try:
            completed = subprocess.run(
                argv, cwd=repo, env=environment, stdout=stream,
                stderr=subprocess.STDOUT, timeout=timeout, check=False)
            exit_code, timed_out = completed.returncode, False
        except subprocess.TimeoutExpired:
            exit_code, timed_out = 124, True
    finished_ns = time.monotonic_ns()
    finished_wall = perf_tools.now()
    raw_trace = Path(environment["SPINALSIM_WORKSPACE"]) / \
        "TestBenchDut" / name / "tracer.log"
    archived = gate.archive_trace(raw_trace, folder) \
        if trace_mode == "required" else None
    metadata: dict[str, Any] = {
        "schema": SOURCE_SCHEMA, "status": "failed", "role": role,
        "attempt": attempt, "launch_ordinal": launch_ordinal,
        "pair_ordinal": pair.ordinal, "pair_key": pair.key,
        "mode": pair.mode, "block": pair.block,
        "profile": pair.config.profile, "workload": pair.config.workload,
        "value": pair.config.value, "hart_count": pair.config.harts,
        "backend": backend, "seed": 2,
        "trace_mode": trace_mode, "trace_requested": trace_mode == "required",
        "trace_generated": archived is not None,
        "heads": provenance["heads"], "gitlinks": provenance["gitlinks"],
        "source_fingerprint": provenance["source"]["digest"],
        "host": provenance["host"], "toolchain": provenance["toolchain"],
        "elf": str(elf), "elf_sha256": artifact[backend]["sha256"],
        "workload_sha256": artifact["workload_sha256"],
        "timed_window_sha256": artifact["timed_window_sha256"],
        "address_layout": artifact["layout"],
        "cpu_configuration": cpu_configuration(pair.config),
        "configuration_fingerprint": phase8.configuration_fingerprint(
            selection, pair.mode, trace_mode, timeout),
        "command": argv, "command_sha256": _command_sha(argv),
        "console": str(console), "console_sha256": gate.sha256(console),
        "tracer": str(archived) if archived else None,
        "host_timeout_seconds": timeout, "exit_code": exit_code,
        "timed_out": timed_out,
        "started_at": started_wall, "finished_at": finished_wall,
        "monotonic_clock_id": monotonic_clock_id(),
        "started_monotonic_ns": started_ns,
        "finished_monotonic_ns": finished_ns,
        "duration_seconds": (finished_ns - started_ns) / 1_000_000_000,
    }
    gate.atomic_json(folder / "metadata.json", metadata)
    if exit_code != 0:
        raise SourceError(f"{slug} simulation exited {exit_code}", metadata)
    try:
        with console.open(errors="replace") as stream:
            parsed = report.parse_console(stream, selection.profile)
        samples = report.validate_console(
            parsed, selection.profile, selection.workload, selection.value,
            selection.harts, selection.backend)
        if trace_mode == "required":
            if archived is None:
                raise CampaignError("requested trace was not generated")
            with archived.open(errors="replace") as stream:
                trace = report.check_trace(stream, samples, elf)
        else:
            if raw_trace.is_file():
                raise CampaignError("disabled primary unexpectedly made a trace")
            trace = report.trace_not_collected(samples)
        result = {"schema": "shdlt-dirtygen-wp-timing-phase8-report-v2",
                  "status": "PASS", "samples": samples, "trace": trace}
        gate.atomic_json(folder / "report.json", result)
    except (OSError, report.ReportError, CampaignError) as error:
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
    compare.load_source(source, reparse=True)


def validate_resume(manifest: dict[str, Any], fingerprint: str,
                    pairs: list[Pair]) -> None:
    if manifest.get("schema") != SCHEMA or \
            manifest.get("campaign_fingerprint") != fingerprint or \
            manifest.get("status") in ("failed", "passed"):
        raise CampaignError("resume fingerprint/status is incompatible")
    expected_keys = [pair.key for pair in pairs]
    records = manifest.get("pairs", [])
    if [row.get("key") for row in records] != expected_keys:
        raise CampaignError("resume schedule differs")
    groups = execution_groups(manifest.get("selection_set"), pairs)
    if manifest.get("execution_groups") != [group.record()
                                              for group in groups]:
        raise CampaignError("resume execution-group schedule differs")
    by_key = {row["key"]: row for row in records}
    for pair in records:
        if pair.get("status") in ("running", "failed"):
            raise CampaignError("resume refuses running or failed pair state")
        if pair.get("status") == "passed":
            if len(pair.get("sources", [])) != 2:
                raise CampaignError("passed resume pair is incomplete")
            for source in pair["sources"]:
                validate_passed_source(source)
        elif pair.get("status") != "pending" or pair.get("sources"):
            raise CampaignError("resume pending pair state is invalid")
    for group in groups:
        states = [by_key[pair.key]["status"] for pair in group.pairs]
        if states not in (["pending"], ["passed"],
                          ["pending", "pending"],
                          ["passed", "pending"], ["passed", "passed"]):
            raise CampaignError("resume mode-group prefix is invalid")
        if states == ["passed", "passed"]:
            loaded = {}
            for pair in group.pairs:
                loaded[pair.mode] = {
                    source["backend"]: compare.load_source(source, reparse=True)
                    for source in by_key[pair.key]["sources"]}
            compare.compare_mode_pair(
                loaded["architecture"], loaded["rvls"])


def dry_run_document(selection_set: str) -> dict[str, Any]:
    pairs = pair_schedule(selection_set)
    groups = execution_groups(selection_set, pairs)
    return {"schema": SCHEMA, "selection_set": selection_set,
            "build_pair_count": 17, "build_elf_count": 34,
            "execution_group_count": len(groups),
            **expected_counts(pairs),
            "execution_groups": [group.record() for group in groups],
            "pairs": [pair.record() for pair in pairs]}


def _diagnostic_target(pair: Pair, record: dict[str, Any]) -> str:
    passed = {source["backend"] for source in record.get("sources", [])
              if source.get("status") == "passed"}
    return next((backend for backend in pair.launch_order
                 if backend not in passed), pair.launch_order[-1])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path)
    parser.add_argument("--experiment-id", default="wp-paired-phase10")
    parser.add_argument("--selection-set", choices=(
        "canary", "rvls-smoke", "full-architecture"), default="canary")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--initial-launch-limit", type=int)
    parser.add_argument("--host-timeout-seconds", type=int, default=7200)
    parser.add_argument("--no-tracking-manifest", type=Path)
    parser.add_argument("--phase8-compat-manifest", type=Path)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.dry_run:
        print(json.dumps(dry_run_document(args.selection_set), indent=2))
        return 0
    if args.output is None:
        parser.error("--output is required unless --dry-run is used")
    if args.jobs not in (1, 2, 3, 4):
        parser.error("--jobs must be in 1..4")
    initial = args.jobs if args.initial_launch_limit is None \
        else args.initial_launch_limit
    if not 0 <= initial <= args.jobs:
        parser.error("--initial-launch-limit must be in 0..jobs")
    if args.host_timeout_seconds <= 0:
        parser.error("--host-timeout-seconds must be positive")
    repo, output = args.repo.resolve(), args.output.resolve()
    pairs = pair_schedule(args.selection_set)
    groups = execution_groups(args.selection_set, pairs)
    dirty = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    manifest_path = output / "manifest.json"
    nt_path = args.no_tracking_manifest.resolve() \
        if args.no_tracking_manifest else None
    phase8_path = args.phase8_compat_manifest.resolve() \
        if args.phase8_compat_manifest else None
    try:
        if nt_path is None:
            raise CampaignError(
                "--no-tracking-manifest is required for formal reference data")
        if not args.skip_build:
            phase8.build_matrix(dirty)
        artifacts = phase8.freeze_artifacts(repo)
        provenance = provenance_tools.worktree_provenance(repo)
        toolchain = perf_tools.toolchain_information(
            gate.command(repo, _selection(pairs[0].config, "wp-dirty"),
                         pairs[0].mode, "toolchain-probe",
                         Path(artifacts[artifact_key(pairs[0].config)]
                              ["wp-dirty"]["elf"]),
                         "required" if pairs[0].mode == "rvls"
                         else "disabled"))
        provenance["toolchain"] = toolchain
        if nt_path:
            compare.load_no_tracking(nt_path)
        phase8_audit = compare.audit_phase8(phase8_path) if phase8_path else None
        fingerprint = campaign_fingerprint(
            args.selection_set, pairs, provenance, artifacts, args.jobs,
            args.host_timeout_seconds, nt_path)
    except (OSError, CampaignError, gate.GateError,
            provenance_tools.ProvenanceError, compare.ComparisonError) as error:
        print(f"WP paired campaign: FAIL before launch: {error}", file=sys.stderr)
        return 1
    lock = threading.RLock()
    clone_lock = threading.Lock()
    stop = threading.Event()
    launch_lock = threading.Lock()
    launch_ordinal = [0]
    failures: list[tuple[Pair, dict[str, Any], str]] = []
    if args.resume:
        try:
            manifest = json.loads(manifest_path.read_text())
            validate_resume(manifest, fingerprint, pairs)
        except (OSError, ValueError, json.JSONDecodeError,
                CampaignError, compare.ComparisonError) as error:
            print(f"WP paired campaign: FAIL resume: {error}", file=sys.stderr)
            return 1
    else:
        if output.exists():
            print(f"WP paired campaign: FAIL: refusing to overwrite {output}",
                  file=sys.stderr)
            return 1
        output.mkdir(parents=True)
        manifest = {
            "schema": SCHEMA, "status": "initialized",
            "selection_set": args.selection_set,
            "experiment_id": args.experiment_id,
            "campaign_fingerprint": fingerprint, "seed": 2,
            "jobs": args.jobs,
            "host_timeout_seconds": args.host_timeout_seconds,
            "fail_after_cycles": 2_000_000_000,
            "dbus_ready_factor": "1.01", "memory_latency": 0,
            "trace_policy": "architecture-disabled-rvls-required",
            "expected": expected_counts(pairs), "provenance": provenance,
            "artifacts": artifacts,
            "no_tracking_manifest": str(nt_path) if nt_path else None,
            "no_tracking_manifest_sha256": gate.sha256(nt_path)
            if nt_path else None,
            "phase8_compatibility": phase8_audit,
            "toolchain": toolchain,
            "execution_groups": [group.record() for group in groups],
            "pairs": [pair.record() for pair in pairs],
            "diagnostic": None,
        }
        gate.atomic_json(output / "launch-control.json",
                         launch_control_document(args.experiment_id,
                                                 args.jobs, initial))

    records = {row["key"]: row for row in manifest["pairs"]}
    launch_ordinal[0] = 1 + max(
        (source.get("launch_ordinal", -1) for record in records.values()
         for source in record.get("sources", [])), default=-1)

    def save() -> None:
        with lock:
            gate.atomic_json(manifest_path, manifest)

    control = LaunchControl(output / "launch-control.json", manifest, save, lock)
    save()

    def execute_pair(pair: Pair) -> None:
        record = records[pair.key]
        environment = parallel.group_environment(
            repo, output, EnvironmentKey(
                f"p{pair.ordinal:02d}-{pair.mode}-{pair.block}-"
                f"{pair.config.slug}"), clone_lock)
        with lock:
            record["status"] = "running"
            record["attempts"].append(len(record["attempts"]) + 1)
            save()
        results: list[dict[str, Any]] = []
        for backend in pair.launch_order:
            with launch_lock:
                ordinal = launch_ordinal[0]
                launch_ordinal[0] += 1
            attempt = len(record["attempts"])
            trace_mode = "required" if pair.mode == "rvls" else "disabled"
            try:
                item = run_one(
                    repo, output, pair, backend, artifacts[artifact_key(
                        pair.config)],
                    provenance, args.host_timeout_seconds, environment,
                    ordinal, attempt, trace_mode)
            except SourceError as error:
                with lock:
                    record["status"] = "failed"
                    record["sources"].append(error.metadata)
                    if not failures:
                        failures.append((pair, error.metadata, str(error)))
                    stop.set(); save()
                return
            results.append(item)
            with lock:
                record["sources"].append(item["metadata"]); save()
        if len(results) != 2:
            with lock:
                if record["status"] != "failed":
                    record["status"] = "pending"
                save()
            return
        try:
            grouped = {item["metadata"]["backend"]: item for item in results}
            compare.compare_pair(grouped)
        except compare.ComparisonError as error:
            with lock:
                record["status"] = "failed"
                if not failures:
                    failures.append((pair, results[-1]["metadata"], str(error)))
                stop.set(); save()
            return
        with lock:
            record["status"] = "passed"; save()

    def execute_group(group: ExecutionGroup) -> None:
        for pair in group.pairs:
            if records[pair.key]["status"] == "passed":
                continue
            execute_pair(pair)
            if records[pair.key]["status"] != "passed":
                return
        if len(group.pairs) == 2:
            try:
                loaded: dict[str, dict[str, dict[str, Any]]] = {}
                for pair in group.pairs:
                    loaded[pair.mode] = {
                        source["backend"]: compare.load_source(
                            source, reparse=True)
                        for source in records[pair.key]["sources"]}
                compare.compare_mode_pair(
                    loaded["architecture"], loaded["rvls"])
            except compare.ComparisonError as error:
                pair = group.pairs[-1]
                with lock:
                    records[pair.key]["status"] = "failed"
                    if not failures:
                        failures.append((pair,
                            records[pair.key]["sources"][-1], str(error)))
                    stop.set(); save()

    def on_error(group: ExecutionGroup, error: BaseException) -> None:
        pair = next((item for item in group.pairs
                     if records[item.key]["status"] != "passed"),
                    group.pairs[-1])
        record = records[pair.key]
        metadata = {"status": "failed", "internal_error": repr(error),
                    "pair_key": pair.key}
        with lock:
            record["status"] = "failed"
            if not failures:
                failures.append((pair, metadata, repr(error)))
            stop.set(); save()

    try:
        manifest["status"] = "running"; save()
        # A block is a global barrier.  An RVLS smoke execution group owns the
        # architecture pair followed by the matching RVLS pair.
        for block in ("E0", "E1"):
            batch = [group for group in groups if group.block == block and
                     any(records[pair.key]["status"] != "passed"
                         for pair in group.pairs)]
            if not batch or stop.is_set():
                continue
            parallel.run_dynamic_batch(
                batch, args.jobs, stop, execute_group, control.desired_jobs,
                on_error, poll_seconds=1.0)
        if stop.is_set():
            pair, failed_source, message = failures[0]
            if pair.mode == "architecture":
                backend = _diagnostic_target(pair, records[pair.key])
                environment = parallel.group_environment(
                    repo, output, EnvironmentKey(
                        f"diagnostic-p{pair.ordinal:02d}-{pair.mode}-"
                        f"{pair.block}-{pair.config.slug}"), clone_lock)
                try:
                    diagnostic = run_one(
                        repo, output, pair, backend,
                        artifacts[artifact_key(pair.config)], provenance,
                        args.host_timeout_seconds, environment,
                        launch_ordinal[0], 1, "required", diagnostic=True)
                    manifest["diagnostic"] = diagnostic["metadata"]
                except (SourceError, CampaignError, gate.GateError,
                        report.ReportError, OSError) as error:
                    manifest["diagnostic"] = getattr(error, "metadata", {
                        "status": "failed", "failure": str(error)})
            else:
                manifest["diagnostic"] = {
                    "status": "NOT_RUN",
                    "reason": "RVLS primary already collected required trace",
                    "pair_key": pair.key,
                }
            manifest["status"] = "failed"
            manifest["failure"] = {"pair": pair.key,
                                   "message": message,
                                   "source": failed_source}
            save()
            print(f"WP paired campaign: FAIL: {message}", file=sys.stderr)
            return 1
        if any(record["status"] != "passed" for record in records.values()):
            raise CampaignError("campaign stopped with incomplete pairs")
        manifest["status"] = "passed"
        manifest["processes"] = len(pairs) * 2
        manifest["raw_samples"] = len(pairs) * 2 * RUNS
        manifest["measured_samples"] = len(pairs) * 2 * MEASURED
        manifest["formal_pairings"] = len(pairs) * MEASURED
        save()
        comparison = compare.compare_campaign(manifest_path, nt_path)
        comparison_dir = output / "comparison"
        compare.write_comparison(comparison, comparison_dir)
        counts = expected_counts(pairs)
        print(f"WP paired campaign: PASS ({counts['source_count']} processes, "
              f"{counts['raw_sample_count']} samples, "
              f"{counts['formal_pairing_count']} formal pairings)")
        return 0
    except (CampaignError, compare.ComparisonError, gate.GateError,
            report.ReportError, OSError) as error:
        manifest["status"] = "failed"
        manifest["failure"] = {"internal_error": repr(error)}
        save()
        print(f"WP paired campaign: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
