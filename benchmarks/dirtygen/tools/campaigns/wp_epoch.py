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

from tools.analysis import wp_epoch_compare as compare
from tools.reporting import wp_epoch_timing as report
from tools.campaigns import parallel_workspaces as parallel
from tools.campaigns import perf as perf_tools
from tools.campaigns import wp_epoch_gate as gate
from tools.shared import provenance as provenance_tools
from tools.campaigns import wp_epoch_timing as phase8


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


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --plan PLAN --root ROOT --output STATE")
