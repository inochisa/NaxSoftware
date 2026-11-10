#!/usr/bin/env python3
"""Build and run the WP/SHDLT timing-contract v2 gate."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.audits import wp_epoch_timing as static_audit
from tools.reporting import wp_epoch_timing as report
from tools.campaigns import wp_epoch_gate as gate
from tools.shared import provenance as phase4
from tools.shared import input_files as files


SCHEMA = "shdlt-dirtygen-wp-timing-phase8-gate-v2"
RUNS = 6


@dataclass(frozen=True)
class Configuration:
    key: str
    selections: tuple[gate.Selection, gate.Selection]


class PairError(gate.GateError):
    def __init__(self, message: str, configuration: str, backend: str):
        super().__init__(message)
        self.configuration = configuration
        self.backend = backend


def single_selection(workload: str, value: int,
                     backend: str) -> gate.Selection:
    marker = "p" if workload == "unique" else "o"
    return gate.Selection(
        "single", workload, value, 1, backend,
        f"perf-wp-epoch-v2-{workload}-{marker}{value}-{backend}",
        files.value("elf.wp_v2_single"))


def mc_selection(workload: str, harts: int,
                 backend: str) -> gate.Selection:
    return gate.Selection(
        "mc", workload, None, harts, backend,
        f"perf-mc-wp-epoch-v2-h{harts}-{workload}-{backend}",
        files.value("elf.wp_v2_mc"))


def all_build_pairs() -> list[tuple[str, gate.Selection, gate.Selection]]:
    result = []
    for workload, values in (("unique", (1, 8, 32, 128)),
                             ("repeat", (1, 8, 128, 4096))):
        for value in values:
            pair = tuple(single_selection(workload, value, backend)
                         for backend in ("wp-dirty", "shdlt"))
            result.append((f"single:h1:{workload}:{value}", *pair))
    for harts in (1, 2, 4):
        for workload in ("private-strong", "private-weak", "same-pte"):
            pair = tuple(mc_selection(workload, harts, backend)
                         for backend in ("wp-dirty", "shdlt"))
            result.append((f"mc:h{harts}:{workload}", *pair))
    return result


def configurations() -> tuple[Configuration, ...]:
    definitions = (("single:h1:unique:128", "single", "unique", 128, 1),
                   ("single:h1:repeat:4096", "single", "repeat", 4096, 1),
                   ("mc:h2:same-pte", "mc", "same-pte", None, 2),
                   ("mc:h4:private-weak", "mc", "private-weak", None, 4))
    result = []
    for key, profile, workload, value, harts in definitions:
        pair = tuple(
            single_selection(workload, value, backend)
            if profile == "single" else mc_selection(workload, harts, backend)
            for backend in ("wp-dirty", "shdlt"))
        result.append(Configuration(key, pair))
    return tuple(result)


def schedule() -> list[tuple[Configuration, gate.Selection, str, str]]:
    result = []
    for configuration in configurations():
        for mode in ("architecture", "rvls"):
            trace = "disabled" if mode == "architecture" else "required"
            result.extend((configuration, selection, mode, trace)
                          for selection in configuration.selections)
    return result


def make_arguments(selection: gate.Selection) -> list[str]:
    if selection.profile == "single":
        return ["perf-wp-epoch-v2",
                f"PERF_EPOCH_PATTERN={selection.workload}",
                f"PERF_EPOCH_VALUE={selection.value}",
                f"PERF_WP_BACKEND={selection.backend}"]
    return ["perf-mc-wp-epoch-v2", f"PERF_MC_HARTS={selection.harts}",
            f"PERF_MC_WORKLOAD={selection.workload}",
            f"PERF_WP_BACKEND={selection.backend}"]


def artifact_key(configuration: Configuration) -> str:
    return configuration.key


def freeze_artifacts(repo: Path) -> dict[str, Any]:
    dirty = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    audited = static_audit.audit_matrix(dirty / "build")
    artifacts = {}
    pairs = all_build_pairs()
    if len(audited) != len(pairs):
        raise gate.GateError("static audit/build matrix cardinality differs")
    for (key, wp, shdlt), audit in zip(pairs, audited):
        wp_elf = phase4.elf_path(dirty, wp)
        shdlt_elf = phase4.elf_path(dirty, shdlt)
        wp_layout = phase4.layout_symbols(wp_elf, wp.profile)
        shdlt_layout = phase4.layout_symbols(shdlt_elf, shdlt.profile)
        if wp_layout != shdlt_layout:
            raise gate.GateError(f"backend address layout differs for {key}")
        rows = {row["backend"]: row for row in audit["artifacts"]}
        artifacts[key] = {
            "status": "PASS", "profile": wp.profile,
            "workload": wp.workload, "hart_count": wp.harts,
            "value": wp.value, "layout": wp_layout,
            "workload_sha256": rows["wp-dirty"]["workload_sha256"],
            "timed_window_sha256": rows["wp-dirty"]["timed_window_sha256"],
            "wp-dirty": {"elf": str(wp_elf), "sha256": gate.sha256(wp_elf)},
            "shdlt": {"elf": str(shdlt_elf), "sha256": gate.sha256(shdlt_elf)},
        }
    return artifacts


def configuration_fingerprint(selection: gate.Selection, mode: str,
                              trace_mode: str, timeout: int) -> str:
    payload = {
        "mode": mode, "seed": 2, "xlen": 64,
        "cpu_count": selection.harts, "physical_width": 32,
        "reset_vector": "0x80000000",
        "isa": "h,m,a,c,svadu,shdlt,zicntr", "fetch_l1": True,
        "lsu_l1": True, "coherency": selection.harts > 1,
        "performance_counters": 4 if selection.profile == "mc" else 0,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "fail_after_cycles": 2_000_000_000, "trace_mode": trace_mode,
        "host_timeout_seconds": timeout,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def canonical_signature(samples: dict[str, Any]) -> dict[str, Any]:
    sample_keys = (
        "sample", "warmup", "repetition", "hart_count", "tracked_pages",
        "canonical_dirty_pages", "expected_bitmap0", "expected_bitmap1",
        "canonical_bitmap0", "canonical_bitmap1", "missing", "extra",
        "initial_pte_errors", "pte_errors", "data_errors", "hfence_acks",
        "reset_acks", "rearm_pages", "rearm_errors", "reprotect_pages",
        "status",
    )
    return {"samples": [{name: row[name] for name in sample_keys}
                         for row in samples["samples"]],
            "end": samples["end"]}


def backend_signature(samples: dict[str, Any], backend: str) -> dict[str, Any]:
    common = canonical_signature(samples)
    fields = (("wp_faults", "unique_faults", "duplicate_faults",
               "pte_transitions", "fault_hfences", "retry_count",
               "logger_event_errors") if backend == "wp-dirty" else
              ("raw_log_entries", "committed_log_entries", "duplicates",
               "idx_before", "idx_after", "idx_reset")
              if samples["profile"] == "single" else
              ("raw_log_entries", "committed_log_entries", "duplicates",
               "idx_before_total", "idx_after_total", "idx_reset_total"))
    common["backend"] = [{name: row[name] for name in fields}
                         for row in samples["samples"]]
    return common


def validate_pairs(results: list[dict[str, Any]]) -> dict[str, int]:
    modes: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    backends: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    for item in results:
        meta = item["metadata"]
        modes.setdefault((meta["configuration"], meta["backend"]), {})[
            meta["mode"]] = item
        backends.setdefault((meta["configuration"], meta["mode"]), {})[
            meta["backend"]] = item
    if len(modes) != 8 or len(backends) != 8:
        raise gate.GateError("Phase-8 pairing cardinality differs")
    for key, pair in modes.items():
        if set(pair) != {"architecture", "rvls"}:
            raise PairError(f"incomplete mode pair {key}", *key)
        left, right = pair["architecture"], pair["rvls"]
        if left["metadata"]["elf_sha256"] != right["metadata"]["elf_sha256"]:
            raise PairError(f"ELF drift across mode pair {key}", *key)
        for field in ("seed", "workload_sha256", "timed_window_sha256",
                      "address_layout"):
            if left["metadata"][field] != right["metadata"][field]:
                raise PairError(f"{field} differs across mode pair {key}", *key)
        backend = key[1]
        if backend_signature(left["report"]["samples"], backend) != \
                backend_signature(right["report"]["samples"], backend):
            raise PairError(
                f"functional signature differs across mode {key}", *key)
    for key, pair in backends.items():
        if set(pair) != {"wp-dirty", "shdlt"}:
            raise PairError(f"incomplete backend pair {key}", key[0], "shdlt")
        for field in ("seed", "configuration_fingerprint",
                      "workload_sha256", "timed_window_sha256",
                      "address_layout"):
            if pair["wp-dirty"]["metadata"][field] != \
                    pair["shdlt"]["metadata"][field]:
                raise PairError(
                    f"{field} differs across backend pair {key}", key[0],
                    "shdlt")
        if canonical_signature(pair["wp-dirty"]["report"]["samples"]) != \
                canonical_signature(pair["shdlt"]["report"]["samples"]):
            raise PairError(
                f"canonical signature differs across backend {key}", key[0],
                "shdlt")
    return {"mode_pairs": len(modes), "backend_pairs": len(backends)}


def validate_completed_configuration(items: list[dict[str, Any]],
                                     complete: bool) -> None:
    configuration = items[0]["metadata"]["configuration"]
    groups = (items[:2], items[2:]) if complete else (items[:2],)
    for group in groups:
        mode = group[0]["metadata"]["mode"]
        if any(item["metadata"]["configuration"] != configuration or
               item["metadata"]["mode"] != mode for item in group):
            raise PairError("configuration launch grouping differs",
                            configuration, "shdlt")
        pair = {item["metadata"]["backend"]: item for item in group}
        if set(pair) != {"wp-dirty", "shdlt"}:
            raise PairError("backend launch pair is incomplete", configuration,
                            "shdlt")
        for field in ("seed", "configuration_fingerprint",
                      "workload_sha256", "timed_window_sha256",
                      "address_layout"):
            if pair["wp-dirty"]["metadata"][field] != \
                    pair["shdlt"]["metadata"][field]:
                raise PairError(f"{field} differs across backend pair",
                                configuration, "shdlt")
        if canonical_signature(pair["wp-dirty"]["report"]["samples"]) != \
                canonical_signature(pair["shdlt"]["report"]["samples"]):
            raise PairError("canonical signature differs across backend pair",
                            configuration, "shdlt")
    if not complete:
        return
    if len(items) != 4:
        raise PairError("mode launch group is incomplete", configuration,
                        "shdlt")
    for backend in ("wp-dirty", "shdlt"):
        modes = {item["metadata"]["mode"]: item for item in items
                 if item["metadata"]["backend"] == backend}
        if set(modes) != {"architecture", "rvls"}:
            raise PairError("mode launch pair is incomplete", configuration,
                            backend)
        for field in ("elf_sha256", "seed", "workload_sha256",
                      "timed_window_sha256", "address_layout"):
            if modes["architecture"]["metadata"][field] != \
                    modes["rvls"]["metadata"][field]:
                raise PairError(f"{field} differs across mode pair",
                                configuration, backend)
        if backend_signature(modes["architecture"]["report"]["samples"],
                             backend) != \
                backend_signature(modes["rvls"]["report"]["samples"],
                                  backend):
            raise PairError("functional signature differs across mode pair",
                            configuration, backend)


def dry_run_document() -> dict[str, Any]:
    entries = schedule()
    return {"schema": SCHEMA, "build_pairs": len(all_build_pairs()),
            "build_elf_count": len(all_build_pairs()) * 2,
            "process_count": len(entries),
            "raw_sample_count": len(entries) * RUNS,
            "order": [{"configuration": configuration.key, "mode": mode,
                       "trace_mode": trace, "profile": selection.profile,
                       "hart_count": selection.harts,
                       "workload": selection.workload,
                       "backend": selection.backend}
                      for configuration, selection, mode, trace in entries]}


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --plan PLAN --root ROOT --output STATE")
