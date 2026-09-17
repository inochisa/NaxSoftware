#!/usr/bin/env python3
"""Run the focused canonical-bitmap and duplicate-accounting gate."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import dirtygen_wp_epoch_report as report
import run_dirtygen_wp_epoch_gate as gate
import run_dirtygen_wp_epoch_phase4 as phase4


SCHEMA = "shdlt-dirtygen-wp-phase5-gate-v1"
RUNS = 6


@dataclass(frozen=True)
class Configuration:
    key: str
    selections: tuple[gate.Selection, gate.Selection]


def configurations() -> tuple[Configuration, ...]:
    single = tuple(gate.Selection(
        "single", "repeat", 8, 1, backend,
        f"perf-wp-epoch-v1-repeat-o8-{backend}",
        "dirtygen_perf_wp_epoch.elf")
        for backend in ("wp-dirty", "shdlt"))
    result = [Configuration("single:h1:repeat:8", single)]
    for harts in (2, 4):
        selections = tuple(gate.Selection(
            "mc", "same-pte", None, harts, backend,
            f"perf-mc-wp-epoch-v1-h{harts}-same-pte-{backend}",
            "dirtygen_perf_mc_wp_epoch.elf")
            for backend in ("wp-dirty", "shdlt"))
        result.append(Configuration(f"mc:h{harts}:same-pte", selections))
    return tuple(result)


def schedule() -> list[tuple[Configuration, gate.Selection, str]]:
    result = []
    for configuration in configurations():
        for mode in ("architecture", "rvls"):
            result.extend((configuration, selection, mode)
                          for selection in configuration.selections)
    return result


def artifact_key(configuration: Configuration) -> str:
    selection = configuration.selections[0]
    if selection.profile == "single":
        return "E0:single:h1:repeat:8"
    return f"build:mc:h{selection.harts}:same-pte"


def canonical_signature(samples: dict[str, Any]) -> dict[str, Any]:
    begin_keys = ("hart_count", "tracked_pages", "samples")
    sample_keys = (
        "sample", "warmup", "repetition", "hart_count", "tracked_pages",
        "canonical_dirty_pages", "expected_bitmap0", "expected_bitmap1",
        "canonical_bitmap0", "canonical_bitmap1", "missing", "extra",
        "initial_pte_errors", "pte_errors", "data_errors", "hfence_acks",
        "reset_acks", "rearm_pages", "reprotect_pages", "status",
    )
    return {
        "begin": {name: samples["begin"][name] for name in begin_keys},
        "samples": [
            {name: row[name] for name in sample_keys}
            for row in samples["samples"]
        ],
        "end": samples["end"],
    }


def validate_pairs(results: list[dict[str, Any]]) -> dict[str, Any]:
    mode_groups: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    backend_groups: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    for item in results:
        meta = item["metadata"]
        mode_groups.setdefault(
            (meta["configuration"], meta["backend"]), {})[meta["mode"]] = item
        backend_groups.setdefault(
            (meta["configuration"], meta["mode"]), {})[meta["backend"]] = item

    if len(mode_groups) != 6 or len(backend_groups) != 6:
        raise gate.GateError("Phase-5 gate pairing cardinality differs")
    for key, modes in mode_groups.items():
        if set(modes) != {"architecture", "rvls"}:
            raise gate.GateError(f"incomplete architecture/RVLS pair {key}")
        left, right = modes["architecture"], modes["rvls"]
        if left["metadata"]["elf_sha256"] != right["metadata"]["elf_sha256"]:
            raise gate.GateError(f"ELF drift across mode pair {key}")
        if gate.functional_signature(left["report"]["samples"]) != \
                gate.functional_signature(right["report"]["samples"]):
            raise gate.GateError(f"firmware result differs across mode pair {key}")

    duplicate_samples = []
    for key, backends in backend_groups.items():
        if set(backends) != {"wp-dirty", "shdlt"}:
            raise gate.GateError(f"incomplete WP/SHDLT pair {key}")
        wp = backends["wp-dirty"]["report"]["samples"]
        shdlt = backends["shdlt"]["report"]["samples"]
        if canonical_signature(wp) != canonical_signature(shdlt):
            raise gate.GateError(f"canonical result differs across backends {key}")
        duplicate_samples.extend({
            "configuration": key[0], "mode": key[1],
            "sample": metric["sample"],
            "wp_faults": metric["wp_faults"],
            "unique_dirty_pages": metric["wp_unique_dirty_pages"],
            "duplicate_faults": metric["wp_duplicate_faults"],
            "duplicate_fault_ratio": metric["duplicate_fault_ratio"],
        } for metric in wp["wp_fault_metrics"])
    return {"mode_pairs": len(mode_groups),
            "backend_pairs": len(backend_groups),
            "wp_sample_accounting": duplicate_samples}


def dry_run_document() -> dict[str, Any]:
    entries = schedule()
    return {
        "schema": SCHEMA,
        "process_count": len(entries),
        "raw_sample_count": len(entries) * RUNS,
        "order": [{
            "configuration": configuration.key,
            "profile": selection.profile,
            "hart_count": selection.harts,
            "backend": selection.backend,
            "mode": mode,
        } for configuration, selection, mode in entries],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path)
    parser.add_argument("--host-timeout-seconds", type=int, default=1800)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.dry_run:
        print(json.dumps(dry_run_document(), indent=2))
        return 0
    if args.output is None:
        parser.error("--output is required unless --dry-run is used")
    if args.host_timeout_seconds <= 0:
        parser.error("--host-timeout-seconds must be positive")

    repo, output = args.repo.resolve(), args.output.resolve()
    if output.exists():
        print(f"WP epoch Phase 5: FAIL: refusing to overwrite {output}",
              file=sys.stderr)
        return 1
    output.mkdir(parents=True)
    entries = schedule()
    manifest: dict[str, Any] = {
        "schema": SCHEMA, "status": "initializing", "seed": 2,
        "host_timeout_seconds": args.host_timeout_seconds,
        "fail_after_cycles": 2_000_000_000,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "expected_processes": len(entries), "sources": [],
    }
    gate.atomic_json(output / "manifest.json", manifest)
    try:
        provenance = phase4.worktree_provenance(repo)
        artifacts = phase4.freeze_artifacts(repo)
        manifest.update({"status": "running", "provenance": provenance,
                         "artifacts": artifacts})
        gate.atomic_json(output / "manifest.json", manifest)
        results = []
        for ordinal, (configuration, selection, mode) in enumerate(entries):
            artifact = artifacts[artifact_key(configuration)]
            elf = (repo / "ext/NaxSoftware/benchmarks/dirtygen/build" /
                   selection.elf_dir / selection.elf_name)
            if gate.sha256(elf) != artifact[selection.backend]["sha256"]:
                raise gate.GateError(f"ELF hash drift before {configuration.key}")
            print(f"[{ordinal + 1}/{len(entries)}] {mode} "
                  f"{configuration.key} {selection.backend}", flush=True)
            item = gate.run_one(repo, output, selection, mode,
                                args.host_timeout_seconds, ordinal)
            item["metadata"].update({
                "schema": "shdlt-dirtygen-wp-phase5-source-v1",
                "configuration": configuration.key,
                "heads": provenance["heads"],
                "gitlinks": provenance["gitlinks"],
                "source_fingerprint": provenance["source"]["digest"],
                "workload_sha256": artifact["workload_sha256"],
                "timed_window_sha256": artifact["timed_window_sha256"],
            })
            metadata_path = Path(item["metadata"]["report"]).parent / "metadata.json"
            gate.atomic_json(metadata_path, item["metadata"])
            results.append(item)
            manifest["sources"].append(item["metadata"])
            gate.atomic_json(output / "manifest.json", manifest)
        pairing = validate_pairs(results)
        manifest.update({
            "status": "passed", "processes": len(results),
            "raw_samples": len(results) * RUNS,
            "mode_pairs": pairing["mode_pairs"],
            "backend_pairs": pairing["backend_pairs"],
            "wp_sample_accounting": pairing["wp_sample_accounting"],
        })
        gate.atomic_json(output / "manifest.json", manifest)
        print(f"WP epoch Phase-5 gate: PASS ({len(results)} processes, "
              f"{len(results) * RUNS} samples)")
        return 0
    except (gate.GateError, phase4.Phase4Error, report.ReportError,
            OSError) as error:
        manifest["status"] = "failed"
        manifest["failure"] = str(error)
        gate.atomic_json(output / "manifest.json", manifest)
        print(f"WP epoch Phase 5: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
