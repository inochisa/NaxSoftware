#!/usr/bin/env python3
"""Build/hash phase-3 inputs before simulation; verify them after it."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from tools.campaigns import perf_mc as leaf
from tools.campaigns import perf_mc_matrix as phase3
from tools.shared import input_files as files


SCHEMA = "shdlt-dirtygen-perf-mc-phase3-prepared-v1"
ENVIRONMENT = ("RISCV_PATH", "RISCV_NAME", "MARCH", "MABI",
               "SPINAL_VERILATOR_FLAGS")
TESTBENCH = files.value("perf_mc_matrix.testbench_source")


def artifact_key(selection: phase3.Selection) -> str:
    return f"h{selection.harts}:{selection.workload}:{selection.baseline}"


def prepared_source_fingerprint(repo: Path) -> dict[str, Any]:
    path = repo / TESTBENCH
    if not path.is_file():
        raise RuntimeError(f"missing simulator source: {path}")
    return phase3.source_fingerprint(repo, include_testbench=True)


def inputs(repo: Path, phase: str, experiment_id: str, seed: int,
           jobs: int, host_timeout: int) -> dict[str, Any]:
    return {
        "schema": SCHEMA, "status": "preparing",
        "phase": phase, "experiment_id": experiment_id, "seed": seed,
        "jobs": jobs, "host_timeout_seconds": host_timeout,
        "schedule": [row.record() for row in phase3.selected_schedule(phase)],
        "source_fingerprint": prepared_source_fingerprint(repo),
        "top_level_gitlinks": leaf.top_level_gitlinks(
            repo, leaf.repository_states(repo)),
        "legacy_h1_input": (phase3.legacy_h1_input(repo)
                            if phase in ("architecture", "all") else None),
        "environment": {name: os.environ.get(name) for name in ENVIRONMENT},
        "artifacts": {},
    }


def prepare(repo: Path, root: Path, phase: str, experiment_id: str,
            seed: int, jobs: int, host_timeout: int) -> None:
    if root.exists():
        raise RuntimeError(f"output root already exists: {root}")
    root.mkdir(parents=True)
    document: dict[str, Any] = {"schema": SCHEMA, "status": "preparing"}
    try:
        document = inputs(repo, phase, experiment_id, seed, jobs, host_timeout)
        phase3.write_json(root / "preparation.json", document)
        (root / "preparation").mkdir()
        seen: set[str] = set()
        for selection in phase3.selected_schedule(phase):
            key = artifact_key(selection)
            if key in seen:
                continue
            seen.add(key)
            command = leaf.build_command(repo, selection.harts,
                                         selection.workload, selection.baseline)
            code = leaf.run_logged(
                command, repo, root / "preparation" / f"{key}.log",
                host_timeout)
            if code != 0:
                raise RuntimeError(f"build failed ({code}): {key}")
            source_elf = leaf.elf_path(repo, selection.harts,
                                       selection.workload, selection.baseline)
            if not source_elf.is_file():
                raise RuntimeError(f"build did not produce {source_elf}")
            fingerprint = leaf.fingerprints(source_elf)
            expected = {
                "magic": "0x5348444c544d4331", "abi_version": 2,
                "hart_count": selection.harts,
                "workload": leaf.WORKLOAD_IDS[selection.workload],
                "baseline": int(selection.baseline[1:]), "runs": 6,
            }
            if fingerprint["selection"] != expected:
                raise RuntimeError(f"wrong ELF selection: {key}")
            frozen = (root / "prepared-elfs" /
                      f"h{selection.harts}-{selection.workload}-{selection.baseline}" /
                      source_elf.name)
            frozen.parent.mkdir(parents=True)
            shutil.copy2(source_elf, frozen)
            if phase3.sha256_file(frozen) != fingerprint["elf_sha256"]:
                raise RuntimeError(f"frozen ELF differs from built ELF: {key}")
            frozen.chmod(0o444)
            document["artifacts"][key] = {
                "elf": str(frozen), "build_command": command,
                "fingerprint": fingerprint,
            }
            phase3.write_json(root / "preparation.json", document)
        if (prepared_source_fingerprint(repo) != document["source_fingerprint"] or
                leaf.top_level_gitlinks(repo, leaf.repository_states(repo)) !=
                document["top_level_gitlinks"]):
            raise RuntimeError("source changed while preparing the campaign")
        document["status"] = "prepared"
        phase3.write_json(root / "prepared-inputs.json", document)
        print(f"prepared {len(document['artifacts'])} ELFs at {root}")
    except BaseException as error:
        document["status"] = "failed"
        document["failure"] = str(error)
        phase3.write_json(root / "preparation.json", document)
        raise


def verify(repo: Path, root: Path) -> None:
    prepared_path = root / "prepared-inputs.json"
    document = phase3.load_json(prepared_path)
    manifest_path = root / "manifest.json"
    manifest = phase3.load_json(manifest_path)
    try:
        if document.get("schema") != SCHEMA or document.get("status") != "prepared":
            raise RuntimeError("prepared input is incomplete")
        if (manifest.get("status") != "awaiting_verification" or
                manifest.get("prepared_inputs") != str(prepared_path) or
                manifest.get("prepared_inputs_sha256") !=
                phase3.sha256_file(prepared_path) or
                manifest.get("source_fingerprint") !=
                document["source_fingerprint"]):
            raise RuntimeError("campaign is not ready for independent verification")
        if (prepared_source_fingerprint(repo) != document["source_fingerprint"] or
                leaf.top_level_gitlinks(repo, leaf.repository_states(repo)) !=
                document["top_level_gitlinks"]):
            raise RuntimeError("source changed since input preparation")
        if (document["legacy_h1_input"] !=
                (phase3.legacy_h1_input(repo)
                 if document["phase"] in ("architecture", "all") else None)):
            raise RuntimeError("frozen H1 input changed")
        schedule = phase3.selected_schedule(document["phase"])
        if (document["schedule"] != [row.record() for row in schedule] or
                len(manifest["runs"]) != len(schedule) or
                manifest.get("planned_selection_count") != len(schedule) or
                manifest.get("planned_raw_sample_count") != len(schedule) * 6 or
                manifest.get("phase") != document["phase"] or
                manifest.get("seed") != document["seed"] or
                manifest.get("experiment_id") != document["experiment_id"]):
            raise RuntimeError("schedule changed")
        for key, artifact in document["artifacts"].items():
            frozen = Path(artifact["elf"])
            if (not frozen.is_file() or
                    leaf.fingerprints(frozen) != artifact["fingerprint"]):
                raise RuntimeError(f"frozen ELF changed: {key}")
        rows = {row["key"]: row for row in manifest["runs"]}
        if set(rows) != {selection.key for selection in schedule}:
            raise RuntimeError("manifest selection set changed")
        for selection in schedule:
            row = rows[selection.key]
            if row["status"] != "passed":
                raise RuntimeError(f"selection is not passed: {selection.key}")
            output = root / row["run_path"]
            phase3.validate_passed_run(
                output, selection, document["seed"], document)
            samples = phase3.load_json(output / "report" / "samples.json")
            if len(samples.get("samples", [])) != 6:
                raise RuntimeError(f"selection lacks six samples: {selection.key}")
            phase3.load_json(output / "report" / "trace-report.json")
        if document["phase"] in ("rvls-gate", "all"):
            gate = phase3.load_json(root / "rvls-gate.json")
            if gate.get("status") != "PASS" or gate.get("pair_count") != 12:
                raise RuntimeError("RVLS gate is not PASS")
        if document["phase"] in ("architecture", "all"):
            comparison = phase3.load_json(root / "architecture-comparison" /
                                          "comparison.json")
            if comparison.get("status") != "PASS":
                raise RuntimeError("architecture comparison is not PASS")
            if all(row.key in rows for row in phase3.architecture_schedule()):
                h1 = phase3.h1_compatibility_document(
                    repo, root, rows, document["legacy_h1_input"])
                phase3.write_json(root / "h1-compatibility.json", h1)
                manifest["h1_compatibility"] = "h1-compatibility.json"
        manifest["verification"] = {
            "status": "PASS", "verified_at": phase3.now(),
            "prepared_inputs_sha256": phase3.sha256_file(prepared_path),
            "selection_count": len(schedule),
            "raw_sample_count": len(schedule) * 6,
        }
        manifest["status"] = "passed"
        phase3.write_json(manifest_path, manifest)
        print(f"verified {len(schedule)} selections at {root}")
    except BaseException as error:
        manifest["status"] = "failed"
        manifest["verification"] = {
            "status": "FAIL", "verified_at": phase3.now(),
            "failure": str(error),
        }
        phase3.write_json(manifest_path, manifest)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="action", required=True)
    preparing = subcommands.add_parser("prepare")
    preparing.add_argument("--phase", choices=("rvls-gate", "architecture", "all"),
                           default="architecture")
    preparing.add_argument("--experiment-id", required=True)
    preparing.add_argument("--seed", type=int, default=2)
    preparing.add_argument("--jobs", type=int, default=1)
    preparing.add_argument("--host-timeout", type=int, default=1800)
    preparing.add_argument("--output-root", type=Path, required=True)
    checking = subcommands.add_parser("verify")
    checking.add_argument("--output-root", type=Path, required=True)
    args = parser.parse_args(argv)
    repo = phase3.find_repo_root(Path(__file__))
    root = args.output_root.resolve()
    if args.action == "prepare":
        if not leaf.IDENTIFIER.fullmatch(args.experiment_id):
            parser.error("invalid experiment id")
        if args.jobs < 1 or args.jobs > 16 or args.host_timeout < 1:
            parser.error("invalid jobs or host timeout")
        prepare(repo, root, args.phase, args.experiment_id, args.seed,
                args.jobs, args.host_timeout)
    else:
        verify(repo, root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
