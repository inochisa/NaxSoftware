#!/usr/bin/env python3
"""Run isolated, safely resumable SHDLT multi-hart phase-3 campaigns."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import concurrent.futures
import dataclasses
import datetime
import hashlib
import json
import os
import signal
import statistics
import subprocess
import sys
import threading
import uuid
from pathlib import Path
from typing import Any

from tools.campaigns.perf import elf_fingerprints as legacy_elf_fingerprints
from tools.campaigns.perf import repository_states
from tools.campaigns.perf_mc import (BLOCKS, IDENTIFIER, elf_path,
                                  find_repo_root)
from tools.shared import input_files as files


SCHEMA = "shdlt-dirtygen-perf-mc-phase3-campaign-v1"
GATE_SCHEMA = "shdlt-dirtygen-perf-mc-phase3-rvls-gate-v1"
ORDINARY = ("private-strong", "private-weak", "same-pte")
GATE_WORKLOADS = ("private-weak", "same-pte", "prefilled-same-pte")
MC_TIMED_WINDOW_SHA256 = (
    "43350c303f71381027e8f379d5197cf6cce61c2a7ace927f493c980348e75761"
)
H1_LEGACY = {
    "private-strong": (12, 128, "UNIQUE/128"),
    "private-weak": (8, 32, "UNIQUE/32"),
    "same-pte": (0, 1, "UNIQUE/1"),
}
ORCHESTRATOR_UPGRADE_PATHS = set(files.value("perf_mc_matrix.upgrade_sources"))


@dataclasses.dataclass(frozen=True)
class Selection:
    phase: str
    harts: int
    workload: str
    baseline: str
    block: str
    mode: str

    @property
    def key(self) -> str:
        return (f"{self.phase}:{self.block}:h{self.harts}:{self.workload}:"
                f"{self.baseline}:{self.mode}")

    @property
    def slug(self) -> str:
        return (f"{self.phase}-{self.block.lower()}-h{self.harts}-"
                f"{self.workload}-{self.baseline.lower()}-{self.mode}")

    def record(self) -> dict[str, Any]:
        return dataclasses.asdict(self) | {"key": self.key}


def rvls_gate_schedule() -> list[Selection]:
    rows = []
    for harts in (2, 4):
        for workload in GATE_WORKLOADS:
            for baseline in ("B3", "B2"):
                for mode in ("architecture", "rvls"):
                    rows.append(Selection("rvls-gate", harts, workload,
                                          baseline, "I0", mode))
    return rows


def architecture_schedule() -> list[Selection]:
    rows = []
    for block, baselines in BLOCKS.items():
        harts_set = (1, 2, 4) if block == "I0" else (2, 4)
        for harts in harts_set:
            for workload in ORDINARY:
                for baseline in baselines:
                    rows.append(Selection("architecture", harts, workload,
                                          baseline, block, "architecture"))
    return rows


def selected_schedule(phase: str) -> list[Selection]:
    if phase == "rvls-gate":
        return rvls_gate_schedule()
    if phase == "architecture":
        return architecture_schedule()
    return rvls_gate_schedule() + architecture_schedule()


def execution_stages(phase: str) -> list[list[Selection]]:
    """Keep the RVLS gate and each isolation block as fail-fast barriers."""
    stages: list[list[Selection]] = []
    if phase in ("rvls-gate", "all"):
        stages.append(rvls_gate_schedule())
    if phase in ("architecture", "all"):
        architecture = architecture_schedule()
        for block in BLOCKS:
            stages.append([row for row in architecture if row.block == block])
    return stages


def parallel_groups(stage: list[Selection]) -> list[list[Selection]]:
    """Return groups that may run in parallel without sharing an ELF build."""
    groups: dict[tuple[Any, ...], list[Selection]] = {}
    for row in stage:
        if row.phase == "rvls-gate":
            # Preserve B3 architecture/RVLS then B2 architecture/RVLS.
            key = (row.phase, row.harts, row.workload)
        else:
            # Preserve the declared baseline order inside each isolation block.
            key = (row.phase, row.block, row.harts, row.workload)
        groups.setdefault(key, []).append(row)
    return list(groups.values())


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def source_fingerprint(root: Path, include_testbench: bool = False) -> dict[str, Any]:
    vexii_paths = files.value("perf_mc_matrix.vexii_sources")
    if include_testbench:
        vexii_paths += (files.value("perf_mc_matrix.testbench_source"),)
    scopes = {
        "VexiiRiscv": (root, vexii_paths),
        "NaxSoftware": (root / "ext" / "NaxSoftware", (
            files.value("perf_mc_matrix.nax_scope"),
        )),
        "Spike": (root / "ext" / "riscv-isa-sim",
                  files.value("perf_mc_matrix.spike_sources")),
        "RVLS": (root / "ext" / "rvls",
                 files.value("perf_mc_matrix.rvls_scopes")),
    }
    repositories = repository_states(root)
    result: dict[str, Any] = {}
    for name, (repository, relative_scopes) in scopes.items():
        files: list[Path] = []
        for relative in relative_scopes:
            candidate = repository / relative
            if candidate.is_file():
                files.append(candidate)
            elif candidate.is_dir():
                for directory, names, filenames in os.walk(candidate):
                    names[:] = [name for name in names
                                if name not in {"build", "__pycache__"}]
                    base = Path(directory)
                    files.extend(base / filename for filename in filenames
                                 if not filename.endswith(".pyc") and
                                 (base / filename).is_file())
        file_rows = [{"path": str(path.relative_to(repository)),
                      "sha256": sha256_file(path)} for path in sorted(set(files))]
        result[name] = {
            "head": repositories[name]["head"],
            "branch": repositories[name]["branch"],
            "files": file_rows,
            "digest": sha256_bytes(json.dumps(file_rows, sort_keys=True).encode()),
        }
    result["digest"] = sha256_bytes(json.dumps(result, sort_keys=True).encode())
    return result


def fingerprint_changes(previous: dict[str, Any],
                        current: dict[str, Any]) -> set[str]:
    """List changed source paths, rejecting repository identity changes."""
    changes: set[str] = set()
    repositories = (set(previous) | set(current)) - {"digest"}
    for repository in repositories:
        before = previous.get(repository)
        after = current.get(repository)
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise RuntimeError("orchestrator upgrade changed fingerprint repositories")
        if ((before.get("head"), before.get("branch")) !=
                (after.get("head"), after.get("branch"))):
            raise RuntimeError(
                f"orchestrator upgrade changed {repository} HEAD or branch")
        before_files = {row["path"]: row["sha256"]
                        for row in before.get("files", [])}
        after_files = {row["path"]: row["sha256"]
                       for row in after.get("files", [])}
        for path in set(before_files) | set(after_files):
            if before_files.get(path) != after_files.get(path):
                changes.add(f"{repository}:{path}")
    return changes


def adopt_orchestrator_upgrade(manifest: dict[str, Any],
                               current: dict[str, Any]) -> set[str]:
    """Adopt only this driver/tests/docs change while retaining provenance."""
    previous = manifest.get("source_fingerprint")
    if not isinstance(previous, dict):
        raise RuntimeError("campaign lacks its previous source fingerprint")
    changes = fingerprint_changes(previous, current)
    if not changes or not changes <= ORCHESTRATOR_UPGRADE_PATHS:
        unexpected = sorted(changes - ORCHESTRATOR_UPGRADE_PATHS)
        raise RuntimeError(
            f"orchestrator upgrade includes disallowed source changes: {unexpected}")
    manifest.setdefault("source_fingerprint_history", []).append({
        "adopted_at": now(),
        "reason": "parallel phase-3 runner upgrade",
        "previous_digest": previous.get("digest"),
        "current_digest": current.get("digest"),
        "changed_files": sorted(changes),
    })
    manifest["source_fingerprint"] = current
    return changes


def legacy_h1_input(root: Path) -> dict[str, Any]:
    dirtygen = root / "ext" / "NaxSoftware" / "benchmarks" / "dirtygen"
    audit_path = dirtygen / "audit" / "shdlt_validation_inputs.json"
    audit = load_json(audit_path)
    artifact = next((item for item in audit["hashes"]["artifacts"]
                     if item[0] == "perf-full-S0"), None)
    if artifact is None:
        raise RuntimeError("frozen audit lacks the perf-full-S0 artifact")
    elf = root / artifact[1]
    expected_elf_sha = artifact[2]
    if not elf.is_file() or sha256_file(elf) != expected_elf_sha:
        raise RuntimeError("frozen perf-full-S0 ELF does not match its audit hash")

    run = (dirtygen / "build" / "campaign" / "dirtygen-perf" /
           "phase5-clean-full-architecture-s0-seed2")
    metadata_path = run / "metadata.json"
    samples_path = run / "report" / "samples.json"
    metadata = load_json(metadata_path)
    samples = load_json(samples_path)
    expected_metadata = {
        "status": "passed", "exit_code": 0, "suite": "full",
        "mode": "architecture", "schedule_id": "S0",
        "simulation_seed": 2,
    }
    for key, value in expected_metadata.items():
        if metadata.get(key) != value:
            raise RuntimeError(
                f"frozen single-hart metadata {key}={metadata.get(key)!r}, "
                f"expected {value!r}")
    if metadata["artifact"].get("elf_sha256",
                                metadata["artifact"].get("sha256")) != expected_elf_sha:
        raise RuntimeError("frozen single-hart metadata has the wrong ELF hash")
    if samples.get("schema") != "shdlt-dirtygen-perf-samples-v1":
        raise RuntimeError("frozen single-hart samples have the wrong schema")

    fingerprint = legacy_elf_fingerprints(elf)
    return {
        "audit": {"path": str(audit_path.relative_to(root)),
                  "sha256": sha256_file(audit_path)},
        "metadata": {"path": str(metadata_path.relative_to(root)),
                     "sha256": sha256_file(metadata_path)},
        "samples": {"path": str(samples_path.relative_to(root)),
                    "sha256": sha256_file(samples_path)},
        "elf": {"path": str(elf.relative_to(root)),
                "sha256": expected_elf_sha},
        "workload_code_sha256": fingerprint["workload_code_sha256"],
        "workload_symbol_range": fingerprint["workload_symbol_range"],
    }


def measured_by_baseline(samples: list[dict[str, Any]], cycle_field: str,
                         context: str) -> dict[str, dict[int, int]]:
    result: dict[str, dict[int, int]] = {}
    for sample in samples:
        if sample.get("warmup") != 0:
            continue
        baseline = sample.get("baseline")
        repetition = sample.get("repetition")
        cycles = sample.get(cycle_field)
        if baseline not in ("B0", "B1", "B2", "B3"):
            raise RuntimeError(f"{context} has an invalid baseline")
        if not isinstance(repetition, int) or not isinstance(cycles, int):
            raise RuntimeError(f"{context} has malformed measured samples")
        slot = result.setdefault(baseline, {})
        if repetition in slot:
            raise RuntimeError(f"{context} has a duplicate measured sample")
        slot[repetition] = cycles
    expected = set(range(5))
    if set(result) != {"B0", "B1", "B2", "B3"} or any(
            set(values) != expected for values in result.values()):
        raise RuntimeError(f"{context} lacks a complete five-repetition baseline set")
    return result


def cycle_deltas(samples: list[dict[str, Any]], cycle_field: str,
                 context: str) -> dict[str, Any]:
    values = measured_by_baseline(samples, cycle_field, context)
    pairs = {"B1-B0": ("B1", "B0"), "B2-B0": ("B2", "B0"),
             "B3-B2": ("B3", "B2")}
    return {
        name: {
            "values": [values[left][rep] - values[right][rep]
                       for rep in range(5)],
            "median": statistics.median(
                values[left][rep] - values[right][rep] for rep in range(5)),
        }
        for name, (left, right) in pairs.items()
    }


def h1_compatibility_document(repo: Path, campaign_root: Path,
                              rows: dict[str, dict[str, Any]],
                              legacy_input: dict[str, Any]) -> dict[str, Any]:
    legacy_samples_path = repo / legacy_input["samples"]["path"]
    if sha256_file(legacy_samples_path) != legacy_input["samples"]["sha256"]:
        raise RuntimeError("frozen single-hart samples changed during the campaign")
    legacy_document = load_json(legacy_samples_path)
    results = []
    for workload, (config_base, operations, legacy_name) in H1_LEGACY.items():
        legacy_samples = [sample for sample in legacy_document["samples"]
                          if config_base <= sample.get("config", -1) < config_base + 4]
        if len(legacy_samples) != 24:
            raise RuntimeError(f"{legacy_name} does not have 24 frozen samples")
        for sample in legacy_samples:
            if (sample.get("pattern") != "UNIQUE" or
                    sample.get("operations") != operations or
                    sample.get("pages") != operations or
                    sample.get("status") != 0 or
                    sample.get("workload_instret") != 5 * operations + 4):
                raise RuntimeError(f"{legacy_name} violates its frozen ABI-v1 contract")

        mc_samples: list[dict[str, Any]] = []
        mc_windows = set()
        mc_layouts = set()
        for baseline in ("B0", "B1", "B2", "B3"):
            selection = Selection("architecture", 1, workload, baseline,
                                  "I0", "architecture")
            run = campaign_root / rows[selection.key]["run_path"]
            metadata = load_json(run / "metadata.json")
            document = load_json(run / "report" / "samples.json")
            mc_windows.add(metadata["artifact"]["timed_window_sha256"])
            symbol_range = metadata["artifact"]["workload_symbol_range"]
            timed_bytes = (int(symbol_range["timed_end_address"], 16) -
                           int(symbol_range["timed_start_address"], 16))
            mc_layouts.add((symbol_range["size"], timed_bytes))
            if len(document.get("samples", [])) != 6:
                raise RuntimeError(f"{selection.key} does not have six samples")
            for sample in document["samples"]:
                if (sample.get("hart_count") != 1 or
                        sample.get("workload") != workload.upper().replace("-", "_") or
                        sample.get("baseline") != baseline or
                        sample.get("total_operations") != operations or
                        sample.get("status") != 0 or
                        len(sample.get("harts", [])) != 1 or
                        sample["harts"][0].get("operations") != operations or
                        sample["harts"][0].get("workload_instret") != 5 * operations + 5):
                    raise RuntimeError(f"{selection.key} violates its ABI-v2 contract")
                mc_samples.append(sample)
        if mc_windows != {MC_TIMED_WINDOW_SHA256} or mc_layouts != {(148, 48)}:
            raise RuntimeError(f"H1 {workload} has an unexpected timed window or layout")
        results.append({
            "workload": workload, "operations": operations,
            "legacy_workload": legacy_name,
            "legacy_instret": 5 * operations + 4,
            "mc_instret": 5 * operations + 5,
            "legacy_deltas": cycle_deltas(
                legacy_samples, "workload_cycles", legacy_name),
            "mc_deltas": cycle_deltas(
                mc_samples, "completion_cycles", f"H1 {workload}"),
            "numeric_verdict": ("REPORT_ONLY_ORDER_SENSITIVE"
                                if operations == 128 else
                                "DESCRIPTIVE_CURRENT_PAIR"),
            "status": "PASS",
        })
    return {
        "schema": "shdlt-dirtygen-perf-mc-h1-compatibility-v1",
        "status": "PASS", "numeric_threshold_applied": False,
        "mc_timed_window_sha256": MC_TIMED_WINDOW_SHA256,
        "mc_timed_window_bytes": 48,
        "legacy_input": legacy_input,
        "workloads": results,
    }


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def write_json(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{uuid.uuid4().hex}")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(document, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise RuntimeError(f"{path} does not contain a JSON object")
    return value


def run_directory(root: Path, ordinal: int, selection: Selection,
                  manifest_row: dict[str, Any], resume: bool) -> Path:
    base = root / "runs" / f"{ordinal:03d}-{selection.slug}"
    attempts = manifest_row.setdefault("attempts", [])
    if attempts:
        latest = root / attempts[-1]["path"]
        metadata_path = latest / "metadata.json"
        if metadata_path.is_file():
            metadata = load_json(metadata_path)
            if (metadata.get("status") == "passed" and
                    (latest / "report" / "samples.json").is_file() and
                    (latest / "report" / "trace-report.json").is_file()):
                manifest_row["status"] = "passed"
                manifest_row["run_path"] = str(latest.relative_to(root))
                return latest
        if not resume:
            raise RuntimeError(f"selection has an incomplete existing attempt: {selection.key}")
    candidate = base
    retry = 0
    while candidate.exists():
        retry += 1
        candidate = base.with_name(f"{base.name}-retry{retry}")
    attempts.append({"path": str(candidate.relative_to(root)),
                     "start_time": now(), "end_time": None,
                     "exit_code": None, "status": "running"})
    manifest_row["status"] = "running"
    manifest_row["run_path"] = str(candidate.relative_to(root))
    return candidate


def runner_command(repo: Path, selection: Selection, experiment: str,
                   seed: int, output: Path, prepared_inputs: Path | None = None,
                   host_timeout: int = 1800) -> list[str]:
    script = (repo / "ext" / "NaxSoftware" / "benchmarks" / "dirtygen" /
              "tools" / "campaigns" / "perf_mc.py")
    command = [sys.executable, str(script),
            "--hart-count", str(selection.harts),
            "--workload", selection.workload,
            "--baseline", selection.baseline,
            "--isolation-block-id", selection.block,
            "--experiment-id", experiment,
            "--mode", selection.mode,
            "--seed", str(seed),
            "--output-root", str(output)]
    if prepared_inputs is not None:
        command.extend(("--prepared-inputs", str(prepared_inputs)))
    if prepared_inputs is not None or host_timeout != 1800:
        command.extend(("--host-timeout", str(host_timeout)))
    return command


def validate_passed_run(output: Path, selection: Selection, seed: int,
                        prepared_inputs: dict[str, Any] | None = None) -> None:
    metadata = load_json(output / "metadata.json")
    expected = {
        "status": "passed", "hart_count": selection.harts,
        "workload": selection.workload, "baseline": selection.baseline,
        "isolation_block_id": selection.block, "mode": selection.mode,
        "simulation_seed": seed,
    }
    for key, value in expected.items():
        if metadata.get(key) != value:
            raise RuntimeError(f"{output} metadata {key}={metadata.get(key)!r}, expected {value!r}")
    if metadata.get("exit_code") != 0:
        raise RuntimeError(f"{output} has a nonzero recorded exit code")
    if prepared_inputs is None:
        repo = find_repo_root(output)
        current_elf = elf_path(repo, selection.harts, selection.workload,
                               selection.baseline)
        if not current_elf.is_file():
            raise RuntimeError(f"current ELF is missing: {current_elf}")
        if metadata["artifact"].get("elf_sha256") != sha256_file(current_elf):
            raise RuntimeError(f"{output} no longer matches the current ELF")
    else:
        key = f"h{selection.harts}:{selection.workload}:{selection.baseline}"
        artifact = prepared_inputs["artifacts"][key]
        expected_artifact = artifact["fingerprint"] | {"elf": artifact["elf"]}
        if metadata["artifact"] != expected_artifact:
            raise RuntimeError(f"{output} does not match the prepared ELF record")


def gate_pair_document(architecture: Path, rvls: Path,
                       selection: Selection) -> dict[str, Any]:
    arch_meta = load_json(architecture / "metadata.json")
    rvls_meta = load_json(rvls / "metadata.json")
    for field in ("elf_sha256", "text_sha256", "text_init_sha256",
                  "workload_code_sha256", "timed_window_sha256",
                  "selection_sha256", "selection"):
        if arch_meta["artifact"][field] != rvls_meta["artifact"][field]:
            raise RuntimeError(f"RVLS gate artifact mismatch {selection.key}: {field}")
    arch_cpu = dict(arch_meta["cpu_config"])
    rvls_cpu = dict(rvls_meta["cpu_config"])
    if arch_cpu != rvls_cpu:
        raise RuntimeError(f"RVLS gate CPU configuration mismatch {selection.key}")
    arch_samples = load_json(architecture / "report" / "samples.json")
    rvls_samples = load_json(rvls / "report" / "samples.json")
    if arch_samples != rvls_samples:
        raise RuntimeError(f"RVLS gate firmware/DUT-cycle mismatch {selection.key}")
    arch_trace = load_json(architecture / "report" / "trace-report.json")
    rvls_trace = load_json(rvls / "report" / "trace-report.json")
    if arch_trace != rvls_trace:
        raise RuntimeError(f"RVLS gate physical lifecycle mismatch {selection.key}")
    return {
        "hart_count": selection.harts, "workload": selection.workload,
        "baseline": selection.baseline, "block": selection.block,
        "architecture": str(architecture), "rvls": str(rvls),
        "elf_sha256": arch_meta["artifact"]["elf_sha256"],
        "raw_samples": len(arch_samples["samples"]), "status": "PASS",
    }


def validate_rvls_gate(root: Path, rows: dict[str, dict[str, Any]]) -> dict[str, Any]:
    pairs = []
    for harts in (2, 4):
        for workload in GATE_WORKLOADS:
            for baseline in ("B3", "B2"):
                arch = Selection("rvls-gate", harts, workload, baseline,
                                 "I0", "architecture")
                rvls = dataclasses.replace(arch, mode="rvls")
                arch_path = root / rows[arch.key]["run_path"]
                rvls_path = root / rows[rvls.key]["run_path"]
                pairs.append(gate_pair_document(arch_path, rvls_path, arch))
    return {"schema": GATE_SCHEMA, "status": "PASS", "pair_count": len(pairs),
            "process_count": len(pairs) * 2,
            "raw_sample_count": sum(row["raw_samples"] * 2 for row in pairs),
            "forced_cas_required": False, "pairs": pairs}


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --stage STAGE --plan PLAN --root ROOT --output STATE --control CONTROL")
