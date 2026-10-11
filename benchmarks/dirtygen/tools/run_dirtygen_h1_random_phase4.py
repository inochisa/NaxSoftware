#!/usr/bin/env python3
"""Run the H1 random-page architecture campaign and NO_TRACKING references.

This is a phase-specific coordinator over the existing random gate, TestBench
command builder, strict report parser, and Phase-2 ELF audit.  It does not
define a second simulation or parsing framework.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import audit_dirtygen_h1_random_elf as static
import dirtygen_h1_random_report as report
import dirtygen_h1_random_trace as trace_check
import prepare_dirtygen_h1_random_phase2 as phase2
import run_dirtygen_h1_random_gate as gate_runner
import run_dirtygen_wp_epoch_gate as old_gate


SUITE = "h1-random-architecture-reference"
PHASE2_RELATIVE = Path(
    "build/wp-dirty/h1-random-burst-v1-20261010/phase2-final-v10")
PHASE3_RELATIVE = Path(
    "build/wp-dirty/h1-random-burst-v1-20261010/phase3-functional-gate-rerun1")
DEFAULT_OUTPUT = Path(
    "build/wp-dirty/h1-random-burst-v1-20261010/"
    "phase4-architecture-reference-20261010")
PHASE2_NAMES = ("phase2-results.json", "phase2-artifacts.json",
                "phase2-inputs.json", "phase2-static-audit.json",
                "phase2-runner-dry-run.json")
PHASE3_NAMES = ("inputs.json", "artifact-manifest.json", "manifest.json",
                "gate-results.json", "mode-pairs.json")
PATTERNS = phase2.PATTERNS
SEEDS = phase2.SEEDS
BACKENDS = phase2.BACKENDS
MEASURED = 5
RAW = 6
REUSE_BACKENDS = ("wp-dirty", "shdlt")
PHASE3_ADDED_PATHS = {
    "benchmarks/dirtygen/tools/run_dirtygen_h1_random_phase4.py",
    "benchmarks/dirtygen/tests/test_dirtygen_h1_random_phase4.py",
}
PHASE3_VALIDATOR_FIX_PATHS = {
    "benchmarks/dirtygen/tools/dirtygen_h1_random_report.py",
    "benchmarks/dirtygen/tests/test_dirtygen_h1_random_firmware_tools.py",
}


class Phase4Error(RuntimeError):
    pass


class PairFailure(Phase4Error):
    def __init__(self, group: dict[str, Any], item: dict[str, Any], cause: Exception):
        super().__init__(f"{group['block']} {group['pattern']} ws{group['workload_seed']} "
                         f"{item['backend']} failed: {cause}")
        self.group = group
        self.item = item
        self.cause = cause


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def digest(document: Any) -> str:
    return hashlib.sha256(json.dumps(document, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest()


def atomic_json(path: Path, document: Any) -> None:
    old_gate.atomic_json(path, document)


def git(path: Path, *args: str) -> str:
    return subprocess.check_output(("git", *args), cwd=path, text=True).strip()


def phase4_groups(block: str) -> list[dict[str, Any]]:
    if block not in ("E0", "E1"):
        raise Phase4Error(f"invalid block {block}")
    result = []
    order = BACKENDS if block == "E0" else tuple(reversed(BACKENDS))
    for pattern in PATTERNS:
        for workload_seed in SEEDS:
            result.append({"block": block, "pattern": pattern,
                           "workload_seed": workload_seed,
                           "mode": "architecture", "backend_order": list(order)})
    return result


def reference_schedule() -> list[dict[str, Any]]:
    return [{"pattern": pattern, "workload_seed": seed,
             "mode": "architecture", "backend": "no-tracking",
             "trace_mode": "disabled", "timing_scope": "GUEST_WORKLOAD_ONLY",
             "comparison_role": "REFERENCE_ONLY"}
            for pattern in PATTERNS for seed in SEEDS]


def dry_run() -> dict[str, Any]:
    blocks = {block: phase4_groups(block) for block in ("E0", "E1")}
    all_arch = [group for block in blocks.values() for group in block]
    reused = [{"block": "E0", "pattern": pattern, "workload_seed": 2,
               "backend": backend}
              for pattern in PATTERNS for backend in REUSE_BACKENDS]
    return {"schema": "shdlt-h1-random-phase4-schedule-v1",
            "suite": SUITE, "architecture_sources": 36,
            "architecture_groups": 18, "architecture_raw_samples": 216,
            "architecture_measured_samples": 180,
            "backend_pairings": 90, "reused_gate_sources": 6,
            "new_architecture_processes": 30,
            "reference_sources": 9, "reference_raw_samples": 54,
            "reference_measured_samples": 45,
            "new_processes": 39, "jobs": 2,
            "e0_groups": blocks["E0"], "e1_groups": blocks["E1"],
            "reused_sources": reused, "reference": reference_schedule(),
            "simulation_executed": False}


def _sha_files(root: Path, names: tuple[str, ...]) -> dict[str, str]:
    result = {}
    for name in names:
        path = root / name
        if not path.is_file():
            raise Phase4Error(f"required evidence missing: {path}")
        result[name] = sha256(path)
    return result


def _verify_phase2(bench: Path, phase2_dir: Path) -> tuple[dict, list[dict], dict]:
    files = _sha_files(phase2_dir, PHASE2_NAMES)
    results = json.loads((phase2_dir / "phase2-results.json").read_text())
    if results.get("status") != "PASS" or results.get("artifact_count") != 27:
        raise Phase4Error("Phase 2 artifact freeze is not a 27-ELF PASS")
    for name, expected in results.get("output_sha256", {}).items():
        if sha256(phase2_dir / name) != expected:
            raise Phase4Error(f"Phase 2 output hash drift: {name}")
    protected = phase2.verify_protected(bench)
    inputs = json.loads((phase2_dir / "phase2-inputs.json").read_text())
    artifact_rows = json.loads((phase2_dir / "phase2-artifacts.json").read_text())
    artifacts, commands = phase2.gather(
        bench, Path(inputs["input_root"]))
    if len(artifacts) != 27 or len(artifact_rows) != 27:
        raise Phase4Error("Phase 2 artifact matrix is incomplete")
    expected_by_key = {(row["pattern"].lower(), row["workload_seed"], row["backend"]): row
                       for row in artifact_rows}
    for current in artifacts:
        key = (current["pattern"].lower(), current["workload_seed"],
               current["backend"])
        previous = expected_by_key.get(key)
        if previous is None:
            raise Phase4Error(f"unexpected Phase 2 artifact: {key}")
        for field in ("elf_sha256", "guest_sha256", "timed_window_sha256",
                      "sequence_sha256", "selection", "addresses"):
            if current[field] != previous[field]:
                raise Phase4Error(f"Phase 2 static audit drift {key}: {field}")
        if sha256(Path(previous["elf"])) != previous["elf_sha256"]:
            raise Phase4Error(f"frozen Phase 2 ELF drift: {key}")
    return ({"files": files, "results_sha256": sha256(phase2_dir / "phase2-results.json"),
             "inputs_sha256": sha256(phase2_dir / "phase2-inputs.json"),
             "protected": protected, "commands": commands}, artifacts, inputs)


def _normalize_command(argv: list[str]) -> list[str]:
    normalized = list(argv)
    for flag, replacement in (("--load-elf", "<ELF>"), ("--name", "<TEST_NAME>")):
        if flag in normalized:
            index = normalized.index(flag)
            if index + 1 >= len(normalized):
                raise Phase4Error(f"malformed command: {flag} lacks value")
            normalized[index + 1] = replacement
    return normalized


def _phase3_reused_sources(repo: Path, bench: Path, gate_dir: Path,
                           phase2_artifacts: list[dict], current_heads: dict,
                           gitlinks: dict) -> tuple[dict, list[dict]]:
    gate_files = _sha_files(gate_dir, PHASE3_NAMES)
    gate_results = json.loads((gate_dir / "gate-results.json").read_text())
    manifest = json.loads((gate_dir / "manifest.json").read_text())
    gate_inputs = json.loads((gate_dir / "inputs.json").read_text())
    if (gate_results.get("status") != "PASS" or
            gate_results.get("processes") != 12 or
            gate_results.get("raw_samples") != 72 or
            gate_results.get("measured_samples") != 60 or
            gate_results.get("mode_pairs") != 6 or
            gate_results.get("backend_pairs") != 6 or
            manifest.get("status") != "PASS" or len(manifest.get("sources", [])) != 12):
        raise Phase4Error("Phase 3 functional gate is not a closed PASS")
    if (manifest.get("inputs_sha256") != sha256(gate_dir / "inputs.json") or
            manifest.get("artifact_manifest_sha256") !=
            sha256(gate_dir / "artifact-manifest.json") or
            manifest.get("gate_results_sha256") != sha256(gate_dir / "gate-results.json")):
        raise Phase4Error("Phase 3 manifest hashes do not close")
    for name, expected in gate_inputs.get("phase2_files", {}).items():
        if sha256(gate_dir.parent / "phase2-final-v10" / name) != expected:
            raise Phase4Error(f"Phase 3 Phase-2 input hash drift: {name}")
    if gate_inputs.get("gitlinks") != gitlinks:
        raise Phase4Error("Phase 3 top-level gitlinks differ")
    for component in ("vexiiriscv", "spike", "rvls"):
        if gate_inputs.get("heads", {}).get(component) != current_heads.get(component):
            raise Phase4Error(f"Phase 3 {component} HEAD differs")
    old_nax_head = gate_inputs.get("heads", {}).get("naxsoftware")
    current_nax = repo / "ext/NaxSoftware"
    changes = git(current_nax, "diff", "--name-status", old_nax_head, "HEAD").splitlines()
    _validate_phase3_change_set(changes)
    old_source = gate_inputs.get("source", {})
    current_source = gate_runner.source_fingerprint(current_nax)
    if current_source["files"] != old_source.get("files", -1) + len(PHASE3_ADDED_PATHS):
        raise Phase4Error("tracked dirtygen source count changed beyond Phase-4 additions")
    phase2_by_key = {(row["pattern"].lower(), row["workload_seed"], row["backend"]): row
                     for row in phase2_artifacts}
    reused: dict[tuple[str, int, str], dict] = {}
    gate_rows = []
    for item in manifest["sources"]:
        if (item.get("mode"), item.get("workload_seed"), item.get("backend"),
                item.get("block"), item.get("status"), item.get("trace_mode"),
                item.get("trace_requested"), item.get("trace_generated"),
                item.get("timed_out"), item.get("exit_code")) != (
                "architecture", 2, item.get("backend"), "E0", "passed",
                "disabled", False, False, False, 0):
            continue
        if item.get("backend") not in REUSE_BACKENDS or item.get("pattern") not in PATTERNS:
            continue
        key = (item["pattern"], 2, item["backend"])
        if key in reused:
            raise Phase4Error(f"duplicate Phase-3 reusable source: {key}")
        artifact = phase2_by_key[key]
        if item.get("elf_sha256") != artifact["elf_sha256"] or \
                item.get("guest_sha256") != artifact["guest_sha256"] or \
                item.get("timed_window_sha256") != artifact["timed_window_sha256"] or \
                item.get("sequence_sha256") != artifact["sequence_sha256"]:
            raise Phase4Error(f"Phase-3 reusable artifact differs: {key}")
        source_dir = gate_dir / "runs" / (
            f"{int(item['ordinal']):02d}-{item['pattern']}-architecture-{item['backend']}")
        metadata_path = source_dir / "metadata.json"
        report_path = Path(item["report"])
        console_path = source_dir / "console.log"
        if not metadata_path.is_file() or not report_path.is_file() or not console_path.is_file():
            raise Phase4Error(f"Phase-3 source evidence missing: {key}")
        metadata = json.loads(metadata_path.read_text())
        if metadata != item:
            raise Phase4Error(f"Phase-3 manifest/source metadata differ: {key}")
        if sha256(report_path) != metadata.get("report_sha256") or \
                sha256(console_path) != metadata.get("console_sha256"):
            raise Phase4Error(f"Phase-3 report/console hash drift: {key}")
        stored_report = json.loads(report_path.read_text())
        if stored_report.get("status") != "PASS" or \
                stored_report.get("trace", {}).get("status") != "NOT_COLLECTED":
            raise Phase4Error(f"Phase-3 report is not architecture/no-trace PASS: {key}")
        frozen = report.load_input(
            bench / "build/wp-dirty/h1-random-burst-v1-20261010/phase1-sequences/"
            f"{item['pattern']}-ws2")
        with console_path.open(errors="replace") as stream:
            parsed = report.parse_console(stream, reference=False)
        validated = report.validate_console(
            parsed, frozen, backend=item["backend"].upper().replace("-", "_"))
        if validated != stored_report.get("samples"):
            raise Phase4Error(f"Phase-3 parsed report differs: {key}")
        selection = old_gate.Selection("single", "unique", 128, 1,
                                       item["backend"], "", "")
        expected_command = old_gate.command(
            repo, selection, "architecture", "phase4-command-equivalence",
            Path(artifact["elf"]), "disabled")
        if _normalize_command(metadata["command"]) != _normalize_command(expected_command):
            raise Phase4Error(f"Phase-3 execution command differs: {key}")
        if metadata.get("cpu_config_sha256") != gate_runner.digest(
                {"cmd": expected_command[4:expected_command.index("--load-elf")],
                 "ready": "1.01", "latency": 0, "seed": 2}):
            raise Phase4Error(f"Phase-3 CPU config fingerprint differs: {key}")
        row = {"source_id": f"E0:{item['pattern']}:ws2:{item['backend']}",
               "status": "passed", "reused": True,
               "reused_from": str(metadata_path),
               "metadata_sha256": sha256(metadata_path),
               "report": str(report_path), "report_sha256": sha256(report_path),
               "console": str(console_path), "console_sha256": sha256(console_path),
               "trace_status": "NOT_COLLECTED", "metadata": metadata,
               "report_document": stored_report,
               "layout_sha256": digest(artifact["addresses"])}
        reused[key] = row
        gate_rows.append({"source_id": row["source_id"],
                          "metadata_sha256": row["metadata_sha256"],
                          "report_sha256": row["report_sha256"],
                          "console_sha256": row["console_sha256"]})
    expected_reuse = {(pattern, 2, backend) for pattern in PATTERNS
                      for backend in REUSE_BACKENDS}
    if set(reused) != expected_reuse:
        raise Phase4Error(f"Phase-3 reuse set incomplete: {set(reused)}")
    return ({"files": gate_files, "inputs_sha256": sha256(gate_dir / "inputs.json"),
             "manifest_sha256": sha256(gate_dir / "manifest.json"),
             "gate_results_sha256": sha256(gate_dir / "gate-results.json"),
             "source_sha256": old_source.get("sha256"),
             "naxsoftware_tested_head": old_nax_head,
             "reused_sources": gate_rows}, list(reused.values()))


def _artifact_index(artifacts: list[dict]) -> dict[tuple[str, int, str], dict]:
    return {(row["pattern"].lower(), row["workload_seed"], row["backend"]): row
            for row in artifacts}


def _source_fingerprint(inputs: dict[str, Any]) -> dict[str, Any]:
    source = inputs.get("source")
    if not isinstance(source, dict) or not isinstance(source.get("sha256"), str):
        raise Phase4Error("campaign inputs lack the NaxSoftware source fingerprint")
    return source


def _validate_phase3_change_set(changes: list[str]) -> None:
    parsed = [line.split("\t", 1) for line in changes]
    expected = {path: "A" for path in PHASE3_ADDED_PATHS}
    expected.update({path: "M" for path in PHASE3_VALIDATOR_FIX_PATHS})
    actual = {row[1]: row[0] for row in parsed if len(row) == 2}
    if len(actual) != len(parsed) or actual != expected:
        raise Phase4Error(
            "Phase 3 baseline differs outside the Phase-4 additions and "
            "approved reference-parser-only fix")


def _profile_metadata(backend: str, artifact: dict[str, Any]) -> tuple[int | str, int | None]:
    selection = artifact.get("selection")
    if backend == "no-tracking":
        if selection is not None:
            raise Phase4Error("NO_TRACKING artifact unexpectedly has an epoch selection")
        return "NO_TRACKING", None
    if not isinstance(selection, dict):
        raise Phase4Error(f"{backend} artifact lacks its epoch selection")
    profile = selection.get("validation_profile")
    rearm_impl = selection.get("rearm_impl")
    if type(profile) is not int or type(rearm_impl) is not int:
        raise Phase4Error(f"{backend} artifact has incomplete epoch selection identity")
    return profile, rearm_impl


def _current_inputs(repo: Path, nax: Path, gitlinks: dict,
                    source: dict, heads: dict, artifact: dict,
                    frozen: dict, input_dir: Path) -> None:
    current_heads = {"vexiiriscv": git(repo, "rev-parse", "HEAD"),
                     "naxsoftware": git(nax, "rev-parse", "HEAD"),
                     "spike": git(repo / "ext/riscv-isa-sim", "rev-parse", "HEAD"),
                     "rvls": git(repo / "ext/rvls", "rev-parse", "HEAD")}
    if current_heads != heads:
        raise Phase4Error("HEAD drift during Phase-4 campaign")
    if gate_runner.indexed_gitlinks(repo) != gitlinks:
        raise Phase4Error("top-level gitlink index drift during Phase-4 campaign")
    if gate_runner.source_fingerprint(nax) != source:
        raise Phase4Error("NaxSoftware dirtygen source fingerprint drift")
    elf = Path(artifact["elf"])
    if not elf.is_file() or sha256(elf) != artifact["elf_sha256"]:
        raise Phase4Error(f"frozen ELF hash drift: {elf}")
    current_frozen = report.load_input(input_dir)
    if (current_frozen["sequence_sha256"] != frozen["sequence_sha256"] or
            current_frozen["oracle"] != frozen["oracle"]):
        raise Phase4Error("frozen sequence/oracle changed during campaign")


class ManifestState:
    def __init__(self, path: Path, document: dict[str, Any]):
        self.path = path
        self.document = document
        self.lock = threading.Lock()

    def update(self, **fields: Any) -> None:
        with self.lock:
            self.document.update(fields)
            atomic_json(self.path, self.document)

    def refresh_sources(self, output: Path) -> None:
        rows = []
        for base in (output / "campaign/runs", output / "reference/runs",
                     output / "diagnostics"):
            if not base.exists():
                continue
            for metadata_path in sorted(base.rglob("metadata.json")):
                try:
                    metadata = json.loads(metadata_path.read_text())
                except (OSError, json.JSONDecodeError):
                    continue
                rows.append({"source_id": metadata.get("source_id"),
                             "status": metadata.get("status"),
                             "metadata": str(metadata_path),
                             "metadata_sha256": sha256(metadata_path)})
        with self.lock:
            self.document["executed_sources"] = sorted(
                rows, key=lambda row: (row.get("source_id") or "", row["metadata"]))
            atomic_json(self.path, self.document)


def _source_id(item: dict[str, Any]) -> str:
    if item.get("backend") == "no-tracking":
        return f"REFERENCE:{item['pattern']}:ws{item['workload_seed']}"
    return f"{item['block']}:{item['pattern']}:ws{item['workload_seed']}:{item['backend']}"


def _source_folder(output: Path, item: dict[str, Any], *, diagnostic: bool = False) -> Path:
    if item.get("backend") == "no-tracking":
        base = output / "reference/runs" / f"{item['pattern']}-ws{item['workload_seed']}"
        return base if not diagnostic else output / "diagnostics/reference-first-failure"
    base = output / "campaign/runs" / item["block"] / \
        f"{item['pattern']}-ws{item['workload_seed']}" / item["backend"]
    return base if not diagnostic else output / "diagnostics/first-architecture-failure"


def _run_source(repo: Path, bench: Path, output: Path, item: dict[str, Any],
                artifact: dict, frozen: dict, inputs: dict, timeout: int,
                *, trace_mode: str = "disabled", diagnostic: bool = False) -> dict:
    input_dir = (bench / "build/wp-dirty/h1-random-burst-v1-20261010/"
                 f"phase1-sequences/{item['pattern']}-ws{item['workload_seed']}")
    source = _source_fingerprint(inputs)
    _current_inputs(repo, repo / "ext/NaxSoftware", inputs["gitlinks"],
                    source, inputs["heads"], artifact, frozen, input_dir)
    folder = _source_folder(output, item, diagnostic=diagnostic)
    if folder.exists():
        raise Phase4Error(f"refusing to overwrite run folder {folder}")
    folder.mkdir(parents=True)
    source_id = _source_id(item) + (":diagnostic" if diagnostic else "")
    name = "h1-random-phase4-" + source_id.lower().replace(":", "-")
    if diagnostic:
        name += "-trace-diagnostic"
    backend_for_command = item["backend"]
    selection = old_gate.Selection("single", "unique", 128, 1,
                                   backend_for_command, "", "")
    validation_profile, rearm_impl_id = _profile_metadata(
        backend_for_command, artifact)
    mode = "architecture"
    argv = old_gate.command(repo, selection, mode, name, Path(artifact["elf"]),
                            trace_mode)
    if diagnostic:
        workspace_key = "diagnostics"
    elif item["backend"] == "no-tracking":
        workspace_key = f"reference-{item['pattern']}-ws{item['workload_seed']}"
    else:
        workspace_key = f"{item['block']}-{item['pattern']}-ws{item['workload_seed']}"
    env = dict(os.environ)
    env["MILL_OUTPUT_DIR"] = str(output / "mill-out" / workspace_key)
    env["SPINALSIM_WORKSPACE"] = str(output / "workspace" / workspace_key)
    console_path = folder / "console.log"
    meta = {"schema": "shdlt-h1-random-phase4-source-v1",
            "source_id": source_id, "status": "running", "suite": SUITE,
            **item, "trace_mode": trace_mode,
            "trace_requested": trace_mode == "required",
            "trace_generated": False, "elf": str(artifact["elf"]),
            "elf_sha256": artifact["elf_sha256"],
            "guest_sha256": artifact["guest_sha256"],
            "timed_window_sha256": artifact["timed_window_sha256"],
            "sequence_sha256": artifact["sequence_sha256"],
            "layout_sha256": digest(artifact["addresses"]),
            "selection": artifact["selection"],
            "validation_profile": validation_profile,
            "rearm_impl_id": rearm_impl_id,
            "heads": inputs["heads"], "gitlinks": inputs["gitlinks"],
            "source_sha256": source["sha256"],
            "cpu_config_sha256": digest(
                {"cmd": argv[4:argv.index("--load-elf")],
                 "ready": "1.01", "latency": 0, "seed": 2}),
            "command": argv, "command_sha256": digest(argv),
            "mill_output_dir": env["MILL_OUTPUT_DIR"],
            "spinalsim_workspace": env["SPINALSIM_WORKSPACE"],
            "spinal_verilator_flags": env.get("SPINAL_VERILATOR_FLAGS"),
            "host_timeout_seconds": timeout,
            "simulation_seed": 2, "workload_seed": item["workload_seed"],
            "started_at": datetime.now(timezone.utc).isoformat(),
            "started_monotonic_ns": time.monotonic_ns()}
    atomic_json(folder / "metadata.json", meta)
    raw_trace = Path(env["SPINALSIM_WORKSPACE"]) / "TestBenchDut" / name / "tracer.log"
    try:
        with console_path.open("wb") as stream:
            try:
                proc = subprocess.run(argv, cwd=repo, env=env, stdout=stream,
                                      stderr=subprocess.STDOUT, timeout=timeout,
                                      check=False)
                exit_code, timed_out = proc.returncode, False
            except subprocess.TimeoutExpired:
                exit_code, timed_out = 124, True
        trace_path = old_gate.archive_trace(raw_trace, folder) \
            if trace_mode == "required" else None
        meta.update(exit_code=exit_code, timed_out=timed_out,
                    finished_at=datetime.now(timezone.utc).isoformat(),
                    finished_monotonic_ns=time.monotonic_ns(),
                    console_sha256=sha256(console_path),
                    trace_generated=trace_path is not None,
                    tracer=str(trace_path) if trace_path else None)
        if exit_code != 0:
            raise Phase4Error(f"TestBench exit={exit_code}, timeout={timed_out}")
        if trace_mode == "disabled" and raw_trace.exists():
            raise Phase4Error("trace-disabled source unexpectedly generated trace")
        if trace_mode == "required" and trace_path is None:
            raise Phase4Error("trace diagnostic did not produce its required trace")
        _current_inputs(repo, repo / "ext/NaxSoftware", inputs["gitlinks"],
                        source, inputs["heads"], artifact, frozen,
                        input_dir)
        with console_path.open(errors="replace") as stream:
            parsed = report.parse_console(
                stream, reference=item["backend"] == "no-tracking")
        normalized = report.validate_console(
            parsed, frozen,
            backend=("NO_TRACKING" if item["backend"] == "no-tracking"
                     else item["backend"].upper().replace("-", "_")),
            reference=item["backend"] == "no-tracking")
        diagnostic_trace = None
        if trace_path is not None:
            with trace_path.open(errors="replace") as stream:
                diagnostic_trace = trace_check.check_trace(
                    stream, normalized, Path(artifact["elf"]),
                    item["backend"].upper().replace("-", "_"))
        trace_status = ({"status": "NOT_COLLECTED", "requested": False,
                         "generated": False, "lifecycles": None}
                        if trace_path is None else
                        {"status": "COLLECTED_DIAGNOSTIC", "requested": True,
                         "generated": True, "lifecycles": None})
        report_doc = {"schema": "shdlt-h1-random-phase4-report-v1",
                      "status": "PASS", "source_id": source_id,
                      "timing_scope": normalized["timing_scope"],
                      "comparison_role": ("REFERENCE_ONLY"
                          if item["backend"] == "no-tracking" else "FORMAL_EPOCH"),
                      "trace": trace_status, "trace_summary": diagnostic_trace,
                      "samples": normalized["samples"]}
        report_path = folder / "report.json"
        atomic_json(report_path, report_doc)
        meta.update(status="passed", report=str(report_path),
                    report_sha256=sha256(report_path),
                    trace_status=trace_status["status"])
        if trace_path is not None:
            meta["trace_sha256"] = sha256(trace_path)
        atomic_json(folder / "metadata.json", meta)
        return {"metadata": meta, "report": report_doc}
    except Exception as error:
        meta.update(status="failed", failure=str(error),
                    finished_at=datetime.now(timezone.utc).isoformat(),
                    finished_monotonic_ns=time.monotonic_ns())
        if console_path.exists():
            meta["console_sha256"] = sha256(console_path)
        atomic_json(folder / "metadata.json", meta)
        raise


def _pair_signature(report_doc: dict[str, Any]) -> list[dict[str, Any]]:
    samples = report_doc["samples"]
    if isinstance(samples, dict):
        samples = samples.get("samples")
    if not isinstance(samples, list):
        raise Phase4Error("report sample schema is not a normalized sample list")
    return gate_runner.shared_signature({"samples": samples})


def verify_backend_pair(group: dict[str, Any], first: dict, second: dict) -> dict:
    expected_order = group["backend_order"]
    left, right = first["metadata"], second["metadata"]
    if (left["backend"], right["backend"]) != tuple(expected_order):
        raise Phase4Error("backend execution order differs from E0/E1 contract")
    for field in ("pattern", "workload_seed", "sequence_sha256", "guest_sha256",
                  "timed_window_sha256", "layout_sha256", "cpu_config_sha256",
                  "heads", "gitlinks", "source_sha256", "simulation_seed"):
        if left[field] != right[field]:
            raise Phase4Error(f"backend pair differs in {field}")
    if left["mode"] != "architecture" or right["mode"] != "architecture":
        raise Phase4Error("formal source is not architecture mode")
    if left["trace_status"] != "NOT_COLLECTED" or \
            right["trace_status"] != "NOT_COLLECTED":
        raise Phase4Error("primary architecture source trace policy differs")
    if left["finished_monotonic_ns"] >= right["started_monotonic_ns"]:
        raise Phase4Error("paired backend runs overlapped or ran in wrong order")
    signature_left = _pair_signature(first["report"])
    signature_right = _pair_signature(second["report"])
    if signature_left != signature_right:
        raise Phase4Error("WP/SHDLT common functional signature differs")
    canonical = first if left["backend"] == "wp-dirty" else second
    other = second if left["backend"] == "wp-dirty" else first
    rows = []
    for repetition in range(MEASURED):
        rows.append({"block": group["block"], "pattern": group["pattern"],
                     "workload_seed": group["workload_seed"],
                     "simulation_seed": 2, "repetition": repetition,
                     "wp_report_sha256": canonical["metadata"]["report_sha256"],
                     "shdlt_report_sha256": other["metadata"]["report_sha256"],
                     "functional_signature_sha256": digest(
                         signature_left[repetition + 1]),
                     "performance_metrics": "NOT_ANALYZED_IN_PHASE4"})
    return {"group": group, "status": "PASS", "measured_pair_count": 5,
            "pairs": rows}


def _new_item(group: dict, backend: str) -> dict:
    return {"block": group["block"], "pattern": group["pattern"],
            "workload_seed": group["workload_seed"], "mode": "architecture",
            "backend": backend, "trace_mode": "disabled"}


def _reused_result(reused: dict, group: dict, backend: str) -> dict:
    row = reused[(group["pattern"], group["workload_seed"], backend)]
    metadata = row["metadata"]
    # Keep original metadata/report untouched and expose an explicit provenance wrapper.
    return {"metadata": {**metadata, "reused": True,
                          "phase4_source_id": _source_id(_new_item(group, backend)),
                          "layout_sha256": row["layout_sha256"],
                          "simulation_seed": 2,
                          "trace_status": "NOT_COLLECTED",
                          "finished_monotonic_ns": metadata["finished_monotonic_ns"],
                          "started_monotonic_ns": metadata["started_monotonic_ns"]},
            "report": row["report_document"], "reused": row}


def _run_pair(repo: Path, bench: Path, output: Path, group: dict,
              artifacts: dict, frozen_inputs: dict, inputs: dict,
              timeout: int) -> dict:
    results = []
    for backend in group["backend_order"]:
        item = _new_item(group, backend)
        artifact = artifacts[(group["pattern"], group["workload_seed"], backend)]
        try:
            result = _run_source(repo, bench, output, item, artifact,
                                 frozen_inputs[(group["pattern"], group["workload_seed"])],
                                 inputs, timeout)
        except Exception as error:
            raise PairFailure(group, item, error) from error
        results.append(result)
    try:
        pair = verify_backend_pair(group, results[0], results[1])
    except Exception as error:
        diagnostic_item = _new_item(group, group["backend_order"][0])
        raise PairFailure(group, diagnostic_item, error) from error
    return {"results": results, "pair": pair}


def _run_references(repo: Path, bench: Path, output: Path,
                    artifacts: dict, frozen_inputs: dict, inputs: dict,
                    timeout: int, jobs: int) -> list[dict]:
    items = reference_schedule()
    completed: list[dict] = []
    failure: tuple[dict, Exception] | None = None
    iterator = iter(items)
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
        active: dict[concurrent.futures.Future, dict] = {}

        def launch() -> None:
            while len(active) < jobs and failure is None:
                try:
                    item = next(iterator)
                except StopIteration:
                    return
                artifact = artifacts[(item["pattern"], item["workload_seed"],
                                      "no-tracking")]
                future = executor.submit(
                    _run_source, repo, bench, output, item, artifact,
                    frozen_inputs[(item["pattern"], item["workload_seed"])],
                    inputs, timeout)
                active[future] = item

        launch()
        while active:
            done, _ = concurrent.futures.wait(
                active, return_when=concurrent.futures.FIRST_COMPLETED)
            for future in sorted(done, key=lambda f: (
                    active[f]["pattern"], active[f]["workload_seed"])):
                item = active.pop(future)
                try:
                    completed.append(future.result())
                except Exception as error:
                    if failure is None:
                        failure = (item, error)
            if failure is None:
                launch()
        # Executor shutdown waits for already-running references before failing.
    if failure is not None:
        raise Phase4Error(f"NO_TRACKING {failure[0]} failed: {failure[1]}") from failure[1]
    return completed


def _execute_pair_groups(repo: Path, bench: Path, output: Path,
                         groups: list[dict], artifacts: dict,
                         frozen_inputs: dict, inputs: dict,
                         timeout: int, jobs: int) -> tuple[list[dict], PairFailure | None]:
    completed: list[dict] = []
    first_failure: PairFailure | None = None
    pending = iter(groups)
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
        active: dict[concurrent.futures.Future, dict] = {}

        def launch() -> None:
            while len(active) < jobs and first_failure is None:
                try:
                    group = next(pending)
                except StopIteration:
                    return
                # The three seed-2 E0 groups are fully satisfied by Phase-3 sources.
                if group["block"] == "E0" and group["workload_seed"] == 2:
                    continue
                future = executor.submit(
                    _run_pair, repo, bench, output, group, artifacts,
                    frozen_inputs, inputs, timeout)
                active[future] = group

        launch()
        while active:
            done, _ = concurrent.futures.wait(
                active, return_when=concurrent.futures.FIRST_COMPLETED)
            for future in sorted(done, key=lambda f: (
                    active[f]["pattern"], active[f]["workload_seed"])):
                group = active.pop(future)
                try:
                    completed.append(future.result())
                except PairFailure as error:
                    if first_failure is None:
                        first_failure = error
                except Exception as error:
                    if first_failure is None:
                        first_failure = PairFailure(group,
                                                    _new_item(group, group["backend_order"][0]),
                                                    error)
            if first_failure is None:
                launch()
        # Context exit drains all already-launched pair groups before return.
    return completed, first_failure


def _diagnostic_replay(repo: Path, bench: Path, output: Path,
                       failure: PairFailure, artifacts: dict,
                       frozen_inputs: dict, inputs: dict,
                       timeout: int) -> dict:
    item = dict(failure.item)
    artifact = artifacts[(item["pattern"], item["workload_seed"], item["backend"])]
    try:
        result = _run_source(repo, bench, output, item, artifact,
                             frozen_inputs[(item["pattern"], item["workload_seed"])],
                             inputs, timeout, trace_mode="required", diagnostic=True)
        return {"status": "COMPLETED", "source_id": _source_id(item),
                "report_sha256": result["metadata"].get("report_sha256"),
                "trace_sha256": result["metadata"].get("trace_sha256"),
                "diagnostic_only": True}
    except Exception as error:
        return {"status": "FAILED", "source_id": _source_id(item),
                "failure": str(error), "diagnostic_only": True}


def _all_reused_pairs(groups: list[dict], reused_rows: dict) -> list[dict]:
    result = []
    for group in groups:
        if group["block"] != "E0" or group["workload_seed"] != 2:
            continue
        pair_results = [_reused_result(reused_rows, group, backend)
                        for backend in group["backend_order"]]
        result.append(verify_backend_pair(group, pair_results[0], pair_results[1]))
    return result


def _validate_reference(reference: dict, epoch_reports: list[dict]) -> None:
    reference_samples = reference["report"]["samples"]
    for epoch in epoch_reports:
        if epoch["metadata"]["pattern"] != reference["metadata"]["pattern"] or \
                epoch["metadata"]["workload_seed"] != reference["metadata"]["workload_seed"]:
            continue
        for field in ("sequence_sha256", "guest_sha256", "timed_window_sha256",
                      "layout_sha256", "cpu_config_sha256", "heads", "gitlinks"):
            if epoch["metadata"][field] != reference["metadata"][field]:
                raise Phase4Error(f"NO_TRACKING reference execution differs in {field}")
        rows = epoch["report"]["samples"]
        if len(rows) != len(reference_samples):
            raise Phase4Error("NO_TRACKING/epoch raw sample counts differ")
        for left, right in zip(rows, reference_samples):
            if ((left["sample"], left["warmup"], left["repetition"]) !=
                    (right["sample"], right["warmup"], right["repetition"]) or
                    epoch["metadata"]["workload_seed"] !=
                    reference["metadata"]["workload_seed"] or
                    epoch["metadata"]["sequence_sha256"] !=
                    reference["metadata"]["sequence_sha256"]):
                raise Phase4Error("NO_TRACKING reference key differs from epoch input")


def run(repo: Path, output: Path, host_timeout: int = 14400,
        jobs: int = 2, phase2_dir: Path | None = None,
        phase3_dir: Path | None = None) -> int:
    repo = repo.resolve()
    bench = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    nax = repo / "ext/NaxSoftware"
    phase0_root = bench / "build/wp-dirty/h1-random-burst-v1-20261010"
    phase2_dir = (phase2_dir or phase0_root / "phase2-final-v10").resolve()
    phase3_dir = (phase3_dir or phase0_root / "phase3-functional-gate-rerun1").resolve()
    output = output.resolve()
    if output.exists():
        raise Phase4Error(f"refusing to overwrite {output}")
    if host_timeout <= 0 or jobs not in (1, 2):
        raise Phase4Error("host timeout must be positive and jobs must be 1 or 2")
    if git(nax, "status", "--porcelain", "--untracked-files=no") or \
            git(nax, "diff", "--cached", "--name-only"):
        raise Phase4Error("NaxSoftware must be tracked-clean and unstaged")
    heads = {"vexiiriscv": git(repo, "rev-parse", "HEAD"),
             "naxsoftware": git(nax, "rev-parse", "HEAD"),
             "spike": git(repo / "ext/riscv-isa-sim", "rev-parse", "HEAD"),
             "rvls": git(repo / "ext/rvls", "rev-parse", "HEAD")}
    gitlinks = gate_runner.indexed_gitlinks(repo)
    phase2_provenance, artifact_rows, phase2_inputs = _verify_phase2(
        bench, phase2_dir)
    phase3_provenance, reused_list = _phase3_reused_sources(
        repo, bench, phase3_dir, artifact_rows, heads, gitlinks)
    reused = {(row["metadata"]["pattern"], 2, row["metadata"]["backend"]): row
              for row in reused_list}
    source = gate_runner.source_fingerprint(nax)
    expected_sequences = {}
    frozen_inputs = {}
    artifact_idx = _artifact_index(artifact_rows)
    for pattern in PATTERNS:
        for seed in SEEDS:
            frozen = report.load_input(
                phase0_root / "phase1-sequences" / f"{pattern}-ws{seed}")
            frozen_inputs[(pattern, seed)] = frozen
            expected_sequences[f"{pattern}:ws{seed}"] = {
                "input_sha256": sha256(phase0_root / "phase1-sequences" /
                                       f"{pattern}-ws{seed}" / "input.json"),
                "oracle_sha256": sha256(phase0_root / "phase1-sequences" /
                                        f"{pattern}-ws{seed}" / "oracle.json"),
                "sequence_sha256": frozen["sequence_sha256"],
                "unique_dirty_pages": frozen["oracle"]["distinct_dirty_pages"],
                "generator_version": frozen["meta"]["generator_version"],
                "input_metadata": frozen["meta"],
                "offline_oracle": frozen["oracle"],
            }
    artifacts = {}
    for key, row in artifact_idx.items():
        artifacts[key] = row
    phase2_by_key = {(r["pattern"].lower(), r["workload_seed"], r["backend"]): r
                     for r in artifact_rows}
    for pattern in PATTERNS:
        for seed in SEEDS:
            for backend in (*BACKENDS, "no-tracking"):
                if (pattern, seed, backend) not in phase2_by_key:
                    raise Phase4Error(f"Phase 2 missing artifact {(pattern, seed, backend)}")
    output.mkdir(parents=True)
    (output / "gate").mkdir()
    atomic_json(output / "gate/gate-results.json",
                json.loads((phase3_dir / "gate-results.json").read_text()))
    atomic_json(output / "input-matrix.json", {
        "schema": "shdlt-h1-random-phase4-input-matrix-v1",
        "parameters": {"hart_count": 1, "tracked_pages": 128,
                       "operations": 512, "page_size": 4096,
                       "burst_x": "U[1,8]", "simulation_seed": 2,
                       "workload_seeds": list(SEEDS), "warmups": 1,
                       "measured_repetitions": MEASURED,
                       "host_timeout_seconds": host_timeout,
                       "jobs": jobs, "trace": "disabled",
                       "dbus_ready_factor": "1.01", "memory_latency": 0,
                       "cycle_limit": 2_000_000_000},
        "sequences": expected_sequences,
        "artifacts": artifact_rows,
    })
    inputs = {"schema": "shdlt-h1-random-phase4-inputs-v1",
              "suite": SUITE, "heads": heads, "gitlinks": gitlinks,
              "source": source,
              "phase2": phase2_provenance, "phase3_gate": phase3_provenance,
              "top_index_gitlinks": git(repo, "ls-files", "-s", "ext/NaxSoftware",
                                         "ext/riscv-isa-sim", "ext/rvls"),
              "host": {"platform": platform.platform(),
                       "python": platform.python_version()},
              "spinal_verilator_flags": os.environ.get("SPINAL_VERILATOR_FLAGS"),
              "schedule": dry_run(), "output": str(output)}
    atomic_json(output / "inputs.json", inputs)
    input_hash = sha256(output / "inputs.json")
    groups = phase4_groups("E0") + phase4_groups("E1")
    initial_manifest = {"schema": "shdlt-h1-random-phase4-campaign-v1",
                        "status": "INITIALIZING", "suite": SUITE,
                        "inputs_sha256": input_hash, "source_sha256": source["sha256"],
                        "heads": heads, "gitlinks": gitlinks,
                        "host_timeout_seconds": host_timeout, "jobs": jobs,
                        "trace_mode": "disabled", "e0_barrier": "pending",
                        "e1_barrier": "pending", "sources": [],
                        "expected_architecture_sources": 36,
                        "phase4_architecture_processes": 30,
                        "reused_phase3_sources": 6,
                        "reference_sources": 9,
                        "started_at": datetime.now(timezone.utc).isoformat()}
    manifest_path = output / "campaign/manifest.json"
    atomic_json(manifest_path, initial_manifest)
    manifest = ManifestState(manifest_path, initial_manifest)
    try:
        for block in ("E0", "E1"):
            manifest.update(status=f"RUNNING_{block}", current_block=block)
            selected_groups = phase4_groups(block)
            if block == "E0":
                reused_pairs = _all_reused_pairs(selected_groups, reused)
                for pair in reused_pairs:
                    manifest.document["sources"].extend([
                        {"source_id": f"E0:{pair['group']['pattern']}:ws2:wp-dirty",
                         "status": "passed", "reused": True},
                        {"source_id": f"E0:{pair['group']['pattern']}:ws2:shdlt",
                         "status": "passed", "reused": True}])
                manifest.update(e0_reused_groups=len(reused_pairs))
            executed, failure = _execute_pair_groups(
                repo, bench, output, selected_groups, artifacts, frozen_inputs,
                inputs, host_timeout, jobs)
            for row in executed:
                manifest.document["sources"].extend([
                    {"source_id": _source_id(value["metadata"]),
                     "status": "passed", "metadata": value["metadata"]}
                    for value in row["results"]])
                manifest.document.setdefault("pair_groups", []).append(row["pair"])
            manifest.refresh_sources(output)
            if failure is not None:
                diagnostic = _diagnostic_replay(
                    repo, bench, output, failure, artifacts, frozen_inputs,
                    inputs, host_timeout)
                manifest.update(status="FAIL", failure=str(failure),
                                failed_selection=_new_item(failure.group,
                                                           failure.item["backend"]),
                                diagnostic=diagnostic,
                                completed_pair_groups=len(executed),
                                stopped_at_block=block)
                atomic_json(output / "results.json", {
                    "schema": "shdlt-h1-random-phase4-results-v1",
                    "status": "FAIL", "failure": str(failure),
                    "diagnostic": diagnostic,
                    "next_stop": "STOPPED_AT_FIRST_FAILURE"})
                return 1
            manifest.update(**{f"{block.lower()}_barrier": "PASS",
                               f"{block.lower()}_pair_groups": len(selected_groups)})
        manifest.update(status="RUNNING_REFERENCE", current_block="NO_TRACKING")
        references = _run_references(repo, bench, output, artifacts,
                                     frozen_inputs, inputs, host_timeout, jobs)
        reference_sources = []
        for result in references:
            metadata = result["metadata"]
            reference_sources.append({"source_id": metadata["source_id"],
                                      "metadata": metadata,
                                      "report": result["report"]})
        epoch_sources = []
        for item in manifest.document.get("sources", []):
            metadata = item.get("metadata")
            if metadata and metadata.get("backend") in BACKENDS:
                report_path = Path(metadata["report"])
                epoch_sources.append({"metadata": metadata,
                                      "report": json.loads(report_path.read_text())})
        for reference in references:
            reference_metadata = reference["metadata"]
            matching_epochs = [entry for entry in epoch_sources
                               if entry["metadata"]["pattern"] == reference_metadata["pattern"]
                               and entry["metadata"]["workload_seed"] ==
                               reference_metadata["workload_seed"]]
            _validate_reference(reference, matching_epochs)
        reference_doc = {"schema": "shdlt-h1-random-reference-results-v1",
                         "status": "PASS", "source_count": 9,
                         "raw_samples": 54, "measured_samples": 45,
                         "timing_scope": "GUEST_WORKLOAD_ONLY",
                         "comparison_role": "REFERENCE_ONLY",
                         "sources": reference_sources}
        atomic_json(output / "reference/reference-results.json", reference_doc)
        pair_closure = list(manifest.document.get("pair_groups", []))
        for group in phase4_groups("E0"):
            if group["workload_seed"] == 2:
                pair_closure.append(next(
                    pair for pair in _all_reused_pairs([group], reused)))
        if len(pair_closure) != 18 or sum(row["measured_pair_count"] for row in pair_closure) != 90:
            raise Phase4Error("formal backend pair closure is not 18 groups/90 samples")
        atomic_json(output / "campaign/pair-closure.json", {
            "schema": "shdlt-h1-random-phase4-pair-closure-v1",
            "status": "PASS", "groups": pair_closure,
            "group_count": 18, "measured_pair_count": 90,
            "performance_metrics": "NOT_ANALYZED_IN_PHASE4"})
        manifest.refresh_sources(output)
        verdict = {"schema": "shdlt-h1-random-phase4-results-v1",
                   "status": "PASS", "architecture_sources": 36,
                   "reused_gate_architecture_sources": 6,
                   "new_architecture_processes": 30,
                   "architecture_raw_samples": 216,
                   "architecture_measured_samples": 180,
                   "backend_pairings": 90,
                   "reference_sources": 9, "reference_raw_samples": 54,
                   "reference_measured_samples": 45,
                   "phase4_new_processes": 39,
                   "gate_processes_historically": 12,
                   "unique_gate_plus_phase4_processes": 51,
                   "primary_trace_sources": 0,
                   "reused_rvls_samples": 0,
                   "next_stop": "H1_RANDOM_COMPARISON_READY"}
        atomic_json(output / "results.json", verdict)
        lines = ["# H1 Random Architecture and NO_TRACKING Phase 4",
                 "", "Status: PASS.", "",
                 "- Architecture: 36 unique sources, 216 raw, 180 measured, 90 WP/SHDLT repetition pairs.",
                 "- Reused only the six Phase-3 E0 architecture sources after artifact, command, CPU, trace, source and report verification; 30 additional architecture processes were launched.",
                 "- NO_TRACKING: 9 fresh reference processes, 54 raw, 45 measured; guest-workload-only and reference-only.",
                 "- Phase-4 newly launched total: 39 processes. Including the 12 historical gate processes: 51 unique fresh processes.",
                 "- Main architecture and references collected no trace. No RVLS timing was reused.",
                 "- Pair closure verifies the common functional signature; performance statistics are reserved for Phase 5.",
                 "", f"NaxSoftware tested HEAD: `{heads['naxsoftware']}`.",
                 f"Phase-3 gate results SHA-256: `{phase3_provenance['gate_results_sha256']}`.",
                 f"Phase-4 input SHA-256: `{input_hash}`.",
                 "", "Next stop: `H1_RANDOM_COMPARISON_READY`."]
        (output / "PHASE4_REVIEW.md").write_text("\n".join(lines) + "\n")
        output_hashes = {str(path.relative_to(output)): sha256(path)
                         for path in output.rglob("*") if path.is_file()}
        verdict["output_sha256"] = output_hashes
        atomic_json(output / "results.json", verdict)
        manifest.update(status="PASS", completed_at=datetime.now(timezone.utc).isoformat(),
                        results_sha256=sha256(output / "results.json"),
                        pair_closure_sha256=sha256(output / "campaign/pair-closure.json"),
                        reference_results_sha256=sha256(
                            output / "reference/reference-results.json"))
        return 0
    except Exception as error:
        manifest.refresh_sources(output)
        manifest.update(status="FAIL", failure=str(error),
                        completed_at=datetime.now(timezone.utc).isoformat())
        atomic_json(output / "results.json", {
            "schema": "shdlt-h1-random-phase4-results-v1",
            "status": "FAIL", "failure": str(error),
            "next_stop": "STOPPED_AT_FIRST_FAILURE"})
        raise


def main(argv: list[str] | None = None) -> int:
    parser_cli = argparse.ArgumentParser()
    parser_cli.add_argument("--repo", type=Path, default=Path.cwd())
    parser_cli.add_argument("--phase2", type=Path)
    parser_cli.add_argument("--phase3", type=Path)
    parser_cli.add_argument("--output", type=Path)
    parser_cli.add_argument("--host-timeout-seconds", type=int, default=14400)
    parser_cli.add_argument("--jobs", type=int, choices=(1, 2), default=2)
    parser_cli.add_argument("--dry-run", action="store_true")
    args = parser_cli.parse_args(argv)
    if args.dry_run:
        print(json.dumps(dry_run(), indent=2, sort_keys=True))
        return 0
    repo = args.repo.resolve()
    bench = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    root = bench / "build/wp-dirty/h1-random-burst-v1-20261010"
    output = (args.output or root / "phase4-architecture-reference-20261010")
    try:
        return run(repo, output, args.host_timeout_seconds, args.jobs,
                   args.phase2, args.phase3)
    except (Phase4Error, static.AuditError, report.RandomReportError,
            OSError, json.JSONDecodeError, subprocess.CalledProcessError,
            ValueError, KeyError) as error:
        print(f"H1 random Phase 4: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
