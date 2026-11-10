#!/usr/bin/env python3
"""Run the H1 random-page architecture campaign and NO_TRACKING references.

This is a phase-specific coordinator over the existing random gate, TestBench
command builder, strict report parser, and Phase-2 ELF audit.  It does not
define a second simulation or parsing framework.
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
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tools.audits import h1_random_elf as static
from tools.reporting import h1_random as report
from tools.trace import h1_random as trace_check
from tools.inputs import h1_random_preflight as phase2
from tools.campaigns import h1_random_gate as gate_runner
from tools.campaigns import wp_epoch_gate as old_gate
from tools.reporting import wp_epoch_timing as timing
from tools.shared import input_files as files


SUITE = "h1-random-architecture-reference"
PTW_TLB_SUITE = "h1-random-architecture-reference-implicit-ptw-tlb"
PTW_TLB_ROOT_RELATIVE = Path(files.value("random.ptw_tlb_root"))
PHASE2_RELATIVE = Path(files.value("random.phase2"))
PHASE3_RELATIVE = Path(files.value("random.phase3"))
PHASE2_NAMES = ("phase2-results.json", "phase2-artifacts.json",
                "phase2-inputs.json", "phase2-static-audit.json",
                "phase2-runner-dry-run.json")
PHASE3_NAMES = ("inputs.json", "artifact-manifest.json", "manifest.json",
                "gate-results.json")
PATTERNS = phase2.PATTERNS
SEEDS = phase2.SEEDS
BACKENDS = phase2.BACKENDS
MEASURED = 5
RAW = 6
REUSE_BACKENDS = ("wp-dirty", "shdlt")
EXECUTION_LAYOUT_SYMBOLS = (
    "_start", "dirtygen_perf_guest_entry",
    "dirtygen_perf_random_timed_start", "dirtygen_perf_guest_random_loop",
    "dirtygen_perf_guest_random_store", "dirtygen_perf_timed_end",
    "dirtygen_perf_guest_complete", "dirtygen_random_page_ids", "data_start",
    "dirty_log_buffers", "tracked_data", "gpt",
)
PHASE3_ADDED_PATHS = set(files.value("random.phase3_added_sources"))
PHASE3_VALIDATOR_FIX_PATHS = set(files.value("random.phase3_validator_sources"))
PTW_TLB_PHASE4_FIX_PATHS = set(files.value("random.ptw_tlb_validator_sources"))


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


def execution_layout_sha256(addresses: dict[str, int]) -> str:
    """Fingerprint the shared workload and memory map, not profile metadata."""
    missing = set(EXECUTION_LAYOUT_SYMBOLS) - set(addresses)
    if missing:
        raise Phase4Error(f"execution layout lacks symbols: {sorted(missing)}")
    return digest({name: addresses[name] for name in EXECUTION_LAYOUT_SYMBOLS})


def _validate_revalidation_heads(current: dict, tested: dict) -> None:
    # Offline analysis may advance NaxSoftware; the tested source is separately
    # hashed from its recorded commit and every executed ELF is hash-checked.
    if (set(current) != set(tested) or not tested.get("naxsoftware") or
            not current.get("naxsoftware") or
            any(current[name] != tested[name]
                for name in ("vexiiriscv", "spike", "rvls"))):
        raise Phase4Error("historical/current model HEADs differ")


def _committed_source_fingerprint(nax: Path, revision: str) -> dict[str, Any]:
    """Recompute the tracked dirtygen fingerprint from a commit, not the worktree."""
    paths = git(nax, "ls-tree", "-r", "--name-only", revision,
                "--", "benchmarks/dirtygen").splitlines()
    rows = []
    for path in paths:
        content = subprocess.check_output(
            ("git", "show", f"{revision}:{path}"), cwd=nax)
        rows.append({"path": path,
                     "sha256": hashlib.sha256(content).hexdigest()})
    return {"sha256": digest(rows), "files": len(rows)}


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


def dry_run(with_implicit_ptw_tlb: bool = False) -> dict[str, Any]:
    blocks = {block: phase4_groups(block) for block in ("E0", "E1")}
    all_arch = [group for block in blocks.values() for group in block]
    reused = [{"block": "E0", "pattern": pattern, "workload_seed": 2,
               "backend": backend}
              for pattern in PATTERNS for backend in REUSE_BACKENDS]
    # Both suites may reuse only the six seed-2/E0 architecture sources from
    # their own matching functional gate.  TLB and non-TLB evidence never mix.
    reused_count = 6
    architecture_processes = 36 - reused_count
    reference_processes = 9
    result = {"schema": "shdlt-h1-random-phase4-schedule-v1",
            "suite": PTW_TLB_SUITE if with_implicit_ptw_tlb else SUITE,
            "architecture_sources": 36,
            "architecture_groups": 18, "architecture_raw_samples": 216,
            "architecture_measured_samples": 180,
            "backend_pairings": 90, "reused_gate_sources": reused_count,
            "new_architecture_processes": architecture_processes,
            "reference_sources": 9, "reference_raw_samples": 54,
            "reference_measured_samples": 45,
            "new_processes": architecture_processes + reference_processes, "jobs": 2,
            "e0_groups": blocks["E0"], "e1_groups": blocks["E1"],
            "reused_sources": reused, "reference": reference_schedule(),
            "simulation_executed": False}
    if with_implicit_ptw_tlb:
        result.update(with_implicit_ptw_tlb=True,
                      cpu_option="--with-implicit-ptw-tlb",
                      fail_after_simulation_steps=(
                          gate_runner.PTW_TLB_FAIL_AFTER_SIM_STEPS),
                      clock_period_simulation_steps=(
                          gate_runner.TESTBENCH_CLOCK_PERIOD_SIM_STEPS),
                      effective_dut_cycle_limit=(
                          gate_runner.PTW_TLB_EFFECTIVE_CYCLE_LIMIT))
    return result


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


def _validate_stored_epoch_report(document: dict[str, Any], frozen: dict,
                                  backend: str) -> None:
    """Recheck normalized, hash-closed report data without rereading console."""
    if (document.get("schema") not in (
            "shdlt-h1-random-phase4-report-v1",
            "shdlt-h1-random-gate-report-v1") or
            document.get("status") != "PASS" or
            document.get("trace") != {"status": "NOT_COLLECTED",
                                      "requested": False, "generated": False,
                                      "lifecycles": None}):
        raise Phase4Error("stored epoch report identity/trace contract differs")
    if document["schema"] == "shdlt-h1-random-phase4-report-v1":
        if (document.get("timing_scope") != "EPOCH_V2" or
                document.get("comparison_role") != "FORMAL_EPOCH"):
            raise Phase4Error("stored phase-4 epoch report scope differs")
        normalized = document
    else:
        normalized = document.get("samples")
        if (not isinstance(normalized, dict) or
                normalized.get("status") != "PASS" or
                normalized.get("timing_scope") != "EPOCH_V2" or
                normalized.get("backend") != backend):
            raise Phase4Error("stored phase-3 nested epoch report scope differs")
    rows = normalized.get("samples")
    if not isinstance(rows, list) or len(rows) != RAW:
        raise Phase4Error("stored epoch report must contain six samples")
    dirty = frozen["oracle"]["distinct_dirty_pages"]
    bitmap = frozen["bitmap"]
    not_collected = ("full_pte_template_errors", "register_errors",
                     "rearm_prestate_errors", "rearm_readback_errors")
    zero_fields = (
        "missing", "extra", "duplicates", "idx_before", "idx_reset",
        "pte_entries_scanned", "invalid_log_entries", "reserved_bit_errors",
        "index_errors", "initial_pte_errors", "pte_errors", "data_errors",
        "control_errors", "rearm_function_errors", "timing_errors",
        "fault_gpa_errors", "fault_sepc_errors", "fault_pte_state_errors",
        "logger_event_errors",
    )
    for ordinal, row in enumerate(rows):
        if (row.get("sample"), row.get("warmup"), row.get("repetition")) != (
                ordinal, int(ordinal == 0), max(0, ordinal - 1)):
            raise Phase4Error("stored epoch sample order/warmup differs")
        if (row.get("status"), row.get("pattern"), row.get("workload_seed"),
                row.get("simulation_seed"), row.get("hart_count"),
                row.get("tracked_pages"), row.get("operations"),
                row.get("canonical_dirty_pages"), row.get("dirty_pages"),
                row.get("expected_bitmap0"), row.get("expected_bitmap1"),
                row.get("canonical_bitmap0"), row.get("canonical_bitmap1"),
                row.get("rearm_pages"), row.get("hfence_acks"),
                row.get("reset_acks"), row.get("actual_cause")) != (
                0, frozen["meta"]["pattern"], frozen["meta"]["workload_seed"],
                2, 1, 128, 512, dirty, dirty, bitmap[0], bitmap[1],
                bitmap[0], bitmap[1], dirty, 1, 1, 10):
            raise Phase4Error(f"stored epoch functional signature differs at sample {ordinal}")
        if any(row.get(field) != 0 for field in zero_fields):
            raise Phase4Error(f"stored epoch error/oracle field nonzero at sample {ordinal}")
        status = row.get("collection_status")
        if (not isinstance(status, dict) or
                any(status.get(field) != "NOT_COLLECTED" or
                    row.get(field) is not None for field in not_collected)):
            raise Phase4Error("stored epoch NOT_COLLECTED fields are not explicit nulls")
        timing_row = dict(row)
        timing_row.pop("collection_status", None)
        for field in not_collected:
            timing_row[field] = "NOT_COLLECTED"
        try:
            timing._validate_timing(timing_row, "single", [],
                                    f"stored report sample {ordinal}")
        except timing.ReportError as error:
            raise Phase4Error(str(error)) from error
        if row.get("workload_cycles", 0) <= 0 or row.get("workload_instret", 0) <= 0:
            raise Phase4Error(f"stored epoch workload counters empty at sample {ordinal}")
        if backend == "WP_DIRTY":
            for field in ("wp_faults", "unique_faults", "pte_transitions",
                          "fault_hfences", "retry_count", "reprotect_pages"):
                if row.get(field) != dirty:
                    raise Phase4Error(f"stored WP {field} differs at sample {ordinal}")
            for field in ("duplicate_faults", "idx_after", "raw_log_entries",
                          "committed_log_entries"):
                if row.get(field) != 0:
                    raise Phase4Error(f"stored WP {field} nonzero at sample {ordinal}")
        elif backend == "SHDLT":
            for field in ("idx_after", "raw_log_entries", "committed_log_entries"):
                if row.get(field) != dirty:
                    raise Phase4Error(f"stored SHDLT {field} differs at sample {ordinal}")
            for field in ("wp_faults", "unique_faults", "duplicate_faults",
                          "pte_transitions", "fault_hfences", "retry_count"):
                if row.get(field) != 0:
                    raise Phase4Error(f"stored SHDLT {field} nonzero at sample {ordinal}")
        else:
            raise Phase4Error(f"invalid stored epoch backend {backend}")


def _phase3_reused_sources(repo: Path, bench: Path, gate_dir: Path,
                           phase2_artifacts: list[dict], current_heads: dict,
                           gitlinks: dict, *,
                           reparse_console: bool = True,
                           phase2_dir: Path | None = None,
                           with_implicit_ptw_tlb: bool = False) -> tuple[dict, list[dict]]:
    gate_files = _sha_files(gate_dir, PHASE3_NAMES)
    gate_results = json.loads((gate_dir / "gate-results.json").read_text())
    manifest = json.loads((gate_dir / "manifest.json").read_text())
    gate_inputs = json.loads((gate_dir / "inputs.json").read_text())
    expected_gate_suite = _validate_phase3_gate_identity(
        gate_inputs, gate_results, manifest, with_implicit_ptw_tlb)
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
    phase2_dir = (phase2_dir or gate_dir.parent / "phase2-final-v10").resolve()
    for name, expected in gate_inputs.get("phase2_files", {}).items():
        if sha256(phase2_dir / name) != expected:
            raise Phase4Error(f"Phase 3 Phase-2 input hash drift: {name}")
    if gate_inputs.get("gitlinks") != gitlinks:
        raise Phase4Error("Phase 3 top-level gitlinks differ")
    for component in ("vexiiriscv", "spike", "rvls"):
        if gate_inputs.get("heads", {}).get(component) != current_heads.get(component):
            raise Phase4Error(f"Phase 3 {component} HEAD differs")
    old_nax_head = gate_inputs.get("heads", {}).get("naxsoftware")
    current_nax = repo / "ext/NaxSoftware"
    old_source = gate_inputs.get("source", {})
    if with_implicit_ptw_tlb:
        # Phase-4 runner-only corrections do not invalidate the gate's frozen
        # firmware evidence.  Permit only this runner and its tests to differ,
        # while proving the gate fingerprint against its exact tested commit.
        if old_nax_head != current_heads["naxsoftware"]:
            changes = git(current_nax, "diff", "--name-status", old_nax_head,
                          current_heads["naxsoftware"]).splitlines()
            _validate_tlb_phase4_fix_change_set(changes)
        if _committed_source_fingerprint(current_nax, old_nax_head) != old_source:
            raise Phase4Error(
                "PTW-TLB gate source fingerprint differs from tested HEAD")
        current_source = _committed_source_fingerprint(
            current_nax, current_heads["naxsoftware"])
        if (gate_inputs.get("spinal_verilator_flags") !=
                os.environ.get("SPINAL_VERILATOR_FLAGS") or
                gate_inputs.get("makeflags") != os.environ.get("MAKEFLAGS")):
            raise Phase4Error("PTW-TLB gate host parallelism configuration differs")
    else:
        comparison_head = "HEAD" if reparse_console else current_heads["naxsoftware"]
        changes = git(current_nax, "diff", "--name-status", old_nax_head,
                      comparison_head).splitlines()
        _validate_phase3_change_set(changes)
        current_source = (gate_runner.source_fingerprint(current_nax)
                          if reparse_console else
                          _committed_source_fingerprint(
                              current_nax, current_heads["naxsoftware"]))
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
            if with_implicit_ptw_tlb:
                continue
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
            files.path("random.phase1", bench) / f"{item['pattern']}-ws2")
        if reparse_console:
            with console_path.open(errors="replace") as stream:
                parsed = report.parse_console(stream, reference=False)
            validated = report.validate_console(
                parsed, frozen, backend=item["backend"].upper().replace("-", "_"))
            if validated != stored_report.get("samples"):
                raise Phase4Error(f"Phase-3 parsed report differs: {key}")
        else:
            _validate_stored_epoch_report(
                stored_report, frozen, item["backend"].upper().replace("-", "_"))
        if with_implicit_ptw_tlb and (
                metadata.get("with_implicit_ptw_tlb") is not True or
                metadata.get("spinal_verilator_flags") !=
                gate_inputs.get("spinal_verilator_flags") or
                metadata.get("makeflags") != gate_inputs.get("makeflags")):
            continue
        expected_command = gate_runner.command(
            repo, artifact, "architecture", "phase4-command-equivalence",
            with_implicit_ptw_tlb)
        if _normalize_command(metadata["command"]) != _normalize_command(expected_command):
            if with_implicit_ptw_tlb:
                continue
            raise Phase4Error(f"Phase-3 execution command differs: {key}")
        if metadata.get("cpu_config_sha256") != gate_runner.digest(
                {"cmd": expected_command[4:expected_command.index("--load-elf")],
                 "ready": "1.01", "latency": 0, "seed": 2}):
            if with_implicit_ptw_tlb:
                continue
            raise Phase4Error(f"Phase-3 CPU config fingerprint differs: {key}")
        if with_implicit_ptw_tlb and metadata.get("suite") != expected_gate_suite:
            continue
        row = {"source_id": f"E0:{item['pattern']}:ws2:{item['backend']}",
               "status": "passed", "reused": True,
               "reused_from": str(metadata_path),
               "metadata_sha256": sha256(metadata_path),
               "report": str(report_path), "report_sha256": sha256(report_path),
               "console": str(console_path), "console_sha256": sha256(console_path),
               "trace_status": "NOT_COLLECTED", "metadata": metadata,
               "report_document": stored_report,
               "layout_sha256": digest(artifact["addresses"]),
               "execution_layout_sha256": execution_layout_sha256(
                   artifact["addresses"])}
        reused[key] = row
        gate_rows.append({"source_id": row["source_id"],
                          "metadata_sha256": row["metadata_sha256"],
                          "report_sha256": row["report_sha256"],
                          "console_sha256": row["console_sha256"]})
    expected_reuse = {(pattern, 2, backend) for pattern in PATTERNS
                      for backend in REUSE_BACKENDS}
    if not set(reused).issubset(expected_reuse):
        raise Phase4Error(f"Phase-3 reusable source set contains unexpected keys: {set(reused)}")
    if not with_implicit_ptw_tlb and set(reused) != expected_reuse:
        raise Phase4Error(f"Phase-3 reuse set incomplete: {set(reused)}")
    provenance = {"files": gate_files, "inputs_sha256": sha256(gate_dir / "inputs.json"),
             "manifest_sha256": sha256(gate_dir / "manifest.json"),
             "gate_results_sha256": sha256(gate_dir / "gate-results.json"),
             "source_sha256": old_source.get("sha256"),
             "naxsoftware_tested_head": old_nax_head,
             "reused_sources": gate_rows}
    if with_implicit_ptw_tlb:
        provenance.update(with_implicit_ptw_tlb=True,
                          suite=expected_gate_suite,
                          spinal_verilator_flags=gate_inputs.get(
                              "spinal_verilator_flags"),
                          makeflags=gate_inputs.get("makeflags"))
    return provenance, list(reused.values())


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


def _validate_tlb_phase4_fix_change_set(changes: list[str]) -> None:
    parsed = [line.split("\t", 1) for line in changes]
    expected = {path: "M" for path in PTW_TLB_PHASE4_FIX_PATHS}
    actual = {row[1]: row[0] for row in parsed if len(row) == 2}
    if len(actual) != len(parsed) or actual != expected:
        raise Phase4Error(
            "PTW-TLB gate reuse only permits the Phase-4 runner and its test "
            "to change after the gate")


def _validate_phase3_gate_identity(gate_inputs: dict, gate_results: dict,
                                   manifest: dict,
                                   with_implicit_ptw_tlb: bool) -> str | None:
    if not with_implicit_ptw_tlb:
        if gate_inputs.get("with_implicit_ptw_tlb") is True:
            raise Phase4Error("non-TLB campaign cannot consume a PTW-TLB gate")
        return None
    expected_gate_suite = gate_runner.PTW_TLB_SUITE
    if (gate_inputs.get("suite") != expected_gate_suite or
            gate_inputs.get("with_implicit_ptw_tlb") is not True or
            gate_results.get("suite") != expected_gate_suite or
            gate_results.get("with_implicit_ptw_tlb") is not True or
            manifest.get("suite") != expected_gate_suite or
            manifest.get("with_implicit_ptw_tlb") is not True):
        raise Phase4Error("Phase 3 gate is not the matching PTW-TLB suite")
    return expected_gate_suite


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
                          "execution_layout_sha256":
                              row["execution_layout_sha256"],
                          "simulation_seed": 2,
                          "trace_status": "NOT_COLLECTED",
                          "finished_monotonic_ns": metadata["finished_monotonic_ns"],
                          "started_monotonic_ns": metadata["started_monotonic_ns"]},
            "report": row["report_document"], "reused": row}


def _include_reused_epoch_sources(epoch_sources: list[dict], reused: dict
                                  ) -> list[dict]:
    """Include verified Phase-3 rows when closing Phase-4 references.

    Reused rows are intentionally not copied into the fresh-source manifest
    ledger.  Reference compatibility still needs to compare them, however,
    otherwise a seed-2 reference appears to match only E1.
    """
    result = list(epoch_sources)
    seen = {(row["metadata"].get("block"), row["metadata"].get("pattern"),
             row["metadata"].get("workload_seed"),
             row["metadata"].get("backend")) for row in result}
    for group in phase4_groups("E0"):
        if group["workload_seed"] != 2:
            continue
        for backend in BACKENDS:
            key = (group["pattern"], group["workload_seed"], backend)
            if key not in reused:
                continue
            row = _reused_result(reused, group, backend)
            metadata = row["metadata"]
            slot = (metadata.get("block"), metadata.get("pattern"),
                    metadata.get("workload_seed"), metadata.get("backend"))
            if slot in seen:
                raise Phase4Error(f"duplicate reused architecture source: {slot}")
            result.append(row)
            seen.add(slot)
    return result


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
    matching = [epoch for epoch in epoch_reports
                if epoch["metadata"]["pattern"] == reference["metadata"]["pattern"]
                and epoch["metadata"]["workload_seed"] ==
                reference["metadata"]["workload_seed"]]
    matched_epoch_sources = len(matching)
    expected_sources = {("E0", backend) for backend in BACKENDS} | \
                       {("E1", backend) for backend in BACKENDS}
    actual_sources = {(epoch["metadata"].get("block"),
                       epoch["metadata"].get("backend")) for epoch in matching}
    if matched_epoch_sources != 4 or actual_sources != expected_sources:
        raise Phase4Error(
            f"NO_TRACKING reference matched sources {sorted(actual_sources)}, "
            "expected E0/E1 x WP_DIRTY/SHDLT")
    for epoch in matching:
        for field in ("sequence_sha256", "guest_sha256", "timed_window_sha256",
                      "execution_layout_sha256", "cpu_config_sha256", "gitlinks"):
            if epoch["metadata"][field] != reference["metadata"][field]:
                raise Phase4Error(f"NO_TRACKING reference execution differs in {field}")
        epoch_heads = epoch["metadata"].get("heads", {})
        reference_heads = reference["metadata"].get("heads", {})
        if any(epoch_heads.get(component) != reference_heads.get(component)
               for component in ("vexiiriscv", "spike", "rvls")):
            raise Phase4Error("NO_TRACKING reference execution differs in ISA/model HEAD")
        if (not epoch["metadata"].get("reused") and
                epoch_heads.get("naxsoftware") !=
                reference_heads.get("naxsoftware")):
            raise Phase4Error("NO_TRACKING reference execution differs in NaxSoftware HEAD")
        rows = epoch["report"]["samples"]
        if isinstance(rows, dict):
            rows = rows.get("samples")
        if not isinstance(rows, list):
            raise Phase4Error("epoch report sample list is not normalized")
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


def _validate_stored_reference_report(document: dict[str, Any],
                                      metadata: dict[str, Any],
                                      frozen: dict) -> None:
    if (document.get("schema") != "shdlt-h1-random-phase4-report-v1" or
            document.get("status") != "PASS" or
            document.get("timing_scope") != "GUEST_WORKLOAD_ONLY" or
            document.get("comparison_role") != "REFERENCE_ONLY" or
            document.get("trace") != {"status": "NOT_COLLECTED",
                                      "requested": False, "generated": False,
                                      "lifecycles": None}):
        raise Phase4Error("stored NO_TRACKING report identity/trace contract differs")
    if (metadata.get("backend") != "no-tracking" or
            metadata.get("pattern") != frozen["meta"]["pattern"].lower() or
            metadata.get("workload_seed") != frozen["meta"]["workload_seed"]):
        raise Phase4Error("stored NO_TRACKING source identity differs from frozen input")
    rows = document.get("samples")
    if not isinstance(rows, list) or len(rows) != RAW:
        raise Phase4Error("stored NO_TRACKING report must contain six samples")
    for ordinal, row in enumerate(rows):
        if (row.get("sample"), row.get("warmup"), row.get("repetition")) != (
                ordinal, int(ordinal == 0), max(0, ordinal - 1)):
            raise Phase4Error("stored NO_TRACKING sample order/warmup differs")
        if (not isinstance(row.get("workload_cycles"), int) or
                row["workload_cycles"] <= 0 or
                not isinstance(row.get("workload_instret"), int) or
                row["workload_instret"] <= 0 or
                row.get("epoch_cycles") is not None):
            raise Phase4Error("stored NO_TRACKING workload/reference scope differs")


def _evidence_path(root: Path, value: str, label: str) -> Path:
    path = Path(value).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as error:
        raise Phase4Error(f"{label} escapes the historical campaign directory") from error
    if not path.is_file():
        raise Phase4Error(f"{label} is missing: {path}")
    return path


def _verify_existing_source(repo: Path, campaign_root: Path,
                            execution: dict[str, Any], inputs: dict[str, Any],
                            artifacts: dict[tuple[str, int, str], dict],
                            frozen_inputs: dict[tuple[str, int], dict],
                            host_timeout: int) -> dict[str, Any]:
    metadata_path = _evidence_path(campaign_root, execution["metadata"],
                                   "source metadata")
    if sha256(metadata_path) != execution.get("metadata_sha256"):
        raise Phase4Error(f"source metadata hash drift: {execution.get('source_id')}")
    metadata = json.loads(metadata_path.read_text())
    raw_metadata = metadata
    if (metadata.get("source_id") != execution.get("source_id") or
            metadata.get("status") != "passed" or
            metadata.get("exit_code") != 0 or metadata.get("timed_out") is not False or
            metadata.get("mode") != "architecture" or
            metadata.get("trace_mode") != "disabled" or
            metadata.get("trace_requested") is not False or
            metadata.get("trace_generated") is not False or
            metadata.get("trace_status") != "NOT_COLLECTED"):
        raise Phase4Error(f"source execution/trace metadata is not PASS: {execution.get('source_id')}")
    report_path = _evidence_path(campaign_root, metadata.get("report", ""),
                                 "source report")
    console_path = metadata_path.parent / "console.log"
    if not console_path.is_file():
        raise Phase4Error(f"source console is missing: {console_path}")
    if (sha256(report_path) != metadata.get("report_sha256") or
            sha256(console_path) != metadata.get("console_sha256")):
        raise Phase4Error(f"report/console hash drift: {execution.get('source_id')}")
    document = json.loads(report_path.read_text())
    if document.get("source_id") != metadata.get("source_id"):
        raise Phase4Error("source report and metadata identities differ")

    pattern = metadata.get("pattern")
    seed = metadata.get("workload_seed")
    backend = metadata.get("backend")
    if backend == "no-tracking":
        key = (pattern, seed, backend)
        item = {"pattern": pattern, "workload_seed": seed, "backend": backend}
    else:
        key = (metadata.get("block"), pattern, seed, backend)
        item = {"block": metadata.get("block"), "pattern": pattern,
                "workload_seed": seed, "backend": backend,
                "mode": "architecture", "trace_mode": "disabled"}
    try:
        artifact = artifacts[(pattern, seed, backend)]
        frozen = frozen_inputs[(pattern, seed)]
    except KeyError as error:
        raise Phase4Error(f"unexpected source key: {key}") from error
    if (metadata.get("elf_sha256") != artifact["elf_sha256"] or
            Path(metadata.get("elf", "")).resolve() != Path(artifact["elf"]).resolve() or
            metadata.get("guest_sha256") != artifact["guest_sha256"] or
            metadata.get("timed_window_sha256") != artifact["timed_window_sha256"] or
            metadata.get("sequence_sha256") != artifact["sequence_sha256"] or
            metadata.get("layout_sha256") != digest(artifact["addresses"])):
        raise Phase4Error(f"ELF/guest/window/full-layout provenance differs: {key}")
    execution_layout = execution_layout_sha256(artifact["addresses"])
    if (metadata.get("execution_layout_sha256") is not None and
            metadata["execution_layout_sha256"] != execution_layout):
        raise Phase4Error(f"shared execution-layout provenance differs: {key}")
    metadata = {**metadata, "execution_layout_sha256": execution_layout}
    if (metadata.get("heads") != inputs["heads"] or
            metadata.get("gitlinks") != inputs["gitlinks"] or
            metadata.get("source_sha256") != inputs["source"]["sha256"] or
            metadata.get("simulation_seed") != 2 or
            metadata.get("host_timeout_seconds") != host_timeout or
            metadata.get("cpu_config_sha256") != digest(
                {"cmd": metadata["command"][4:
                      metadata["command"].index("--load-elf")],
                 "ready": "1.01", "latency": 0, "seed": 2}) or
            metadata.get("command_sha256") != digest(metadata.get("command"))):
        raise Phase4Error(f"source command/config/input fingerprint differs: {key}")
    expected_name = "h1-random-phase4-" + metadata["source_id"].lower().replace(":", "-")
    expected_command = gate_runner.command(
        repo, artifact, "architecture", expected_name,
        inputs.get("with_implicit_ptw_tlb") is True,
        metadata.get("trace_mode", "disabled"))
    if _normalize_command(metadata["command"]) != \
            _normalize_command(expected_command):
        raise Phase4Error(f"source command differs from frozen campaign contract: {key}")
    validation_profile, rearm_impl_id = _profile_metadata(backend, artifact)
    if (metadata.get("selection") != artifact.get("selection") or
            metadata.get("validation_profile") != validation_profile or
            metadata.get("rearm_impl_id") != rearm_impl_id):
        raise Phase4Error(f"source ELF selection identity differs: {key}")
    if not metadata.get("started_monotonic_ns") or not metadata.get("finished_monotonic_ns") or \
            metadata["finished_monotonic_ns"] <= metadata["started_monotonic_ns"]:
        raise Phase4Error(f"source execution interval is invalid: {key}")
    if backend == "no-tracking":
        _validate_stored_reference_report(document, metadata, frozen)
    else:
        _validate_stored_epoch_report(
            document, frozen, backend.upper().replace("-", "_"))
    return {"key": key, "metadata": metadata, "report": document,
            "raw_metadata": raw_metadata,
            "metadata_path": str(metadata_path),
            "metadata_sha256": sha256(metadata_path),
            "report_sha256": sha256(report_path),
            "console_sha256": sha256(console_path)}


def revalidate_existing(repo: Path, source_output: Path, output: Path,
                        phase2_dir: Path | None = None,
                        phase3_dir: Path | None = None,
                        with_implicit_ptw_tlb: bool = False) -> dict[str, Any]:
    """Close a completed Phase-4 run offline after a validator-only correction."""
    repo = repo.resolve()
    nax = repo / "ext/NaxSoftware"
    bench = nax / "benchmarks/dirtygen"
    phase_root = files.path("random.phase_root", bench)
    source_output = source_output.resolve()
    output = output.resolve()
    if output.exists():
        raise Phase4Error(f"refusing to overwrite corrected closure {output}")
    if not source_output.is_dir() or source_output == output:
        raise Phase4Error("historical campaign directory is missing or aliases output")
    phase2_dir = (phase2_dir or files.path("random.phase2", bench)).resolve()
    phase3_dir = (phase3_dir or (
        files.path("random.ptw_tlb_phase3", bench)
        if with_implicit_ptw_tlb else
        files.path("random.phase3", bench))).resolve()
    source_results_path = source_output / "results.json"
    source_inputs_path = source_output / "inputs.json"
    source_manifest_path = source_output / "campaign/manifest.json"
    for path in (source_results_path, source_inputs_path, source_manifest_path,
                 source_output / "input-matrix.json"):
        if not path.is_file():
            raise Phase4Error(f"historical campaign evidence missing: {path}")
    source_results = json.loads(source_results_path.read_text())
    inputs = json.loads(source_inputs_path.read_text())
    manifest = json.loads(source_manifest_path.read_text())
    input_matrix = json.loads((source_output / "input-matrix.json").read_text())
    if inputs.get("with_implicit_ptw_tlb") is not with_implicit_ptw_tlb:
        raise Phase4Error("requested revalidation mode differs from campaign inputs")
    original_failure = (
        "NO_TRACKING reference matched sources [('E1', 'shdlt'), "
        "('E1', 'wp-dirty')], expected E0/E1 x WP_DIRTY/SHDLT"
        if with_implicit_ptw_tlb else
        "NO_TRACKING reference execution differs in layout_sha256")
    if (source_results.get("status") != "FAIL" or
            source_results.get("failure") != original_failure or
            manifest.get("status") != "FAIL" or
            manifest.get("failure") != original_failure):
        raise Phase4Error("historical Phase-4 campaign is not the known validator-only failure")
    expected_suite = PTW_TLB_SUITE if with_implicit_ptw_tlb else SUITE
    if (manifest.get("inputs_sha256") != sha256(source_inputs_path) or
            inputs.get("suite") != expected_suite or
            manifest.get("suite") != expected_suite):
        raise Phase4Error("historical Phase-4 inputs/manifest do not close")

    heads = inputs.get("heads", {})
    gitlinks = inputs.get("gitlinks", {})
    current_heads = {"vexiiriscv": git(repo, "rev-parse", "HEAD"),
                     "naxsoftware": git(nax, "rev-parse", "HEAD"),
                     "spike": git(repo / "ext/riscv-isa-sim", "rev-parse", "HEAD"),
                     "rvls": git(repo / "ext/rvls", "rev-parse", "HEAD")}
    _validate_revalidation_heads(current_heads, heads)
    if manifest.get("heads") != heads:
        raise Phase4Error("historical repository HEADs differ between records")
    if (gate_runner.indexed_gitlinks(repo) != gitlinks or
            manifest.get("gitlinks") != gitlinks):
        raise Phase4Error("historical/current top-level gitlinks differ")
    top_index = git(repo, "ls-files", "-s", "ext/NaxSoftware",
                    "ext/riscv-isa-sim", "ext/rvls")
    if inputs.get("top_index_gitlinks") != top_index:
        raise Phase4Error("historical top-level gitlink index text differs")
    committed_source = _committed_source_fingerprint(nax, heads["naxsoftware"])
    if committed_source != inputs.get("source"):
        raise Phase4Error("historical tracked source fingerprint does not match tested HEAD")

    phase2_provenance, artifact_rows, _ = _verify_phase2(bench, phase2_dir)
    if phase2_provenance != inputs.get("phase2"):
        raise Phase4Error("Phase-2 frozen inputs differ from Phase-4 recorded provenance")
    phase3_provenance, reused_list = _phase3_reused_sources(
        repo, bench, phase3_dir, artifact_rows, heads, gitlinks,
        reparse_console=False, phase2_dir=phase2_dir,
        with_implicit_ptw_tlb=with_implicit_ptw_tlb)
    if phase3_provenance != inputs.get("phase3_gate"):
        raise Phase4Error("Phase-3 gate inputs differ from Phase-4 recorded provenance")
    reused = {(row["metadata"]["pattern"], 2,
               row["metadata"]["backend"]): row for row in reused_list}

    if (manifest.get("e0_barrier") != "PASS" or
            manifest.get("e1_barrier") != "PASS" or
            manifest.get("e0_pair_groups") != 9 or
            manifest.get("e1_pair_groups") != 9 or
            manifest.get("e0_reused_groups") != 3 or
            len(manifest.get("pair_groups", [])) != 15 or
            len(manifest.get("executed_sources", [])) != 39 or
            len(manifest.get("sources", [])) != 36):
        raise Phase4Error("historical Phase-4 source/pair/barrier counts are incomplete")
    expected_schedule = dry_run()
    params = input_matrix.get("parameters", {})
    if (params.get("simulation_seed") != 2 or params.get("workload_seeds") != list(SEEDS) or
            params.get("warmups") != 1 or params.get("measured_repetitions") != 5 or
            params.get("trace") != "disabled" or params.get("cycle_limit") != 2_000_000_000 or
            params.get("hart_count") != 1 or params.get("tracked_pages") != 128 or
            params.get("operations") != 512 or
            params.get("dbus_ready_factor") != "1.01" or
            params.get("memory_latency") != 0 or
            input_matrix.get("schema") != "shdlt-h1-random-phase4-input-matrix-v1" or
            params.get("host_timeout_seconds") != manifest.get("host_timeout_seconds") or
            params.get("jobs") != manifest.get("jobs")):
        raise Phase4Error("historical Phase-4 execution configuration differs")
    if with_implicit_ptw_tlb and (
            inputs.get("with_implicit_ptw_tlb") is not True or
            params.get("effective_dut_cycle_limit") != 2_000_000_000 or
            params.get("fail_after_simulation_steps") != 20_000_000_000 or
            params.get("clock_period_simulation_steps") != 10 or
            inputs.get("spinal_verilator_flags") !=
            phase3_provenance.get("spinal_verilator_flags") or
            inputs.get("makeflags") != phase3_provenance.get("makeflags")):
        raise Phase4Error("historical PTW-TLB simulation contract differs")
    expected_sequences = {}
    frozen_inputs = {}
    for pattern in PATTERNS:
        for seed in SEEDS:
            frozen = report.load_input(
                files.path("random.phase1", bench) / f"{pattern}-ws{seed}")
            frozen_inputs[(pattern, seed)] = frozen
            expected_sequences[(pattern, seed)] = frozen
    artifact_map = _artifact_index(artifact_rows)
    recorded_artifacts = input_matrix.get("artifacts", [])
    if len(recorded_artifacts) != len(artifact_rows):
        raise Phase4Error("historical input matrix artifact list is incomplete")
    for row in artifact_rows:
        key = (row["pattern"].lower(), row["workload_seed"], row["backend"])
        recorded = next((item for item in recorded_artifacts
                         if (item["pattern"].lower(), item["workload_seed"],
                             item["backend"]) == key), None)
        if recorded != row:
            raise Phase4Error(f"historical input matrix artifact drift: {key}")
    for (pattern, seed), frozen in expected_sequences.items():
        sequence = input_matrix.get("sequences", {}).get(f"{pattern}:ws{seed}")
        if (not sequence or sequence.get("sequence_sha256") !=
                frozen["sequence_sha256"] or sequence.get("offline_oracle") !=
                frozen["oracle"]):
            raise Phase4Error(f"historical sequence/oracle drift: {pattern} ws{seed}")

    expected_epoch = {}
    reused_keys = set()
    for block in ("E0", "E1"):
        for group in phase4_groups(block):
            for backend in BACKENDS:
                key = (block, group["pattern"], group["workload_seed"], backend)
                if block == "E0" and group["workload_seed"] == 2:
                    reused_keys.add((group["pattern"], 2, backend))
                else:
                    expected_epoch[key] = None
    expected_reference_ids = {
        f"REFERENCE:{pattern}:ws{seed}" for pattern in PATTERNS for seed in SEEDS}
    expected_fresh_ids = {
        f"{block}:{pattern}:ws{seed}:{backend}"
        for block in ("E0", "E1") for pattern in PATTERNS for seed in SEEDS
        for backend in BACKENDS
        if not (block == "E0" and seed == 2)}
    expected_reused_ids = {
        f"E0:{pattern}:ws2:{backend}"
        for pattern in PATTERNS for backend in BACKENDS}
    execution_rows = manifest["executed_sources"]
    execution_by_id = {row.get("source_id"): row for row in execution_rows}
    if len(execution_by_id) != len(execution_rows) or \
            set(execution_by_id) != expected_fresh_ids | expected_reference_ids:
        raise Phase4Error("historical executed-source identity set is incomplete/duplicated")
    fresh_manifest = {row.get("source_id"): row for row in manifest["sources"]
                      if row.get("metadata")}
    reused_manifest = {row.get("source_id") for row in manifest["sources"]
                       if row.get("reused")}
    if (set(fresh_manifest) != expected_fresh_ids or
            reused_manifest != expected_reused_ids):
        raise Phase4Error("historical campaign source ledger identity set differs")

    epoch_results: dict[tuple[str, str, int, str], dict] = {}
    reference_results: dict[tuple[str, int], dict] = {}
    for source_id, execution in execution_by_id.items():
        result = _verify_existing_source(repo, source_output, execution,
                                         inputs, artifact_map, frozen_inputs,
                                         manifest["host_timeout_seconds"])
        metadata = result["metadata"]
        if (source_id in fresh_manifest and
                fresh_manifest[source_id].get("metadata") != result["raw_metadata"]):
            raise Phase4Error(f"manifest embedded metadata differs: {source_id}")
        if metadata.get("backend") == "no-tracking":
            key = (metadata["pattern"], metadata["workload_seed"])
            if key in reference_results:
                raise Phase4Error(f"duplicate reference source: {key}")
            reference_results[key] = result
        else:
            key = (metadata["block"], metadata["pattern"],
                   metadata["workload_seed"], metadata["backend"])
            if key not in expected_epoch or key in epoch_results:
                raise Phase4Error(f"unexpected/duplicate architecture source: {key}")
            epoch_results[key] = result
    if set(epoch_results) != set(expected_epoch) or \
            set(reference_results) != {(pattern, seed) for pattern in PATTERNS
                                       for seed in SEEDS}:
        raise Phase4Error("historical source result set does not close")

    for (pattern, seed, backend), reused_row in reused.items():
        key = ("E0", pattern, seed, backend)
        if key in epoch_results or seed != 2:
            raise Phase4Error(f"duplicate/unexpected reused source: {key}")
        artifact = artifact_map[(pattern, seed, backend)]
        metadata = reused_row["metadata"]
        if (metadata.get("status") != "passed" or
                metadata.get("elf_sha256") != artifact["elf_sha256"] or
                metadata.get("guest_sha256") != artifact["guest_sha256"] or
                metadata.get("timed_window_sha256") != artifact["timed_window_sha256"] or
                metadata.get("sequence_sha256") != artifact["sequence_sha256"]):
            raise Phase4Error(f"reused Phase-3 source identity differs: {key}")
        group = next(group for group in phase4_groups("E0")
                     if group["pattern"] == pattern and group["workload_seed"] == seed)
        epoch_results[key] = _reused_result(reused, group, backend)
    if len(epoch_results) != 36:
        raise Phase4Error("architecture sources do not close to 36")

    expected_groups = {(block, pattern, seed): next(
        group for group in phase4_groups(block)
        if group["pattern"] == pattern and group["workload_seed"] == seed)
        for block in ("E0", "E1") for pattern in PATTERNS for seed in SEEDS}
    stored_pairs = {}
    for stored in manifest["pair_groups"]:
        group = stored.get("group", {})
        key = (group.get("block"), group.get("pattern"), group.get("workload_seed"))
        if key not in expected_groups or key in stored_pairs or \
                stored.get("status") != "PASS" or stored.get("measured_pair_count") != 5:
            raise Phase4Error(f"historical pair group identity/status differs: {key}")
        stored_pairs[key] = stored
    expected_stored_pairs = set(expected_groups) - {
        ("E0", pattern, 2) for pattern in PATTERNS}
    if set(stored_pairs) != expected_stored_pairs:
        raise Phase4Error("historical pair-group closure is incomplete")

    pair_closure = []
    for key, group in expected_groups.items():
        first = epoch_results[(group["block"], group["pattern"],
                               group["workload_seed"], group["backend_order"][0])]
        second = epoch_results[(group["block"], group["pattern"],
                                group["workload_seed"], group["backend_order"][1])]
        pair = verify_backend_pair(group, first, second)
        if key in stored_pairs and pair != stored_pairs[key]:
            raise Phase4Error(f"stored pair closure differs when recomputed: {key}")
        pair_closure.append(pair)
    if (len(pair_closure) != 18 or
            sum(item["measured_pair_count"] for item in pair_closure) != 90):
        raise Phase4Error("corrected backend pair closure is not 18 groups/90 repetitions")

    for (pattern, seed), reference_result in reference_results.items():
        matched = [value for value in epoch_results.values()
                   if value["metadata"]["pattern"] == pattern and
                   value["metadata"]["workload_seed"] == seed]
        _validate_reference(reference_result, matched)
    if len(reference_results) != 9:
        raise Phase4Error("NO_TRACKING reference count does not close to nine")

    output.mkdir(parents=True)
    output_inputs = {
        "schema": "shdlt-h1-random-phase4-corrected-closure-inputs-v1",
        "validation_method": "OFFLINE_REVALIDATION",
        "simulations_executed": 0,
        "original_campaign": str(source_output),
        "original_campaign_status": "FAIL_PRESERVED",
        "original_failure": original_failure,
        "original_inputs_sha256": sha256(source_inputs_path),
        "original_manifest_sha256": sha256(source_manifest_path),
        "original_results_sha256": sha256(source_results_path),
        "heads": heads, "gitlinks": gitlinks,
        "analysis_heads": current_heads,
        "committed_source_fingerprint": committed_source,
        "phase2": phase2_provenance, "phase3_gate": phase3_provenance,
        "execution_layout_symbols": list(EXECUTION_LAYOUT_SYMBOLS),
        "campaign_tool_sha256": sha256(Path(__file__)),
        "phase4_source_count": len(execution_rows),
    }
    if with_implicit_ptw_tlb:
        output_inputs.update(with_implicit_ptw_tlb=True, suite=PTW_TLB_SUITE,
                             spinal_verilator_flags=inputs.get(
                                 "spinal_verilator_flags"),
                             makeflags=inputs.get("makeflags"))
    atomic_json(output / "inputs.json", output_inputs)
    reference_doc = {
        "schema": "shdlt-h1-random-reference-results-v1",
        "status": "PASS", "source_count": 9,
        "raw_samples": 54, "measured_samples": 45,
        "timing_scope": "GUEST_WORKLOAD_ONLY",
        "comparison_role": "REFERENCE_ONLY",
        "sources": [{"source_id": value["metadata"]["source_id"],
                     "metadata_sha256": value["metadata_sha256"],
                     "report_sha256": value["report_sha256"],
                     "console_sha256": value["console_sha256"],
                     "execution_layout_sha256":
                         value["metadata"]["execution_layout_sha256"]}
                    for _, value in sorted(reference_results.items())]}
    atomic_json(output / "reference/reference-results.json", reference_doc)
    pair_doc = {"schema": "shdlt-h1-random-phase4-pair-closure-v1",
                "status": "PASS", "groups": pair_closure,
                "group_count": 18, "measured_pair_count": 90,
                "performance_metrics": "NOT_ANALYZED_IN_PHASE4"}
    atomic_json(output / "campaign/pair-closure.json", pair_doc)
    review_lines = [
        "# Phase 4 Corrected Offline Closure", "",
        "Status: PASS (offline evidence closure; no simulation was run).", "",
        ("The original Phase-4 campaign remains FAIL in its original directory. "
         "Its final failure was a validator omission: E0 seed-2 architecture "
         "sources had been explicitly reused from the passing Phase-3 gate and "
         "recorded as reused ledger rows without embedding fresh-source metadata. "
         "The NO_TRACKING matcher therefore saw only the two E1 rows. The TLB "
         "campaign's phase-3 provenance and all six reused source artifacts were "
         "hash-checked; their stored reports were included in this offline closure." if with_implicit_ptw_tlb else
         "The original Phase-4 campaign remains FAIL in its original directory. Its failure was the cross-profile comparison of the full ELF symbol-address hash. The random-input descriptor is profile metadata placed after profile-dependent `.text`; it moved while the guest code, timed window, workload input, page/data layout, PTE layout and executable symbols used for the tested path stayed identical. The corrected validator retains the full address hash for artifact identity and compares a separately named execution-layout hash over shared runtime/workload symbols. Phase-3 reused reports were hash-checked and their stored normalized samples checked without reparsing consoles."),
        "The corrected validator requires every NO_TRACKING reference to match exactly four sources: E0/E1 × WP_DIRTY/SHDLT, including reused E0 rows.",
        "", "- Architecture closure: 36 sources, 216 raw samples, 180 measured samples, 18 backend groups and 90 measured WP/SHDLT pairs.",
        "- Fresh Phase-4 sources: 30 epoch sources plus 9 NO_TRACKING references; six E0 seed-2 epoch sources were reused from the passing Phase-3 gate.",
        "- NO_TRACKING remains `GUEST_WORKLOAD_ONLY / REFERENCE_ONLY`: 9 sources, 54 raw and 45 measured samples.",
        "- Primary trace collection: disabled / NOT_COLLECTED; this closure does not claim physical lifecycle evidence.",
        "- Timing and functional checks were performed against hash-closed stored reports; consoles were hash-verified but not reparsed.",
        "- No TestBench/RVLS process, ELF build, or new measurement was launched.",
        "", "Next stop: `H1_RANDOM_COMPARISON_READY`.", ""]
    review_path = output / "PHASE4_CORRECTED_REVIEW.md"
    review_path.write_text("\n".join(review_lines))
    verdict = {
        "schema": "shdlt-h1-random-phase4-corrected-closure-results-v1",
        "status": "PASS", "validation_method": "OFFLINE_REVALIDATION",
        "simulations_executed": 0,
        "original_campaign_status": "FAIL_PRESERVED",
        "original_failure": original_failure,
        "architecture_sources": 36, "architecture_raw_samples": 216,
        "architecture_measured_samples": 180, "backend_groups": 18,
        "measured_backend_pairs": 90,
        "phase4_fresh_epoch_sources": 30, "reused_phase3_epoch_sources": 6,
        "reference_sources": 9, "reference_raw_samples": 54,
        "reference_measured_samples": 45,
        "trace_status": "NOT_COLLECTED", "console_reparsed": False,
        "timing_contract": "PASS", "functional_oracles": "PASS",
        "next_stop": "H1_RANDOM_COMPARISON_READY",
    }
    if with_implicit_ptw_tlb:
        verdict.update(with_implicit_ptw_tlb=True, suite=PTW_TLB_SUITE)
    verdict["output_sha256"] = {
        str(path.relative_to(output)): sha256(path)
        for path in sorted(output.rglob("*")) if path.is_file()}
    atomic_json(output / "results.json", verdict)
    return verdict


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --plan PLAN --root ROOT --output STATE")
