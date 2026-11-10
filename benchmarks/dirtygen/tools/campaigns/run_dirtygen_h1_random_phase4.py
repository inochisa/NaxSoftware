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

from tools.audits import audit_dirtygen_h1_random_elf as static
from tools.reporting import dirtygen_h1_random_report as report
from tools.trace import dirtygen_h1_random_trace as trace_check
from tools.inputs import prepare_dirtygen_h1_random_phase2 as phase2
from tools.campaigns import run_dirtygen_h1_random_gate as gate_runner
from tools.campaigns import run_dirtygen_wp_epoch_gate as old_gate
from tools.reporting import dirtygen_wp_epoch_timing_report as timing


SUITE = "h1-random-architecture-reference"
PTW_TLB_SUITE = "h1-random-architecture-reference-implicit-ptw-tlb"
PTW_TLB_ROOT_RELATIVE = Path(
    "build/wp-dirty/h1-random-burst-implicit-ptw-tlb-v1-20261018")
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
PHASE3_ADDED_PATHS = {
    "benchmarks/dirtygen/tools/campaigns/run_dirtygen_h1_random_phase4.py",
    "benchmarks/dirtygen/tests/test_dirtygen_h1_random_phase4.py",
}
PHASE3_VALIDATOR_FIX_PATHS = {
    "benchmarks/dirtygen/tools/reporting/dirtygen_h1_random_report.py",
    "benchmarks/dirtygen/tests/test_dirtygen_h1_random_firmware_tools.py",
}
PTW_TLB_PHASE4_FIX_PATHS = {
    "benchmarks/dirtygen/tools/campaigns/run_dirtygen_h1_random_phase4.py",
    "benchmarks/dirtygen/tests/test_dirtygen_h1_random_phase4.py",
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
            bench / "build/wp-dirty/h1-random-burst-v1-20261010/phase1-sequences/"
            f"{item['pattern']}-ws2")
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
    validation_profile, rearm_impl_id = _profile_metadata(
        item["backend"], artifact)
    mode = "architecture"
    with_ptw_tlb = inputs.get("with_implicit_ptw_tlb") is True
    argv = gate_runner.command(repo, artifact, mode, name, with_ptw_tlb,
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
            "source_id": source_id, "status": "running",
            "suite": inputs.get("suite", SUITE),
            **item, "trace_mode": trace_mode,
            "trace_requested": trace_mode == "required",
            "trace_generated": False, "elf": str(artifact["elf"]),
            "elf_sha256": artifact["elf_sha256"],
            "guest_sha256": artifact["guest_sha256"],
            "timed_window_sha256": artifact["timed_window_sha256"],
            "sequence_sha256": artifact["sequence_sha256"],
            "layout_sha256": digest(artifact["addresses"]),
            "execution_layout_sha256": execution_layout_sha256(
                artifact["addresses"]),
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
            "makeflags": env.get("MAKEFLAGS"),
            "host_timeout_seconds": timeout,
            "simulation_seed": 2, "workload_seed": item["workload_seed"],
            "started_at": datetime.now(timezone.utc).isoformat(),
            "started_monotonic_ns": time.monotonic_ns()}
    if with_ptw_tlb:
        meta.update(with_implicit_ptw_tlb=True,
                    fail_after_simulation_steps=(
                        gate_runner.PTW_TLB_FAIL_AFTER_SIM_STEPS),
                    clock_period_simulation_steps=(
                        gate_runner.TESTBENCH_CLOCK_PERIOD_SIM_STEPS),
                    effective_dut_cycle_limit=(
                        gate_runner.PTW_TLB_EFFECTIVE_CYCLE_LIMIT),
                    makeflags=env.get("MAKEFLAGS"))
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
                         timeout: int, jobs: int,
                         reuse_seed2: bool = True,
                         reusable_groups: set[tuple[str, int]] | None = None
                         ) -> tuple[list[dict], PairFailure | None]:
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
                # Reuse only when the tested model configuration is identical.
                reuse_group = (
                    (group["pattern"], group["workload_seed"]) in reusable_groups
                    if reusable_groups is not None else
                    reuse_seed2 and group["block"] == "E0" and
                    group["workload_seed"] == 2)
                if reuse_group and group["block"] == "E0":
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
    phase_root = bench / "build/wp-dirty/h1-random-burst-v1-20261010"
    source_output = source_output.resolve()
    output = output.resolve()
    if output.exists():
        raise Phase4Error(f"refusing to overwrite corrected closure {output}")
    if not source_output.is_dir() or source_output == output:
        raise Phase4Error("historical campaign directory is missing or aliases output")
    phase2_dir = (phase2_dir or phase_root / "phase2-final-v10").resolve()
    phase3_dir = (phase3_dir or (
        bench / PTW_TLB_ROOT_RELATIVE / "phase3-functional-gate"
        if with_implicit_ptw_tlb else
        phase_root / "phase3-functional-gate-rerun1")).resolve()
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
                phase_root / "phase1-sequences" / f"{pattern}-ws{seed}")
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


def run(repo: Path, output: Path, host_timeout: int = 14400,
        jobs: int = 2, phase2_dir: Path | None = None,
        phase3_dir: Path | None = None,
        with_implicit_ptw_tlb: bool = False) -> int:
    repo = repo.resolve()
    bench = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    nax = repo / "ext/NaxSoftware"
    phase0_root = bench / "build/wp-dirty/h1-random-burst-v1-20261010"
    phase2_dir = (phase2_dir or phase0_root / "phase2-final-v10").resolve()
    if phase3_dir is None:
        phase3_dir = ((bench / PTW_TLB_ROOT_RELATIVE / "phase3-functional-gate")
                      if with_implicit_ptw_tlb else
                      phase0_root / "phase3-functional-gate-rerun1")
    phase3_dir = phase3_dir.resolve()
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
        repo, bench, phase3_dir, artifact_rows, heads, gitlinks,
        phase2_dir=phase2_dir,
        with_implicit_ptw_tlb=with_implicit_ptw_tlb)
    reused = {(row["metadata"]["pattern"], 2, row["metadata"]["backend"]): row
              for row in reused_list}
    if with_implicit_ptw_tlb and len(reused) not in (0, 6):
        # Reuse is all-or-nothing at the three E0/seed-2 pair level, ensuring
        # no backend pair contains one gate source and one new source.
        reused = {}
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
    input_matrix = {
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
    }
    suite = PTW_TLB_SUITE if with_implicit_ptw_tlb else SUITE
    spinal_flags = os.environ.get("SPINAL_VERILATOR_FLAGS")
    makeflags = os.environ.get("MAKEFLAGS")
    if with_implicit_ptw_tlb and (
            spinal_flags != phase3_provenance.get("spinal_verilator_flags") or
            makeflags != phase3_provenance.get("makeflags")):
        raise Phase4Error("PTW-TLB gate and campaign host parallelism differ")
    inputs = {"schema": "shdlt-h1-random-phase4-inputs-v1",
              "suite": suite,
              "heads": heads, "gitlinks": gitlinks,
              "source": source,
              "phase2": phase2_provenance, "phase3_gate": phase3_provenance,
              "top_index_gitlinks": git(repo, "ls-files", "-s", "ext/NaxSoftware",
                                         "ext/riscv-isa-sim", "ext/rvls"),
              "host": {"platform": platform.platform(),
                       "python": platform.python_version()},
              "spinal_verilator_flags": spinal_flags,
              "schedule": dry_run(with_implicit_ptw_tlb), "output": str(output)}
    if with_implicit_ptw_tlb:
        input_matrix["parameters"].update(
            fail_after_simulation_steps=(
                gate_runner.PTW_TLB_FAIL_AFTER_SIM_STEPS),
            clock_period_simulation_steps=(
                gate_runner.TESTBENCH_CLOCK_PERIOD_SIM_STEPS),
            effective_dut_cycle_limit=(
                gate_runner.PTW_TLB_EFFECTIVE_CYCLE_LIMIT))
        inputs.update(with_implicit_ptw_tlb=True,
                      cpu_option="--with-implicit-ptw-tlb",
                      makeflags=makeflags)
    atomic_json(output / "input-matrix.json", input_matrix)
    atomic_json(output / "inputs.json", inputs)
    input_hash = sha256(output / "inputs.json")
    groups = phase4_groups("E0") + phase4_groups("E1")
    reused_count = len(reused)
    new_architecture_processes = 36 - reused_count
    initial_manifest = {"schema": "shdlt-h1-random-phase4-campaign-v1",
                        "status": "INITIALIZING", "suite": suite,
                        "inputs_sha256": input_hash, "source_sha256": source["sha256"],
                        "heads": heads, "gitlinks": gitlinks,
                        "host_timeout_seconds": host_timeout, "jobs": jobs,
                        "trace_mode": "disabled", "e0_barrier": "pending",
                        "e1_barrier": "pending", "sources": [],
                        "expected_architecture_sources": 36,
                        "phase4_architecture_processes": new_architecture_processes,
                        "reused_phase3_sources": reused_count,
                        "reference_sources": 9,
                        "started_at": datetime.now(timezone.utc).isoformat()}
    if with_implicit_ptw_tlb:
        initial_manifest["with_implicit_ptw_tlb"] = True
    manifest_path = output / "campaign/manifest.json"
    atomic_json(manifest_path, initial_manifest)
    manifest = ManifestState(manifest_path, initial_manifest)
    try:
        for block in ("E0", "E1"):
            manifest.update(status=f"RUNNING_{block}", current_block=block)
            selected_groups = phase4_groups(block)
            reusable_groups = {
                (pattern, 2) for pattern in PATTERNS
                if all((pattern, 2, backend) in reused for backend in REUSE_BACKENDS)
            }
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
                inputs, host_timeout, jobs,
                reuse_seed2=bool(reusable_groups),
                reusable_groups=reusable_groups)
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
        epoch_sources = _include_reused_epoch_sources(epoch_sources, reused)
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
            if group["workload_seed"] == 2 and all(
                    (group["pattern"], 2, backend) in reused
                    for backend in group["backend_order"]):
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
                   "reused_gate_architecture_sources": reused_count,
                   "new_architecture_processes": new_architecture_processes,
                   "architecture_raw_samples": 216,
                   "architecture_measured_samples": 180,
                   "backend_pairings": 90,
                   "reference_sources": 9, "reference_raw_samples": 54,
                   "reference_measured_samples": 45,
                   "phase4_new_processes": new_architecture_processes + 9,
                   "gate_processes_historically": 12,
                   "unique_gate_plus_phase4_processes":
                       12 + new_architecture_processes + 9,
                   "primary_trace_sources": 0,
                   "reused_rvls_samples": 0,
                   "next_stop": "H1_RANDOM_COMPARISON_READY"}
        if with_implicit_ptw_tlb:
            verdict.update(suite=suite, with_implicit_ptw_tlb=True)
        atomic_json(output / "results.json", verdict)
        lines = ["# H1 Random Architecture and NO_TRACKING Phase 4",
                 "", "Status: PASS.", "",
                 "- Architecture: 36 unique sources, 216 raw, 180 measured, 90 WP/SHDLT repetition pairs.",
                 f"- Reused {reused_count} matching Phase-3 E0 architecture sources; launched {new_architecture_processes} additional architecture processes.",
                 "- NO_TRACKING: 9 fresh reference processes, 54 raw, 45 measured; guest-workload-only and reference-only.",
                 f"- Phase-4 newly launched total: {new_architecture_processes + 9} processes. Including the 12 gate processes: {21 + new_architecture_processes} unique fresh processes.",
                 "- Main architecture and references collected no trace. No RVLS timing was reused.",
                 "- Pair closure verifies the common functional signature; performance statistics are reserved for Phase 5.",
                 "", f"NaxSoftware tested HEAD: `{heads['naxsoftware']}`.",
                 f"Phase-3 gate results SHA-256: `{phase3_provenance['gate_results_sha256']}`.",
                 f"Phase-4 input SHA-256: `{input_hash}`.",
                 "", "Next stop: `H1_RANDOM_COMPARISON_READY`."]
        if with_implicit_ptw_tlb:
            lines.insert(5, "- Shadow implicit PTW TLB enabled with `--with-implicit-ptw-tlb`.")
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
    parser_cli.add_argument("--revalidate-existing", type=Path,
                            help="offline-close a known Phase-4 layout-validator failure")
    parser_cli.add_argument("--host-timeout-seconds", type=int, default=14400)
    parser_cli.add_argument("--jobs", type=int, choices=(1, 2), default=2)
    parser_cli.add_argument("--with-implicit-ptw-tlb", action="store_true")
    parser_cli.add_argument("--dry-run", action="store_true")
    args = parser_cli.parse_args(argv)
    if args.dry_run:
        print(json.dumps(dry_run(args.with_implicit_ptw_tlb), indent=2,
                         sort_keys=True))
        return 0
    repo = args.repo.resolve()
    bench = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    root = bench / "build/wp-dirty/h1-random-burst-v1-20261010"
    if args.revalidate_existing:
        output = (args.output or root /
                  "phase4-architecture-reference-20261010-corrected-closure-20261011")
        try:
            result = revalidate_existing(
                repo, args.revalidate_existing, output, args.phase2, args.phase3,
                args.with_implicit_ptw_tlb)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        except (Phase4Error, static.AuditError, report.RandomReportError,
                OSError, json.JSONDecodeError, subprocess.CalledProcessError,
                ValueError, KeyError) as error:
            print(f"H1 random Phase 4 offline revalidation: FAIL: {error}",
                  file=sys.stderr)
            return 1
    default_output = ((bench / PTW_TLB_ROOT_RELATIVE /
                       "phase4-architecture-reference")
                      if args.with_implicit_ptw_tlb else
                      root / "phase4-architecture-reference-20261010")
    output = args.output or default_output
    try:
        return run(repo, output, args.host_timeout_seconds, args.jobs,
                   args.phase2, args.phase3, args.with_implicit_ptw_tlb)
    except (Phase4Error, static.AuditError, report.RandomReportError,
            OSError, json.JSONDecodeError, subprocess.CalledProcessError,
            ValueError, KeyError) as error:
        print(f"H1 random Phase 4: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
