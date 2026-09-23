#!/usr/bin/env python3
"""Classify measured and source-visible WP/SHDLT dirty-epoch costs.

This is deliberately a read-only, post-processing audit.  It consumes the
Phase A paired samples and the Phase B timing-window proof; it neither reparses
UART output nor estimates/subtracts unmeasured costs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import analyze_dirtygen_wp_cost_attribution as phase_a
import dirtygen_wp_epoch_compare as compare
import run_dirtygen_wp_epoch_gate as gate


SCHEMA = "shdlt-wp-cost-component-classification-v1"
RESULT_SCHEMA = "shdlt-wp-cost-attribution-phase-c-results-v1"
VALUES = (1, 8, 32, 128)
BACKENDS = ("wp-dirty", "shdlt")
PHASES = ("workload", "quiesce", "discover", "normalize", "harvest",
          "rearm", "hfence", "backend_reset", "resume", "pause", "epoch")
CATEGORIES = (
    "MECHANISM_REQUIRED",
    "CURRENT_SOFTWARE_INTERFACE",
    "TEST_VALIDATION",
    "FIXED_FRAMEWORK",
)


class CostComponentError(RuntimeError):
    pass


def _hash_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _hash(path: Path) -> str:
    if not path.is_file():
        raise CostComponentError(f"input does not exist: {path}")
    return gate.sha256(path)


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise CostComponentError(f"cannot load {path}: {error}") from error
    if not isinstance(value, dict):
        raise CostComponentError(f"{path} is not a JSON object")
    return value


def _git_blob(repo: Path, head: str, path: str) -> bytes:
    try:
        return subprocess.check_output(
            ("git", "-C", str(repo), "show", f"{head}:{path}"))
    except (OSError, subprocess.CalledProcessError) as error:
        raise CostComponentError(
            f"cannot read tested blob {head}:{path}: {error}") from error


def _line(text: str, needle: str) -> int:
    matches = [number for number, value in enumerate(text.splitlines(), 1)
               if needle in value]
    if len(matches) != 1:
        raise CostComponentError(
            f"source anchor {needle!r} occurs {len(matches)} times")
    return matches[0]


def _reference(path: str, text: str, start: str,
               end: str | None = None) -> dict[str, Any]:
    first = _line(text, start)
    last = first if end is None else _line(text, end)
    if last < first:
        raise CostComponentError(f"source range is reversed in {path}")
    return {"path": path, "line_start": first, "line_end": last,
            "start_anchor": start, "end_anchor": end or start}


def _validate_phase_inputs(phase_a_dir: Path, phase_b_dir: Path) \
        -> tuple[dict[str, Any], dict[str, Any], dict[str, Any],
                 dict[str, Any]]:
    a_results_path = phase_a_dir / "phase-a-results.json"
    a_results = _load(a_results_path)
    if a_results.get("status") != "PASS":
        raise CostComponentError("Phase A did not pass")
    for name in ("paired-samples.json", "summary.json", "phase-a-table.md"):
        expected = a_results.get("artifacts", {}).get(name)
        if not isinstance(expected, str) or _hash(phase_a_dir / name) != expected:
            raise CostComponentError(f"Phase A artifact hash differs: {name}")
    paired = _load(phase_a_dir / "paired-samples.json")
    summary = _load(phase_a_dir / "summary.json")
    if paired.get("status") != "PASS" or len(paired.get("rows", [])) != 40:
        raise CostComponentError("Phase A paired sample closure differs")

    b_path = phase_b_dir / "timing-window-audit.json"
    timing = _load(b_path)
    if timing.get("status") != "PASS":
        raise CostComponentError("Phase B timing-window audit did not pass")
    if timing.get("inputs", {}).get("phase_a_results_sha256") != \
            _hash(a_results_path):
        raise CostComponentError("Phase B does not reference this Phase A")
    if timing.get("conclusions", {}).get(
            "wp_fault_handler_inside_workload_cycles") is not True:
        raise CostComponentError("Phase B did not prove handler cycle coverage")
    if timing.get("conclusions", {}).get(
            "wp_fault_handler_inside_workload_instret") is not True:
        raise CostComponentError("Phase B did not prove handler instret coverage")
    if timing.get("conclusions", {}).get(
            "terminal_ecall_inside_workload") is not False:
        raise CostComponentError("terminal ECALL timing classification differs")
    return a_results, paired, summary, timing


def _phase_evidence(paired: dict[str, Any]) -> list[dict[str, Any]]:
    rows = paired["rows"]
    result = []
    for value in VALUES:
        selected = [row for row in rows if row["value"] == value]
        if len(selected) != 10:
            raise CostComponentError(
                f"UNIQUE/{value} expected 10 pairings, got {len(selected)}")
        item: dict[str, Any] = {"value": value, "pairing_count": 10,
                                "backends": {}, "paired_deltas": {}}
        for backend in BACKENDS:
            item["backends"][backend] = {
                phase: compare.summarize(
                    [row[backend]["cycles"][phase] for row in selected])
                for phase in PHASES
            }
        for phase in ("quiesce", "discover", "normalize", "harvest",
                      "rearm", "hfence", "backend_reset", "resume", "pause"):
            values = [row["shdlt"]["cycles"][phase] -
                      row["wp-dirty"]["cycles"][phase] for row in selected]
            item["paired_deltas"][f"shdlt_minus_wp_{phase}"] = \
                compare.summarize(values)
        for row in selected:
            component_sum = sum(
                row["shdlt"]["cycles"][phase] -
                row["wp-dirty"]["cycles"][phase]
                for phase in ("quiesce", "harvest", "rearm", "hfence",
                              "backend_reset", "resume"))
            pause_delta = row["shdlt"]["cycles"]["pause"] - \
                row["wp-dirty"]["cycles"]["pause"]
            if component_sum != pause_delta:
                raise CostComponentError(
                    f"UNIQUE/{value} pause delta does not equal phase deltas")
        result.append(item)
    return result


def _source_evidence(repo: Path, vexii_repo: Path,
                     timing: dict[str, Any]) -> tuple[dict[str, str],
                                                      dict[str, Any]]:
    heads = timing["inputs"]["heads"]
    nax_head = heads["naxsoftware"]
    vexii_head = heads["vexiiriscv"]
    paths = {
        "perf": "benchmarks/dirtygen/src/dirtygen_perf_epoch.c",
        "epoch": "benchmarks/dirtygen/src/dirtygen_epoch.c",
        "wp": "benchmarks/dirtygen/src/dirtygen_wp_epoch.c",
        "guest": "benchmarks/dirtygen/src/dirtygen_perf.inc.S",
        "pte_update": "src/main/scala/vexiiriscv/memory/PteUpdatePlugin.scala",
    }
    texts: dict[str, str] = {}
    blobs: dict[str, Any] = {}
    for key, path in paths.items():
        origin = vexii_repo if key == "pte_update" else repo
        head = vexii_head if key == "pte_update" else nax_head
        blob = _git_blob(origin, head, path)
        texts[key] = blob.decode()
        blobs[path] = {"head": head, "sha256": _hash_bytes(blob)}

    # These anchors are the minimum semantic facts on which the classification
    # rests.  Missing/reordered anchors turn the audit into a hard failure.
    refs = {
        "guest_window": _reference(paths["guest"], texts["guest"],
            "dirtygen_perf_unique_timed_start:",
            "dirtygen_perf_timed_end:"),
        "wp_handler_checks": _reference(paths["perf"], texts["perf"],
            "uint64_t dirtygen_perf_wp_trap_dispatch(",
            "targeted_hfence(gpa &"),
        "terminal_freeze": _reference(paths["perf"], texts["perf"],
            "if (scause == CAUSE_VIRTUAL_SUPERVISOR_ECALL)",
            "dirtygen_perf_epoch_workload_end = frame->x[13];"),
        "phase_boundaries": _reference(paths["perf"], texts["perf"],
            "t_quiesce = read_cycle_ordered();",
            "t_resume = read_cycle_ordered();"),
        "outside_oracles": _reference(paths["perf"], texts["perf"],
            "build_expected_bitmap(sample->expected_bitmap);",
            "check_data(sample);"),
        "fixture": _reference(paths["perf"], texts["perf"],
            "void dirtygen_perf_fixture(",
            "void dirtygen_perf_activate(void)"),
        "log_copy": _reference(paths["epoch"], texts["epoch"],
            "uint64_t dirtygen_epoch_copy_log(",
            "return entries;"),
        "log_normalize": _reference(paths["epoch"], texts["epoch"],
            "void dirtygen_epoch_normalize_log(",
            "void dirtygen_epoch_rearm_from_bitmap("),
        "bitmap": _reference(paths["wp"], texts["wp"],
            "uint64_t dirtygen_wp_bitmap_record_atomic(",
            "return (previous & mask) == 0;"),
        "wp_normalize": _reference(paths["wp"], texts["wp"],
            "uint64_t dirtygen_wp_account_faults(",
            "return 1;"),
        "common_rearm": _reference(paths["wp"], texts["wp"],
            "void dirtygen_wp_rearm_from_bitmap(",
            "++metrics->readback_errors;"),
        "shdlt_hardware": _reference(paths["pte_update"], texts["pte_update"],
            "LOG_CHECK whenIsActive {",
            "logger.indexIncrease(request.virtualPPN, request.guest)"),
    }
    return texts, {"tested_blobs": blobs, "references": refs}


def _component(identifier: str, backend: str, category: str, window: str,
               operation: str, evidence_kind: str, metrics: list[str],
               reference: dict[str, Any], separable: bool,
               note: str) -> dict[str, Any]:
    if category not in CATEGORIES:
        raise CostComponentError(f"invalid cost category {category}")
    return {
        "id": identifier, "backend": backend, "category": category,
        "timing_window": window, "operation": operation,
        "cycle_evidence": {"kind": evidence_kind, "metrics": metrics,
                           "separately_quantifiable": separable},
        "source": reference, "note": note,
    }


def classify_costs(refs: dict[str, Any]) -> list[dict[str, Any]]:
    r = refs
    components = [
        _component("common-guest-loop", "both", "FIXED_FRAMEWORK",
            "workload", "Shared timestamp reads, UNIQUE store loop, loop control, and completion fence.",
            "COMBINED_WORKLOAD_ONLY", ["workload_cycles"], r["guest_window"], False,
            "The payload/window bytes are identical, but their common cost is not separately timed."),
        _component("wp-trap-update-retry", "wp-dirty", "MECHANISM_REQUIRED",
            "workload", "Guest-page fault/return, page location, PTE W|D transition, targeted HFENCE, sret, and store retry.",
            "COMBINED_WORKLOAD_ONLY", ["workload_cycles"], r["wp_handler_checks"], False,
            "Phase B proves inclusion; no per-fault sub-timer exists."),
        _component("wp-bitmap-publication", "wp-dirty", "CURRENT_SOFTWARE_INTERFACE",
            "workload", "Publish the dirty page into the benchmark canonical live bitmap with an atomic OR.",
            "COMBINED_WORKLOAD_ONLY", ["workload_cycles"], r["bitmap"], False,
            "Recording dirty identity is necessary; the atomic bitmap representation is this interface's choice."),
        _component("wp-handler-oracles", "wp-dirty", "TEST_VALIDATION",
            "workload", "Check register sentinel, cause/backend, precise PC/GPA, and full PTE state before and after AMO; update diagnostic counters.",
            "COMBINED_WORKLOAD_ONLY", ["workload_cycles"], r["wp_handler_checks"], False,
            "These checks execute once per fault inside the measured runtime and cannot be separated from the mechanism."),
        _component("shdlt-log-pte-update", "shdlt", "MECHANISM_REQUIRED",
            "workload", "Hardware capacity check, logger-store attempt, PTE CAS/retry, and INDEX commit after success.",
            "COMBINED_WORKLOAD_ONLY", ["workload_cycles"], r["shdlt_hardware"], False,
            "The architecture campaign collected neither physical trace nor a separately enabled HPM breakdown."),
        _component("terminal-transition", "both", "FIXED_FRAMEWORK",
            "quiesce", "Terminal ECALL trap/return-to-collector control transfer and ordered boundary read.",
            "DIRECT_MIXED_PHASE", ["quiesce_cycles"], r["terminal_freeze"], False,
            "Quiesce also contains backend freeze/publication work, so it is not a pure trap latency."),
        _component("terminal-backend-freeze", "both", "CURRENT_SOFTWARE_INTERFACE",
            "quiesce", "Clear logger EN, fence, and publish workload counters before collection.",
            "DIRECT_MIXED_PHASE", ["quiesce_cycles"], r["terminal_freeze"], False,
            "Direct quiesce cycles exist, but framework and interface portions share the phase."),
        _component("wp-discover", "wp-dirty", "CURRENT_SOFTWARE_INTERFACE",
            "discover", "Acquire and copy the two live-bitmap words into the retained canonical snapshot.",
            "DIRECT_PHASE", ["discover_cycles"], r["phase_boundaries"], True,
            "The measured phase also includes its ordered boundary read."),
        _component("shdlt-log-copy", "shdlt", "CURRENT_SOFTWARE_INTERFACE",
            "discover", "Read INDEX, cap it to capacity, and copy exactly [0, INDEX) into a private snapshot.",
            "DIRECT_PHASE", ["discover_cycles"], r["log_copy"], True,
            "This is the first software pass over committed log entries; boundary overhead is included."),
        _component("wp-normalize-bitmap", "wp-dirty", "CURRENT_SOFTWARE_INTERFACE",
            "normalize", "Popcount the canonical bitmap and derive unique/duplicate accounting.",
            "DIRECT_MIXED_PHASE", ["normalize_cycles"], r["wp_normalize"], False,
            "Interface work shares this phase with consistency checks."),
        _component("wp-normalize-checks", "wp-dirty", "TEST_VALIDATION",
            "normalize", "Cross-check handler-recorded unique/duplicate counters against the canonical bitmap.",
            "DIRECT_MIXED_PHASE", ["normalize_cycles"], r["wp_normalize"], False,
            "No timer separates this validation from bitmap accounting."),
        _component("shdlt-canonical-build", "shdlt", "CURRENT_SOFTWARE_INTERFACE",
            "normalize", "Traverse the copied log again and construct/deduplicate the canonical bitmap.",
            "DIRECT_MIXED_PHASE", ["normalize_cycles"], r["log_normalize"], False,
            "This is a second pass over entries; it shares the phase with validity checks and final popcount."),
        _component("shdlt-log-validation", "shdlt", "TEST_VALIDATION",
            "normalize", "Check reserved bits and GPA range, count invalid/duplicate entries, and popcount the result.",
            "DIRECT_MIXED_PHASE", ["normalize_cycles"], r["log_normalize"], False,
            "The existing normalize metric cannot split oracle cost from canonical conversion."),
        _component("common-rearm-write", "both", "MECHANISM_REQUIRED",
            "rearm", "For each canonical page, clear W|D for WP or D for SHDLT so the next epoch can rediscover it.",
            "DIRECT_MIXED_PHASE", ["rearm_cycles"], r["common_rearm"], False,
            "The write is mechanism work, but the phase includes validation below."),
        _component("common-rearm-validation", "both", "TEST_VALIDATION",
            "rearm", "Compare the full pre-state with frozen clean-PTE plus mask and read back the full clean PTE after the write.",
            "DIRECT_MIXED_PHASE", ["rearm_cycles"], r["common_rearm"], False,
            "These checks protect correctness; they are not separately timed and must not be subtracted."),
        _component("epoch-translation-maintenance", "both", "MECHANISM_REQUIRED",
            "hfence", "Execute local HFENCE.GVMA after the software PTE changes.",
            "DIRECT_PHASE", ["hfence_cycles"], r["phase_boundaries"], True,
            "The phase includes its ordered boundary read."),
        _component("backend-reset", "both", "CURRENT_SOFTWARE_INTERFACE",
            "backend_reset", "Reset INDEX/live bitmap and re-enable SHDLT logger for the next epoch.",
            "DIRECT_PHASE", ["backend_reset_cycles"], r["phase_boundaries"], True,
            "Backend-specific reset policy is directly bracketed."),
        _component("resume-publication", "both", "FIXED_FRAMEWORK",
            "resume", "Publish reset completion with a fence and take the final ordered boundary.",
            "DIRECT_PHASE", ["resume_cycles"], r["phase_boundaries"], True,
            "H1 has no multi-hart join, but retains the common resume protocol."),
        _component("post-epoch-functional-oracles", "both", "TEST_VALIDATION",
            "outside_epoch", "Build expected bitmap, compare canonical set, scan all 128 PTEs and all tracked data, and check logger/control sentinels.",
            "OUTSIDE_TIMED_RESULT", [], r["outside_oracles"], False,
            "These checks run after t_resume and affect neither workload, pause, nor epoch cycles."),
        _component("pre-workload-fixture", "both", "TEST_VALIDATION",
            "outside_epoch", "Initialize data sentinels, validate all initial PTEs, configure/read back the backend, and enter the guest.",
            "OUTSIDE_TIMED_RESULT", [], r["fixture"], False,
            "Fixture and activation precede the workload start timestamp."),
    ]
    if {item["category"] for item in components} != set(CATEGORIES):
        raise CostComponentError("cost category coverage is incomplete")
    if not all(any(item["backend"] in (backend, "both")
                   for item in components) for backend in BACKENDS):
        raise CostComponentError("backend classification coverage is incomplete")
    return components


def _fmt(value: float | int) -> str:
    return f"{value:g}" if isinstance(value, float) else str(value)


def make_report(evidence: list[dict[str, Any]],
                components: list[dict[str, Any]],
                timing: dict[str, Any], source: dict[str, Any]) -> str:
    lines = [
        "# Phase C: WP/SHDLT cost classification",
        "",
        "Status: **PASS**. This is an offline classification of the frozen Stage 11 H1 UNIQUE data. No console was replayed, no ELF was rebuilt, and no simulation was started.",
        "",
        "## Directly measured phase costs",
        "",
        "All numbers below are medians of the same ten E0/E1 measured pairings used by Phase A. `delta` is the median of per-pair `SHDLT - WP`, not a subtraction of independent medians.",
        "",
        "| pages | backend | workload | quiesce | discover | normalize | harvest | rearm | HFENCE | reset | resume | pause | epoch |",
        "|---:|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for item in evidence:
        for backend in BACKENDS:
            b = item["backends"][backend]
            cells = [_fmt(b[p]["median"]) for p in PHASES]
            lines.append(f"| {item['value']} | {backend} | " + " | ".join(cells) + " |")
        d = item["paired_deltas"]
        values = ["—"]
        for phase in ("quiesce", "discover", "normalize", "harvest",
                      "rearm", "hfence", "backend_reset", "resume", "pause"):
            values.append(_fmt(d[f"shdlt_minus_wp_{phase}"]["median"]))
        # delta has no standalone workload/epoch entry in this phase table.
        lines.append(f"| {item['value']} | paired delta | — | " +
                     " | ".join(values[1:4]) + " | " + values[4] + " | " +
                     " | ".join(values[5:]) + " | — |")
    lines += [
        "",
        "`discover + normalize = harvest` and the six pause components sum per sample. Medians from different columns are not required to add because each column is aggregated after pairing.",
        "",
        "The absolute rearm cost becomes dominant at 128 pages (WP 87,911; SHDLT 87,980 cycles), but is nearly common to both backends. The differential pause cost is instead dominated by SHDLT harvest: its paired median `SHDLT-WP` harvest penalty is 293, 1,541, 5,833, and 22,936 cycles for 1/8/32/128 pages.",
        "",
        "## Cost map",
        "",
        "A `DIRECT_MIXED_PHASE` entry shares one timer with another class and must not be added again. `COMBINED_WORKLOAD_ONLY` proves inclusion but does not isolate a sub-cost.",
        "",
        "| backend | window | category | operation | evidence | separable | tested source |",
        "|:---|:---|:---|:---|:---|:---:|:---|",
    ]
    for item in components:
        source_ref = "{path}:L{line_start}-L{line_end}".format(**item["source"])
        lines.append("| {backend} | {timing_window} | {category} | {operation} | {kind} | {sep} | `{source_ref}` |".format(
            **item, kind=item["cycle_evidence"]["kind"],
            sep="yes" if item["cycle_evidence"]["separately_quantifiable"] else "no",
            source_ref=source_ref))
    lines += [
        "",
        "## Answers established in Phase C",
        "",
        "### Validation inside and outside the measured epoch",
        "",
        "WP performs material test validation inside `workload_cycles`: register sentinel, cause/backend, exact store PC, GPA range, and full PTE-state checks before and after the atomic update. Those checks execute per fault and are inseparable from the current WP workload total. SHDLT performs its logger/PTE-update mechanism in hardware during the same guest window; no analogous software log parser runs in that window.",
        "",
        "The expected-bitmap comparison, complete 128-PTE readback, complete tracked-data scan, logger sentinel/control checks, and final status checks execute after `t_resume`. They do not affect `workload`, `pause`, or `epoch`. Initial data fill, initial PTE validation, backend configuration, and guest entry also precede the start timestamp.",
        "",
        "### SHDLT software processing passes",
        "",
        "SHDLT performs its logger-store attempt and PTE update in hardware during workload; a successful attempt becomes a valid entry when INDEX advances. After quiesce, software reads INDEX and copies `[0, INDEX)` once in `discover`; it then traverses that snapshot again in `normalize` to validate reserved bits/GPA, deduplicate, construct the canonical bitmap, and popcount it. The common rearm subsequently traverses set bitmap bits and touches their PTEs. Thus there are two software passes over the valid log representation plus a later pass over canonical dirty pages; there is no hidden PTE scan.",
        "",
        "### Rearm checks",
        "",
        "The rearm write is required to create the next dirty epoch. Full pre-state comparison and post-write readback are test correctness protections: they reject permission/PPN/RSW drift and incomplete clearing. Both are inside `rearm_cycles`, so current evidence measures the combined implementation and cannot quantify or remove the validation fraction.",
        "",
        "### What the existing data can and cannot quantify",
        "",
        "Direct phase evidence exists for quiesce, discover, normalize/harvest, rearm, epoch HFENCE, backend reset, and resume. The current run also measures total workload, pause, and epoch. It does **not** separately measure WP trap entry, full trap-frame traffic, handler validation, bitmap AMO, PTE AMO, fault HFENCE, `sret`, or retry. It likewise does not separate SHDLT log-store, CAS, retry/stall, INDEX update, or common guest-access cost. The main architecture campaign collected no physical trace and no separate SHDLT busy/CAS-stall counters; these quantities remain `NOT_COLLECTED`, not zero.",
        "",
        "## Phase C boundary",
        "",
        "The pause decomposition is now attributable at phase granularity. Runtime internals remain aggregate-only: source proves which operations are included, but not their individual cycle shares. Phase C therefore does not claim that any one WP handler check or SHDLT hardware state dominates runtime, and it does not subtract estimated validation cost from the formal results. Adjacent-size runtime scaling and the final runtime-versus-pause attribution are reserved for Phase D.",
        "",
        f"Timing proof: {timing['counts']['unique_elf_artifacts']}/8 ELF artifacts PASS; tested NaxSoftware `{timing['inputs']['heads']['naxsoftware']}` and VexiiRiscv `{timing['inputs']['heads']['vexiiriscv']}`.",
        f"Source evidence contains {len(source['tested_blobs'])} tested blobs and {len(source['references'])} checked ranges.",
        "",
    ]
    return "\n".join(lines)


def analyze(repo: Path, vexii_repo: Path, phase_a_dir: Path,
            phase_b_dir: Path) -> tuple[dict[str, Any], str]:
    a_results, paired, _summary, timing = _validate_phase_inputs(
        phase_a_dir, phase_b_dir)
    _texts, source = _source_evidence(repo, vexii_repo, timing)
    phase_evidence = _phase_evidence(paired)
    components = classify_costs(source["references"])
    classification = {
        "schema": SCHEMA, "status": "PASS",
        "scope": "H1 UNIQUE/1,8,32,128; Stage 11 architecture campaign",
        "inputs": {
            "phase_a_results": str(phase_a_dir / "phase-a-results.json"),
            "phase_a_results_sha256": _hash(
                phase_a_dir / "phase-a-results.json"),
            "phase_b_audit": str(phase_b_dir / "timing-window-audit.json"),
            "phase_b_audit_sha256": _hash(
                phase_b_dir / "timing-window-audit.json"),
            "campaign_manifest": a_results["inputs"]["campaign_manifest"],
            "campaign_manifest_sha256":
                a_results["inputs"]["campaign_manifest_sha256"],
        },
        "measurement_policy": {
            "direct_phase_values": "paired measured samples",
            "mixed_phase_entries_are_additive": False,
            "source_only_costs_subtracted": False,
            "physical_trace": "NOT_COLLECTED",
            "pte_cas_stall_cycles": None,
        },
        "phase_evidence": phase_evidence,
        "components": components,
        "source_evidence": source,
        "conclusions": {
            "wp_handler_validation_inside_workload": True,
            "post_epoch_full_oracles_inside_epoch": False,
            "shdlt_log_software_passes": 2,
            "canonical_page_rearm_pass": True,
            "rearm_prestate_and_readback_purpose": "TEST_VALIDATION",
            "runtime_subcomponents_separately_quantifiable": False,
            "pause_subphases_quantifiable": True,
            "phase_d_scaling_analysis_performed": False,
        },
    }
    return classification, make_report(
        phase_evidence, components, timing, source)


def write_outputs(output: Path, classification: dict[str, Any],
                  report: str) -> None:
    if output.exists():
        raise CostComponentError(f"refusing to overwrite output {output}")
    output.mkdir(parents=True)
    gate.atomic_json(output / "cost-classification.json", classification)
    (output / "phase-c-cost-classification.md").write_text(report)
    results = {
        "schema": RESULT_SCHEMA, "status": "PASS",
        "next_phase": "PHASE_D_READY",
        "counts": {
            "pairings": 40, "values": 4,
            "cost_components": len(classification["components"]),
            "cost_categories": len(CATEGORIES),
            "tested_source_blobs": len(
                classification["source_evidence"]["tested_blobs"]),
        },
        "checks": {
            "phase_a_input": "PASS", "phase_b_input": "PASS",
            "timed_cost_category_coverage": "PASS",
            "backend_coverage": "PASS",
            "paired_pause_component_identities": "40/40 PASS",
            "unmeasured_runtime_components": "SOURCE_ONLY_NOT_SUBTRACTED",
            "physical_diagnostics": "NOT_COLLECTED",
        },
        "artifacts": {
            name: _hash(output / name) for name in
            ("cost-classification.json", "phase-c-cost-classification.md")
        },
        "mutations": {
            "console_replayed": False, "elf_rebuilt": False,
            "testbench_started": False, "parser_modified": False,
            "comparison_modified": False, "timing_definition_modified": False,
            "original_results_modified": False,
        },
    }
    gate.atomic_json(output / "phase-c-results.json", results)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path,
                        default=Path(__file__).resolve().parents[3])
    parser.add_argument("--vexii-repo", type=Path)
    parser.add_argument("--phase-a", type=Path, required=True)
    parser.add_argument("--phase-b", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        repo = args.repo.resolve()
        vexii = (args.vexii_repo.resolve() if args.vexii_repo else
                 repo.parents[1])
        classification, report = analyze(
            repo, vexii, args.phase_a.resolve(), args.phase_b.resolve())
        write_outputs(args.output.resolve(), classification, report)
        return 0
    except (CostComponentError, OSError, KeyError, TypeError) as error:
        print(f"WP/SHDLT cost classification: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
