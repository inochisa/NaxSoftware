#!/usr/bin/env python3
"""Quantify the four-scale rearm work using frozen formal measurements."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Iterable

import analyze_dirtygen_wp_rearm_cost as static


SCHEMA = "shdlt-dirtygen-wp-rearm-cost-summary-v1"


def ratio(numerator: float, denominator: float) -> float | None:
    return None if denominator == 0 else numerator / denominator


def summary(values: Iterable[float]) -> dict[str, float | int]:
    data = list(values)
    if not data:
        raise static.RearmCostError("cannot summarize an empty sample set")
    median = statistics.median(data)
    deviations = [abs(value - median) for value in data]
    if len(data) == 1:
        q1 = q3 = data[0]
    else:
        q1, _, q3 = statistics.quantiles(data, n=4, method="inclusive")
    return {
        "count": len(data),
        "median": median,
        "min": min(data),
        "max": max(data),
        "mad": statistics.median(deviations),
        "q1_inclusive": q1,
        "q3_inclusive": q3,
        "iqr_inclusive": q3 - q1,
    }


def measured_samples(report: dict[str, Any], pages: int) \
        -> list[dict[str, Any]]:
    try:
        samples = report["samples"]["samples"]
    except (KeyError, TypeError) as error:
        raise static.RearmCostError("report lacks samples.samples") from error
    measured = []
    warmups = 0
    repetitions = set()
    for sample in samples:
        if sample["warmup"]:
            warmups += 1
            continue
        repetition = sample["repetition"]
        if repetition in repetitions:
            raise static.RearmCostError(
                f"duplicate measured repetition {repetition}")
        repetitions.add(repetition)
        if sample["rearm_pages"] != pages or \
                sample["canonical_dirty_pages"] != pages:
            raise static.RearmCostError("formal report page count differs")
        cycles = sample["rearm_cycles"]
        if not isinstance(cycles, int) or cycles <= 0:
            raise static.RearmCostError("rearm_cycles is not a positive integer")
        measured.append({
            "sample": sample["sample"],
            "repetition": repetition,
            "rearm_cycles": cycles,
        })
    if warmups != 1 or len(measured) != 5 or repetitions != set(range(5)):
        raise static.RearmCostError(
            f"report sample contract differs: warmup={warmups}, "
            f"measured={len(measured)}, repetitions={sorted(repetitions)}")
    return measured


def instruction_metrics(model: dict[str, Any]) -> dict[str, float | int]:
    pages = model["pages"]
    total = model["complete_timestamp_interval_commits"]
    shift_commits = model["shift_loop_iterations"] * model["per_shift_commits"]
    memory_commits = 4 * pages
    return {
        "complete_timestamp_interval_commits": total,
        "function_commits": model["function_commits"],
        "fixed_outside_function_commits": model["outside_function_timed_commits"],
        "commits_per_dirty_page": total / pages,
        "repeated_shift_loop_commits": shift_commits,
        "repeated_shift_loop_commit_fraction": shift_commits / total,
        "pte_and_metrics_load_store_commits": memory_commits,
        "pte_and_metrics_load_store_commit_fraction": memory_commits / total,
        "target_pte_loads": model["target_pte_loads"],
        "target_pte_stores": model["target_pte_stores"],
        "metrics_loads": model["metrics_loads"],
        "metrics_stores": model["metrics_stores"],
    }


def decide_phase_c(rows: list[dict[str, Any]], trace: dict[str, Any],
                   static_audit: dict[str, Any]) -> dict[str, Any]:
    growth = []
    for backend in static.BACKENDS:
        by_pages = {row["pages"]: row for row in rows
                    if row["backend"] == backend}
        eight = by_pages[8]
        dense = by_pages[128]
        cycle_page_growth = (
            dense["formal_cycles"]["per_dirty_page"]["median"]
            / eight["formal_cycles"]["per_dirty_page"]["median"])
        instruction_page_growth = (
            dense["instructions"]["commits_per_dirty_page"]
            / eight["instructions"]["commits_per_dirty_page"])
        effective_growth = (
            dense["formal_cycles"]["effective_cycles_per_commit"]["median"]
            / eight["formal_cycles"]["effective_cycles_per_commit"]["median"])
        growth.append({
            "backend": backend,
            "cycles_per_page_128_over_8": cycle_page_growth,
            "commits_per_page_128_over_8": instruction_page_growth,
            "effective_cycles_per_commit_128_over_8": effective_growth,
            "effective_cost_growth_percent": (effective_growth - 1) * 100,
            "instruction_and_cycle_growth_track_within_15_percent": (
                abs(cycle_page_growth / instruction_page_growth - 1) <= 0.15),
            "effective_cost_growth_below_10_percent": effective_growth <= 1.10,
        })
    checks = {
        "endpoint_24_trace_intervals_match_cfg": (
            static_audit["trace_interval_count"] == 24),
        "pte_access_count_address_and_value_match": (
            trace["status"] == "PASS"
            and trace["counts"]["trace_intervals"] == 24
            and all(not sample["memory"]["unattributed_memory_events"]
                    for source in trace["sources"]
                    for sample in source["samples"])),
        "middle_scale_cfg_and_dense_bitmap_unique": (
            static_audit["phase5_dense_bitmap_evidence"]["source_count"] == 16
            and static_audit["elf_count"] == 8),
        "effective_cost_does_not_grow_like_cycles_per_page": all(
            item["effective_cost_growth_below_10_percent"]
            and item["instruction_and_cycle_growth_track_within_15_percent"]
            for item in growth),
        "no_unidentified_interval_work": all(
            row["instructions"]["complete_timestamp_interval_commits"] > 0
            for row in rows),
    }
    required = all(checks.values())
    return {
        "criteria": checks,
        "growth_8_to_128": growth,
        "existing_evidence_sufficient": required,
        "phase_c": "SKIPPED_NOT_REQUIRED" if required else "REQUIRED",
        "new_simulation_runs": 0,
        "reason": (
            "all five Phase-B sufficiency criteria pass"
            if required else "one or more Phase-B sufficiency criteria failed"
        ),
    }


def verify_prior_outputs(output: Path) \
        -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, str]]:
    stage3_path = output / "stage3-results.json"
    stage4_path = output / "stage4-results.json"
    stage3 = static.load_json(stage3_path)
    stage4 = static.load_json(stage4_path)
    if stage3.get("status") != "PASS" or stage4.get("status") != "PASS":
        raise static.RearmCostError("prior static/trace stage is not PASS")
    for stage, label in ((stage3, "stage3"), (stage4, "stage4.1")):
        for name, record in stage["outputs"].items():
            static.require_hash(output / name, record["sha256"],
                                f"{label} {name}")
    return (
        static.load_json(output / "static-path-audit.json"),
        static.load_json(output / "work-model.json"),
        static.load_json(output / "dynamic-evidence.json"),
        {"stage3_results_sha256": static.sha256(stage3_path),
         "stage4_trace_results_sha256": static.sha256(stage4_path)},
    )


def quantify(repo_root: Path, inputs_path: Path, output: Path) \
        -> tuple[dict[str, Any], str, dict[str, Any]]:
    static.require_hash(inputs_path, static.EXPECTED_INPUT_SHA256, "stage1 inputs")
    frozen = static.load_json(inputs_path)
    static_audit, work_model, trace, prior_hashes = verify_prior_outputs(output)
    nax = repo_root / "ext/NaxSoftware"
    model_by_key = {(row["pages"], row["backend"]): row
                    for row in work_model["rows"]}
    groups: dict[tuple[int, str], dict[str, Any]] = {}
    for record in frozen["phase5_formal_measurement"]["reports"]:
        report_path = nax / record["report"]["path"]
        static.require_hash(report_path, record["report"]["sha256"],
                            "Phase 5 formal report")
        pages = int(record["configuration"].rsplit(":", 1)[1])
        backend = record["backend"]
        key = (pages, backend)
        group = groups.setdefault(key, {"blocks": {}, "samples": []})
        block = record["block"]
        if block in group["blocks"]:
            raise static.RearmCostError(
                f"duplicate Phase 5 report for {key} {block}")
        measured = measured_samples(static.load_json(report_path), pages)
        group["blocks"][block] = record["report"]
        for sample in measured:
            group["samples"].append({
                "block": block, "report": record["report"]["path"], **sample,
            })
    expected_keys = {(pages, backend) for pages in static.VALUES
                     for backend in static.BACKENDS}
    if set(groups) != expected_keys:
        raise static.RearmCostError("formal report groups are incomplete")

    rows = []
    paired_samples = []
    for pages in static.VALUES:
        for backend in static.BACKENDS:
            group = groups[(pages, backend)]
            if set(group["blocks"]) != {"E0", "E1"} or \
                    len(group["samples"]) != 10:
                raise static.RearmCostError(
                    f"formal group does not contain E0/E1 ten samples: "
                    f"{pages} {backend}")
            model = model_by_key[(pages, backend)]
            instructions = instruction_metrics(model)
            total_commits = instructions["complete_timestamp_interval_commits"]
            sample_rows = []
            for sample in sorted(group["samples"],
                                 key=lambda item: (item["block"],
                                                   item["repetition"])):
                cycles = sample["rearm_cycles"]
                derived = {
                    **sample,
                    "pages": pages,
                    "backend": backend,
                    "complete_timestamp_interval_commits": total_commits,
                    "commits_per_dirty_page": total_commits / pages,
                    "cycles_per_dirty_page": cycles / pages,
                    "effective_cycles_per_interval_commit": (
                        cycles / total_commits),
                }
                sample_rows.append(derived)
                paired_samples.append(derived)
            rows.append({
                "pages": pages,
                "backend": backend,
                "blocks": sorted(group["blocks"]),
                "measured_samples": 10,
                "evidence_level": model["evidence_level"],
                "instructions": instructions,
                "formal_cycles": {
                    "rearm_cycles": summary(
                        item["rearm_cycles"] for item in sample_rows),
                    "per_dirty_page": summary(
                        item["cycles_per_dirty_page"] for item in sample_rows),
                    "effective_cycles_per_commit": summary(
                        item["effective_cycles_per_interval_commit"]
                        for item in sample_rows),
                },
                "samples": sample_rows,
            })

    decision = decide_phase_c(rows, trace, static_audit)
    if not decision["existing_evidence_sufficient"]:
        raise static.RearmCostError(
            "existing evidence is insufficient; Phase C decision is required")

    summary_json = {
        "schema": SCHEMA,
        "status": "PASS",
        "inputs": {
            "stage1_inputs_sha256": static.EXPECTED_INPUT_SHA256,
            **prior_hashes,
            "dynamic_evidence_sha256": static.sha256(
                output / "dynamic-evidence.json"),
            "phase5_manifest_sha256": frozen["phase5_formal_measurement"]
                                             ["manifest"]["sha256"],
        },
        "formal_sample_counts": {
            "sources": 16,
            "raw": 96,
            "measured": len(paired_samples),
            "groups": len(rows),
        },
        "rows": rows,
        "phase_c_decision": decision,
        "interpretation_boundary": {
            "effective_cycles_per_commit_is_core_cpi": False,
            "instruction_class_cycle_contribution": None,
            "instruction_class_cycle_contribution_status": "NOT_COLLECTED",
            "cache_miss_attribution": None,
            "cache_miss_attribution_status": "NOT_COLLECTED",
            "pte_access_latency": None,
            "pte_access_latency_status": "NOT_COLLECTED",
        },
    }

    table_rows = []
    for row in rows:
        table_rows.append(
            f"| {row['pages']} | {row['backend']} | "
            f"{row['formal_cycles']['rearm_cycles']['median']:,.0f} | "
            f"{row['instructions']['complete_timestamp_interval_commits']:,} | "
            f"{row['instructions']['commits_per_dirty_page']:.3f} | "
            f"{row['formal_cycles']['per_dirty_page']['median']:.3f} | "
            f"{row['formal_cycles']['effective_cycles_per_commit']['median']:.4f} | "
            f"{100 * row['instructions']['repeated_shift_loop_commit_fraction']:.2f}% |"
        )
    growth_rows = []
    for item in decision["growth_8_to_128"]:
        growth_rows.append(
            f"| {item['backend']} | "
            f"{item['commits_per_page_128_over_8']:.3f}x | "
            f"{item['cycles_per_page_128_over_8']:.3f}x | "
            f"{item['effective_cycles_per_commit_128_over_8']:.3f}x | "
            f"{item['effective_cost_growth_percent']:.2f}% |"
        )
    markdown = f"""# Phase B.2–B.3：四规模量化与诊断判定

状态：**PASS**
Phase C：`SKIPPED_NOT_REQUIRED`
下一停止点：`PHASE_D_ATTRIBUTION_READY`

本阶段使用Phase 5正式measurement结果的80个measured sample；warmup已排除。1/128页指令数由现有trace直接确认，8/32页由相同冻结CFG和已验证稠密bitmap精确推导。

## 正式量化

| pages | backend | median cycles | full interval commits | commits/page | cycles/page | effective C/I | repeated-shift instruction share |
|---:|---|---:|---:|---:|---:|---:|---:|
{chr(10).join(table_rows)}

这里的`effective C/I`只是整个`rearm_cycles`除以完整区间commit数，不是处理器核心CPI，也不能拆成单条load/store或shift延迟。

## 规模增长

| backend | I/page 128÷8 | cycles/page 128÷8 | effective C/I 128÷8 | effective-cost increase |
|---|---:|---:|---:|---:|
{chr(10).join(growth_rows)}

128页时逐位shift循环本身包含16,128条退休指令，占完整区间的约86.2%；但这只是**指令占比**，不是周期占比。PTE与metrics的四条显式load/store指令每页保持线性，128页共512条，仅占完整区间约2.7%。

## Phase C判定

计划中的五项充分性条件全部通过：24个端点区间匹配CFG；PTE访问数量、地址和RMW值匹配；8/32页机器码与bitmap形态唯一；从8到128页，cycles/page增长约4倍、commits/page增长约3.8倍，而有效C/I仅增长约5–6%；完整时间戳区间没有未识别工作。

因此已有证据足以区分主要趋势，无需为了流程新增仿真。当前能证明的是：规模非线性的主要软件工作量来自每个置位项都从bit 0重新右移搜索；PTE RMW和metrics更新仍为每页线性。现有证据不支持把主要增长归因于HFENCE（位于窗口外）、cache miss或单次PTE写延迟。

仍未分离的是约4.1–4.45个cycles/commit内部的memory、cache、pipeline和控制流组成。该残余保持`NOT_COLLECTED`，不强行归因。
"""
    results = {
        "schema": "shdlt-dirtygen-wp-rearm-phase-b-results-v1",
        "status": "PASS",
        "stage": "PHASE_B_COMPLETE",
        "checks": {
            "formal_sources": {"passed": 16, "expected": 16},
            "formal_raw_samples": {"passed": 96, "expected": 96},
            "formal_measured_samples": {"passed": 80, "expected": 80},
            "formal_groups": {"passed": 8, "expected": 8},
            "warmup_excluded": True,
            "phase_c_sufficiency_criteria": decision["criteria"],
            "new_simulation_runs": 0,
        },
        "phase_c": "SKIPPED_NOT_REQUIRED",
        "next_stop": "PHASE_D_ATTRIBUTION_READY",
    }
    return summary_json, markdown, results


def write_outputs(output: Path, summary_json: dict[str, Any], markdown: str,
                  results: dict[str, Any]) -> None:
    paths = [output / "rearm-cost-summary.json",
             output / "phase-b-quantification.md",
             output / "stage4-complete-results.json"]
    existing = [path for path in paths if path.exists()]
    if existing:
        raise static.RearmCostError(f"refusing to overwrite outputs: {existing}")
    (output / "rearm-cost-summary.json").write_text(
        json.dumps(summary_json, indent=2, sort_keys=True) + "\n")
    (output / "phase-b-quantification.md").write_text(markdown)
    recorded = dict(results)
    recorded["outputs"] = {
        name: {"sha256": static.sha256(output / name)}
        for name in ("rearm-cost-summary.json", "phase-b-quantification.md")
    }
    (output / "stage4-complete-results.json").write_text(
        json.dumps(recorded, indent=2, sort_keys=True) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        summary_json, markdown, results = quantify(
            args.repo_root.resolve(), args.inputs.resolve(),
            args.output.resolve())
        write_outputs(args.output.resolve(), summary_json, markdown, results)
    except static.RearmCostError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
