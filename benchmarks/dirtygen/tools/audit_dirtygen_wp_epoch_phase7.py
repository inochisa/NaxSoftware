#!/usr/bin/env python3
"""Revalidate the frozen Phase-6 SHDLT evidence without new simulation."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import audit_dirtygen_wp_epoch as static_audit
import dirtygen_wp_epoch_report as report
import run_dirtygen_wp_epoch_gate as gate


SCHEMA = "shdlt-dirtygen-wp-phase7-audit-v1"
PHASE6_HEAD = "b69463c40284960613ba2d23346f997df3fc05bb"
ALLOWED_CHANGES = {
    "benchmarks/dirtygen/Makefile",
    "benchmarks/dirtygen/tests/dirtygen_epoch_common_test.c",
    "benchmarks/dirtygen/tests/test_dirtygen_wp_epoch_phase7.py",
    "benchmarks/dirtygen/tools/audit_dirtygen_wp_epoch.py",
    "benchmarks/dirtygen/tools/audit_dirtygen_wp_epoch_phase7.py",
    "benchmarks/dirtygen/tools/dirtygen_wp_epoch_report.py",
}
EXPECTED_CONFIGURATIONS = {
    "single:h1:unique:128": {
        "profile": "single", "workload": "unique", "harts": 1,
        "committed": 768, "success": 768, "mismatch": 0,
        "superseded": 0, "entries_per_sample": 128,
    },
    "mc:h2:same-pte": {
        "profile": "mc", "workload": "same-pte", "harts": 2,
        "committed": 6, "success": 6, "mismatch": 5,
        "superseded": 5, "entries_per_sample": 1,
    },
    "mc:h4:private-weak": {
        "profile": "mc", "workload": "private-weak", "harts": 4,
        "committed": 768, "success": 768, "mismatch": 0,
        "superseded": 0, "entries_per_sample": 128,
    },
}


class Phase7Error(RuntimeError):
    pass


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise Phase7Error(f"cannot read JSON {path}: {error}") from error
    if not isinstance(value, dict):
        raise Phase7Error(f"JSON root is not an object: {path}")
    return value


def run_git(repository: Path, *args: str) -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(repository), *args], text=True).strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise Phase7Error(f"git {' '.join(args)} failed: {error}") from error


def resolve_recorded(path: str, root: Path) -> Path:
    recorded = Path(path)
    if recorded.is_file():
        return recorded
    marker = "ext/NaxSoftware/"
    if marker in path:
        relocated = root / "ext/NaxSoftware" / path.split(marker, 1)[1]
        if relocated.is_file():
            return relocated
    raise Phase7Error(f"recorded artifact is missing: {path}")


def checked_hash(path: Path, expected: str, label: str) -> str:
    actual = gate.sha256(path)
    if actual != expected:
        raise Phase7Error(
            f"{label} hash drift: {path}: {actual} != {expected}")
    return actual


def verify_phase7_scope(nax: Path) -> dict[str, Any]:
    changed = set(filter(None, run_git(
        nax, "diff", "--name-only", PHASE6_HEAD, "--",
        "benchmarks/dirtygen").splitlines()))
    unexpected = sorted(changed - ALLOWED_CHANGES)
    if unexpected:
        raise Phase7Error(f"firmware/source scope changed since Phase 6: {unexpected}")
    legacy_parser = nax / "benchmarks/dirtygen/tools/dirtygen_epoch_report.py"
    return {"phase6_head": PHASE6_HEAD, "changed_paths": sorted(changed),
            "firmware_changes": [],
            "legacy_parser_sha256": gate.sha256(legacy_parser)}


def verify_wp_artifacts(manifest: dict[str, Any], root: Path) -> dict[str, Any]:
    matched = 0
    for key, artifact in manifest.get("artifacts", {}).items():
        for backend in ("wp-dirty", "shdlt"):
            record = artifact.get(backend)
            if not isinstance(record, dict):
                raise Phase7Error(f"Phase-6 artifact {key}/{backend} is missing")
            path = resolve_recorded(record["elf"], root)
            checked_hash(path, record["sha256"], f"WP epoch {key}/{backend}")
            matched += 1
    if matched != 34:
        raise Phase7Error(f"WP epoch artifact count {matched}, expected 34")
    return {"status": "PASS", "matched": matched, "total": 34}


def verify_legacy_artifacts(freeze: Path, root: Path) -> dict[str, Any]:
    legacy = load_json(freeze / "legacy-artifacts.json")
    epoch = legacy["old_epoch_artifacts"]["artifacts"]
    if len(epoch) != 34:
        raise Phase7Error("frozen old-epoch artifact count differs")
    for item in epoch:
        path = resolve_recorded(item["elf"], root)
        checked_hash(path, item["elf_sha256"], "old epoch ELF")

    performance = legacy["old_performance_elfs"]
    records = performance["artifacts"]
    rebuild = root / performance["source_record"]["rebuild_root"]
    if len(records) != 54:
        raise Phase7Error("frozen old-performance artifact count differs")
    for item in records:
        checked_hash(rebuild / item["path"], item["sha256"],
                     "old performance ELF")
    return {"status": "PASS", "old_epoch": len(epoch),
            "old_performance": len(records)}


def verify_protected(freeze: Path, root: Path) -> dict[str, Any]:
    protected = load_json(freeze / "protected.json")
    files = protected.get("files", [])
    if len(files) != 61:
        raise Phase7Error("protected file count differs")
    for item in files:
        checked_hash(root / item["path"], item["expected_sha256"],
                     "protected artifact")
    manifest = protected["legacy_manifest"]
    checked_hash(root / "ext/NaxSoftware" / manifest["path"],
                 manifest["sha256"], "43-entry manifest")
    gitlinks = {}
    for name, item in protected["gitlinks"].items():
        fields = run_git(root, "ls-tree", "HEAD", item["path"]).split()
        if len(fields) < 3 or fields[2] != item["head"]:
            raise Phase7Error(f"top-level {name} gitlink drift")
        gitlinks[name] = fields[2]
    return {"status": "PASS", "protected_files": len(files),
            "legacy_manifest_entries": len(manifest["artifacts"]),
            "gitlinks": gitlinks}


def reparse_shdlt_sources(manifest: dict[str, Any], root: Path) -> dict[str, Any]:
    sources = [item for item in manifest.get("sources", [])
               if item.get("backend") == "shdlt"]
    if len(sources) != 6:
        raise Phase7Error(f"SHDLT source count {len(sources)}, expected 6")
    fingerprints = {item.get("source_fingerprint") for item in sources}
    expected_fingerprint = manifest["provenance"]["source"]["digest"]
    if fingerprints != {expected_fingerprint}:
        raise Phase7Error("Phase-6 SHDLT source fingerprints differ")

    seen: dict[str, set[str]] = {}
    rows = []
    for source in sources:
        configuration = source["configuration"]
        mode = source["mode"]
        if configuration not in EXPECTED_CONFIGURATIONS:
            raise Phase7Error(f"unexpected SHDLT configuration {configuration}")
        expected = EXPECTED_CONFIGURATIONS[configuration]
        seen.setdefault(configuration, set()).add(mode)
        console = resolve_recorded(source["console"], root)
        elf = resolve_recorded(source["elf"], root)
        checked_hash(elf, source["elf_sha256"], "Phase-6 source ELF")
        saved_report = resolve_recorded(source["report"], root)
        checked_hash(saved_report, source["report_sha256"],
                     "Phase-6 source report")
        original = load_json(saved_report)
        with console.open(errors="replace") as stream:
            parsed = report.parse_console(stream, source["profile"])
        samples = report.validate_console(
            parsed, source["profile"], source["workload"],
            source.get("value"), source["hart_count"], "shdlt")
        if samples != original.get("samples"):
            raise Phase7Error(f"firmware reparse differs for {configuration}/{mode}")
        if len(samples["samples"]) != 6:
            raise Phase7Error(f"sample count differs for {configuration}/{mode}")
        for sample in samples["samples"]:
            entries = expected["entries_per_sample"]
            index = sample["idx_after" if source["profile"] == "single"
                           else "idx_after_total"]
            if (index != entries or sample["raw_log_entries"] != entries or
                    sample["committed_log_entries"] != entries or
                    sample["canonical_dirty_pages"] != entries or
                    sample["idx_reset" if source["profile"] == "single"
                           else "idx_reset_total"] != 0):
                raise Phase7Error(
                    f"SHDLT firmware accounting differs for {configuration}/{mode}")

        if mode == "architecture":
            trace = report.trace_not_collected(samples)
            if source.get("trace_mode") != "disabled" or \
                    original.get("trace", {}).get("status") != "NOT_COLLECTED":
                raise Phase7Error("architecture source misrepresents trace evidence")
        elif mode == "rvls":
            tracer = resolve_recorded(source["tracer"], root)
            checked_hash(tracer, source["trace_sha256"], "Phase-6 RVLS trace")
            with tracer.open(errors="replace") as stream:
                trace = report.check_trace(stream, samples, elf)
            totals = trace["totals"]
            for field, key in (("committed", "committed"),
                               ("pte_cas_success", "success"),
                               ("pte_cas_mismatch", "mismatch"),
                               ("superseded", "superseded")):
                if totals[field] != expected[key]:
                    raise Phase7Error(
                        f"{configuration} {field}={totals[field]}, "
                        f"expected {expected[key]}")
        else:
            raise Phase7Error(f"unexpected Phase-6 mode {mode}")
        rows.append({
            "configuration": configuration, "mode": mode,
            "profile": source["profile"], "hart_count": source["hart_count"],
            "samples": len(samples["samples"]),
            "index_entries": sum(
                row["idx_after" if source["profile"] == "single"
                    else "idx_after_total"] for row in samples["samples"]),
            "raw_log_entries": sum(row["raw_log_entries"]
                                   for row in samples["samples"]),
            "committed_log_entries": sum(row["committed_log_entries"]
                                         for row in samples["samples"]),
            "canonical_dirty_pages": sum(row["canonical_dirty_pages"]
                                         for row in samples["samples"]),
            "trace_status": trace["status"],
            "trace_totals": trace.get("totals"),
            "slot_coverage": trace.get("slot_coverage"),
        })
    if seen != {key: {"architecture", "rvls"}
                for key in EXPECTED_CONFIGURATIONS}:
        raise Phase7Error(f"incomplete SHDLT mode pairs: {seen}")
    return {"status": "PASS", "sources": len(rows), "raw_samples": 36,
            "source_fingerprint": expected_fingerprint, "rows": rows}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--stage6-manifest", type=Path)
    parser.add_argument("--freeze", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    root = args.repo.resolve()
    dirty = root / "ext/NaxSoftware/benchmarks/dirtygen"
    stage6 = (args.stage6_manifest or dirty / "build/wp-dirty/"
              "stage6-common-rearm-gate-v1b-20260918/manifest.json").resolve()
    freeze = (args.freeze or dirty / "build/wp-dirty/"
              "freeze-v1-20260917").resolve()
    output = args.output.resolve()
    if output.exists():
        print(f"WP epoch Phase 7: FAIL: refusing to overwrite {output}",
              file=sys.stderr)
        return 1
    output.mkdir(parents=True)
    try:
        manifest = load_json(stage6)
        if (manifest.get("status") != "passed" or
                manifest.get("processes") != 12 or
                manifest.get("raw_samples") != 72 or
                manifest.get("mode_pairs") != 6 or
                manifest.get("backend_pairs") != 6):
            raise Phase7Error("Phase-6 manifest is not a closed PASS")
        scope = verify_phase7_scope(root / "ext/NaxSoftware")
        inputs = {
            "schema": SCHEMA + "-inputs", "status": "PASS",
            "current_heads": {
                "vexiiriscv": run_git(root, "rev-parse", "HEAD"),
                "naxsoftware": run_git(root / "ext/NaxSoftware", "rev-parse", "HEAD"),
                "spike": run_git(root / "ext/riscv-isa-sim", "rev-parse", "HEAD"),
                "rvls": run_git(root / "ext/rvls", "rev-parse", "HEAD"),
            },
            "phase6_manifest": str(stage6),
            "phase6_manifest_sha256": gate.sha256(stage6),
            "phase6_tested_heads": manifest["provenance"]["heads"],
            "phase6_source_fingerprint": manifest["provenance"]["source"]["digest"],
            "freeze": str(freeze), "scope": scope,
            "new_simulation": False,
        }
        gate.atomic_json(output / "inputs.json", inputs)

        static_rows = static_audit.audit_matrix(dirty / "build")
        if len(static_rows) != 17 or any(
                row.get("shdlt_epoch", {}).get("status") != "PASS"
                for row in static_rows):
            raise Phase7Error("17-pair SHDLT static audit is incomplete")
        static_document = {
            "schema": "shdlt-dirtygen-wp-phase7-static-v1",
            "status": "PASS", "matrix_pairs": len(static_rows),
            "shdlt_elfs": len(static_rows), "matrix": static_rows,
        }
        gate.atomic_json(output / "static-audit.json", static_document)
        results = {
            "schema": SCHEMA + "-results", "status": "PASS",
            "scope": scope,
            "wp_epoch_artifacts": verify_wp_artifacts(manifest, root),
            "legacy_artifacts": verify_legacy_artifacts(freeze, root),
            "protected": verify_protected(freeze, root),
            "static_audit": {"status": "PASS", "matrix_pairs": 17,
                             "shdlt_elfs": 17},
            "phase6_shdlt": reparse_shdlt_sources(manifest, root),
            "new_simulation": False,
        }
        gate.atomic_json(output / "results.json", results)
        print("WP epoch Phase 7 audit: PASS "
              "(17 SHDLT ELFs, 6 sources, 36 samples)")
        return 0
    except (OSError, KeyError, Phase7Error, report.ReportError,
            static_audit.AuditError) as error:
        gate.atomic_json(output / "results.json", {
            "schema": SCHEMA + "-results", "status": "FAIL",
            "error": str(error), "new_simulation": False,
        })
        print(f"WP epoch Phase 7: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
