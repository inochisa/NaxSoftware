#!/usr/bin/env python3
"""Audit dirty-epoch ELF instruction paths and preserved evidence.

This deliberately does not replay UART consoles or recompute paired metrics.
The successful campaign already made its parser a per-process pass gate and
recorded hashes for the aggregate comparison.  This audit instead closes the
remaining static-instruction and provenance evidence.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

from run_dirtygen_epoch import fingerprints


SCHEMA = "shdlt-dirtygen-epoch-phase6-static-audit-v1"
BASELINE_COMMIT = "327f6928ab4402a2af538aac01847123efbe2dd4"
FENCE_I_ENCODING = "0000100f"
HFENCE_GVMA_ENCODING = "62000073"
RELEASE_FENCE_ENCODING = "0310000f"
ACQUIRE_FENCE_ENCODING = "0230000f"

HISTORICAL_NAX_PATHS = (
    "benchmarks/dirtygen/SHDLT_VALIDATION_AUDIT.md",
    "benchmarks/dirtygen/SHDLT_ISA_CONSISTENCY_AUDIT.md",
    "benchmarks/dirtygen/SHDLT_DIRTYGEN_PERF_MC_REPORT.md",
    "benchmarks/dirtygen/SHDLT_BUFFER_BOUNDARY_PHASE4_REPORT.md",
    "benchmarks/dirtygen/audit/shdlt_validation_inputs.json",
    "benchmarks/dirtygen/audit/shdlt_isa_consistency_inputs.json",
    "benchmarks/dirtygen/audit/shdlt_isa_consistency_results.json",
    "benchmarks/dirtygen/audit/shdlt_dirtygen_perf_mc_phase3_inputs.json",
    "benchmarks/dirtygen/audit/shdlt_dirtygen_perf_mc_phase3_results.json",
    "benchmarks/dirtygen/audit/shdlt_buffer_boundary_phase4_inputs.json",
    "benchmarks/dirtygen/audit/shdlt_buffer_boundary_phase4_results.json",
)


class AuditError(RuntimeError):
    pass


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as error:
        raise AuditError(f"cannot hash {path}: {error}") from error
    return digest.hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise AuditError(f"cannot read {path}: {error}") from error
    if not isinstance(value, dict):
        raise AuditError(f"{path} is not a JSON object")
    return value


def git(repo: Path, *args: str) -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(repo), *args], text=True,
            stderr=subprocess.STDOUT).strip()
    except (OSError, subprocess.CalledProcessError) as error:
        detail = getattr(error, "output", str(error)).strip()
        raise AuditError(f"git {' '.join(args)} failed in {repo}: {detail}") from error


def repository_root(start: Path) -> Path:
    for candidate in (start.resolve(), *start.resolve().parents):
        if (candidate / "ext/NaxSoftware/benchmarks/dirtygen").is_dir() and \
                (candidate / ".git").exists():
            return candidate
    raise AuditError("VexiiRiscv repository root was not found")


def recorded_path(root: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else root / path


def require_sha(path: Path, expected: str, label: str) -> str:
    actual = sha256_file(path)
    if actual != expected:
        raise AuditError(f"{label} SHA256 differs: {actual} != {expected}: {path}")
    return actual


def instruction_lines(function: str) -> list[str]:
    return [line for line in function.splitlines()
            if re.match(r"\s*[0-9a-f]+:\s+[0-9a-f]{4,8}\s+", line)]


def function_disassembly(disassembly: str, symbol: str) -> str:
    match = re.search(
        rf"(?m)^[0-9a-f]+ <{re.escape(symbol)}>:\n(?P<body>(?:^(?!\s*$).*$\n?)*)",
        disassembly)
    if match is None:
        raise AuditError(f"ELF disassembly lacks {symbol}")
    return match.group(0)


def encoding_index(lines: list[str], encoding: str, label: str) -> int:
    matches = [index for index, line in enumerate(lines)
               if re.search(rf"\b{encoding}\b", line)]
    if not matches:
        raise AuditError(f"disassembly lacks {label} encoding {encoding}")
    return matches[0]


def instruction_address(line: str) -> int:
    match = re.match(r"\s*([0-9a-f]+):", line)
    if match is None:
        raise AuditError(f"cannot parse instruction address: {line}")
    return int(match.group(1), 16)


def validate_mc_start_disassembly(disassembly: str) -> dict[str, int]:
    start = function_disassembly(disassembly, "_start")
    lines = instruction_lines(start)
    guard = next((index for index, line in enumerate(lines)
                  if "bgeu" in line and "dirtygen_perf_mc_park" in line), None)
    boot = next((index for index, line in enumerate(lines)
                 if "dirtygen_perf_mc_boot" in line), None)
    mret = next((index for index, line in enumerate(lines) if "mret" in line), None)
    fence_i = encoding_index(lines, FENCE_I_ENCODING, "FENCE.I")
    if guard is None or boot is None or mret is None:
        raise AuditError("_start lacks active-hart guard, boot call, or guest-entry mret")
    if not guard < boot < fence_i < mret:
        raise AuditError("_start does not order active-hart guard, boot, FENCE.I, and mret")
    if fence_i != boot + 1:
        raise AuditError("FENCE.I is not the instruction immediately after the boot call")
    return {"guard_instruction": guard, "boot_instruction": boot,
            "fence_i_instruction": fence_i, "mret_instruction": mret}


def validate_hfence_disassembly(disassembly: str, profile: str) -> dict[str, int]:
    if profile == "single":
        lines = instruction_lines(disassembly)
        sequences = 0
        for index in range(len(lines) - 2):
            if RELEASE_FENCE_ENCODING in lines[index] and \
                    HFENCE_GVMA_ENCODING in lines[index + 1] and \
                    ACQUIRE_FENCE_ENCODING in lines[index + 2]:
                sequences += 1
        if sequences == 0:
            raise AuditError("single-hart ELF lacks ordered release/HFENCE/acquire sequence")
        return {"ordered_hfence_sequences": sequences}

    complete = function_disassembly(disassembly, "dirtygen_perf_mc_complete")
    lines = instruction_lines(complete)
    hfence = encoding_index(lines, HFENCE_GVMA_ENCODING, "HFENCE.GVMA")
    rearm = next((index for index, line in enumerate(lines)
                  if "dirtygen_epoch_rearm_from_bitmap" in line), None)
    if rearm is None:
        raise AuditError("MC completion path lacks the common rearm call")
    releases = [index for index, line in enumerate(lines)
                if RELEASE_FENCE_ENCODING in line and rearm < index < hfence]
    if not releases:
        raise AuditError("hart 0 lacks release publication after rearm and before HFENCE")
    release = releases[-1]
    if not any(re.search(r"\bs[dw]\b", line) for line in lines[release + 1:hfence]):
        raise AuditError("hart 0 release is not followed by a PTE-generation store")

    hfence_address = instruction_address(lines[hfence])
    observer_acquires = []
    observer_jumps = []
    for acquire, line in enumerate(lines[:rearm]):
        if ACQUIRE_FENCE_ENCODING not in line:
            continue
        for jump in range(acquire + 1, rearm):
            match = re.search(r"\bj\s+([0-9a-f]+)\s+<", lines[jump])
            if match is not None and int(match.group(1), 16) == hfence_address:
                observer_acquires.append(acquire)
                observer_jumps.append(jump)
                break
    if not observer_acquires:
        raise AuditError("observer path lacks acquire publication and convergence at HFENCE")
    return {"observer_acquire_instruction": observer_acquires[-1],
            "observer_jump_instruction": observer_jumps[-1],
            "rearm_instruction": rearm, "release_instruction": release,
            "hfence_instruction": hfence}


def disassemble(elf: Path, objdump: str) -> str:
    try:
        return subprocess.check_output([objdump, "-d", str(elf)], text=True,
                                       stderr=subprocess.STDOUT)
    except (OSError, subprocess.CalledProcessError) as error:
        detail = getattr(error, "output", str(error)).strip()
        raise AuditError(f"cannot disassemble {elf}: {detail}") from error


def validate_backend_pairs(rows: list[dict[str, Any]]) -> dict[str, int]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault(row["key"].rsplit(":", 1)[0], []).append(row)
    if len(groups) != 17:
        raise AuditError(f"expected 17 artifact pairs, found {len(groups)}")
    for key, pair in groups.items():
        if len(pair) != 2 or {row["backend"] for row in pair} != \
                {"pte-scan-serial", "shdlt-log"}:
            raise AuditError(f"artifact pair {key} lacks exactly one of each backend")
        for field in ("workload_code_sha256", "timed_window_sha256",
                      "text_init_sha256"):
            if len({row[field] for row in pair}) != 1:
                raise AuditError(f"artifact pair {key} differs in {field}")
    return {"groups": len(groups), "artifacts": len(rows)}


def campaign_outputs(manifest: dict[str, Any]) -> list[str]:
    outputs: list[str] = []
    for pair in manifest.get("pairs", []):
        for selection in pair.get("selections", []):
            attempts = selection.get("attempts", [])
            if selection.get("status") != "passed" or len(attempts) != 1:
                raise AuditError(f"selection {selection.get('key')} is not one passing attempt")
            outputs.append(attempts[0]["output"])
    if len(outputs) != 68 or len(set(outputs)) != 68:
        raise AuditError(f"expected 68 unique source outputs, found {len(set(outputs))}")
    return outputs


def validate_sources(root: Path, manifest: dict[str, Any]) -> dict[str, Any]:
    fingerprints_seen: list[dict[str, Any]] = []
    historical: dict[str, str] | None = None
    manifest_source = manifest.get("source_fingerprint")
    if not isinstance(manifest_source, dict) or not isinstance(
            manifest_source.get("digest"), str):
        raise AuditError("campaign manifest lacks a complete source fingerprint")
    for value in campaign_outputs(manifest):
        output = recorded_path(root, value).resolve()
        metadata = load_json(output / "metadata.json")
        if metadata.get("status") != "passed" or metadata.get("exit_code") != 0 or \
                metadata.get("simulation_exit_code") != 0 or \
                metadata.get("report_exit_code") != 0:
            raise AuditError(f"source did not pass simulator and parser gates: {output}")
        source = metadata.get("source_fingerprint")
        if not isinstance(source, dict) or source.get("digest") != \
                manifest_source["digest"]:
            raise AuditError(f"source fingerprint differs: {output}")
        fingerprints_seen.append(source)
        nax_files = {row["path"]: row["sha256"]
                     for row in source["NaxSoftware"]["files"]}
        selected = {path: nax_files.get(path) for path in HISTORICAL_NAX_PATHS}
        if None in selected.values():
            missing = [path for path, digest in selected.items() if digest is None]
            raise AuditError(f"source fingerprint lacks historical files: {missing}")
        if historical is None:
            historical = selected
        elif historical != selected:
            raise AuditError("source metadata disagree on historical file hashes")
    reference = json.dumps(fingerprints_seen[0], sort_keys=True)
    if any(json.dumps(value, sort_keys=True) != reference
           for value in fingerprints_seen[1:]):
        raise AuditError("the 68 source metadata do not share one complete fingerprint")
    assert historical is not None
    return {"count": len(fingerprints_seen), "fingerprint": fingerprints_seen[0],
            "historical": historical}


def validate_current_sources(root: Path, source: dict[str, Any]) -> dict[str, int]:
    repositories = {"VexiiRiscv": root, "NaxSoftware": root / "ext/NaxSoftware",
                    "Spike": root / "ext/riscv-isa-sim", "RVLS": root / "ext/rvls"}
    checked = 0
    for name, repository in repositories.items():
        for row in source[name]["files"]:
            require_sha(repository / row["path"], row["sha256"],
                        f"tested {name} source")
            checked += 1
    return {"files": checked}


def validate_history(root: Path, historical: dict[str, str],
                     baseline_commit: str) -> dict[str, Any]:
    nax = root / "ext/NaxSoftware"
    for path, digest in historical.items():
        require_sha(nax / path, digest, "historical evidence")
    changed = git(nax, "diff", "--name-only", f"{baseline_commit}..HEAD", "--",
                  *HISTORICAL_NAX_PATHS)
    if changed:
        raise AuditError(f"historical evidence changed since baseline: {changed}")
    return {"baseline_commit": baseline_commit, "files": len(historical),
            "changed_paths": []}


def validate_protected(root: Path, inputs: dict[str, Any]) -> dict[str, Any]:
    protected = inputs["protected_baseline"]
    snapshot_record = protected["snapshot"]
    snapshot_path = recorded_path(root, snapshot_record["path"])
    require_sha(snapshot_path, snapshot_record["sha256"], "protected snapshot")
    snapshot = load_json(snapshot_path)
    files = snapshot.get("files", {})
    if len(files) != snapshot_record["protected_files"] or len(files) != 61:
        raise AuditError(f"protected snapshot cardinality differs: {len(files)}")
    for path, digest in files.items():
        require_sha(root / path, digest, "protected file")

    actual_gitlinks = git(root, "ls-tree", "HEAD", "ext/NaxSoftware",
                          "ext/riscv-isa-sim", "ext/rvls") + "\n"
    if actual_gitlinks != snapshot.get("gitlinks"):
        raise AuditError("top-level gitlinks differ from the protected snapshot")

    legacy_record = protected["legacy_manifest"]
    legacy_path = recorded_path(root, legacy_record["path"])
    require_sha(legacy_path, legacy_record["sha256"], "legacy manifest")
    lines = [line.split() for line in legacy_path.read_text().splitlines() if line.strip()]
    if len(lines) != legacy_record["entries"] or len(lines) != 43 or \
            any(len(row) != 2 for row in lines):
        raise AuditError("legacy manifest is not 43 well-formed entries")
    for digest, path in lines:
        require_sha(root / path, digest, "legacy manifest entry")
    return {"protected_files": len(files), "legacy_manifest_entries": len(lines),
            "gitlinks_match": True}


def validate_aggregates(root: Path, campaign: Path, manifest: dict[str, Any],
                        results: dict[str, Any], phase5_inputs: Path,
                        phase5_results: Path) -> dict[str, Any]:
    evidence = results["evidence"]
    require_sha(recorded_path(root, evidence["campaign_manifest"]["path"]),
                evidence["campaign_manifest"]["sha256"], "campaign manifest")
    require_sha(recorded_path(root, evidence["launch_control"]["path"]),
                evidence["launch_control"]["sha256"], "launch control")
    mapping = {
        "comparison_e0_json_sha256": campaign / manifest["comparisons"]["e0"] / "comparison.json",
        "comparison_e0_csv_sha256": campaign / manifest["comparisons"]["e0"] / "comparison.csv",
        "comparison_e1_json_sha256": campaign / manifest["comparisons"]["e1"] / "comparison.json",
        "comparison_e1_csv_sha256": campaign / manifest["comparisons"]["e1"] / "comparison.csv",
        "comparison_complete_json_sha256": campaign / manifest["comparisons"]["complete"] / "comparison.json",
        "comparison_complete_csv_sha256": campaign / manifest["comparisons"]["complete"] / "comparison.csv",
        "summary_json_sha256": campaign / manifest["summary"] / "summary.json",
        "summary_csv_sha256": campaign / manifest["summary"] / "summary.csv",
    }
    for key, path in mapping.items():
        require_sha(path, evidence[key], key)
    expected = {"status": "passed", "pair_count": 34,
                "raw_sample_count": 408, "measured_sample_count": 340,
                "measured_pairing_count": 170}
    for key, value in expected.items():
        if manifest.get(key) != value:
            raise AuditError(f"campaign {key} differs: {manifest.get(key)} != {value}")
    comparison = load_json(mapping["comparison_complete_json_sha256"])
    if comparison.get("status") != "PASS" or comparison.get("counts") != \
            {"sources": 68, "groups": 34, "measured_pairings": 170}:
        raise AuditError("complete comparison cardinality or status differs")
    campaign_prefix = str(campaign.relative_to(root)) + "/"
    if any(not str(row.get("root", "")).startswith(campaign_prefix)
           for row in comparison.get("sources", [])):
        raise AuditError("complete comparison imports a source outside the final campaign")
    return {"phase5_inputs_sha256": sha256_file(phase5_inputs),
            "phase5_results_sha256": sha256_file(phase5_results),
            "aggregate_files": len(mapping) + 2, "sources": 68,
            "groups": 34, "raw_samples": 408,
            "measured_samples": 340, "measured_pairings": 170}


def find_manifest_by_sha(search_root: Path, expected: str) -> Path:
    for path in search_root.rglob("manifest.json"):
        if sha256_file(path) == expected:
            return path
    raise AuditError(f"historical manifest {expected} was not found")


def validate_failures(root: Path, results: dict[str, Any],
                      final_manifest: Path) -> list[dict[str, str]]:
    history = results["history"]
    records = [
        (history["phase4_four_worker_campaign"]["manifest"]["sha256"],
         history["phase4_four_worker_campaign"]),
        (history["phase5_initial_hpm_failure"]["manifest_sha256"],
         history["phase5_initial_hpm_failure"]),
        (history["phase5_hpmfix_resource_timeout"]["manifest_sha256"],
         history["phase5_hpmfix_resource_timeout"]),
    ]
    found = []
    search = root / "ext/NaxSoftware/benchmarks/dirtygen/build/campaign"
    final_sha = sha256_file(final_manifest)
    for expected, record in records:
        if record.get("preserved_as_failure") is not True or expected == final_sha:
            raise AuditError("historical failure is not preserved independently")
        path = find_manifest_by_sha(search, expected)
        document = load_json(path)
        if str(document.get("status", "")).lower() != "failed":
            raise AuditError(f"historical manifest no longer records failure: {path}")
        found.append({"path": str(path.relative_to(root)), "sha256": expected,
                      "status": "failed"})
    return found


def validate_artifacts(manifest: dict[str, Any], objdump: str,
                       dirtygen: Path) -> list[dict[str, Any]]:
    artifacts = manifest.get("artifacts", {})
    if len(artifacts) != 34:
        raise AuditError(f"expected 34 artifacts, found {len(artifacts)}")
    rows = []
    for key, artifact in sorted(artifacts.items()):
        elf = Path(artifact["path"])
        if not elf.is_absolute():
            elf = dirtygen / elf
        elf = elf.resolve()
        if not elf.is_relative_to((dirtygen / "build").resolve()):
            raise AuditError(f"ELF escapes dirtygen/build: {elf}")
        actual = fingerprints(elf, artifact["profile"], artifact["workload"])
        if actual != artifact.get("fingerprints"):
            raise AuditError(f"ELF fingerprints differ for {key}")
        disassembly = disassemble(elf, objdump)
        profile = artifact["profile"]
        hfence = validate_hfence_disassembly(disassembly, profile)
        fence_i = validate_mc_start_disassembly(disassembly) if profile == "mc" else None
        backend = "shdlt-log" if actual["selection"]["backend"] == 1 \
            else "pte-scan-serial"
        rows.append({"key": key, "profile": profile, "backend": backend,
                     "elf": str(elf), "elf_sha256": actual["elf_sha256"],
                     "workload_code_sha256": actual["workload_code_sha256"],
                     "timed_window_sha256": actual["timed_window_sha256"],
                     "text_init_sha256": actual["text_init_sha256"],
                     "fence_i": "PASS" if fence_i is not None else "NOT_APPLICABLE",
                     "hfence": "PASS", "fence_i_positions": fence_i,
                     "hfence_positions": hfence})
    validate_backend_pairs(rows)
    if sum(row["profile"] == "mc" for row in rows) != 18 or \
            sum(row["profile"] == "single" for row in rows) != 16:
        raise AuditError("artifact profile cardinality is not 18 MC and 16 single")
    return rows


def markdown(document: dict[str, Any]) -> str:
    counts = document["counts"]
    return f"""# SHDLT dirty-epoch Phase 6 static audit\n\nStatus: **{document['status']}**\n\nThis audit did not replay UART consoles, recompute paired performance metrics,\nor start TestBench. It verified the frozen aggregate evidence and the remaining\nELF instruction/provenance requirements.\n\n## Result\n\n- Epoch ELF fingerprints: {counts['artifacts']}/{counts['artifacts']} PASS.\n- MC FENCE.I paths: {counts['mc_fence_i']}/{counts['mc_fence_i']} PASS.\n- Single-hart FENCE.I: NOT_APPLICABLE because guest code is not copied at runtime.\n- Local HFENCE paths: {counts['artifacts']}/{counts['artifacts']} PASS.\n- Campaign sources: {counts['sources']}/{counts['sources']} share one fingerprint and passed parser gates.\n- Historical evidence: {counts['historical_files']}/{counts['historical_files']} unchanged.\n- Protected baseline: 61/61 files and 43/43 manifest entries match.\n- Aggregate evidence: manifest, launch control, comparisons, and summary all match their recorded SHA-256.\n- Preserved failed campaigns: {counts['historical_failures']}/{counts['historical_failures']} remain failed and separate.\n\n## Boundary\n\nThe audit treats the Phase-5 aggregate comparison as the versioned performance\nevidence. Re-running the same parser over the same consoles would not be an\nindependent oracle, so no console replay was performed.\n"""


def write_outputs(document: dict[str, Any], output: Path) -> None:
    if output.exists():
        raise AuditError(f"output directory already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.parent / f".{output.name}.tmp-{uuid.uuid4().hex}"
    try:
        temporary.mkdir()
        (temporary / "audit.json").write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        rows = document["artifacts"]
        with (temporary / "audit.csv").open("w", newline="", encoding="utf-8") as stream:
            fields = ("key", "profile", "backend", "elf_sha256",
                      "workload_code_sha256", "timed_window_sha256",
                      "text_init_sha256", "fence_i", "hfence")
            writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
            writer.writeheader(); writer.writerows(rows)
        (temporary / "audit.md").write_text(markdown(document), encoding="utf-8")
        os.replace(temporary, output)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def build_audit(root: Path, campaign: Path, phase5_inputs_path: Path,
                phase5_results_path: Path, baseline_commit: str,
                objdump: str) -> dict[str, Any]:
    phase5_inputs = load_json(phase5_inputs_path)
    phase5_results = load_json(phase5_results_path)
    manifest_path = campaign / "manifest.json"
    manifest = load_json(manifest_path)
    if phase5_results.get("status") != "PASS" or manifest.get("status") != "passed":
        raise AuditError("Phase-5 evidence or final campaign is not passing")
    sources = validate_sources(root, manifest)
    current = validate_current_sources(root, sources["fingerprint"])
    history = validate_history(root, sources["historical"], baseline_commit)
    protected = validate_protected(root, phase5_inputs)
    aggregates = validate_aggregates(root, campaign, manifest, phase5_results,
                                     phase5_inputs_path, phase5_results_path)
    failures = validate_failures(root, phase5_results, manifest_path)
    artifacts = validate_artifacts(manifest, objdump,
                                   root / "ext/NaxSoftware/benchmarks/dirtygen")
    heads = {"VexiiRiscv": git(root, "rev-parse", "HEAD"),
             "NaxSoftware": git(root / "ext/NaxSoftware", "rev-parse", "HEAD"),
             "Spike": git(root / "ext/riscv-isa-sim", "rev-parse", "HEAD"),
             "RVLS": git(root / "ext/rvls", "rev-parse", "HEAD")}
    return {"schema": SCHEMA, "status": "PASS",
            "scope": "static-instruction-and-historical-evidence",
            "console_replay": {"performed": False,
                "reason": "per-source parser gates and frozen aggregate hashes already pass; same-parser replay is not independent"},
            "inputs": {"campaign": str(campaign.relative_to(root)),
                       "phase5_inputs": str(phase5_inputs_path.relative_to(root)),
                       "phase5_results": str(phase5_results_path.relative_to(root)),
                       "baseline_commit": baseline_commit,
                       "objdump": objdump},
            "heads": heads, "source_fingerprint": manifest["source_fingerprint"],
            "counts": {"artifacts": len(artifacts), "mc_fence_i": 18,
                       "single_fence_i_not_applicable": 16,
                       "sources": sources["count"],
                       "historical_files": history["files"],
                       "historical_failures": len(failures)},
            "artifacts": artifacts, "current_tested_source_files": current,
            "historical_evidence": history, "protected_baseline": protected,
            "aggregates": aggregates, "preserved_failures": failures}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", type=Path, required=True)
    parser.add_argument("--phase5-inputs", type=Path, required=True)
    parser.add_argument("--phase5-results", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--baseline-commit", default=BASELINE_COMMIT)
    parser.add_argument("--objdump", default="riscv64-elf-objdump")
    args = parser.parse_args(argv)
    try:
        root = repository_root(Path(__file__))
        campaign = args.campaign.resolve()
        phase5_inputs = args.phase5_inputs.resolve()
        phase5_results = args.phase5_results.resolve()
        output = args.output_dir.resolve()
        build = (root / "ext/NaxSoftware/benchmarks/dirtygen/build").resolve()
        if not output.is_relative_to(build):
            raise AuditError("output directory must be inside dirtygen/build")
        document = build_audit(root, campaign, phase5_inputs, phase5_results,
                               args.baseline_commit, args.objdump)
        write_outputs(document, output)
        print("dirtygen epoch Phase-6 static audit: PASS "
              f"artifacts={document['counts']['artifacts']} "
              f"mc_fence_i={document['counts']['mc_fence_i']} "
              f"sources={document['counts']['sources']}")
        return 0
    except (AuditError, KeyError, TypeError, ValueError) as error:
        print(f"dirtygen epoch Phase-6 static audit: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
