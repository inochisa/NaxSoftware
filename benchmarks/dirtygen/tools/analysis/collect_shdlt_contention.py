#!/usr/bin/env python3
"""Correlate SHDLT physical prewrites, PTE CAS, and valid log prefixes."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from tools.reporting.dirtygen_perf_mc_report import LOG_BASE, HART_STRIDE, PTE_BASE, TRACKED_GPA, symbol_values


PHYSICAL = re.compile(r"^rv mmu physical-store (\d+) (\d+) (\d+) (\d+) ([0-9a-f]+) (\d+) ([0-9a-f]+) (\d+) (pending|committed|superseded|error)$")
CAS = re.compile(r"^rv mmu pte-cas (\d+) (\d+) (\d+) (\d+) ([0-9a-f]+) (\d+) ([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+) (\d+) (\d+)$")
STORE = re.compile(r"^rv mmu store (\d+) ([0-9a-f]+) (\d+) ([0-9a-f]+) (\d+)$")
ACCEPT = re.compile(r"^rv mmu update-accept (\d+) (\d+) (\d+) ([0-9a-f]+) (\d+) ([0-9a-f]+) ([0-9a-f]+) (\d+) (\d+)$")
REDO = re.compile(r"^rv mmu update-redo (\d+) (\d+) (\d+) (\d+)$")
COMMIT = re.compile(r"^rv commit (\d+) ([0-9a-f]+) ")


class AttributionError(ValueError):
    pass


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_trace(lines, symbols: dict[str, int], hart_count: int):
    start = symbols["dirtygen_perf_mc_epoch_start"]
    end = symbols["dirtygen_perf_mc_epoch_end"]
    active = [None] * hart_count
    next_sample = [0] * hart_count
    physical = {}
    cas_events = {}
    stores = defaultdict(Counter)
    accepts = defaultdict(list)
    redos = defaultdict(int)
    inflight = {}
    has_accept = False
    for raw in lines:
        line = raw.strip().lower()
        if line.startswith("rv commit "):
            match = COMMIT.match(line)
            if match:
                hart, pc = int(match[1]), int(match[2], 16)
                if hart < hart_count and pc == start:
                    if active[hart] is not None or next_sample[hart] >= 6:
                        raise AttributionError("duplicate or excess epoch start")
                    active[hart] = next_sample[hart]
                    next_sample[hart] += 1
                elif hart < hart_count and pc == end:
                    if active[hart] is None:
                        raise AttributionError("epoch end without start")
                    active[hart] = None
            continue
        if not line.startswith("rv mmu "):
            continue
        for prefix, pattern in (("rv mmu update-accept ", ACCEPT),
                                ("rv mmu update-redo ", REDO),
                                ("rv mmu physical-store ", PHYSICAL),
                                ("rv mmu pte-cas ", CAS),
                                ("rv mmu store ", STORE)):
            if line.startswith(prefix) and not pattern.match(line):
                raise AttributionError(f"malformed trace event: {prefix.strip()}")
        if match := ACCEPT.match(line):
            has_accept = True
            hart, source, cycle = map(int, match.group(1, 2, 3))
            if hart >= hart_count or active[hart] is None:
                continue
            key = (hart, source)
            if key in inflight:
                raise AttributionError(f"overlapping accepted update {key}")
            entry = dict(sample=active[hart], hart=hart, source=source, cycle=cycle,
                         address=int(match[4], 16), length=int(match[5]),
                         expected=int(match[6], 16), data=int(match[7], 16),
                         logger=int(match[8]), cas=int(match[9]))
            inflight[key] = entry
            accepts[active[hart]].append(entry)
            continue
        if match := REDO.match(line):
            hart, source, _, is_cas = map(int, match.groups())
            if hart >= hart_count or active[hart] is None:
                continue
            key = (hart, source)
            entry = inflight.pop(key, None)
            if entry is None or entry["cas"] != is_cas:
                raise AttributionError(f"redo without matching acceptance {key}")
            redos[entry["sample"]] += 1
            if entry["logger"]:
                redos[(entry["sample"], "cas" if is_cas else "log")] += 1
            continue
        if match := PHYSICAL.match(line):
            hart, source, attempt, cycle = map(int, match.group(1, 2, 3, 4))
            if hart >= hart_count or active[hart] is None:
                continue
            key = (hart, source, attempt)
            address, length, data, error, state = (int(match[5], 16), int(match[6]),
                                                   int(match[7], 16), int(match[8]), match[9])
            if state in ("pending", "error"):
                if key in physical:
                    raise AttributionError(f"duplicate physical attempt {key}")
                physical[key] = dict(sample=active[hart], hart=hart, source=source,
                                     attempt=attempt, cycle=cycle, address=address,
                                     length=length, data=data, error=error, states=[state])
                if has_accept:
                    accepted = inflight.pop((hart, source), None)
                    if (accepted is None or accepted["cas"] or not accepted["logger"] or
                            (accepted["address"], accepted["length"], accepted["data"]) !=
                            (address, length, data)):
                        raise AttributionError(f"physical response lacks accepted request {key}")
            else:
                entry = physical.get(key)
                if (entry is None or entry["sample"] != active[hart] or
                        entry["states"] != ["pending"] or
                        (entry["address"], entry["length"], entry["data"]) !=
                        (address, length, data)):
                    raise AttributionError(f"invalid physical terminal {key}")
                entry["states"].append(state)
            continue
        if match := CAS.match(line):
            hart, source, attempt, cycle = map(int, match.group(1, 2, 3, 4))
            if hart >= hart_count or active[hart] is None:
                continue
            key = (hart, source, attempt)
            if key in cas_events:
                raise AttributionError(f"duplicate PTE CAS {key}")
            cas_events[key] = dict(sample=active[hart], hart=hart, source=source,
                                   attempt=attempt, cycle=cycle, address=int(match[5], 16),
                                   length=int(match[6]), expected=int(match[7], 16),
                                   desired=int(match[8], 16), observed=int(match[9], 16),
                                   error=int(match[10]), updated=int(match[11]))
            if has_accept:
                accepted = inflight.pop((hart, source), None)
                if (accepted is None or not accepted["cas"] or
                        (accepted["address"], accepted["length"], accepted["expected"], accepted["data"]) !=
                        (cas_events[key]["address"], cas_events[key]["length"],
                         cas_events[key]["expected"], cas_events[key]["desired"])):
                    raise AttributionError(f"CAS response lacks accepted request {key}")
                cas_events[key]["accepted_cycle"] = accepted["cycle"]
            continue
        if match := STORE.match(line):
            hart = int(match[1])
            if hart < hart_count and active[hart] is not None:
                stores[active[hart]][(hart, int(match[2], 16), int(match[3]),
                                      int(match[4], 16), int(match[5]))] += 1
    if active != [None] * hart_count or next_sample != [6] * hart_count or inflight:
        raise AttributionError("open epoch or accepted update at final drain")
    return physical, cas_events, stores, accepts, redos, has_accept


def ratio(numerator, denominator):
    return numerator / denominator if numerator is not None and denominator else None


def summarize(samples_doc, events):
    physical, cas_events, stores, accepts, redos, has_accept = events
    rows = []
    for sample in samples_doc["samples"]:
        ordinal = int(sample["sample"])
        if sample["baseline"] != "B3" or int(sample["status"]) != 0:
            raise AttributionError("collector requires a passing B3 sample")
        harts = sample["harts"]
        records = {int(hart["hart"]): hart for hart in harts}
        if any(int(hart["idx_before"]) != 0 for hart in harts):
            raise AttributionError("collector requires one fresh log prefix per epoch")
        per_hart = defaultdict(Counter)
        live_stores = stores[ordinal].copy()
        relevant = [item for item in physical.values() if item["sample"] == ordinal]
        committed = superseded = log_errors = cas_errors_after_write = 0
        logged_cas = []
        for item in relevant:
            h = item["hart"]
            key = (h, item["source"], item["attempt"])
            state = item["states"]
            per_hart[h]["physical_prewrite_successes"] += state[0] == "pending"
            per_hart[h]["physical_prewrite_failures"] += state == ["error"]
            if state == ["error"]:
                log_errors += 1
                failed_store = (h, item["address"], item["length"], item["data"], 1)
                if not live_stores[failed_store]:
                    raise AttributionError(f"logger error lacks architectural error store {key}")
                live_stores[failed_store] -= 1
                continue
            if state not in (["pending", "committed"], ["pending", "superseded"]):
                raise AttributionError(f"open/duplicate physical lifecycle {key}: {state}")
            cas = cas_events.get(key)
            if cas is None or cas["sample"] != ordinal:
                raise AttributionError(f"physical prewrite lacks corresponding CAS {key}")
            logged_cas.append(cas)
            if item["length"] != 8 or cas["length"] != 8 or not (item["data"] >= TRACKED_GPA):
                raise AttributionError(f"malformed logged update {key}")
            d01 = not (cas["expected"] & 0x80) and bool(cas["desired"] & 0x80)
            if not d01:
                raise AttributionError(f"logged CAS is not D=0->1 {key}")
            arch_log = (h, item["address"], item["length"], item["data"], 0)
            if state[-1] == "superseded":
                if cas["error"] or cas["updated"] or live_stores[arch_log]:
                    raise AttributionError(f"mismatch entered architectural log {key}")
                superseded += 1
                per_hart[h]["superseded_prewrites"] += 1
            elif cas["error"]:
                cas_errors_after_write += 1
                if cas["updated"]:
                    raise AttributionError(f"failed CAS reported successful update {key}")
                if not live_stores[arch_log]:
                    raise AttributionError(f"CAS error lacks prior physical log store {key}")
                live_stores[arch_log] -= 1
                failed_pte = (h, cas["address"], cas["length"], cas["desired"], 1)
                if not live_stores[failed_pte]:
                    raise AttributionError(f"CAS error lacks architectural error store {key}")
                live_stores[failed_pte] -= 1
            elif cas["updated"]:
                if cas["observed"] != cas["expected"] or not live_stores[arch_log]:
                    raise AttributionError(f"valid log lacks CAS/store correspondence {key}")
                live_stores[arch_log] -= 1
                pte_store = (h, cas["address"], cas["length"], cas["desired"], 0)
                if not live_stores[pte_store]:
                    raise AttributionError(f"D update lacks architectural PTE store {key}")
                live_stores[pte_store] -= 1
                committed += 1
                per_hart[h]["valid_log_commits"] += 1
                per_hart[h]["cas_success_d01"] += 1
            else:
                raise AttributionError(f"mismatch published a physical log {key}")
        if any(live_stores.values()):
            raise AttributionError(f"unexplained architectural MMU stores in sample {ordinal}")
        for hart, record in records.items():
            expected = int(record["idx_delta"])
            if (per_hart[hart]["valid_log_commits"] != expected or
                    per_hart[hart]["cas_success_d01"] != int(record["d_transitions"]) or
                    expected != int(record["valid_log_entries"])):
                raise AttributionError(f"INDEX/HPM/log count mismatch sample={ordinal} hart={hart}")
            slots = sorted(item["address"] for item in relevant
                           if item["hart"] == hart and item["states"] == ["pending", "committed"]
                           and not cas_events[(hart, item["source"], item["attempt"])]["error"])
            expected_slots = [LOG_BASE + hart * HART_STRIDE + 8 * slot for slot in range(expected)]
            if slots != expected_slots:
                raise AttributionError(f"valid log prefix mismatch sample={ordinal} hart={hart}")
        mismatches = [cas for cas in logged_cas if not cas["error"] and not cas["updated"]]
        winners = [cas for cas in logged_cas if not cas["error"] and cas["updated"]]
        linked = 0
        overlapping = 0
        overlapping_keys = set()
        for loser in mismatches:
            matches = [winner for winner in winners
                       if winner["hart"] != loser["hart"] and
                       (winner["source"], winner["address"], winner["length"], winner["expected"], winner["desired"]) ==
                       (loser["source"], loser["address"], loser["length"], loser["expected"], loser["desired"]) and
                       winner["desired"] == loser["observed"] and winner["cycle"] <= loser["cycle"]]
            if len(matches) == 1:
                linked += 1
                winner = matches[0]
                if (has_accept and "accepted_cycle" in loser and
                        "accepted_cycle" in winner and
                        loser["accepted_cycle"] <= winner["cycle"] and
                        winner["accepted_cycle"] <= loser["cycle"]):
                    overlapping += 1
                    overlapping_keys.add((loser["source"], loser["address"]))
        accepted_log = [item for item in accepts[ordinal] if item["logger"] and not item["cas"]]
        accepted_cas = [item for item in accepts[ordinal] if item["logger"] and item["cas"] and
                        not (item["expected"] & 0x80) and item["data"] & 0x80]
        if has_accept and len(accepted_log) - redos[(ordinal, "log")] != len(relevant):
            raise AttributionError(f"physical accepted/redo/completion mismatch sample={ordinal}")
        hpm_cas_attempts = sum(int(h["pte_cas_attempts"]) for h in harts)
        if has_accept and len(accepted_cas) - redos[(ordinal, "cas")] != hpm_cas_attempts:
            raise AttributionError(f"CAS accepted/redo/HPM mismatch sample={ordinal}")
        row = dict(sample=ordinal, epoch_id=ordinal,
                   warmup=bool(int(sample["warmup"])),
                   workload=sample["workload"], hart_count=len(harts), tracked_pages=128,
                   distinct_dirty_pages=int(sample["distinct_dirty_pages"]),
                   guest_store_operations=int(sample["total_operations"]),
                   cycles=int(sample["completion_cycles"]),
                   physical_log_write_attempts=len(accepted_log) if has_accept else None,
                   physical_log_write_successes=sum(item["states"][0] == "pending" for item in relevant),
                   physical_log_write_failures=log_errors,
                   valid_log_commits=committed,
                   superseded_physical_writes=superseded,
                   cas_error_after_prewrite=cas_errors_after_write,
                   pte_cas_attempts=hpm_cas_attempts,
                   pte_cas_request_acceptances=len(accepted_cas) if has_accept else None,
                   pte_cas_terminal_events=len(logged_cas),
                   pte_cas_success_d01=committed,
                   pte_cas_mismatches=len(mismatches),
                   pte_cas_errors=sum(cas["error"] for cas in logged_cas),
                   mismatch_observed_d1=sum(bool(cas["observed"] & 0x80) for cas in mismatches),
                   mismatch_observed_d0=sum(not (cas["observed"] & 0x80) for cas in mismatches),
                   same_pte_cas_contention=len(overlapping_keys) if has_accept else None,
                   same_pte_overlapping_mismatches=overlapping if has_accept else None,
                   same_pte_cas_mismatch=linked,
                   same_pte_superseded_prewrites=linked,
                   same_pte_unknown_mismatch=len(mismatches) - linked,
                   valid_log_entries_consumed=sum(int(h["valid_log_entries"]) for h in harts),
                   distinct_logged_gpas=len({item["data"] for item in relevant
                                             if item["states"] == ["pending", "committed"] and
                                             not cas_events[(item["hart"], item["source"], item["attempt"])]["error"]}),
                   duplicate_valid_log_entries=committed - len({item["data"] for item in relevant
                                             if item["states"] == ["pending", "committed"] and
                                             not cas_events[(item["hart"], item["source"], item["attempt"])]["error"]}),
                   dirty_log_full=None, buffer_generation=None, drain_count=1,
                   update_redos=redos[ordinal],
                   log_request_redos=redos[(ordinal, "log")],
                   cas_request_redos=redos[(ordinal, "cas")],
                   per_hart=[dict(hart_id=hart,
                                  physical_prewrite_attempts=(sum(item["hart"] == hart for item in accepted_log)
                                                              if has_accept else None),
                                  physical_prewrite_successes=per_hart[hart]["physical_prewrite_successes"],
                                  physical_prewrite_failures=per_hart[hart]["physical_prewrite_failures"],
                                  valid_log_commits=per_hart[hart]["valid_log_commits"],
                                  pte_cas_attempts=int(records[hart]["pte_cas_attempts"]),
                                  pte_cas_request_acceptances=(sum(item["hart"] == hart for item in accepted_cas)
                                                               if has_accept else None),
                                  cas_success_d01=per_hart[hart]["cas_success_d01"],
                                  cas_mismatch=sum(cas["hart"] == hart for cas in mismatches),
                                  cas_errors=sum(cas["hart"] == hart and bool(cas["error"])
                                                 for cas in logged_cas),
                                  superseded_prewrites=per_hart[hart]["superseded_prewrites"])
                             for hart in sorted(records)])
        row["physical_write_amplification"] = ratio(row["physical_log_write_successes"], committed)
        row["superseded_write_fraction"] = ratio(superseded, row["physical_log_write_successes"])
        row["cas_mismatch_fraction"] = ratio(len(mismatches), hpm_cas_attempts)
        row["valid_log_entries_per_dirty_page"] = ratio(row["valid_log_entries_consumed"], row["distinct_dirty_pages"])
        if committed != row["valid_log_entries_consumed"]:
            raise AttributionError(f"consumed log count mismatch sample={ordinal}")
        rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--trace-report", type=Path, required=True)
    parser.add_argument("--tracer", type=Path, required=True)
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output exists; refusing to overwrite evidence")
    doc = json.loads(args.samples.read_text())
    previous = json.loads(args.trace_report.read_text())
    if previous.get("status") != "PASS":
        parser.error("existing correctness trace gate is not PASS")
    metadata = json.loads(args.metadata.read_text())
    if (metadata.get("status") != "passed" or metadata.get("report_exit_code") != 0 or
            metadata.get("simulation_exit_code") != 0 or metadata.get("baseline") != "B3" or
            metadata.get("trace_generated") is not True or
            metadata.get("artifact", {}).get("elf_sha256") != sha256(args.elf) or
            Path(metadata.get("artifact", {}).get("elf", "")).resolve() != args.elf.resolve() or
            (args.metadata.parent / metadata.get("trace_path", "")).resolve() != args.tracer.resolve()):
        parser.error("run metadata, ELF, or trace provenance mismatch")
    harts = int(doc["samples"][0]["hart_count"])
    if (metadata["hart_count"] != harts or metadata["workload"].upper().replace("-", "_") != doc["samples"][0]["workload"]):
        parser.error("run metadata and samples disagree")
    with args.tracer.open(errors="replace") as stream:
        events = parse_trace(stream, symbol_values(args.elf), harts)
    rows = summarize(doc, events)
    args.output.mkdir(parents=True)
    inputs = {key: {"path": str(path.resolve()), "sha256": sha256(path)}
              for key, path in (("samples", args.samples), ("trace_report", args.trace_report),
                                ("tracer", args.tracer), ("elf", args.elf),
                                ("metadata", args.metadata),
                                ("collector", Path(__file__)))}
    (args.output / "inputs.json").write_text(json.dumps(inputs, indent=2) + "\n")
    (args.output / "samples.json").write_text(json.dumps(rows, indent=2) + "\n")
    with (args.output / "samples.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=[key for key in rows[0] if key != "per_hart"])
        writer.writeheader()
        writer.writerows({key: value for key, value in row.items() if key != "per_hart"} for row in rows)
    with (args.output / "harts.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["sample", "warmup", *rows[0]["per_hart"][0]])
        writer.writeheader()
        for row in rows:
            for hart in row["per_hart"]:
                writer.writerow(dict(sample=row["sample"], warmup=row["warmup"], **hart))
    (args.output / "summary.json").write_text(json.dumps({
        "schema": "shdlt-contention-summary-v1", "status": "PASS", "samples": len(rows),
        "measured_samples": sum(not row["warmup"] for row in rows),
        "workload": rows[0]["workload"], "hart_count": harts,
        "tracked_pages_per_epoch": rows[0]["tracked_pages"],
        "guest_store_operations_measured": sum(row["guest_store_operations"] for row in rows if not row["warmup"]),
        "dirty_page_occurrences_measured": sum(row["distinct_dirty_pages"] for row in rows if not row["warmup"]),
        "median_completion_cycles": median(row["cycles"] for row in rows if not row["warmup"]),
        "request_acceptance": "COLLECTED" if events[-1] else "NOT_COLLECTED",
        "totals_measured": {name: (sum(row[name] for row in rows if not row["warmup"])
                                     if all(row[name] is not None for row in rows) else None)
                            for name in ("physical_log_write_attempts", "physical_log_write_successes",
                                         "physical_log_write_failures", "valid_log_commits",
                                         "superseded_physical_writes", "pte_cas_attempts",
                                         "pte_cas_request_acceptances",
                                         "pte_cas_success_d01", "pte_cas_mismatches", "pte_cas_errors",
                                         "same_pte_cas_contention", "same_pte_overlapping_mismatches",
                                         "same_pte_cas_mismatch")}}, indent=2) + "\n")


if __name__ == "__main__":
    main()
